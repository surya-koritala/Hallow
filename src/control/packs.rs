//! Embedded Cribl-parity Telemetry Solution Packs (`#![forbid(unsafe_code)]`).
//!
//! Provides 8 curated, production-grade Hallow configuration packs covering cloud audit,
//! network flow, HTTP access, Kubernetes, identity/OCSF, firewall, PCI/HIPAA/SOC2 PII
//! compliance, and OpenTelemetry noise. Each pack ships validated TOML policy
//! alongside RFC-safe sample events so operators can preview exact drop, byte-reduction,
//! `PII`-masking, and annual cost-savings metrics before deploying to a worker group.

use crate::control::preview::{PreviewEngine, PreviewInputEvent, PreviewRequest};
use crate::destinations::push_json_str;
use std::fmt::Write as _;

const BASE_TS_NS: u64 = 1_700_000_000_000_000_000;
const STEP_TS_NS: u64 = 1_000_000_000;
const DEFAULT_COST_PER_GB_USD: f64 = 2.50;
const DEFAULT_DAILY_GB: f64 = 1000.0;

const AWS_CLOUDTRAIL_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_aws_key = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "cloudtrail-security-trim"
filter = 'body contains "eventSource" && body contains "eventName"'
pipeline = "cloudtrail_optimize"
output = "siem_ocsf"

[[pipelines.pipelines]]
name = "cloudtrail_optimize"
steps = [
  { type = "parse_json" },
  { type = "filter", expr = '!(eventName starts_with "Describe" || eventName starts_with "List" || eventName starts_with "Get")', drop_on_false = true },
  { type = "drop_fields", fields = ["requestParameters.filter", "requestParameters.maxResults", "responseElements.requestId", "userAgent", "additionalEventData.SignatureVersion", "requestID", "eventID"] },
  { type = "rename", from = "sourceIPAddress", to = "src_ip" },
  { type = "rename", from = "userIdentity.userName", to = "user" },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
"#;

const AWS_VPC_FLOW_TOML: &str = r#"[pipelines]
enabled = true

[[pipelines.routes]]
name = "vpc-flow-optimize"
filter = 'body contains "srcaddr=" && body contains "dstaddr="'
pipeline = "vpc_flow_trim"
output = "network_lake"

[[pipelines.pipelines]]
name = "vpc_flow_trim"
steps = [
  { type = "parse_kv" },
  { type = "filter", expr = 'action == "REJECT" || bytes >= 50000 || (action == "ACCEPT" && dstport != 8080 && dstport != 9090 && !(srcaddr starts_with "10." && dstaddr starts_with "10." && bytes < 2000))', drop_on_false = true },
  { type = "drop_fields", fields = ["version", "account_id", "interface_id", "log_status", "start", "end"] },
  { type = "rename", from = "srcaddr", to = "src_ip" },
  { type = "rename", from = "dstaddr", to = "dst_ip" },
  { type = "set", field = "telemetry.source", value = "aws_vpc_flow" },
  { type = "serialize_kv" }
]
"#;

const NGINX_ENVOY_ACCESS_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_jwt = true
detect_ipv4 = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "http-access-text"
filter = 'body contains " HTTP/" && !(body starts_with "{")'
pipeline = "access_text"
output = "observability_hot"

[[pipelines.routes]]
name = "http-access-trim"
filter = 'body contains "path" && body contains "status"'
pipeline = "access_optimize"
output = "observability_hot"

[[pipelines.pipelines]]
name = "access_text"
steps = [
  { type = "regex_extract", pattern = '^\S+ \S+ \S+ \[[^\]]*\] "(\S+) ([^ "]+)[^"]*" (\d{3})', fields = ["method", "path", "status"] },
  { type = "filter", expr = '!(path == "/healthz" || path == "/readyz" || path == "/metrics" || path == "/nginx_status" || ((status == "200" || status == "304") && (path starts_with "/static/" || path starts_with "/assets/")))', drop_on_false = true },
  { type = "redact_pii" }
]

[[pipelines.pipelines]]
name = "access_optimize"
steps = [
  { type = "parse_json" },
  { type = "filter", expr = '!(path == "/healthz" || path == "/readyz" || path == "/metrics" || (status == 200 && duration_ms < 250 && (path starts_with "/static/" || path starts_with "/assets/")))', drop_on_false = true },
  { type = "drop_fields", fields = ["user_agent", "accept_encoding", "upstream_cluster", "bytes_sent_raw"] },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
"#;

const K8S_CONTAINER_LOGS_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_ssn = true
detect_email = true
detect_jwt = true
detect_phone = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "k8s-pod-logs-trim"
filter = 'body contains "kubernetes"'
pipeline = "k8s_optimize"
output = "logs_hot"

[[pipelines.pipelines]]
name = "k8s_optimize"
steps = [
  { type = "parse_json" },
  { type = "filter", expr = '!(user_agent starts_with "kube-probe" || path == "/livez" || path == "/healthz" || level == "TRACE")', drop_on_false = true },
  { type = "drop_fields", fields = ["kubernetes.pod_ip", "kubernetes.container_hash", "kubernetes.docker_id", "kubernetes.labels.pod-template-hash", "kubernetes.annotations.checksum"] },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
"#;

const OKTA_OCSF_AUDIT_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_jwt = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "okta-audit-to-ocsf"
filter = 'body contains "eventType" && body contains "actor"'
pipeline = "okta_ocsf"
output = "siem_ocsf"

[[pipelines.pipelines]]
name = "okta_ocsf"
steps = [
  { type = "parse_json" },
  { type = "filter", expr = '!(eventType == "user.session.access_admin_app" || eventType == "user.session.refresh" || eventType == "system.api_token.verify")', drop_on_false = true },
  { type = "drop_fields", fields = ["debugContext.debugData.requestId", "debugContext.debugData.dtHash", "legacyEventType", "transaction.id", "authenticationContext.externalSessionId"] },
  { type = "rename", from = "client_ip", to = "src_ip" },
  { type = "rename", from = "actor_email", to = "user" },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
"#;

const PALO_ALTO_FIREWALL_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_phone = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "panos-firewall-trim"
filter = 'body contains ",TRAFFIC," || body contains ",THREAT,"'
pipeline = "panos_optimize"
output = "security_siem"

[[pipelines.pipelines]]
name = "panos_optimize"
steps = [
  { type = "parse_csv", headers = ["receive_time", "serial", "type", "subtype", "src_ip", "dst_ip", "rule", "app", "action", "bytes", "user", "msg"], delimiter = "," },
  { type = "filter", expr = 'type == "THREAT" || action == "deny" || action == "drop" || action == "reset-both"', drop_on_false = true },
  { type = "drop_fields", fields = ["receive_time", "serial"] },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "redact_pii" }
]
"#;

const PCI_HIPAA_PII_TOML: &str = r#"[pii]
enabled = true
default_action = "mask"
detect_ssn = true
detect_credit_card = true
detect_email = true
detect_jwt = true
detect_aws_key = true
detect_gcp_key = true
detect_github_token = true
detect_ipv4 = true
detect_phone = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "compliance-pii-firewall"
filter = "true"
pipeline = "pii_mask_all"
output = "compliant_sink"

[[pipelines.pipelines]]
name = "pii_mask_all"
steps = [
  { type = "redact_pii" }
]
"#;

const OTEL_NOISE_CUT_TOML: &str = r#"[logs]
always_send_severity = 13
quiet_after = "10m"

[pii]
enabled = true
default_action = "mask"
detect_ssn = true
detect_credit_card = true
detect_email = true
detect_jwt = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "preserve-warn-error-fatal"
filter = "severity >= 13"
pipeline = "preserve_alerts"
output = "hot_alerts"

[[pipelines.routes]]
name = "trim-debug-chatter"
filter = 'severity < 13'
pipeline = "trim_chatter"
output = "routine_logs"

[[pipelines.pipelines]]
name = "preserve_alerts"
steps = [
  { type = "redact_pii" }
]

[[pipelines.pipelines]]
name = "trim_chatter"
steps = [
  { type = "filter", expr = '(severity == 0 || severity >= 9) && !(body contains "heartbeat" || body contains "healthcheck" || body contains "DEBUG")', drop_on_false = true },
  { type = "drop_fields", fields = ["thread.id", "code.lineno", "process.pid", "telemetry.sdk.version"] },
  { type = "redact_pii" }
]
"#;

const AWS_CLOUDTRAIL_TAGS: &[&str] = &["aws", "cloudtrail", "ocsf", "siem", "pii"];
const AWS_VPC_FLOW_TAGS: &[&str] = &["aws", "vpc", "network", "flow-logs", "cost-cut"];
const NGINX_ENVOY_TAGS: &[&str] = &["nginx", "envoy", "http", "access-logs", "pii"];
const K8S_CONTAINER_TAGS: &[&str] = &["kubernetes", "k8s", "pods", "containers", "pii"];
const OKTA_OCSF_TAGS: &[&str] = &["okta", "identity", "ocsf", "mfa", "siem"];
const PALO_ALTO_TAGS: &[&str] = &["palo-alto", "firewall", "pan-os", "syslog", "siem"];
const PCI_HIPAA_TAGS: &[&str] = &["pci", "hipaa", "soc2", "pii", "compliance"];
const OTEL_NOISE_TAGS: &[&str] = &["otel", "otlp", "noise-cut"];

/// Embedded telemetry solution pack bundling declarative policy `TOML` and sample events.
#[derive(Debug, Clone)]
pub struct TelemetryPack {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub icon: &'static str,
    pub summary: &'static str,
    /// Size cut measured on this pack's own `sample_events`; a test keeps it true.
    pub est_volume_cut_pct: u8,
    pub tags: &'static [&'static str],
    /// The rules run on every log, and not only on the ones they recognize.
    pub for_all_logs: bool,
    pub config_toml: &'static str,
    pub sample_events: Vec<PreviewInputEvent>,
}

/// Return all 8 embedded Cribl-parity Telemetry Solution Packs.
pub fn builtin_packs() -> Vec<TelemetryPack> {
    vec![
        aws_cloudtrail_pack(),
        aws_vpc_flow_pack(),
        nginx_envoy_access_pack(),
        k8s_container_logs_pack(),
        okta_ocsf_audit_pack(),
        palo_alto_firewall_pack(),
        pci_hipaa_pii_pack(),
        otel_noise_cut_pack(),
    ]
}

/// Look up a built-in pack by exact identifier (`id`).
pub fn find_pack(id: &str) -> Option<TelemetryPack> {
    builtin_packs().into_iter().find(|p| p.id == id)
}

/// Serialize the full Solution Packs catalog (including `sample_events`) as JSON.
pub fn packs_catalog_json() -> String {
    let packs = builtin_packs();
    let mut out = String::with_capacity(packs.len() * 2048 + 32);
    out.push_str("{\"packs\":[");
    for (i, pack) in packs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_pack_json(&mut out, pack);
    }
    out.push_str("]}");
    out
}

/// Run [`PreviewEngine::run`] on a built-in pack's `config_toml` and `sample_events`.
///
/// # Errors
/// Returns an error string if `id` is unknown or if preview execution fails.
pub fn preview_pack_json(id: &str, cost_per_gb: f64, daily_gb: f64) -> Result<String, String> {
    let pack = find_pack(id).ok_or_else(|| format!("unknown telemetry pack '{id}'"))?;
    let cost_per_gb_usd = if cost_per_gb.is_finite() && cost_per_gb >= 0.0 {
        cost_per_gb
    } else {
        DEFAULT_COST_PER_GB_USD
    };
    let daily_volume_gb = if daily_gb.is_finite() && daily_gb >= 0.0 {
        daily_gb
    } else {
        DEFAULT_DAILY_GB
    };
    let req = PreviewRequest {
        config_toml: pack.config_toml.to_owned(),
        group: None,
        events: pack.sample_events,
        use_captured: false,
        cost_per_gb_usd,
        daily_gb: daily_volume_gb,
        iterations: 1,
    };
    PreviewEngine::run(&req).map(|report| report.to_json())
}

fn write_pack_json(out: &mut String, pack: &TelemetryPack) {
    out.push_str("{\"id\":");
    push_json_str(out, pack.id);
    out.push_str(",\"name\":");
    push_json_str(out, pack.name);
    out.push_str(",\"category\":");
    push_json_str(out, pack.category);
    out.push_str(",\"icon\":");
    push_json_str(out, pack.icon);
    out.push_str(",\"summary\":");
    push_json_str(out, pack.summary);
    let _ = write!(
        out,
        ",\"est_volume_cut_pct\":{},\"tags\":[",
        pack.est_volume_cut_pct
    );
    for (i, tag) in pack.tags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, tag);
    }
    let _ = write!(
        out,
        "],\"for_all_logs\":{},\"config_toml\":",
        pack.for_all_logs
    );
    push_json_str(out, pack.config_toml);
    out.push_str(",\"sample_events\":[");
    for (i, ev) in pack.sample_events.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_preview_event_json(out, ev);
    }
    out.push_str("]}");
}

fn write_preview_event_json(out: &mut String, ev: &PreviewInputEvent) {
    out.push_str("{\"service\":");
    push_json_str(out, &ev.service);
    let _ = write!(
        out,
        ",\"severity\":{},\"timestamp_ns\":{},\"body\":",
        ev.severity, ev.timestamp_ns
    );
    push_json_str(out, &ev.body);
    out.push_str(",\"fields\":{");
    for (i, (k, v)) in ev.fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, k);
        out.push(':');
        push_json_str(out, v);
    }
    out.push_str("}}");
}

fn sample_ev(
    service: &str,
    severity: u8,
    offset: u64,
    body: &str,
    fields: &[(&str, &str)],
) -> PreviewInputEvent {
    PreviewInputEvent {
        service: service.to_owned(),
        severity,
        timestamp_ns: BASE_TS_NS + offset * STEP_TS_NS,
        body: body.to_owned(),
        fields: fields
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
    }
}

fn aws_cloudtrail_pack() -> TelemetryPack {
    TelemetryPack {
        id: "aws-cloudtrail",
        name: "AWS CloudTrail",
        category: "cloud",
        icon: "cloudtrail",
        summary: "Removes read-only Describe, List and Get calls. Keeps sign-ins and changes, in the OCSF format. Hides emails and AWS keys.",
        est_volume_cut_pct: 64,
        tags: AWS_CLOUDTRAIL_TAGS,
        for_all_logs: false,
        config_toml: AWS_CLOUDTRAIL_TOML,
        sample_events: vec![
            sample_ev(
                "aws-cloudtrail",
                9,
                0,
                r#"{"eventName":"DescribeInstances","eventSource":"ec2.amazonaws.com","sourceIPAddress":"10.0.1.14","userIdentity":{"userName":"autoscaler-role"},"userAgent":"aws-sdk-go/1.50","requestID":"req-ct-001","eventID":"evt-ct-001","requestParameters":{"filter":"running","maxResults":100}}"#,
                &[("cloud.provider", "aws")],
            ),
            sample_ev(
                "aws-cloudtrail",
                9,
                1,
                r#"{"eventName":"ListBuckets","eventSource":"s3.amazonaws.com","sourceIPAddress":"10.0.2.21","userIdentity":{"userName":"inventory-bot"},"userAgent":"aws-cli/2.15","requestID":"req-ct-002","eventID":"evt-ct-002","additionalEventData":{"SignatureVersion":"SigV4"}}"#,
                &[("cloud.provider", "aws")],
            ),
            sample_ev(
                "aws-cloudtrail",
                9,
                2,
                r#"{"eventName":"GetObject","eventSource":"s3.amazonaws.com","sourceIPAddress":"10.0.3.42","userIdentity":{"userName":"etl-worker"},"userAgent":"boto3/1.34","requestID":"req-ct-003","eventID":"evt-ct-003","responseElements":{"requestId":"resp-003"}}"#,
                &[("cloud.provider", "aws")],
            ),
            sample_ev(
                "aws-cloudtrail",
                17,
                3,
                r#"{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","sourceIPAddress":"198.51.100.42","userIdentity":{"userName":"alice@example.com"},"userAgent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)","requestID":"req-ct-004","eventID":"evt-ct-004","requestParameters":{"filter":"mfa-enabled","maxResults":1},"responseElements":{"requestId":"resp-004"},"additionalEventData":{"SignatureVersion":"SigV4"}}"#,
                &[("cloud.provider", "aws"), ("aws.region", "us-east-1")],
            ),
        ],
    }
}

fn aws_vpc_flow_pack() -> TelemetryPack {
    TelemetryPack {
        id: "aws-vpc-flow",
        name: "AWS VPC Flow Logs",
        category: "network",
        icon: "aws_vpc",
        summary: "Removes small accepted connections inside your network. Keeps rejected connections and large transfers.",
        est_volume_cut_pct: 34,
        tags: AWS_VPC_FLOW_TAGS,
        for_all_logs: false,
        config_toml: AWS_VPC_FLOW_TOML,
        sample_events: vec![
            sample_ev(
                "vpc-flow",
                9,
                0,
                "version=2 account_id=123456789012 interface_id=eni-0111222233334444a srcaddr=10.0.1.15 dstaddr=10.0.2.80 srcport=51422 dstport=8080 protocol=6 packets=4 bytes=240 start=1700000000 end=1700000030 action=ACCEPT log_status=OK",
                &[],
            ),
            sample_ev(
                "vpc-flow",
                9,
                1,
                "version=2 account_id=123456789012 interface_id=eni-0111222233334444b srcaddr=10.0.3.20 dstaddr=10.0.4.12 srcport=49102 dstport=9090 protocol=6 packets=8 bytes=1280 start=1700000001 end=1700000031 action=ACCEPT log_status=OK",
                &[],
            ),
            sample_ev(
                "vpc-flow",
                13,
                2,
                "version=2 account_id=123456789012 interface_id=eni-0111222233334444c srcaddr=198.51.100.42 dstaddr=10.0.1.50 srcport=44118 dstport=22 protocol=6 packets=3 bytes=180 start=1700000002 end=1700000032 action=REJECT log_status=OK",
                &[],
            ),
            sample_ev(
                "vpc-flow",
                9,
                3,
                "version=2 account_id=123456789012 interface_id=eni-0111222233334444d srcaddr=10.0.2.40 dstaddr=203.0.113.19 srcport=53910 dstport=443 protocol=6 packets=980 bytes=1482900 start=1700000003 end=1700000033 action=ACCEPT log_status=OK",
                &[],
            ),
        ],
    }
}

fn nginx_envoy_access_pack() -> TelemetryPack {
    TelemetryPack {
        id: "nginx-envoy-access",
        name: "NGINX and Envoy access logs",
        category: "network",
        icon: "nginx",
        summary: "Removes health checks, metrics calls and fast static files. Keeps errors and slow requests. Hides emails, IP addresses and login tokens.",
        est_volume_cut_pct: 59,
        tags: NGINX_ENVOY_TAGS,
        for_all_logs: false,
        config_toml: NGINX_ENVOY_ACCESS_TOML,
        sample_events: vec![
            sample_ev(
                "envoy-edge",
                9,
                0,
                r#"{"method":"GET","path":"/healthz","status":200,"duration_ms":2,"user_agent":"kube-probe/1.30","upstream_cluster":"local_app"}"#,
                &[],
            ),
            sample_ev(
                "nginx",
                9,
                1,
                r#"10.0.4.7 - - [29/Dec/2026:14:02:11 +0000] "GET /metrics HTTP/1.1" 200 5120 "-" "Prometheus/2.52""#,
                &[],
            ),
            sample_ev(
                "nginx-ingress",
                9,
                2,
                r#"{"method":"GET","path":"/static/app.bundle.js","status":200,"duration_ms":18,"user_agent":"Mozilla/5.0","accept_encoding":"gzip, br","bytes_sent_raw":48120}"#,
                &[],
            ),
            sample_ev(
                "envoy-edge",
                17,
                3,
                r#"{"method":"POST","path":"/api/v1/checkout","status":502,"duration_ms":2840,"client_ip":"198.51.100.42","user":"alice@example.com","user_agent":"Mozilla/5.0 (Linux; Android 14)","accept_encoding":"gzip, deflate, br","upstream_cluster":"payments_prod","bytes_sent_raw":512}"#,
                &[("env", "prod")],
            ),
        ],
    }
}

fn k8s_container_logs_pack() -> TelemetryPack {
    TelemetryPack {
        id: "k8s-container-logs",
        name: "Kubernetes container logs",
        category: "kubernetes",
        icon: "k8s_events",
        summary: "Removes health probes and TRACE lines, and trims container IDs and hashes. Hides emails, phone numbers and US Social Security numbers.",
        est_volume_cut_pct: 60,
        tags: K8S_CONTAINER_TAGS,
        for_all_logs: false,
        config_toml: K8S_CONTAINER_LOGS_TOML,
        sample_events: vec![
            sample_ev(
                "payments-pod",
                9,
                0,
                r#"{"level":"INFO","path":"/healthz","user_agent":"kube-probe/1.30","msg":"readiness check ok","kubernetes":{"pod_ip":"10.244.1.8","container_hash":"sha256:abcdef0123456789"}}"#,
                &[("k8s.namespace", "prod")],
            ),
            sample_ev(
                "cache-pod",
                5,
                1,
                r#"{"level":"TRACE","msg":"lru lookup miss key=session:44","kubernetes":{"pod_ip":"10.244.1.9","docker_id":"containerd://9988776655"}}"#,
                &[("k8s.namespace", "prod")],
            ),
            sample_ev(
                "payments-pod",
                17,
                2,
                r#"{"level":"ERROR","msg":"invoice dispatch failed for alice@example.com","kubernetes":{"pod_ip":"10.244.1.12","container_hash":"sha256:deadbeef00112233","docker_id":"containerd://112233445566","labels":{"pod-template-hash":"7b8c9d0f1"},"annotations":{"checksum":"a1b2c3d4e5"}}}"#,
                &[("k8s.namespace", "prod")],
            ),
            sample_ev(
                "auth-pod",
                13,
                3,
                r#"{"level":"WARN","msg":"sms retry queued for 415-555-2671","kubernetes":{"pod_ip":"10.244.2.15","container_hash":"sha256:1234567890abcdef","docker_id":"containerd://665544332211","labels":{"pod-template-hash":"6a7b8c9d0"}}}"#,
                &[("k8s.namespace", "identity")],
            ),
        ],
    }
}

fn okta_ocsf_audit_pack() -> TelemetryPack {
    TelemetryPack {
        id: "okta-ocsf-audit",
        name: "Okta audit logs",
        category: "security",
        icon: "col_okta",
        summary: "Removes session refreshes and token checks. Keeps sign-ins, MFA and admin changes, in the OCSF format. Hides emails.",
        est_volume_cut_pct: 26,
        tags: OKTA_OCSF_TAGS,
        for_all_logs: false,
        config_toml: OKTA_OCSF_AUDIT_TOML,
        sample_events: vec![
            sample_ev(
                "okta-system",
                9,
                0,
                r#"{"eventType":"user.session.refresh","actor_email":"service-sync@example.com","client_ip":"10.0.5.10","outcome":"SUCCESS","debugContext":{"debugData":{"requestId":"ok-001","dtHash":"hash-001"}}}"#,
                &[],
            ),
            sample_ev(
                "okta-system",
                9,
                1,
                r#"{"eventType":"system.api_token.verify","actor_email":"ci-runner@example.com","client_ip":"10.0.5.22","outcome":"SUCCESS","legacyEventType":"core.api_token.verify","transaction":{"id":"tx-002"}}"#,
                &[],
            ),
            sample_ev(
                "okta-system",
                13,
                2,
                r#"{"eventType":"user.authentication.auth_via_mfa","actor_email":"alice@example.com","client_ip":"198.51.100.42","outcome":"FAILURE","legacyEventType":"core.user_auth.mfa_fail","debugContext":{"debugData":{"requestId":"ok-003","dtHash":"hash-003"}},"transaction":{"id":"tx-003"},"authenticationContext":{"externalSessionId":"ext-sess-003"}}"#,
                &[("tenant", "corp")],
            ),
            sample_ev(
                "okta-system",
                17,
                3,
                r#"{"eventType":"user.account.privilege.grant","actor_email":"bob.admin@example.org","client_ip":"203.0.113.19","outcome":"SUCCESS","legacyEventType":"core.user.group_member.add","debugContext":{"debugData":{"requestId":"ok-004","dtHash":"hash-004"}},"transaction":{"id":"tx-004"},"authenticationContext":{"externalSessionId":"ext-sess-004"}}"#,
                &[("tenant", "corp")],
            ),
        ],
    }
}

fn palo_alto_firewall_pack() -> TelemetryPack {
    TelemetryPack {
        id: "palo-alto-firewall",
        name: "Palo Alto firewall",
        category: "security",
        icon: "col_palo_alto",
        summary: "Removes allowed traffic. Keeps threats and blocked connections, in the OCSF format. Hides emails and phone numbers.",
        est_volume_cut_pct: 16,
        tags: PALO_ALTO_TAGS,
        for_all_logs: false,
        config_toml: PALO_ALTO_FIREWALL_TOML,
        sample_events: vec![
            sample_ev(
                "panos-fw-01",
                9,
                0,
                "2026/12/24 10:00:01,007200001234,TRAFFIC,end,10.0.1.12,10.0.0.2,allow-internal-dns,dns,allow,312,svc-dns,routine query",
                &[],
            ),
            sample_ev(
                "panos-fw-01",
                9,
                1,
                "2026/12/24 10:00:02,007200001234,TRAFFIC,end,10.0.2.30,198.51.100.10,allow-egress-web,ssl,allow,4820,web-proxy,tls session",
                &[],
            ),
            sample_ev(
                "panos-fw-01",
                9,
                2,
                "2026/12/24 10:00:03,007200001234,TRAFFIC,end,10.0.3.41,10.0.4.8,allow-ntp-sync,ntp,allow,192,svc-ntp,clock sync",
                &[],
            ),
            sample_ev(
                "panos-fw-01",
                17,
                3,
                "2026/12/24 10:00:04,007200001234,THREAT,vulnerability,203.0.113.19,10.0.3.14,block-exploit,http,deny,2450,alice@example.com,callback 415-555-2671 exploit attempt",
                &[],
            ),
        ],
    }
}

fn pci_hipaa_pii_pack() -> TelemetryPack {
    TelemetryPack {
        id: "pci-hipaa-pii",
        name: "Personal and card data",
        category: "compliance",
        icon: "shield",
        summary: "Hides emails, card numbers, US Social Security numbers, phone numbers, IP addresses, login tokens and cloud keys. Removes no logs.",
        est_volume_cut_pct: 10,
        tags: PCI_HIPAA_TAGS,
        for_all_logs: true,
        config_toml: PCI_HIPAA_PII_TOML,
        sample_events: vec![
            sample_ev(
                "checkout-api",
                13,
                0,
                "payment declined user=alice@example.com card=4111-1111-1111-1111 order=88421",
                &[("compliance.scope", "pci-dss")],
            ),
            sample_ev(
                "patient-portal",
                13,
                1,
                "intake updated ssn=123-45-6789 callback=415-555-2671 clinic=north-wing",
                &[("compliance.scope", "hipaa")],
            ),
            sample_ev(
                "auth-gateway",
                17,
                2,
                "expired token from 198.51.100.42 bearer=eyJhbGciOiJub25lIn0.eyJzdWIiOiJleGFtcGxlIn0.TESTSIGNATURE01",
                &[("compliance.scope", "soc2")],
            ),
            sample_ev(
                "support-api",
                9,
                3,
                "ticket escalated owner=bob.admin@example.org phone=415-555-2671 src=203.0.113.19",
                &[("compliance.scope", "soc2")],
            ),
        ],
    }
}

fn otel_noise_cut_pack() -> TelemetryPack {
    TelemetryPack {
        id: "otel-noise-cut",
        name: "OpenTelemetry logs",
        category: "observability",
        icon: "otlp",
        summary: "Removes DEBUG lines and heartbeats. Keeps every warning and error. Hides emails, card numbers and login tokens.",
        est_volume_cut_pct: 50,
        tags: OTEL_NOISE_TAGS,
        for_all_logs: true,
        config_toml: OTEL_NOISE_CUT_TOML,
        sample_events: vec![
            sample_ev(
                "worker-pool",
                5,
                0,
                "DEBUG pool stats idle=12 active=3 queue_depth=0",
                &[("thread.id", "42"), ("telemetry.sdk.version", "1.24.0")],
            ),
            sample_ev(
                "worker-pool",
                9,
                1,
                "heartbeat ok worker-03 uptime_s=48210",
                &[("code.lineno", "118"), ("process.pid", "9102")],
            ),
            sample_ev(
                "orders-api",
                13,
                2,
                "retry budget at 80% for user alice@example.com",
                &[("code.lineno", "244"), ("telemetry.sdk.version", "1.24.0")],
            ),
            sample_ev(
                "billing-api",
                17,
                3,
                "payment gateway timeout for card 4111-1111-1111-1111",
                &[("process.pid", "4401"), ("thread.id", "7")],
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HallowConfig;
    use crate::sources::mini_json;

    const ALLOWED_ICONS: &[&str] = &[
        "cloudtrail",
        "aws_vpc",
        "nginx",
        "k8s_events",
        "col_okta",
        "col_palo_alto",
        "shield",
        "otlp",
    ];

    const EXPECTED_IDS: &[&str] = &[
        "aws-cloudtrail",
        "aws-vpc-flow",
        "nginx-envoy-access",
        "k8s-container-logs",
        "okta-ocsf-audit",
        "palo-alto-firewall",
        "pci-hipaa-pii",
        "otel-noise-cut",
    ];

    fn json_u64_field(raw: &str, key: &str) -> u64 {
        let mut found = 0u64;
        let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| {
            if k == key {
                found = std::str::from_utf8(v)
                    .unwrap_or("0")
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(0);
            }
        });
        found
    }

    fn json_f64_field(raw: &str, key: &str) -> f64 {
        let mut found = 0.0f64;
        let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| {
            if k == key {
                found = std::str::from_utf8(v)
                    .unwrap_or("0")
                    .trim()
                    .parse::<f64>()
                    .unwrap_or(0.0);
            }
        });
        found
    }

    #[test]
    fn all_eight_packs_parse_and_preview_with_real_savings_or_redactions() {
        let packs = builtin_packs();
        assert_eq!(packs.len(), 8);

        for (pack, expected_id) in packs.iter().zip(EXPECTED_IDS.iter()) {
            assert_eq!(pack.id, *expected_id);
            assert!(
                ALLOWED_ICONS.contains(&pack.icon),
                "pack '{}' uses disallowed icon '{}'",
                pack.id,
                pack.icon
            );
            assert!(pack.est_volume_cut_pct <= 100);
            assert!(!pack.tags.is_empty());
            assert!((3..=4).contains(&pack.sample_events.len()));

            // Must parse cleanly through full HallowConfig validation.
            let parsed = HallowConfig::from_toml_str(pack.config_toml);
            assert!(
                parsed.is_ok(),
                "pack '{}' TOML failed HallowConfig::from_toml_str: {:?}",
                pack.id,
                parsed.err()
            );

            // Must execute cleanly through PreviewEngine and demonstrate real value.
            let json = preview_pack_json(pack.id, 2.50, 1000.0).unwrap();
            let dropped = json_u64_field(&json, "events_dropped");
            let saved_pct = json_f64_field(&json, "bytes_saved_pct");
            let redactions = json_u64_field(&json, "pii_redactions_total");
            assert!(
                (saved_pct - f64::from(pack.est_volume_cut_pct)).abs() < 1.0,
                "pack '{}' says {}% but its samples show {saved_pct:.1}%",
                pack.id,
                pack.est_volume_cut_pct
            );
            assert!(
                dropped > 0 || saved_pct > 0.0 || redactions > 0,
                "pack '{}' had zero impact: dropped={dropped}, saved_pct={saved_pct}, redactions={redactions}",
                pack.id
            );
        }
    }

    #[test]
    fn find_pack_lookup_and_unknown_preview_error() {
        let hit = find_pack("okta-ocsf-audit").unwrap();
        assert_eq!(hit.category, "security");
        assert_eq!(hit.icon, "col_okta");

        assert!(find_pack("nonexistent-pack").is_none());
        let err = preview_pack_json("nonexistent-pack", 2.50, 1000.0).unwrap_err();
        assert!(err.contains("nonexistent-pack"));

        // Non-finite cost inputs fall back safely without NaN/inf JSON output.
        let safe_json = preview_pack_json("aws-cloudtrail", f64::NAN, f64::INFINITY).unwrap();
        assert!(!safe_json.contains("NaN"));
        assert!(!safe_json.contains("inf"));
    }

    #[test]
    fn packs_catalog_json_exposes_all_packs_and_sample_events() {
        let catalog = packs_catalog_json();
        assert!(catalog.starts_with("{\"packs\":["));
        let mut count = 0usize;
        let ok = mini_json::for_each_object_field(catalog.as_bytes(), |k, v| {
            if k == "packs" {
                let _ = mini_json::for_each_array_item(v, |item| {
                    count += 1;
                    let mut has_id = false;
                    let mut has_toml = false;
                    let mut sample_count = 0usize;
                    let _ = mini_json::for_each_object_field(item, |pk, pv| match pk {
                        "id" => has_id = !mini_json::value_as_string(pv).is_empty(),
                        "config_toml" => has_toml = !mini_json::value_as_string(pv).is_empty(),
                        "sample_events" => {
                            let _ = mini_json::for_each_array_item(pv, |_| {
                                sample_count += 1;
                            });
                        }
                        _ => {}
                    });
                    assert!(has_id);
                    assert!(has_toml);
                    assert!((3..=4).contains(&sample_count));
                });
            }
        });
        assert!(ok);
        assert_eq!(count, 8);
    }

    #[test]
    fn pack_specific_transformations_and_pii_guarantees() {
        let ct = preview_pack_json("aws-cloudtrail", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&ct, "events_dropped"), 3);
        assert!(json_u64_field(&ct, "pii_redactions_total") >= 1);
        assert!(ct.contains("metadata.version"));
        assert!(ct.contains("src_endpoint.ip"));
        assert!(!ct.contains("\"after_body\":\"{\\\"eventName\\\":\\\"ConsoleLogin\\\",\\\"eventSource\\\":\\\"signin.amazonaws.com\\\",\\\"sourceIPAddress\\\":\\\"198.51.100.42\\\",\\\"userIdentity.userName\\\":\\\"alice@example.com"));
        assert!(ct.contains("[REDACTED:EMAIL]"));

        let vpc = preview_pack_json("aws-vpc-flow", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&vpc, "events_dropped"), 2);
        assert!(vpc.contains("telemetry.source"));

        let nginx = preview_pack_json("nginx-envoy-access", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&nginx, "events_dropped"), 3);
        assert!(json_u64_field(&nginx, "pii_redactions_total") >= 2);
        // The text that NGINX and Apache write by default.
        let line = |path: &str, status| PreviewInputEvent {
            body: format!(
                r#"198.51.100.42 - ann [29/Dec/2026:14:02:11 +0000] "GET {path} HTTP/2.0" {status} 512 "-" "Mozilla/5.0""#
            ),
            ..Default::default()
        };
        let access = PreviewEngine::run(&PreviewRequest {
            config_toml: NGINX_ENVOY_ACCESS_TOML.to_owned(),
            events: vec![
                line("/healthz", 200),
                line("/static/app.js", 200),
                line("/static/app.js", 404),
                line("/cart?path=1&status=2", 502),
            ],
            ..Default::default()
        })
        .unwrap();
        let dropped: Vec<bool> = access.diffs.iter().map(|log| log.dropped).collect();
        assert_eq!(dropped, [true, true, false, false]);
        let cart = &access.diffs[3];
        assert!(
            cart.after_body.starts_with("[REDACTED:IP] - ann ["),
            "{}",
            cart.after_body
        );
        assert!(cart.after_body.ends_with(" 502 512 \"-\" \"Mozilla/5.0\""));
        assert!(
            cart.after_fields
                .contains(&("status".to_owned(), "502".to_owned()))
        );

        let k8s = preview_pack_json("k8s-container-logs", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&k8s, "events_dropped"), 2);
        assert!(json_u64_field(&k8s, "pii_redactions_total") >= 2);

        let okta = preview_pack_json("okta-ocsf-audit", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&okta, "events_dropped"), 2);
        assert!(json_u64_field(&okta, "pii_redactions_total") >= 2);
        assert!(okta.contains("actor.user.name"));

        let panos = preview_pack_json("palo-alto-firewall", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&panos, "events_dropped"), 3);
        assert!(json_u64_field(&panos, "pii_redactions_total") >= 4);
        assert!(json_f64_field(&panos, "bytes_saved_pct") > 0.0);
        assert!(panos.contains("metadata.version"));

        let pci = preview_pack_json("pci-hipaa-pii", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&pci, "events_dropped"), 0);
        assert!(json_u64_field(&pci, "pii_redactions_total") >= 9);
        assert!(pci.contains("[REDACTED:EMAIL]"));
        assert!(pci.contains("[REDACTED:SSN]"));
        assert!(pci.contains("[REDACTED:CC]"));
        assert!(pci.contains("[REDACTED:PHONE]"));
        assert!(pci.contains("[REDACTED:IP]"));
        assert!(pci.contains("[REDACTED:JWT]"));

        let otel = preview_pack_json("otel-noise-cut", 2.50, 1000.0).unwrap();
        assert_eq!(json_u64_field(&otel, "events_dropped"), 2);
        assert!(json_u64_field(&otel, "pii_redactions_total") >= 2);
        assert!(otel.contains("hot_alerts"));
    }
}
