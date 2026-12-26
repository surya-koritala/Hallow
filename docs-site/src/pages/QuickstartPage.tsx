import { CodeBlock } from '../components/CodeBlock';
import { InstallTabs } from '../components/InstallTabs';
import { FIRST_THREE_COMMANDS, REPO_URL } from '../data/snippets';
import type { PageId } from '../data/nav';

interface QuickstartPageProps {
  onNavigate: (page: PageId, anchor?: string) => void;
}

export function QuickstartPage(props: QuickstartPageProps) {
  return (
    <article class="doc-article">
      <header class="page-hero" id="overview">
        <div class="eyebrow">Rust Telemetry Router · v0.27.0</div>
        <h1 class="page-title">High-throughput Rust telemetry router that cuts trace volume up to 95%.</h1>
        <p class="page-lead">
          <strong>Hallow</strong> is a single <code>~21 MiB</code> Rust binary (
          <code>#![forbid(unsafe_code)]</code> in the <code>hallow</code> crate; default build links{' '}
          <code>zstd-sys</code>, <code>libmimalloc-sys</code>, <code>ring</code>, and <code>aws-lc-sys</code>;{' '}
          <code>~35 MB</code> Distroless OCI image) that sits in front of any SIEM, observability backend, or data lake.
          It ingests logs, metrics, and traces from 31+ protocols, applies filtering, PII redaction, Drain folding, and
          tail sampling, and archives masked telemetry by default to Zstd Parquet on S3, GCS, or Azure (with{' '}
          <code>on_backpressure = &quot;block&quot;</code> pushing back on TCP/HTTP/gRPC; UDP cannot push back and
          counts drops explicitly).
        </p>

        <div class="hero-actions">
          <button type="button" class="btn-primary" onClick={() => props.onNavigate('sizing-calculator')}>
            Open Sizing Calculator
          </button>
          <button type="button" class="btn-secondary" onClick={() => props.onNavigate('cribl-migration')}>
            Migrate from Cribl
          </button>
          <button type="button" class="btn-secondary" onClick={() => props.onNavigate('vector-migration')}>
            Migrate from Vector
          </button>
          <button type="button" class="btn-ghost" onClick={() => props.onNavigate('proof')}>
            Verified Proof Ledger →
          </button>
        </div>

        <dl class="kpi-grid" aria-label="Verified sustained delivered, soak, and hardening metrics">
          <div class="kpi-card">
            <dt>Sustained Delivered (2-Core 60s)</dt>
            <dd class="kpi-val">347k / 551k ev/s</dd>
            <dd class="kpi-sub">Issue #35 x86_64: 347k vs 255k (1.36× Vector) · Local Docker ARM64: 551k vs 424k (1.30×) · 0% loss</dd>
          </div>
          <div class="kpi-card">
            <dt>CPU &amp; Memory vs Vector</dt>
            <dd class="kpi-val">4.90 / 3.62 CPU-s/M</dd>
            <dd class="kpi-sub">Issue #35: 1.39× less CPU, 228 vs 173 MiB RSS (1.32× more RAM) · Local Docker: 1.28× less CPU, 184 vs 222 MiB</dd>
          </div>
          <div class="kpi-card">
            <dt>1-Hour 512 MiB Soak</dt>
            <dd class="kpi-val">491.0M events</dd>
            <dd class="kpi-sub">+0.68 MiB/hr RSS drift · 0 OOMs · 34.55× Parquet</dd>
          </div>
          <div class="kpi-card">
            <dt>ASan Security Fuzzing</dt>
            <dd class="kpi-val">160M runs</dd>
            <dd class="kpi-sub">16 untrusted parsers · 0 crashes · 0 B hot-path allocs</dd>
          </div>
        </dl>
      </header>

      <section class="doc-section" id="install">
        <h2>Install Hallow</h2>
        <p>
          Every release publishes multi-architecture artifacts (<code>linux/amd64</code>, <code>linux/arm64</code>,{' '}
          <code>darwin/arm64</code>, <code>windows/amd64</code>) alongside SHA-256 checksums, Cosign signatures, SLSA
          provenance, and CycloneDX SBOMs.
        </p>
        <InstallTabs />
      </section>

      <section class="doc-section" id="first-commands">
        <h2>First 3 Commands</h2>
        <p>
          Start with <code>hallow doctor</code> to verify container cgroup memory headroom and host limits before
          binding ingress listeners, then launch either a standalone router or a 2-node Active-Standby HA Fleet Leader.
        </p>
        <CodeBlock code={FIRST_THREE_COMMANDS} lang="sh" label="Quickstart workflow" />

        <div class="callout callout-info">
          <div class="callout-title">Embedded SolidJS Web Console included</div>
          <p>
            No separate Node.js runtime or database required. <code>hallow run</code> serves the Visual Pipeline Builder,
            8 1-click Solution Packs, Live SSE Capture, and Before/After Stage Profiler at{' '}
            <code>http://127.0.0.1:9090</code>. <code>hallow leader</code> serves the Fleet Control Plane at{' '}
            <code>:9095</code>.
          </p>
        </div>
      </section>

      <section class="doc-section" id="capabilities">
        <h2>Built-In Capabilities</h2>
        <div class="cap-grid">
          <div class="cap-card">
            <h3>25+ Native Sources</h3>
            <p>
              OTLP (gRPC, HTTP Protobuf &amp; JSON), Syslog (UDP/TCP/TLS), Splunk HEC &amp; S2S v3/v4, Datadog, Elastic
              Beats (Lumberjack v2) &amp; <code>_bulk</code>, Fluentd/Fluent Bit (MessagePack + ACK), Loki, PromRW
              (Snappy), StatsD, InfluxDB/Graphite, NetFlow/IPFIX, GELF, SNMP, Kafka/Redpanda (+ Avro), NATS JetStream,
              Kinesis, Pub/Sub, Event Hubs, S3+SQS, File Tailer, Windows WEF &amp; binary <code>.evtx</code>, and 10
              SaaS REST Collectors.
            </p>
          </div>
          <div class="cap-card">
            <h3>Zero-Alloc Volume Firewall</h3>
            <p>
              Compiled <code>Hallow-QL</code> bytecode VM over zero-alloc <code>EventTape</code>, single-pass PII DFA
              (Mask, salted SHA-256, NIST FF1 FPE), OCSF/ECS/CIM presets, stateful <code>window_aggregate</code> &amp;{' '}
              <code>correlate</code>, GeoIP2 MMDB / IOC / K8s / Cloud / async Redis &amp; HTTP enrichment, 100%-recall
              tail sampling, HLL cardinality quarantine, and SIMD Drain log folding.
            </p>
          </div>
          <div class="cap-card">
            <h3>25+ Destinations &amp; Cold Lakes</h3>
            <p>
              ClickHouse (native LEB128 <code>RowBinary</code> &amp; <code>JSONEachRow</code>), Splunk HEC/S2S, Datadog,
              Elasticsearch/OpenSearch, Loki, PromRW, Kafka/Redpanda (Zstd <code>RecordBatch v2</code>), NATS, Kinesis,
              Pub/Sub, Event Hubs, Syslog, Snowflake, BigQuery, Sentinel, LogScale, Google SecOps, Slack, PagerDuty,
              Webhooks, plus S3/GCS/Azure Zstd Parquet + Iceberg REST + <code>hallow replay</code>.
            </p>
          </div>
          <div class="cap-card">
            <h3>Hardened Control Plane</h3>
            <p>
              Active-Standby HA Leader via S3/GCS/Azure atomic CAS (<code>&lt; 5s</code> failover), HMAC-SHA256 signed
              bundles, Canary rollouts (<code>10% → 25% → 50% → 100%</code>), 1-click Rollback, HTTPS GitOps sync,
              OIDC/JWKS + SAML 2.0 XML-DSig + mTLS X.509 RBAC, hash-chained audit logs, Vault / AWS SM / AWS KMS / K8s
              secrets, and optional <code>--features fips</code> / <code>--features io-uring</code>.
            </p>
          </div>
        </div>
        <p class="section-foot">
          Full example production config:{' '}
          <a href={`${REPO_URL}/blob/main/deploy/hallow.example.toml`} target="_blank" rel="noreferrer">
            deploy/hallow.example.toml
          </a>{' '}
          · Architecture RFC:{' '}
          <a href={`${REPO_URL}/blob/main/docs/rfcs/0001-arena-and-wire-scanner.md`} target="_blank" rel="noreferrer">
            RFC-0001 Slab Arena &amp; Wire Scanner
          </a>
        </p>
      </section>
    </article>
  );
}
