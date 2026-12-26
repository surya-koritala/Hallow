import { CodeBlock } from '../components/CodeBlock';
import { DataTable } from '../components/DataTable';
import {
  REF_COLD_TAP_TOML,
  REF_DESTINATIONS_WAL_TOML,
  REF_HA_LEADER_TOML,
  REF_IO_URING_TOML,
  REPO_URL,
  SCHEMA_URL,
  VSCODE_SCHEMA_DIRECTIVE,
  VSCODE_SETTINGS_JSON,
} from '../data/snippets';

export function ReferencePage() {
  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Operations Reference · CLI, Schema &amp; Policy</div>
        <h1 class="page-title">Configuration, CLI &amp; Schema</h1>
        <p class="page-lead">
          Complete CLI subcommand reference, VS Code JSON Schema autocomplete, persistent FIFO WAL &amp; circuit
          breaker configuration, Active-Standby HA Leader coordination, optional Linux <code>io_uring</code>, and our{' '}
          <code>v0.x</code> compatibility guarantees.
        </p>
      </header>

      <section class="doc-section" id="cli-commands">
        <h2>CLI Reference</h2>
        <DataTable id="cli-ref-caption" caption="Hallow CLI subcommands and key flags">
          <thead>
            <tr>
              <th scope="col">Command</th>
              <th scope="col">Key Flags</th>
              <th scope="col">Purpose</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row"><code>hallow run</code></th>
              <td><code>-c, --config &lt;PATH&gt;</code></td>
              <td>Starts OTLP gRPC (<code>:4317</code>), HTTP (<code>:4318</code>), enabled enterprise sources, and the embedded Web Console (<code>:9090</code>).</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow leader</code></th>
              <td><code>-c</code>, <code>--bind</code>, <code>--data-dir</code>, <code>--signing-secret</code>, <code>--admin-token</code>, <code>--ha-store-uri</code>, <code>--ha-node-id</code>, <code>--ha-advertise-url</code></td>
              <td>Starts the Fleet Control Plane Leader &amp; Web Console (<code>:9095</code>) with optional Active-Standby object-store CAS HA.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow doctor</code></th>
              <td><code>-c &lt;PATH&gt;</code>, <code>--json</code></td>
              <td>Preflight host diagnostics: config invariants, cgroup memory (<code>&lt;= 70%</code> law), storage writability &amp; <code>/tmp</code> tmpfs check, <code>io_uring</code>/<code>RLIMIT_MEMLOCK</code>, <code>RLIMIT_NOFILE</code>, TLS PEMs, and secret refs.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow validate</code></th>
              <td><code>-c, --config &lt;PATH&gt;</code></td>
              <td>Strictly parses and validates a TOML file (<code>deny_unknown_fields</code>); exits <code>0</code> on success or <code>2</code> on error.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow replay</code></th>
              <td><code>--source</code>, <code>--target-kind</code>, <code>--target-endpoint</code>, <code>--signal</code>, <code>--service</code>, <code>--min-severity</code>, <code>--regex</code>, <code>--rate-limit</code>, <code>--from-ns</code>, <code>--to-ns</code></td>
              <td>Streams and filters archived Parquet/NDJSON from <code>s3://</code>, <code>gs://</code>, <code>az://</code>, or <code>file://</code> directly into any live destination.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow migrate</code></th>
              <td><code>--from vector &lt;INPUT&gt; -o &lt;OUTPUT&gt;</code></td>
              <td>Translates external collector topologies (starting with Vector <code>vector.toml</code>) into strictly valid <code>hallow.toml</code>.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow version</code></th>
              <td><em>(none)</em></td>
              <td>Prints semantic version alongside active TLS crypto provider (<code>ring</code> or <code>aws-lc-rs-fips</code>) and network backend (<code>tokio</code> or <code>io_uring</code>).</td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="json-schema">
        <h2>VS Code &amp; Even Better TOML Schema Setup</h2>
        <p>
          Hallow publishes its strict JSON Schema at{' '}
          <a href={SCHEMA_URL} target="_blank" rel="noreferrer">
            <code>{SCHEMA_URL}</code>
          </a>
          . Adding the <code>#:schema</code> comment to line 1 of any <code>hallow.toml</code> gives instant
          autocomplete, inline hover documentation, and typo detection in VS Code, Cursor, and Taplo-powered editors.
        </p>
        <div class="compare-grid">
          <CodeBlock code={VSCODE_SCHEMA_DIRECTIVE} lang="toml" label="Per-file #:schema directive" />
          <CodeBlock code={VSCODE_SETTINGS_JSON} lang="json" label=".vscode/settings.json (Even Better TOML)" />
        </div>
      </section>

      <section class="doc-section" id="dest-wal-cb">
        <h2>Persistent FIFO Disk Buffer (WAL) &amp; Circuit Breaker</h2>
        <p>
          Every destination in <code>[[destinations.destinations]]</code> runs on an isolated worker pool with bounded
          in-memory queues (<code>max_queue_bytes</code>), a lock-free <code>Closed</code> / <code>Open</code> /{' '}
          <code>HalfOpen</code> circuit breaker, and an optional CRC-32 segmented disk WAL. Note that{' '}
          <code>max_queue_bytes</code> is specified as an integer byte count, while <code>wal_max_bytes</code> and{' '}
          <code>wal_segment_bytes</code> accept human sizes such as <code>"4GiB"</code> and <code>"16MiB"</code>.
        </p>
        <div class="callout callout-warn" role="note" aria-label="Default destination drop behavior">
          <div class="callout-title">Default behavior: wal_mode = &quot;off&quot; drops batches after retries</div>
          <p>
            By default, destinations start with <code>wal_mode = &quot;off&quot;</code> and no <code>dlq_uri</code> or{' '}
            <code>failover_to</code>. If a downstream destination is unreachable and exhausts <code>max_retries</code>,
            those batches are permanently dropped, counted per destination in{' '}
            <code>hallow_dest_dropped_events_total</code>, and reported via a rate-limited{' '}
            <code>dest_events_dropped</code> error log. Hallow also emits a{' '}
            <code>dest_no_durability_fallback</code> startup warning whenever an enabled destination lacks WAL, DLQ,
            and failover. Enable <code>wal_mode = &quot;on_backpressure&quot;</code> (or <code>&quot;always&quot;</code>
            ) with <code>wal_dir</code> on real disk, or configure <code>dlq_uri</code> / <code>failover_to</code> for
            outage retention.
          </p>
        </div>
        <CodeBlock code={REF_DESTINATIONS_WAL_TOML} lang="toml" label="[destinations] FIFO WAL & Circuit Breaker" />
      </section>

      <section class="doc-section" id="cold-tap">
        <h2>Cold Parquet Archive: Masking, Backpressure &amp; Upload Durability</h2>
        <p>
          When <code>[cold_tap]</code> is enabled, Hallow writes Zstd-compressed Apache Parquet files for logs, traces,
          and metrics to local disk, S3, GCS, or Azure Blob. By default, PII masking runs <strong>before</strong>{' '}
          archival across every source and signal (including <code>raw_otlp_*</code> columns), and{' '}
          <code>on_backpressure = &quot;block&quot;</code> applies backpressure to HTTP, gRPC, and TCP senders whenever the
          archive queue saturates.
        </p>
        <div class="callout callout-warn" role="note" aria-label="Raw archiving PII security warning">
          <div class="callout-title">Security warning: cold_tap.archive_raw = true stores unmasked PII</div>
          <p>
            <code>archive_raw</code> defaults to <code>false</code> so Parquet archives never retain unmasked PII when{' '}
            <code>[pii]</code> is enabled. Only set <code>archive_raw = true</code> when a compliance regime explicitly
            requires raw pre-redaction archival into an isolated, restricted bucket. Hallow logs a{' '}
            <code>cold_tap_archive_raw_enabled</code> warning at startup whenever <code>archive_raw = true</code>.
          </p>
        </div>
        <div class="callout callout-warn" role="note" aria-label="Cold archive backpressure, UDP, and S3 upload outage behavior">
          <div class="callout-title">Backpressure modes, UDP limitations &amp; S3/GCS/Azure outages</div>
          <p>
            <strong>Block vs Drop:</strong> In default <code>on_backpressure = &quot;block&quot;</code> mode, Hallow performs an
            atomic hot+cold queue reservation so hot-rejected retries are never archived twice, and returns HTTP{' '}
            <code>429</code> / gRPC <code>RESOURCE_EXHAUSTED</code> / TCP flow control when the archive queue is full.
            <strong>UDP cannot push back:</strong> datagram sources (<code>syslog_udp</code>, <code>statsd</code> UDP,{' '}
            <code>netflow</code>, <code>gelf</code> UDP, <code>snmp</code>) drop datagrams that cannot be accepted and
            count exact lost events in <code>hallow_source_backpressure_dropped_events_total</code> with a rate-limited{' '}
            <code>source_events_dropped</code> error log. Opt-in <code>on_backpressure = &quot;drop&quot;</code> never stalls
            senders, counting every dropped event in <code>hallow_cold_tap_dropped_events_total</code> and logging{' '}
            <code>cold_tap_events_dropped</code>.
          </p>
          <p>
            <strong>Remote upload failures (S3/GCS/Azure):</strong> Set <code>spool_dir</code> +{' '}
            <code>spool_max_bytes</code> on real local disk so failed Parquet uploads persist to bounded disk storage
            and replay automatically when the bucket recovers or after restart (tracked via{' '}
            <code>hallow_cold_tap_spooled_files_total</code> and{' '}
            <code>hallow_cold_tap_spool_replayed_files_total</code>). Without <code>spool_dir</code>,{' '}
            <code>on_backpressure = &quot;block&quot;</code> keeps retrying with capped backoff while pushing back on senders,
            whereas <code>on_backpressure = &quot;drop&quot;</code> drops the Parquet file after retries and increments{' '}
            <code>hallow_cold_tap_dropped_events_total</code>.
          </p>
        </div>
        <CodeBlock code={REF_COLD_TAP_TOML} lang="toml" label="[cold_tap] masked archival, backpressure & disk spool" />
      </section>

      <section class="doc-section" id="ha-leader">
        <h2>Active-Standby HA Leader</h2>
        <p>
          Run 2 or more <code>hallow leader</code> replicas pointing at the same S3, GCS, or Azure Blob prefix.
          Leadership is coordinated via atomic object-store Compare-and-Swap (<code>PutMode::Create</code> /{' '}
          <code>PutMode::Update</code>) with zero external databases (no etcd, ZooKeeper, or Postgres). Standby leaders
          automatically return <code>HTTP 307 Temporary Redirect</code> on mutating API calls and take over in{' '}
          <code>&lt; 5s</code> if the active leader is <code>SIGKILL</code>&apos;d (measured at{' '}
          <code>3,057 ms</code> on real AWS S3).
        </p>
        <CodeBlock code={REF_HA_LEADER_TOML} lang="toml" label="leader.toml [ha] & worker [control_plane]" />
      </section>

      <section class="doc-section" id="io-uring">
        <h2>Optional Linux io_uring Registered-Buffer Transport</h2>
        <p>
          Compiled on Linux with <code>--features io-uring</code> (still <code>#![forbid(unsafe_code)]</code>), Hallow
          runs Syslog UDP/TCP, StatsD UDP/TCP, and NetFlow UDP loops on kernel-registered fixed buffers (
          <code>IORING_REGISTER_BUFFERS</code>). If <code>RLIMIT_MEMLOCK</code> is too low, Hallow falls back cleanly to
          owned ring buffers and reports readiness via <code>hallow doctor</code> and Prometheus{' '}
          <code>hallow_transport_backend</code>.
        </p>
        <CodeBlock code={REF_IO_URING_TOML} lang="toml" label="[io_uring] configuration" />
      </section>

      <section class="doc-section" id="compat-policy">
        <h2>v0.x Compatibility Policy</h2>
        <p>
          Full contract:{' '}
          <a href={`${REPO_URL}/blob/main/docs/COMPATIBILITY_POLICY.md`} target="_blank" rel="noreferrer">
            docs/COMPATIBILITY_POLICY.md
          </a>
          . Even prior to <code>v1.0.0</code>, production configuration, cold Parquet archives, Prometheus metrics, and{' '}
          <code>/api/v1/*</code> APIs follow strict stability and deprecation windows.
        </p>
        <DataTable id="compat-policy-caption" caption="Hallow v0.x stability and upgrade guarantees">
          <thead>
            <tr>
              <th scope="col">Surface</th>
              <th scope="col">v0.x Policy</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">TOML Configuration (<code>hallow.toml</code>, <code>leader.toml</code>)</th>
              <td>
                Strict <code>deny_unknown_fields</code> parsing enforced in CI via{' '}
                <code>cargo test --test schema_parity</code> against <code>hallow-config.schema.json</code>. Additive by
                default; any rename or removal keeps a legacy alias for at least <strong>2 minor releases</strong> (or
                90 days).
              </td>
            </tr>
            <tr>
              <th scope="row">Cold Zstd Parquet &amp; FIFO WAL Formats</th>
              <td>
                Canonical Logs &amp; Traces Parquet columns and Arrow types are immutable (future columns append as
                nullable only). <code>hallow replay</code> and CRC-32 FIFO WAL recovery remain forward-compatible across
                every <code>v0.x</code> upgrade.
              </td>
            </tr>
            <tr>
              <th scope="row">Prometheus Metrics &amp; REST API (<code>/api/v1/*</code>)</th>
              <td>
                <code>/healthz</code>, <code>/readyz</code>, <code>/metrics</code>, <code>/-/reload</code>,{' '}
                <code>hallow_*</code> metric families, and <code>/api/v1/*</code> endpoints stay backwards-compatible;
                breaking payloads require <code>/api/v2/*</code> with at least <strong>2 minor releases</strong> of{' '}
                <code>v1</code> overlap.
              </td>
            </tr>
            <tr>
              <th scope="row">CLI Exit Codes &amp; Packaging Lockstep</th>
              <td>
                Exit codes <code>0</code> (success), <code>1</code> (runtime/doctor/replay failure), <code>2</code>{' '}
                (usage/config validation error). Rust MSRV <code>1.97+</code> (<code>edition = "2024"</code>); release
                CI verifies tag parity across <code>Cargo.toml</code>, Helm <code>Chart.yaml</code>, and multi-arch
                Distroless images.
              </td>
            </tr>
          </tbody>
        </DataTable>
      </section>
    </article>
  );
}
