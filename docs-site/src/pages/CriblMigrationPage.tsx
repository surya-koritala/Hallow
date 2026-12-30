import { CodeBlock } from '../components/CodeBlock';
import { DataTable } from '../components/DataTable';
import { MIXED_SHOOTOUT_ROWS } from '../data/benchmarks';
import { CRIBL_AFTER_TOML, CRIBL_BEFORE_YAML, CRIBL_MIGRATE_CMD, REPO_URL } from '../data/snippets';

const CRIBL_COMPARISON_ROWS = MIXED_SHOOTOUT_ROWS.filter(
  (r) => r.engine.startsWith('Hallow') || r.engine.startsWith('Cribl'),
);

export function CriblMigrationPage() {
  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Migration Guide · Cribl Stream → Hallow</div>
        <h1 class="page-title">Migrate from Cribl Stream to Hallow</h1>
        <p class="page-lead">
          Replace Node.js worker fleets with one binary written in Rust. It keeps the concepts you know: Sources, Routes,
          Pipelines, Packs, Destinations, Persistent Queues, Leader/Workers, and Replay.
        </p>
      </header>

      <section class="doc-section" id="cribl-cli">
        <h2>Move Your Settings</h2>
        <p>
          Give <code>hallow migrate</code> the folder with your settings. Each destination gets the logs of its own
          routes, and the filter of each function comes along.
        </p>
        <CodeBlock code={CRIBL_MIGRATE_CMD} lang="sh" label="Convert a folder of Cribl Stream" />
        <p class="muted-note">
          Index names with dates, folders, labels, source types and the names of fields stay the same, so your searches
          and dashboards go on. Fields and pipelines of an input, pipelines of an output, <code>final</code> functions and
          chains do what they did. The new file names the small differences, such as <code>cribl_pipe</code>, which Hallow
          does not add.
        </p>
        <p class="muted-note">
          Filters and values are JavaScript in Cribl. The usual ones are translated, and the others are listed at the end
          of the new file. A route whose filter is on that list takes all logs until you write it, so read the list
          first.
        </p>
      </section>

      <section class="doc-section" id="cribl-mapping">
        <h2>Concept Mapping</h2>
        <DataTable id="cribl-map-caption" caption="Cribl Stream concepts mapped to Hallow equivalents">
          <thead>
            <tr>
              <th scope="col">Cribl Stream Concept</th>
              <th scope="col">Hallow Equivalent</th>
              <th scope="col">Operational Difference</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Sources (Syslog, HEC, S2S, OTLP, Beats, Kafka, REST)</th>
              <td><code>[sources.*]</code> &amp; <code>[ingress]</code></td>
              <td>25+ wire receivers + 10 SaaS REST collectors; zero-downtime per-source hot-reload.</td>
            </tr>
            <tr>
              <th scope="row">Routes &amp; <code>final</code> Flag</th>
              <td><code>[[pipelines.routes]]</code> / <code>[[destinations.routes]]</code></td>
              <td>
                <code>final_route = true</code> stops here. <code>copy = true</code> is Cribl&apos;s route without{' '}
                <code>final</code>: the next routes get the log as it came.
              </td>
            </tr>
            <tr>
              <th scope="row">Pipelines &amp; JS Functions (Eval, Mask, Parser, Drop)</th>
              <td><code>[[pipelines.pipelines]]</code> + <strong>Hallow-QL</strong></td>
              <td>Compiled flat bytecode VM + single-pass PII DFA; 0 B steady-state heap allocations (no V8 GC).</td>
            </tr>
            <tr>
              <th scope="row">Cribl Packs</th>
              <td>Built-in Solution Packs (<code>/api/v1/packs</code>)</td>
              <td>8 curated 1-click packs (CloudTrail, VPC Flow, Nginx, K8s, Okta OCSF, Palo Alto, PCI/HIPAA, OTel) with live preview.</td>
            </tr>
            <tr>
              <th scope="row">Destinations &amp; Persistent Queues (PQ)</th>
              <td><code>[[destinations.destinations]]</code> + disk buffer</td>
              <td>Per-destination CRC-32 segmented WAL (<code>wal_sync_mode = "fsync"</code>) + lock-free circuit breaker + DLQ.</td>
            </tr>
            <tr>
              <th scope="row">Leader &amp; Worker Groups</th>
              <td>Active-Standby HA <code>hallow leader</code></td>
              <td>Object-store atomic CAS election (<code>&lt; 5s</code> failover), HMAC-SHA256 bundles, Canary rollouts, GitOps sync.</td>
            </tr>
            <tr>
              <th scope="row">Replay (S3 / Collector)</th>
              <td><code>hallow replay</code> &amp; <code>POST /-/replay</code></td>
              <td>Filtered Parquet/NDJSON cold-to-hot streaming verified at <code>772,629 ev/s</code> on Graviton3.</td>
            </tr>
            <tr>
              <th scope="row">Live Data Capture &amp; Preview</th>
              <td>Live logs and Rules in the console</td>
              <td>Live logs from all machines on one page, with personal data hidden, and a before and after view of your rules.</td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="cribl-benchmarks">
        <h2>Measured AWS Graviton3 Comparison</h2>
        <p>
          Same-host Linux ARM64 1M-event burst shootout on <code>2× c7g.2xlarge</code> (8 vCPU Graviton3, Amazon Linux
          2023, cgroup v2 <code>MemorySwapMax=0</code>): simultaneous{' '}
          <strong>500k Syslog TCP + 500k Splunk HEC JSON</strong> (1,000,000 events in, <code>162.28 MB</code> / ~162 B
          avg input) → Email &amp; Credit Card PII redaction → 2-way fan-out to ClickHouse-format + Splunk HEC test
          endpoints. Rates below are <strong>ingest speed</strong> (measured when generators completed, before sink
          drain).
        </p>

        <DataTable id="cribl-bench-caption" caption="Measured Graviton3 1M-event burst comparison: Hallow v0.15.0 vs Cribl Stream v4.21.2" dense>
          <thead>
            <tr>
              <th scope="col">Engine &amp; cgroup</th>
              <th scope="col" class="num">Ingest Wall</th>
              <th scope="col" class="num">Ingest Rate (1M burst, ~160 B)</th>
              <th scope="col" class="num">CPU Time</th>
              <th scope="col" class="num">Peak RAM</th>
              <th scope="col" class="num">HEC p99</th>
              <th scope="col" class="num">Wire Egress</th>
              <th scope="col" class="num">PII Leaks</th>
              <th scope="col" class="num">Compute Cost (ingest-based)</th>
            </tr>
          </thead>
          <tbody>
            {CRIBL_COMPARISON_ROWS.map((row) => (
              <tr class={row.highlight ? 'row-highlight' : ''}>
                <th scope="row">{row.engine}</th>
                <td class="num">{row.wallTime}</td>
                <td class="num">{row.inRate}</td>
                <td class="num">{row.cpuTime}</td>
                <td class="num">{row.peakRam}</td>
                <td class="num">{row.hecP99}</td>
                <td class="num">{row.wireEgress}</td>
                <td class="num">{row.piiLeaks}</td>
                <td class="num">{row.costPerTb}</td>
              </tr>
            ))}
          </tbody>
        </DataTable>

        <div class="callout callout-note">
          <div class="callout-title">Transparent benchmark notes &amp; raw report</div>
          <p>
            Ingest-based compute cost uses AWS <code>c7g.2xlarge</code> On-Demand (<code>$0.290/hr</code>,{' '}
            <code>us-east-2</code>) over <code>162.28 MB</code> actual input bytes per 1M events (<code>162.28 B</code>{' '}
            avg). Hallow emitted ClickHouse <code>RowBinary</code> while Cribl emitted JSON, and <code>*7,775</code>{' '}
            Cribl PII leaks occurred because Cribl&apos;s standard <code>mask</code> function masked <code>_raw</code>{' '}
            while Splunk HEC parsed fields into JSON properties alongside <code>_raw</code>. Sustained{' '}
            <code>delivered_eps</code> benchmarks matching JSON output and full-field masking are tracked in the updated
            benchmark suite. Full report:{' '}
            <a
              href={`${REPO_URL}/blob/main/benchmarks/results/v0.15-aws-mixed-shootout.md`}
              target="_blank"
              rel="noreferrer"
            >
              benchmarks/results/v0.15-aws-mixed-shootout.md
            </a>
            .
          </p>
        </div>
      </section>

      <section class="doc-section" id="cribl-config">
        <h2>Pipeline Before &amp; After</h2>
        <p>
          A typical Cribl Stream JSON parse + drop + regex PII mask + eval pipeline translates directly to a
          declarative, schema-validated Hallow TOML pipeline compiled into flat bytecode.
        </p>
        <div class="compare-grid">
          <CodeBlock code={CRIBL_BEFORE_YAML} lang="yaml" label="Before: Cribl Stream pipeline.yml" />
          <CodeBlock code={CRIBL_AFTER_TOML} lang="toml" label="After: Hallow hallow.toml + Hallow-QL" />
        </div>
      </section>

      <section class="doc-section" id="cribl-rollout">
        <h2>Zero-Downtime Rollout Sequence</h2>
        <ol class="step-list">
          <li>
            <strong>Capture &amp; preview against live samples:</strong> Load representative JSON/Syslog events into
            Hallow&apos;s embedded Console Workbench (<code>/api/v1/preview</code>) or start from one of the 8 built-in
            Solution Packs to verify exact byte-reduction and <code>0</code> PII leaks before touching production
            traffic.
          </li>
          <li>
            <strong>Run preflight diagnostics:</strong> Execute <code>hallow doctor -c hallow.toml</code> on target
            worker nodes to validate cgroup memory headroom (<code>&lt;= 70%</code>), persistent WAL mounts (never{' '}
            <code>/tmp</code>), and <code>RLIMIT_NOFILE</code>.
          </li>
          <li>
            <strong>Canary via Active-Standby HA Leader:</strong> Push signed bundles through{' '}
            <code>hallow leader</code> with deterministic Canary stages (<code>10% → 25% → 50% → 100%</code>) and
            instant 1-click rollback while comparing SIEM ingestion counts and ClickHouse/Parquet parity.
          </li>
        </ol>
      </section>
    </article>
  );
}
