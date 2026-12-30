import { CodeBlock } from '../components/CodeBlock';
import { DataTable } from '../components/DataTable';
import { MIXED_SHOOTOUT_ROWS } from '../data/benchmarks';
import { REPO_URL, VECTOR_AFTER_TOML, VECTOR_BEFORE_TOML, VECTOR_MIGRATE_CMD } from '../data/snippets';

const VECTOR_COMPARISON_ROWS = MIXED_SHOOTOUT_ROWS.filter(
  (r) => r.engine.startsWith('Hallow') || r.engine.startsWith('Vector'),
);

export function VectorMigrationPage() {
  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Migration Guide · Vector → Hallow</div>
        <h1 class="page-title">Migrate from Vector to Hallow</h1>
        <p class="page-lead">
          Keep a single Rust binary and move more logs with it: on two cores, <strong>7.62M</strong> 160-byte syslog
          messages per second against Vector&apos;s <strong>784k</strong>, and <strong>2.89M</strong> against{' '}
          <strong>444k</strong> at 1 KB. Tail sampling, sending only new logs, cardinality limits, ClickHouse{' '}
          <code>RowBinary</code> and a fleet control plane are built in.
        </p>
      </header>

      <section class="doc-section" id="vector-cli">
        <h2>Automated Migration CLI</h2>
        <p>
          <code>hallow migrate</code> turns the settings of Vector, the OpenTelemetry Collector, Fluent Bit or Cribl
          Stream into a <code>hallow.toml</code>. Give it a file, several files or a folder. Then run{' '}
          <code>validate</code> and <code>doctor</code> before you use it.
        </p>
        <CodeBlock code={VECTOR_MIGRATE_CMD} lang="sh" label="Convert vector.toml → hallow.toml" />
        <p class="muted-note">
          Each destination gets the logs that it got before, changed in the same way: the inputs of a sink become{' '}
          <code>[[pipelines.routes]]</code>, and <code>if</code> and <code>else</code> in VRL become <code>when</code>{' '}
          steps. What Hallow cannot translate, such as Lua, is listed at the end of the new file with the name of the
          part. Read that list first. Index names with dates, data streams, labels and the names of fields stay the same,
          so your searches and dashboards go on. Secrets are not copied: <code>{'${NAME}'}</code> becomes <code>env://NAME</code>.
        </p>
      </section>

      <section class="doc-section" id="vector-mapping">
        <h2>Concept Mapping</h2>
        <DataTable id="vector-map-caption" caption="Vector concepts mapped to Hallow equivalents">
          <thead>
            <tr>
              <th scope="col">Vector Concept</th>
              <th scope="col">Hallow Equivalent</th>
              <th scope="col">Key Difference</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Sources (<code>syslog</code>, <code>splunk_hec</code>, <code>opentelemetry</code>, <code>kafka</code>, <code>file</code>)</th>
              <td><code>[sources.*]</code> &amp; <code>[ingress]</code></td>
              <td>Zero-copy wire scanning onto reusable <code>EventTape</code> + kernel <code>SO_REUSEPORT</code> per-core shards.</td>
            </tr>
            <tr>
              <th scope="row">VRL (<code>type = "remap"</code>)</th>
              <td><code>[[pipelines.pipelines]]</code> + <strong>Hallow-QL</strong></td>
              <td>Declarative compiled stages (<code>eval</code>, <code>filter</code>, <code>redact_pii</code>, <code>unwind</code>, <code>window_aggregate</code>, <code>correlate</code>) with 0 B hot-path allocs.</td>
            </tr>
            <tr>
              <th scope="row">Disk Buffers (<code>buffer.type = "disk"</code>)</th>
              <td>Disk buffer of each destination</td>
              <td><code>wal_mode = "on_backpressure"</code> + <code>wal_sync_mode = "fsync"</code> + paced <code>wal_drain_max_bps</code>; verified <code>100,000/100,000</code> zero-loss across <code>SIGKILL</code>.</td>
            </tr>
            <tr>
              <th scope="row">Sinks (<code>clickhouse</code>, <code>splunk_hec_logs</code>, <code>loki</code>, <code>aws_s3</code>)</th>
              <td><code>[[destinations.destinations]]</code> &amp; <code>[cold_tap]</code></td>
              <td>Native ClickHouse LEB128 <code>RowBinary</code> cuts egress 49.4%; Zstd Parquet cold lake supports live <code>hallow replay</code>.</td>
            </tr>
            <tr>
              <th scope="row">Enrichment Tables (CSV / GeoIP2)</th>
              <td><code>[lookups]</code> (CSV, MMDB, IOC, K8s, Cloud, Redis, HTTP)</td>
              <td>Flat-arena zero-copy lookups plus bounded-cache non-blocking Redis/HTTP enrichment with circuit breakers.</td>
            </tr>
            <tr>
              <th scope="row">Reload &amp; Fleet Operations</th>
              <td><code>SIGHUP</code> / <code>POST /-/reload</code> + <code>hallow leader</code></td>
              <td>Per-source &amp; per-destination zero-downtime hot-reload plus Active-Standby HA Leader with Canary &amp; GitOps.</td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="vector-benchmarks">
        <h2>Measured AWS Graviton3 Comparison</h2>
        <p>
          Head-to-head 1M-event burst on <code>2× c7g.2xlarge</code> (8 vCPU ARM64, AL2023): 500k Syslog TCP + 500k
          Splunk HEC JSON (1M in, <code>162.28 MB</code> / ~162 B avg input) → Email + Credit Card PII redaction → 2-way
          fan-out to ClickHouse-format + Splunk HEC test endpoints. Rates below are <strong>ingest speed</strong>{' '}
          (measured when generators finished sending, before sink drain).
        </p>

        <DataTable id="vector-bench-caption" caption="Measured Graviton3 1M-event burst comparison: Hallow v0.15.0 vs Vector v0.64.0" dense>
          <thead>
            <tr>
              <th scope="col">Engine &amp; cgroup</th>
              <th scope="col" class="num">Ingest Wall</th>
              <th scope="col" class="num">Ingest Rate (1M burst, ~160 B)</th>
              <th scope="col" class="num">CPU Time</th>
              <th scope="col" class="num">Peak RAM</th>
              <th scope="col" class="num">HEC p99</th>
              <th scope="col" class="num">Wire Egress</th>
              <th scope="col" class="num">Compute Cost (ingest-based)</th>
            </tr>
          </thead>
          <tbody>
            {VECTOR_COMPARISON_ROWS.map((row) => (
              <tr class={row.highlight ? 'row-highlight' : ''}>
                <th scope="row">{row.engine}</th>
                <td class="num">{row.wallTime}</td>
                <td class="num">{row.inRate}</td>
                <td class="num">{row.cpuTime}</td>
                <td class="num">{row.peakRam}</td>
                <td class="num">{row.hecP99}</td>
                <td class="num">{row.wireEgress}</td>
                <td class="num">{row.costPerTb}</td>
              </tr>
            ))}
          </tbody>
        </DataTable>

        <div class="callout callout-note">
          <div class="callout-title">Balanced trade-offs (full transparency)</div>
          <p>
            On this 1M-event ingest burst (~160 B events), Hallow is <strong>3.16×–3.23× faster on ingest speed</strong>,
            uses <strong>3.0× less CPU</strong> (<code>3.10s</code> vs <code>9.36s</code>), cuts egress wire bytes by{' '}
            <strong>49.4%</strong> via native ClickHouse <code>RowBinary</code> (Vector emitted JSON), and lowers
            ingest-based compute cost <strong>3.2×</strong> (<code>$0.20</code> vs <code>$0.63/TB</code>). Vector was
            slightly leaner in peak RAM (<code>299.0 MiB</code> vs <code>332.0 MiB</code>) and HEC p99 (
            <code>18.6 ms</code> vs <code>21.0 ms</code>) in the 14 GiB cgroup. Source report:{' '}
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

      <section class="doc-section" id="vector-config">
        <h2>Config Before &amp; After</h2>
        <p>
          Replacing regex-in-VRL PII masking and JSON ClickHouse writes with Hallow&apos;s single-pass PII DFA,
          compiled <code>Hallow-QL</code> <code>eval</code>, ClickHouse <code>row_binary</code>, and{' '}
          crash-safe disk buffer.
        </p>
        <div class="compare-grid">
          <CodeBlock code={VECTOR_BEFORE_TOML} lang="toml" label="Before: vector.toml" />
          <CodeBlock code={VECTOR_AFTER_TOML} lang="toml" label="After: hallow.toml" />
        </div>
      </section>
    </article>
  );
}
