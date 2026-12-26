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
          Keep a single static Rust binary while gaining <strong>1.36× sustained delivered throughput</strong> and{' '}
          <strong>1.39× less CPU per million events</strong> (independent 2-core 60 s benchmark in{' '}
          <a href={`${REPO_URL}/issues/35`} target="_blank" rel="noreferrer">
            Issue #35
          </a>
          ; note Hallow used <strong>1.32× more peak RAM</strong>: <code>228 MiB</code> vs <code>173 MiB</code>), a{' '}
          <strong>7.2× smaller binary</strong> (<code>21.1 MiB</code> vs <code>151.3 MiB</code>), built-in tail
          sampling, SIMD Drain folding, HLL cardinality quarantine, native ClickHouse <code>RowBinary</code>, and an
          embedded HA Fleet Control Plane.
        </p>
      </header>

      <section class="doc-section" id="vector-cli">
        <h2>Automated Migration CLI</h2>
        <p>
          Use <code>hallow migrate</code> to translate existing Vector TOML topologies into strictly typed Hallow
          configurations, then run <code>validate</code> and <code>doctor</code> before deploying.
        </p>
        <CodeBlock code={VECTOR_MIGRATE_CMD} lang="sh" label="Convert vector.toml → hallow.toml" />
        <p class="muted-note">
          Standard sources, VRL field assignments/filters/redactions, disk buffers, and sinks map cleanly. Complex
          custom Lua transforms or multi-branch VRL scripts are flagged for review so you can express them cleanly in
          compiled <code>Hallow-QL</code> stages.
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
              <td>Per-Destination CRC-32 FIFO WAL</td>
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
        <h2>Sustained Delivered Comparison (2-Core, 60 s × 3 Median)</h2>
        <p>
          <strong>Independent benchmark (
          <a href={`${REPO_URL}/issues/35`} target="_blank" rel="noreferrer">
            Issue #35
          </a>
          , x86_64 Linux 6.12, 2 pinned cores):</strong> TCP syslog (<code>184.5 B</code>) → email PII masking → HTTP
          NDJSON out (same output format on both sides). <strong>Hallow v0.27.0</strong> delivered{' '}
          <strong>347k ev/s</strong> (<strong>1.36×</strong> Vector&apos;s <code>255k ev/s</code>) at{' '}
          <strong>4.90 CPU-s/M</strong> (<strong>1.39× less CPU</strong> than Vector&apos;s <code>6.81 CPU-s/M</code>),
          with <strong>0% loss</strong> on both sides, while using <strong>1.32× more peak RSS</strong> (
          <code>228 MiB</code> vs Vector&apos;s <code>173 MiB</code>).
        </p>
        <p>
          <strong>Local Docker run (
          <a href={`${REPO_URL}/blob/main/benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md`} target="_blank" rel="noreferrer">
            summary &amp; raw results
          </a>
          , ARM64 <code>linuxkit</code>, 2 pinned cores, <code>160 B</code> events):</strong>{' '}
          <strong>Hallow v0.27.0</strong> delivered <strong>550,925 ev/s</strong> (<code>528k–588k</code>) at{' '}
          <strong>3.62 CPU-s/M</strong> and <code>184.1 MiB</code> peak cgroup RAM (<code>141.6 MiB</code> VmHWM) vs{' '}
          <strong>Vector 0.64.0</strong> at <strong>424,087 ev/s</strong> (<code>303k–432k</code>),{' '}
          <code>4.64 CPU-s/M</code>, and <code>222.0 MiB</code> peak cgroup RAM (<code>211.7 MiB</code> VmHWM), with{' '}
          <strong>0% loss</strong> and <strong>0 email leaks</strong> on both sides (<strong>1.30×</strong> delivered,{' '}
          <strong>1.28× less CPU</strong>; reproduced with{' '}
          <code>benchmarks/repro_reviewer_2core_tcp_mask_http.sh</code>).
        </p>

        <h3>Short Burst, Ingest Only (v0.15.0 AWS Graviton3 Archive)</h3>
        <p>
          Historical 1M-event burst on <code>2× c7g.2xlarge</code> (8 vCPU ARM64, AL2023): 500k Syslog TCP + 500k Splunk
          HEC JSON (1M in, <code>162.28 MB</code> / ~162 B avg input) → Email + Credit Card PII redaction → 2-way
          fan-out. Rates below are <strong>short burst, ingest only</strong> (Hallow ran <code>395 ms</code>, timer
          stopped before sink drain, and Hallow emitted <code>RowBinary</code> while Vector emitted JSON).
        </p>

        <DataTable id="vector-bench-caption" caption="Short burst, ingest only (v0.15.0 Graviton3): Hallow v0.15.0 vs Vector v0.64.0" dense>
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
            On sustained 60 s HTTP NDJSON delivery (Issue #35), Hallow is <strong>1.36× faster</strong> and uses{' '}
            <strong>1.39× less CPU</strong>, while Vector uses <strong>1.32× less RAM</strong> (<code>173 MiB</code> vs{' '}
            <code>228 MiB</code>). On the historical v0.15.0 1M-event ingest burst, Vector was also leaner in peak RAM (
            <code>299.0 MiB</code> vs <code>332.0 MiB</code>) and HEC p99 (<code>18.6 ms</code> vs <code>21.0 ms</code>)
            in the 14 GiB cgroup. Source reports:{' '}
            <a href={`${REPO_URL}/issues/35`} target="_blank" rel="noreferrer">
              Issue #35
            </a>{' '}
            ·{' '}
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
          <code>fsync</code> FIFO disk WAL.
        </p>
        <div class="compare-grid">
          <CodeBlock code={VECTOR_BEFORE_TOML} lang="toml" label="Before: vector.toml" />
          <CodeBlock code={VECTOR_AFTER_TOML} lang="toml" label="After: hallow.toml" />
        </div>
      </section>
    </article>
  );
}
