import { createSignal, Show } from 'solid-js';
import { DataTable } from '../components/DataTable';
import {
  CHAOS_SOAK_ROWS,
  FUZZ_TARGET_ROWS,
  LIVE_BUGS_FIXED,
  LIVE_E2E_ROWS,
  SCALE_CEILING_ROWS,
  SOAK_CHECKPOINTS,
} from '../data/benchmarks';
import { REPO_URL } from '../data/snippets';

export function ProofPage() {
  const [showAllFuzz, setShowAllFuzz] = createSignal(false);

  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Verification &amp; Transparency · Zero Unverified Claims</div>
        <h1 class="page-title">Verified Proof &amp; Security Ledger</h1>
        <p class="page-lead">
          Every number on this site comes directly from reproducible test suites, AddressSanitizer fuzzing campaigns,
          real vendor container runs, real AWS cloud E2E tests, and published EC2 Graviton3 reports—including every bug
          those campaigns caught and fixed.
        </p>
      </header>

      <section class="doc-section" id="security-fuzzing">
        <h2>Security Hardening &amp; 160M-Run ASan Fuzzing</h2>
        <div class="ledger-grid">
          <div class="ledger-item">
            <span class="ledger-label">Memory Safety</span>
            <strong class="ledger-value"><code>#![forbid(unsafe_code)]</code></strong>
            <p>Enforced at crate root (<code>src/main.rs</code> &amp; <code>src/lib.rs</code>). Four small libraries of ours have unsafe blocks, because they use CPU and system functions: search in text, gzip, the network layer of the Linux releases, and Windows. Compression, the memory allocator and cryptography come from C and assembly libraries.</p>
          </div>
          <div class="ledger-item">
            <span class="ledger-label">Hot-Path Allocations</span>
            <strong class="ledger-value">0 B steady-state</strong>
            <p>Verified by counting allocator across all 6 phases: <code>EventTape</code>, <code>PiiFirewall</code>, HLL, K8s index, and <code>Hallow-QL</code>.</p>
          </div>
          <div class="ledger-item">
            <span class="ledger-label">Test Coverage Gate</span>
            <strong class="ledger-value">95%+ line coverage</strong>
            <p>Enforced by <code>./scripts/check.sh</code> (<code>cargo-llvm-cov</code>) + live container E2E gate on every pull request.</p>
          </div>
          <div class="ledger-item">
            <span class="ledger-label">Compliance &amp; Supply Chain</span>
            <strong class="ledger-value">FIPS 140-3 · Cosign · SLSA · SBOM</strong>
            <p>Optional <code>--features fips</code> (<code>aws-lc-rs</code>) plus signed releases, SLSA provenance, and CycloneDX SBOMs.</p>
          </div>
        </div>

        <h3>16-Target Untrusted Parser ASan <code>libFuzzer</code> Campaign</h3>
        <p>
          Every untrusted network and text parser ran <strong>10,000,000 AddressSanitizer <code>libFuzzer</code>{' '}
          executions</strong> (<code>-max_len=4096 -timeout=10 -rss_limit_mb=2048</code>) on AWS Graviton3 Linux ARM64 ={' '}
          <strong>160,000,000 total runs, 0 crashes</strong>. Fuzzing caught and fixed <strong>4 real parser bugs</strong>{' '}
          before release (each locked with regression tests):
        </p>
        <ul class="bullet-list">
          <li>
            <strong>WEF XML UTF-8 char-boundary panic</strong> (<code>src/sources/extra_protocols.rs</code>): enforced{' '}
            <code>b[..19].is_ascii()</code> before timestamp slicing.
          </li>
          <li>
            <strong>Kafka <code>RecordBatch v2</code> <code>i64::MAX</code> overflow</strong> (
            <code>src/sources/streaming.rs</code>): replaced unchecked increment with <code>saturating_add(1)</code>.
          </li>
          <li>
            <strong>Kafka malformed EOF unbounded loop</strong> (<code>src/sources/streaming.rs</code>): bails
            immediately on negative count or EOF.
          </li>
          <li>
            <strong>Fluentd MessagePack exponential nested-map-key JSON OOM</strong> (
            <code>src/sources/wire_protocols.rs</code>): caught at run 6,665,030 (<code>2,061 MiB</code> RSS on a
            2,317-byte payload); fixed with non-recursive key rendering, <code>256 KiB</code> output cap, and{' '}
            <code>16,384</code> node budget—reproducer dropped to <strong>1 ms</strong> and post-fix 10M run passed with{' '}
            <code>0</code> crashes.
          </li>
        </ul>

        <div class="expand-bar">
          <button type="button" class="btn-secondary btn-sm" onClick={() => setShowAllFuzz(!showAllFuzz())}>
            {showAllFuzz() ? 'Hide 16-target fuzz table' : 'Inspect all 16 fuzz targets (160M runs)'}
          </button>
        </div>

        <Show when={showAllFuzz()}>
          <DataTable id="fuzz-table-caption" caption="16-target ASan libFuzzer campaign results (160M total runs)" dense>
            <thead>
              <tr>
                <th scope="col">Fuzz Target</th>
                <th scope="col">Protocol / Parser Coverage</th>
                <th scope="col" class="num">Exec/s</th>
                <th scope="col" class="num">Peak RSS</th>
                <th scope="col">Result</th>
              </tr>
            </thead>
            <tbody>
              {FUZZ_TARGET_ROWS.map((row) => (
                <tr>
                  <th scope="row"><code>{row.target}</code></th>
                  <td>{row.coverage}</td>
                  <td class="num">{row.execPerSec}</td>
                  <td class="num">{row.peakRss}</td>
                  <td><span class="pill-ok">{row.result}</span></td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </Show>
      </section>

      <section class="doc-section" id="live-ecosystem">
        <h2>Real Live Ecosystem &amp; AWS Cloud E2E (v0.17.0)</h2>
        <p>
          Executed live against official upstream/downstream vendor Docker containers and real AWS cloud services (
          <code>us-east-2</code>)—zero mocks, zero skipped assertions. Full report:{' '}
          <a
            href={`${REPO_URL}/blob/main/benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md`}
            target="_blank"
            rel="noreferrer"
          >
            benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md
          </a>
          .
        </p>

        <DataTable id="live-e2e-caption" caption="v0.17.0 real vendor container and AWS cloud end-to-end verification" dense>
          <thead>
            <tr>
              <th scope="col">Suite</th>
              <th scope="col">Real Vendor / AWS Stack</th>
              <th scope="col">Wire Protocol &amp; Scenario</th>
              <th scope="col">Measured Proof</th>
            </tr>
          </thead>
          <tbody>
            {LIVE_E2E_ROWS.map((row) => (
              <tr>
                <th scope="row">{row.category}</th>
                <td>{row.stack}</td>
                <td>{row.protocol}</td>
                <td><strong>{row.measured}</strong></td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="bugs-caught">
        <h2>Eight Genuine Production Bugs Caught &amp; Fixed by Live Testing</h2>
        <p>
          Running against real vendor wire stacks, real AWS services, and our 6-node chaos cluster uncovered eight
          genuine production bugs that unit tests missed. All eight are fixed and locked with automated regressions.
        </p>

        <DataTable id="bugs-caught-caption" caption="Eight real bugs uncovered by live vendor and AWS testing" dense>
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Bug Exposed by Live Vendor / AWS</th>
              <th scope="col">File(s) Fixed</th>
            </tr>
          </thead>
          <tbody>
            {LIVE_BUGS_FIXED.map((b) => (
              <tr>
                <th scope="row">{b.num}</th>
                <td>{b.summary}</td>
                <td><code>{b.file}</code></td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="aws-benchmarks">
        <h2>AWS Graviton3E 50 Gbps Ceiling, Multi-Node Chaos &amp; 1-Hour Soak</h2>
        <div class="ledger-grid three-col">
          <div class="ledger-item">
            <span class="ledger-label">50 Gbps NIC Ceiling (v0.19)</span>
            <strong class="ledger-value">14.97M spans/s · 46.83 Gbps</strong>
            <p>
              <code>2× c7gn.4xlarge</code> (16 vCPU, 93.7% of 50G ENA NIC) · <code>$0.047/TB</code> ·{' '}
              <code>14.73M</code> gRPC (<code>46.13 Gbps</code>) · <code>5.01M ev/s</code> 4-signal · <code>100%</code> recall.
            </p>
          </div>
          <div class="ledger-item">
            <span class="ledger-label">6-Node HA &amp; SIGKILL Chaos (v0.19)</span>
            <strong class="ledger-value">2,695,100 / 2,695,100</strong>
            <p>
              <code>3.40 s</code> S3 HA <code>SIGKILL</code> failover · <code>1.08 s</code> Canary rollback ·{' '}
              <code>3.35 MB</code> exact <code>fsync</code> WAL post-<code>SIGKILL</code> · <code>0</code> PII leaks · <code>0</code> OOMs.
            </p>
          </div>
          <div class="ledger-item">
            <span class="ledger-label">1-Hour 512 MiB Soak (v0.15)</span>
            <strong class="ledger-value">490.97M events</strong>
            <p>
              <code>3,609 s</code> (1,693 waves, <code>0</code> failures) · <code>+0.68 MiB/hr</code> RSS drift ·{' '}
              <code>148.92 GB → 4.31 GB</code> Parquet (<code>34.55×</code>) · <code>0</code> OOMs.
            </p>
          </div>
        </div>

        <h3>v0.19 High-NIC Hardware Ceiling (<code>2× c7gn.4xlarge</code>, 50 Gbps ENA, Cluster Placement Group)</h3>
        <DataTable id="scale-ceiling-caption" caption="v0.19.0 AWS EC2 c7gn.4xlarge 50 Gbps ENA hardware ceiling results" dense>
          <thead>
            <tr>
              <th scope="col">Workload</th>
              <th scope="col">Volume</th>
              <th scope="col" class="num">Throughput</th>
              <th scope="col" class="num">Measured NIC Wire</th>
              <th scope="col" class="num">p99</th>
              <th scope="col" class="num">Cloud Cost</th>
              <th scope="col">Integrity &amp; Recall</th>
            </tr>
          </thead>
          <tbody>
            {SCALE_CEILING_ROWS.map((row) => (
              <tr>
                <th scope="row">{row.workload}</th>
                <td>{row.volume}</td>
                <td class="num"><strong>{row.throughput}</strong></td>
                <td class="num">{row.wireGbps}</td>
                <td class="num">{row.p99}</td>
                <td class="num">{row.costPerTb}</td>
                <td>{row.integrity}</td>
              </tr>
            ))}
          </tbody>
        </DataTable>

        <h3>v0.19 6-Node AWS EC2 + S3 HA Failover &amp; <code>SIGKILL</code> Chaos Soak (24 vCPUs, 900 s)</h3>
        <DataTable id="chaos-soak-caption" caption="v0.19.0 6-node AWS HA failover, Canary rollback, ClickHouse outage, and SIGKILL chaos soak gates" dense>
          <thead>
            <tr>
              <th scope="col">Chaos Scenario / Gate</th>
              <th scope="col">Observed Measured Result</th>
              <th scope="col">SLA</th>
            </tr>
          </thead>
          <tbody>
            {CHAOS_SOAK_ROWS.map((row) => (
              <tr>
                <th scope="row">{row.scenario}</th>
                <td>{row.observed}</td>
                <td><span class="pill-ok">{row.sla}</span></td>
              </tr>
            ))}
          </tbody>
        </DataTable>

        <h3>v0.22 4-Agent Edge Shootout: Hallow vs Fluent Bit, Vector &amp; OTel Collector (<code>2× c7g.2xlarge</code>)</h3>
        <p>
          Head-to-head on identical AL2023 ARM64 hardware inside tight cgroups (<code>MemoryMax=512M</code> /{' '}
          <code>256M</code>, <code>MemorySwapMax=0</code>): on a 250k-line Kubernetes CRI pod log storm (20% partial{' '}
          <code>P</code>+<code>F</code> lines) with email + credit-card PII redaction (<code>0</code> leaks,{' '}
          <code>0</code> OOMs), <strong>Hallow <code>v0.22.0</code></strong> (23.8 MiB) hit{' '}
          <strong>540,735 ev/s</strong> in <strong>0.323 s CPU</strong> — <strong>9.12×</strong> faster and{' '}
          <strong>11.58×</strong> less CPU than <strong>Fluent Bit <code>v3.2.10</code></strong> (59.3k ev/s, 37.1 MiB
          RSS), <strong>8.67×</strong> faster and <strong>12.66×</strong> less CPU than{' '}
          <strong>OTel Collector <code>v0.167.0</code></strong> (62.4k ev/s, 221.1 MiB RSS), and{' '}
          <strong>6.14×</strong> faster with <strong>24.97×</strong> less CPU and <strong>2.08×</strong> less RAM than{' '}
          <strong>Vector <code>v0.64.0</code></strong> (88.0k ev/s, 310.4 MiB RSS). On 2,000-series Prometheus pull +
          Linux <code>/proc</code> host metrics (<code>MemoryMax=256M</code>), Hallow used <strong>0.045 s CPU</strong>{' '}
          at <strong>76.4 MiB</strong> RSS (<strong>7.11×</strong> less CPU than Vector, <strong>6.81×</strong> less CPU
          and <strong>2.78×</strong> less RAM than OTel Collector, while Fluent Bit <code>v3.2.10</code> crashed with{' '}
          <code>SIGSEGV</code>).
        </p>

        <h3>v0.20 Lock-Free Multi-Ring <code>io_uring</code> vs <code>tokio</code> Shootout (<code>2× c7g.2xlarge</code>)</h3>
        <p>
          On AL2023 kernel <code>6.18.65</code> with <code>LimitMEMLOCK=infinity</code>, <code>v0.20.0</code> upgrades{' '}
          <code>--features io-uring</code> to <code>8</code> pinned per-core <code>SO_REUSEPORT</code> rings with{' '}
          <code>32</code> pipelined fixed-buffer UDP receives and zero cross-core mutexes: <strong>NetFlow UDP</strong>{' '}
          reaches <strong>879k ev/s</strong> (<strong>2.68×</strong> faster than Tokio, <strong>-25.45 pp</strong> fewer
          drops, <strong>-37%</strong> p99) and <strong>Syslog UDP</strong> reaches <strong>852k ev/s</strong> (
          <strong>1.22×</strong> faster than Tokio, <strong>-6.88 pp</strong> fewer drops), while TCP jumps{' '}
          <strong>7.1×–10.2×</strong> over <code>v0.19.0</code> (<strong>5.38M ev/s</strong> Syslog TCP,{' '}
          <strong>10.80M ev/s</strong> StatsD TCP at <strong>-1.9%</strong> total CPU). Default work-stealing{' '}
          <code>tokio</code> remains faster for low-connection-count TCP bursts (<strong>8.87M</strong> /{' '}
          <strong>17.04M ev/s</strong>) with lower fixed-buffer RSS.
        </p>

        <h3>1-Hour Sustained Mixed-Pipeline <code>VmRSS</code> Checkpoints (<code>MemoryMax=512M</code>, <code>MemorySwapMax=0</code>)</h3>
        <DataTable id="soak-table-caption" caption="1-hour sustained soak VmRSS and cumulative event checkpoints" dense>
          <thead>
            <tr>
              <th scope="col">Elapsed</th>
              <th scope="col" class="num">Process VmRSS</th>
              <th scope="col" class="num">cgroup memory.current</th>
              <th scope="col" class="num">OTLP Spans</th>
              <th scope="col" class="num">Syslog + HEC Logs</th>
              <th scope="col" class="num">PromRW Samples</th>
              <th scope="col" class="num">Cold Parquet Logs</th>
            </tr>
          </thead>
          <tbody>
            {SOAK_CHECKPOINTS.map((row, idx) => (
              <tr class={idx === SOAK_CHECKPOINTS.length - 1 ? 'row-highlight' : ''}>
                <th scope="row">{row.elapsed}</th>
                <td class="num">{row.vmRss}</td>
                <td class="num">{row.cgroupCurrent}</td>
                <td class="num">{row.spans}</td>
                <td class="num">{row.logs}</td>
                <td class="num">{row.promRw}</td>
                <td class="num">{row.coldLogs}</td>
              </tr>
            ))}
          </tbody>
        </DataTable>

        <p class="section-foot">
          Published AWS reports:{' '}
          <a
            href={`${REPO_URL}/blob/main/benchmarks/results/v0.19-scale-and-chaos-proof.md`}
            target="_blank"
            rel="noreferrer"
          >
            v0.19 46.8 Gbps Ceiling, io_uring &amp; 6-Node Chaos
          </a>{' '}
          ·{' '}
          <a
            href={`${REPO_URL}/blob/main/benchmarks/results/v0.15-aws-mixed-shootout.md`}
            target="_blank"
            rel="noreferrer"
          >
            v0.15 Mixed Shootout &amp; 1-Hr Soak
          </a>{' '}
          ·{' '}
          <a
            href={`${REPO_URL}/blob/main/benchmarks/results/v0.6-silicon-shootout.md`}
            target="_blank"
            rel="noreferrer"
          >
            v0.6 12M Spans/s Silicon Shootout
          </a>{' '}
          ·{' '}
          <a
            href={`${REPO_URL}/blob/main/benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md`}
            target="_blank"
            rel="noreferrer"
          >
            v0.17 Live Ecosystem &amp; AWS E2E
          </a>
        </p>
      </section>
    </article>
  );
}
