import { createMemo, createSignal, For, Show } from 'solid-js';
import { CodeBlock } from '../components/CodeBlock';
import { SCHEMA_URL } from '../data/snippets';

const MEMORY_LIMIT_OPTIONS = [
  { label: '512 MiB', mib: 512 },
  { label: '1 GiB', mib: 1024 },
  { label: '2 GiB', mib: 2048 },
  { label: '4 GiB', mib: 4096 },
  { label: '8 GiB', mib: 8192 },
  { label: '16 GiB', mib: 16384 },
] as const;

const BASE_OVERHEAD_MIB = 64;
const SOAK_PARQUET_RATIO = 34.55;
// Ingest-based $/TB from v0.15.0 1M-event burst (~162 B real input on c7g.2xlarge @ $0.290/hr).
// Will be updated to sustained delivered_eps rates after the multi-size sustained benchmark run.
const HALLOW_USD_PER_TB = 0.2;
const VECTOR_USD_PER_TB = 0.63;
const CRIBL_USD_PER_TB = 2.67;

function formatInt(n: number): string {
  return Math.round(n).toLocaleString('en-US');
}

function formatRate(eps: number): string {
  if (eps >= 1_000_000) return `${(eps / 1_000_000).toFixed(2)}M ev/s`;
  if (eps >= 1_000) return `${Math.round(eps / 1_000)}k ev/s`;
  return `${eps} ev/s`;
}

function formatMiB(mib: number): string {
  if (mib >= 1024 && mib % 1024 === 0) return `${mib / 1024} GiB`;
  if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`;
  return `${mib} MiB`;
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

export function SizingCalculatorPage() {
  const [eventsPerSec, setEventsPerSec] = createSignal(250_000);
  const [avgEventBytes, setAvgEventBytes] = createSignal(512);
  const [memoryLimitMiB, setMemoryLimitMiB] = createSignal(1024);
  const [signalLogs, setSignalLogs] = createSignal(true);
  const [signalTraces, setSignalTraces] = createSignal(true);
  const [signalMetrics, setSignalMetrics] = createSignal(true);
  const [coldParquet, setColdParquet] = createSignal(true);
  const [diskWal, setDiskWal] = createSignal(true);
  const [ioUring, setIoUring] = createSignal(false);
  const [hotReductionPct, setHotReductionPct] = createSignal(92);
  const [destCount, setDestCount] = createSignal(2);

  function applyPreset(preset: 'soak512' | 'balanced1g' | 'shootout25m') {
    if (preset === 'soak512') {
      setEventsPerSec(136_000);
      setAvgEventBytes(320);
      setMemoryLimitMiB(512);
      setSignalLogs(true);
      setSignalTraces(true);
      setSignalMetrics(true);
      setColdParquet(true);
      setDiskWal(true);
      setIoUring(false);
      setHotReductionPct(95);
      setDestCount(1);
    } else if (preset === 'balanced1g') {
      setEventsPerSec(250_000);
      setAvgEventBytes(512);
      setMemoryLimitMiB(1024);
      setSignalLogs(true);
      setSignalTraces(true);
      setSignalMetrics(true);
      setColdParquet(true);
      setDiskWal(true);
      setIoUring(false);
      setHotReductionPct(92);
      setDestCount(2);
    } else {
      setEventsPerSec(2_500_000);
      setAvgEventBytes(512);
      setMemoryLimitMiB(4096);
      setSignalLogs(true);
      setSignalTraces(true);
      setSignalMetrics(true);
      setColdParquet(true);
      setDiskWal(true);
      setIoUring(true);
      setHotReductionPct(93);
      setDestCount(2);
    }
  }

  const calc = createMemo(() => {
    const eps = clamp(eventsPerSec(), 10_000, 5_000_000);
    const bytes = clamp(avgEventBytes(), 256, 4096);
    const limitMiB = memoryLimitMiB();
    const logsOn = signalLogs();
    const tracesOn = signalTraces();
    const metricsOn = signalMetrics();
    const coldOn = coldParquet();
    const walOn = diskWal();
    const uringOn = ioUring();
    const cutPct = clamp(hotReductionPct(), 80, 95);
    const dests = clamp(destCount(), 1, 4);

    // Bandwidth & daily volume (decimal TB matching AWS / SIEM billing convention)
    const rawBytesPerSec = eps * bytes;
    const rawMBPerSec = rawBytesPerSec / 1_000_000;
    const dailyRawTB = (rawBytesPerSec * 86_400) / 1e12;
    const dailyHotTB = dailyRawTB * (1 - cutPct / 100);
    const dailyAvoidedTB = dailyRawTB - dailyHotTB;
    const dailyColdGB = coldOn ? (dailyRawTB * 1000) / SOAK_PARQUET_RATIO : 0;

    // Memory budget components — mirrors src/doctor.rs check_memory_sizing()
    // arena.max_trace_mem minimum in src/config.rs is 16 MiB even when traces are inactive
    const maxTraceMemMiB = tracesOn
      ? Math.ceil(clamp(rawMBPerSec * 1.5, 128, 4096) / 32) * 32
      : 16;
    const coldTapQueueMiB = coldOn
      ? rawMBPerSec <= 160
        ? 32
        : rawMBPerSec <= 600
          ? 64
          : 128
      : 0;
    const perDestQueueMiB = rawMBPerSec <= 160 ? 16 : rawMBPerSec <= 600 ? 32 : 64;
    const totalDestQueueMiB = perDestQueueMiB * dests;
    const ioUringLockedMiB = uringOn ? 4 : 0; // 64 * 64 KiB fixed registered buffers

    // Core cgroup budget (exactly matches hallow doctor's formula)
    const totalBudgetMiB = maxTraceMemMiB + coldTapQueueMiB + totalDestQueueMiB + BASE_OVERHEAD_MIB;
    const utilPct = (totalBudgetMiB / limitMiB) * 100;
    const headroomMiB = limitMiB - totalBudgetMiB;

    let status: 'green' | 'amber' | 'red' = 'green';
    let statusLabel = 'Safe · <= 70% cgroup law';
    let statusDetail =
      'Leaves >= 30% headroom for kernel page cache, TLS buffers, and allocator slabs. Matches hallow doctor PASS.';
    if (utilPct > 85) {
      status = 'red';
      statusLabel = 'OOMKill Risk · > 85% cgroup limit';
      statusDetail =
        'Exceeds hallow doctor FAIL threshold (> 85%). Raise container memory.max or reduce max_trace_mem / destination queues to avoid Linux OOMKill under traffic bursts.';
    } else if (utilPct > 70) {
      status = 'amber';
      statusLabel = 'Tight Headroom · 70–85% warning';
      statusDetail =
        'Exceeds Hallow empirical <= 70% container sizing rule (hallow doctor WARN). Consider the next container memory tier for steady headroom during traffic spikes.';
    }

    // Recommended minimum safe container memory tier for this workload
    const minSafeMiB = Math.ceil(totalBudgetMiB / 0.7);
    const recommendedTier =
      MEMORY_LIMIT_OPTIONS.find((opt) => opt.mib >= minSafeMiB)?.label ?? '> 16 GiB (scale horizontally)';

    // Provisional AWS Graviton3 vCPU sizing based on v0.15.0 1M-event ingest burst (2.53M ev/s,
    // 410.8 MB/s @ ~162 B avg input on c7g.2xlarge). Will be updated to sustained delivered_eps
    // measurements after the multi-size 60s benchmark run.
    const overheadFactor = 1 + (coldOn ? 0.15 : 0) + (walOn ? 0.08 : 0) - (uringOn ? 0.08 : 0);
    const rawVcpus = Math.max(eps / 200_000, rawMBPerSec / 35) * overheadFactor;
    const recommendedVcpus = Math.max(2, Math.ceil(rawVcpus / 2) * 2);

    let instanceRec = '1× c7g.large (2 vCPU)';
    if (recommendedVcpus <= 2) instanceRec = '1× c7g.large (2 vCPU)';
    else if (recommendedVcpus <= 4) instanceRec = '1× c7g.xlarge (4 vCPU)';
    else if (recommendedVcpus <= 8) instanceRec = '1× c7g.2xlarge (8 vCPU)';
    else {
      const nodes = Math.ceil(recommendedVcpus / 8);
      instanceRec = `${nodes}× c7g.2xlarge (${nodes * 8} vCPU fleet)`;
    }

    // Monthly & daily compute cost at ingest-based $0.20/TB (c7g.2xlarge On-Demand, ~162 B input)
    const dailyHallowCost = dailyRawTB * HALLOW_USD_PER_TB;
    const monthlyHallowCost = dailyHallowCost * 30;
    const monthlyVectorCost = dailyRawTB * VECTOR_USD_PER_TB * 30;
    const monthlyCriblCost = dailyRawTB * CRIBL_USD_PER_TB * 30;

    // Probabilistic healthy sampling rate roughly matching hot cut target (reserving ~2% for errors/slow)
    const probRate = Number(clamp((100 - cutPct - 2) / 100, 0.01, 0.2).toFixed(2));
    const perDestQueueBytes = perDestQueueMiB * 1024 * 1024;
    const engineShards = Math.min(8, Math.max(2, 1 << Math.floor(Math.log2(recommendedVcpus))));

    // Build strictly valid hallow.toml verified against HallowConfig (deny_unknown_fields)
    const sections: string[] = [
      `#:schema ${SCHEMA_URL}`,
      `# Generated by Hallow Sizing Calculator`,
      `# Workload: ${formatRate(eps)} @ ${bytes} B (${rawMBPerSec.toFixed(1)} MB/s, ${dailyRawTB.toFixed(2)} TB/day)`,
      `# Cgroup budget: ${totalBudgetMiB} MiB / ${limitMiB} MiB (${utilPct.toFixed(1)}% — ${status.toUpperCase()})`,
      '',
      '[ingress]',
      'grpc_addr = "0.0.0.0:4317"',
      'http_addr = "0.0.0.0:4318"',
      'admin_addr = "0.0.0.0:9090"',
      `engine_shards = ${engineShards}`,
      'reuse_port = true',
      'pin_shard_cores = true',
      'max_ingest_queue_bytes = "16MiB"',
      '',
      '[arena]',
      `max_trace_mem = "${maxTraceMemMiB}MiB"`,
      'decision_wait = "10s"',
      'late_span_window = "5s"',
    ];

    if (tracesOn) {
      sections.push(
        '',
        '[sampling]',
        'keep_errors = true',
        'keep_http_5xx = true',
        'latency_threshold = "2s"',
        `probabilistic_rate = ${probRate}`,
      );
    }

    sections.push(
      '',
      '[cardinality]',
      `enabled = ${metricsOn ? 'true' : 'false'}`,
      'max_cardinality_mem = "16MiB"',
      'default_max_label_cardinality = 1000',
      'action = "rewrite_overflow"',
      '',
      '[logs]',
      '# Sends only the first of similar logs and then how many there were. false sends every log.',
      `enabled = ${logsOn ? 'true' : 'false'}`,
      'max_templates = 4096',
      'fold_window = "5s"',
    );

    if (coldOn) {
      sections.push(
        '',
        '[cold_tap]',
        'enabled = true',
        '# Use S3/GCS/Azure or real disk (/var/lib/hallow/cold) — NEVER /tmp (tmpfs)!',
        'destination = "s3://your-telemetry-bucket/hallow-cold"',
        'zstd_level = 3',
        'max_rows = 65536',
        'max_bytes = "32MiB"',
        `max_queue_bytes = "${coldTapQueueMiB}MiB"`,
        'flush_interval = "15s"',
      );
    } else {
      sections.push('', '[cold_tap]', 'enabled = false');
    }

    if (uringOn) {
      sections.push(
        '',
        '[io_uring]',
        '# Requires Linux build with --features io-uring and RLIMIT_MEMLOCK >= 8 MiB',
        'enabled = true',
        'ring_entries = 256',
        'fixed_buffer_count = 64',
        'fixed_buffer_bytes = 65536',
        'sqpoll = false',
      );
    }

    const destBlocks: string[] = ['', '[destinations]', 'enabled = true'];
    const targetNames: string[] = [];

    for (let i = 0; i < dests; i += 1) {
      const name = i === 0 ? 'clickhouse_hot' : i === 1 ? 'splunk_hot' : `hot_sink_${i + 1}`;
      const kind = i === 0 ? 'clickhouse' : i === 1 ? 'splunk_hec' : 'otlp_http';
      const endpoint =
        i === 0
          ? 'http://clickhouse:8123'
          : i === 1
            ? 'https://splunk-hec.internal:8088/services/collector/event'
            : `https://sink-${i + 1}.internal:4318`;
      targetNames.push(`"${name}"`);

      destBlocks.push(
        '',
        '[[destinations.destinations]]',
        `name = "${name}"`,
        `kind = "${kind}"`,
        `endpoint = "${endpoint}"`,
      );
      if (i === 0) {
        destBlocks.push('database = "default"', 'table = "hallow_logs"', 'format = "row_binary"');
      }
      destBlocks.push(
        'compression = "gzip"',
        `max_queue_bytes = ${perDestQueueBytes}`,
        'on_backpressure = "block"',
        'circuit_breaker_failures = 5',
        'circuit_breaker_cooldown_ms = 5000',
      );
      if (walOn) {
        destBlocks.push(
          'wal_mode = "on_backpressure"',
          `wal_dir = "/var/lib/hallow/wal-${name}"`,
          'wal_max_bytes = "4GiB"',
          'wal_segment_bytes = "16MiB"',
          'wal_sync_mode = "fsync"',
        );
      }
    }

    destBlocks.push(
      '',
      '[[destinations.routes]]',
      'name = "hot_fanout"',
      `match_signal = "${logsOn ? 'logs' : tracesOn ? 'traces' : 'metrics'}"`,
      'match_service = "*"',
      `targets = [${targetNames.join(', ')}]`,
      'pool_mode = "fanout"',
      'final_route = true',
    );

    const toml = [...sections, ...destBlocks].join('\n');

    return {
      eps,
      bytes,
      limitMiB,
      rawMBPerSec,
      dailyRawTB,
      dailyHotTB,
      dailyAvoidedTB,
      dailyColdGB,
      maxTraceMemMiB,
      coldTapQueueMiB,
      perDestQueueMiB,
      totalDestQueueMiB,
      ioUringLockedMiB,
      totalBudgetMiB,
      utilPct,
      headroomMiB,
      status,
      statusLabel,
      statusDetail,
      recommendedTier,
      recommendedVcpus,
      instanceRec,
      dailyHallowCost,
      monthlyHallowCost,
      monthlyVectorCost,
      monthlyCriblCost,
      toml,
    };
  });

  function downloadToml() {
    const blob = new Blob([calc().toml + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'hallow.toml';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Operations &amp; Capacity Planning</div>
        <h1 class="page-title">Sizing &amp; Container Memory Calculator</h1>
        <p class="page-lead">
          Model exact container cgroup memory budgets using Hallow&apos;s empirical{' '}
          <code>&lt;= 70%</code> sizing rule (identical to <code>hallow doctor</code>), estimate AWS Graviton3 vCPUs and
          ingest-based compute cost (<code>$0.20/TB</code>), and export a ready-to-validate <code>hallow.toml</code>.
        </p>
        <div class="callout callout-warn" role="note" aria-label="Provisional vCPU and compute cost sizing warning">
          <div class="callout-title">Warning: vCPU &amp; $/TB sizing currently uses ingest-burst data</div>
          <p>
            Container memory budgets match <code>hallow doctor</code> directly, but the Graviton3 vCPU recommendation
            and <code>$/TB</code> compute estimates below are currently calibrated from the <code>v0.15.0</code>{' '}
            <strong>2.53M ev/s ingest-only, 1M-event burst (~160 B events)</strong> run rather than sustained end-to-end
            delivery. Treat vCPU counts as provisional and load-test your own event sizes and destinations until these
            formulas switch to sustained <code>delivered_eps</code> measurements.
          </p>
        </div>
        <div class="preset-row" aria-label="Workload presets">
          <span class="preset-label">Presets:</span>
          <button type="button" class="preset-btn" onClick={() => applyPreset('soak512')}>
            512 MiB 1-Hr Soak (136k ev/s)
          </button>
          <button type="button" class="preset-btn" onClick={() => applyPreset('balanced1g')}>
            1 GiB Production Node (250k ev/s)
          </button>
          <button type="button" class="preset-btn" onClick={() => applyPreset('shootout25m')}>
            2.5M ev/s Ingest Burst Preset
          </button>
        </div>
      </header>

      <div class="calc-layout">
        <section class="calc-panel" id="calc-inputs" aria-label="Workload parameters">
          <h2 class="panel-heading">Workload Parameters</h2>

          <div class="field-group">
            <div class="field-head">
              <label for="calc-eps">Sustained ingestion rate</label>
              <div class="num-input-wrap">
                <input
                  id="calc-eps-num"
                  type="number"
                  class="num-input"
                  min={10000}
                  max={5000000}
                  step={10000}
                  aria-label="Sustained ingestion rate in events per second"
                  value={eventsPerSec()}
                  onInput={(e) => {
                    const v = Number(e.currentTarget.value);
                    if (Number.isFinite(v)) setEventsPerSec(clamp(v, 10_000, 5_000_000));
                  }}
                />
                <span class="num-unit">ev/s</span>
              </div>
            </div>
            <input
              id="calc-eps"
              type="range"
              min={10000}
              max={5000000}
              step={10000}
              value={eventsPerSec()}
              aria-valuetext={`${formatInt(eventsPerSec())} events per second`}
              style={{
                '--attr-min': 10000,
                '--attr-max': 5000000,
                '--control-value': eventsPerSec(),
              }}
              onInput={(e) => setEventsPerSec(Number(e.currentTarget.value))}
            />
            <div class="range-scale">
              <span>10k</span>
              <span>1M</span>
              <span>2.5M</span>
              <span>5M ev/s</span>
            </div>
          </div>

          <div class="field-group">
            <div class="field-head">
              <label for="calc-bytes">Average event size</label>
              <div class="num-input-wrap">
                <input
                  id="calc-bytes-num"
                  type="number"
                  class="num-input"
                  min={256}
                  max={4096}
                  step={64}
                  aria-label="Average event size in bytes"
                  value={avgEventBytes()}
                  onInput={(e) => {
                    const v = Number(e.currentTarget.value);
                    if (Number.isFinite(v)) setAvgEventBytes(clamp(v, 256, 4096));
                  }}
                />
                <span class="num-unit">bytes</span>
              </div>
            </div>
            <input
              id="calc-bytes"
              type="range"
              min={256}
              max={4096}
              step={64}
              value={avgEventBytes()}
              aria-valuetext={`${avgEventBytes()} bytes per event`}
              style={{
                '--attr-min': 256,
                '--attr-max': 4096,
                '--control-value': avgEventBytes(),
              }}
              onInput={(e) => setAvgEventBytes(Number(e.currentTarget.value))}
            />
            <div class="range-scale">
              <span>256 B</span>
              <span>1,024 B</span>
              <span>2,048 B</span>
              <span>4,096 B</span>
            </div>
          </div>

          <div class="field-group">
            <span class="field-label" id="mem-tier-label">
              Container memory limit (<code>cgroup memory.max</code>)
            </span>
            <div class="segmented-grid" role="group" aria-labelledby="mem-tier-label">
              <For each={MEMORY_LIMIT_OPTIONS}>
                {(opt) => (
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={memoryLimitMiB() === opt.mib ? 'true' : 'false'}
                    classList={{ active: memoryLimitMiB() === opt.mib }}
                    onClick={() => setMemoryLimitMiB(opt.mib)}
                  >
                    {opt.label}
                  </button>
                )}
              </For>
            </div>
          </div>

          <div class="field-group">
            <span class="field-label" id="dest-count-label">
              Active hot fan-out destinations
            </span>
            <div class="segmented-grid four-col" role="group" aria-labelledby="dest-count-label">
              <For each={[1, 2, 3, 4]}>
                {(count) => (
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={destCount() === count ? 'true' : 'false'}
                    classList={{ active: destCount() === count }}
                    onClick={() => setDestCount(count)}
                  >
                    {count} {count === 1 ? 'sink' : 'sinks'}
                  </button>
                )}
              </For>
            </div>
          </div>

          <div class="field-group">
            <fieldset class="check-fieldset">
              <legend class="field-label">Active telemetry signals</legend>
              <div class="check-row">
                <label class="check-chip">
                  <input
                    type="checkbox"
                    checked={signalLogs()}
                    onChange={(e) => setSignalLogs(e.currentTarget.checked)}
                  />
                  <span>Logs (Drain + PII)</span>
                </label>
                <label class="check-chip">
                  <input
                    type="checkbox"
                    checked={signalTraces()}
                    onChange={(e) => setSignalTraces(e.currentTarget.checked)}
                  />
                  <span>Traces (Slab Arena)</span>
                </label>
                <label class="check-chip">
                  <input
                    type="checkbox"
                    checked={signalMetrics()}
                    onChange={(e) => setSignalMetrics(e.currentTarget.checked)}
                  />
                  <span>Metrics (HLL Firewall)</span>
                </label>
              </div>
            </fieldset>
          </div>

          <div class="field-group">
            <fieldset class="check-fieldset">
              <legend class="field-label">Durability &amp; transport options</legend>
              <div class="toggle-stack">
                <label class="toggle-row">
                  <input
                    type="checkbox"
                    checked={coldParquet()}
                    onChange={(e) => setColdParquet(e.currentTarget.checked)}
                  />
                  <div>
                    <span class="toggle-title">Cold Zstd Parquet Archival</span>
                    <span class="toggle-desc">Raw telemetry archived to S3/GCS/Azure (~34.5× compression)</span>
                  </div>
                </label>
                <label class="toggle-row">
                  <input
                    type="checkbox"
                    checked={diskWal()}
                    onChange={(e) => setDiskWal(e.currentTarget.checked)}
                  />
                  <div>
                    <span class="toggle-title">Persistent FIFO Disk Buffer (WAL)</span>
                    <span class="toggle-desc">Per-destination CRC-32 fsync segments surviving SIGKILL</span>
                  </div>
                </label>
                <label class="toggle-row">
                  <input
                    type="checkbox"
                    checked={ioUring()}
                    onChange={(e) => setIoUring(e.currentTarget.checked)}
                  />
                  <div>
                    <span class="toggle-title">Linux io_uring Registered Buffers</span>
                    <span class="toggle-desc">Opt-in --features io-uring (4 MiB locked RAM; RLIMIT_MEMLOCK)</span>
                  </div>
                </label>
              </div>
            </fieldset>
          </div>

          <div class="field-group">
            <div class="field-head">
              <label for="calc-cut">Hot volume reduction target</label>
              <span class="mono-val">{hotReductionPct()}% cut</span>
            </div>
            <input
              id="calc-cut"
              type="range"
              min={80}
              max={95}
              step={1}
              value={hotReductionPct()}
              aria-valuetext={`${hotReductionPct()} percent hot volume reduction`}
              style={{
                '--attr-min': 80,
                '--attr-max': 95,
                '--control-value': hotReductionPct(),
              }}
              onInput={(e) => setHotReductionPct(Number(e.currentTarget.value))}
            />
            <div class="range-scale">
              <span>80%</span>
              <span>85%</span>
              <span>90%</span>
              <span>95%</span>
            </div>
          </div>
        </section>

        <section class="calc-results" aria-label="Sizing recommendations">
          <div class="result-card" id="calc-memory">
            <div class="result-head">
              <h2 class="panel-heading">Container Memory Budget</h2>
              <span class={`safety-badge badge-${calc().status}`}>{calc().statusLabel}</span>
            </div>

            <div class="mem-headline">
              <div>
                <span class="mem-big">{formatMiB(calc().totalBudgetMiB)}</span>
                <span class="mem-of"> / {formatMiB(calc().limitMiB)}</span>
              </div>
              <span class={`mem-pct text-${calc().status}`}>{calc().utilPct.toFixed(1)}%</span>
            </div>

            <div class="mem-bar-wrap" aria-hidden="true">
              <div class="mem-bar-track">
                <div
                  class={`mem-bar-fill fill-${calc().status}`}
                  style={{ width: `${Math.min(100, calc().utilPct)}%` }}
                />
                <span class="mem-marker marker-70" title="70% safe threshold" />
                <span class="mem-marker marker-85" title="85% OOM warning threshold" />
              </div>
              <div class="mem-bar-legend">
                <span>0%</span>
                <span>70% safe cap</span>
                <span>85% OOM risk</span>
                <span>100%</span>
              </div>
            </div>

            <p class="status-note">{calc().statusDetail}</p>

            <Show when={calc().status !== 'green'}>
              <div class="callout callout-warn">
                <div class="callout-title">Recommended container tier: {calc().recommendedTier}</div>
                <p>
                  To hold this workload at <code>&lt;= 70%</code> of <code>memory.max</code>, provision{' '}
                  <strong>{calc().recommendedTier}</strong> per node or shard traffic across additional replicas.
                </p>
              </div>
            </Show>

            <dl class="breakdown-list">
              <div class="breakdown-row">
                <dt>
                  <code>arena.max_trace_mem</code>
                  {!signalTraces() ? ' (minimum config floor)' : ''}
                </dt>
                <dd>{calc().maxTraceMemMiB} MiB</dd>
              </div>
              <div class="breakdown-row">
                <dt>
                  <code>cold_tap.max_queue_bytes</code>
                </dt>
                <dd>{calc().coldTapQueueMiB} MiB</dd>
              </div>
              <div class="breakdown-row">
                <dt>
                  Destinations <code>max_queue_bytes</code> ({destCount()} × {calc().perDestQueueMiB} MiB)
                </dt>
                <dd>{calc().totalDestQueueMiB} MiB</dd>
              </div>
              <div class="breakdown-row">
                <dt>Base runtime overhead (Tokio stacks, TLS, slabs)</dt>
                <dd>{BASE_OVERHEAD_MIB} MiB</dd>
              </div>
              <Show when={ioUring()}>
                <div class="breakdown-row">
                  <dt>
                    <code>io_uring</code> registered fixed buffers (locked RAM)
                  </dt>
                  <dd>{calc().ioUringLockedMiB} MiB (needs RLIMIT_MEMLOCK &gt;= 8 MiB)</dd>
                </div>
              </Show>
              <div class="breakdown-row breakdown-total">
                <dt>Remaining cgroup headroom</dt>
                <dd class={calc().headroomMiB < 0 ? 'text-red' : ''}>
                  {calc().headroomMiB >= 0
                    ? `${calc().headroomMiB} MiB (${(100 - calc().utilPct).toFixed(1)}%)`
                    : `${calc().headroomMiB} MiB (over-subscribed)`}
                </dd>
              </div>
            </dl>

            <Show when={coldParquet() || diskWal()}>
              <div class="callout callout-danger">
                <div class="callout-title">Container tmpfs Hazard (Verified in 512 MiB Soak)</div>
                <p>
                  Never point <code>cold_tap.destination</code>, <code>wal_dir</code>, or <code>dlq_uri</code> at{' '}
                  <code>/tmp</code> or <code>/dev/shm</code> inside Linux containers—they are frequently RAM-backed{' '}
                  <code>tmpfs</code> mounts that count directly against cgroup <code>memory.max</code> and trigger
                  OOMKill. Always mount a real disk volume (e.g. <code>/var/lib/hallow</code>) or target{' '}
                  <code>s3://</code> / <code>gs://</code> / <code>az://</code> directly.
                </p>
              </div>
            </Show>
          </div>

          <div class="result-card" id="calc-capacity">
            <h2 class="panel-heading">Throughput, Graviton3 Compute &amp; SIEM Reduction</h2>
            <dl class="metric-pairs">
              <div class="metric-pair">
                <dt>Raw Ingestion</dt>
                <dd class="metric-big">{calc().dailyRawTB.toFixed(2)} TB/day</dd>
                <dd class="metric-sub">{calc().rawMBPerSec.toFixed(1)} MB/s sustained</dd>
              </div>
              <div class="metric-pair">
                <dt>Hot SIEM Ingest ({hotReductionPct()}% cut)</dt>
                <dd class="metric-big">{calc().dailyHotTB.toFixed(2)} TB/day</dd>
                <dd class="metric-sub">{calc().dailyAvoidedTB.toFixed(2)} TB/day dropped before SIEM</dd>
              </div>
              <div class="metric-pair">
                <dt>Recommended Graviton3 Fleet</dt>
                <dd class="metric-big">{calc().recommendedVcpus} vCPU</dd>
                <dd class="metric-sub">{calc().instanceRec}</dd>
              </div>
              <div class="metric-pair">
                <dt>Est. Hallow Compute ($0.20/TB, ingest-based)</dt>
                <dd class="metric-big">${calc().monthlyHallowCost.toFixed(0)} / mo</dd>
                <dd class="metric-sub">
                  vs ~${calc().monthlyVectorCost.toFixed(0)} Vector · ~${calc().monthlyCriblCost.toFixed(0)} Cribl
                  (ingest-based)
                </dd>
              </div>
              <Show when={coldParquet()}>
                <div class="metric-pair metric-wide">
                  <dt>Cold Zstd-3 Parquet Lake Footprint (100% Raw Retained)</dt>
                  <dd class="metric-big">{calc().dailyColdGB.toFixed(1)} GB/day</dd>
                  <dd class="metric-sub">
                    Calculated at Hallow&apos;s 34.55× verified 1-hour soak compression ratio (148.92 GB raw → 4.31 GB
                    Parquet)
                  </dd>
                </div>
              </Show>
            </dl>
          </div>
        </section>
      </div>

      <section class="doc-section" id="calc-toml">
        <h2>Generated hallow.toml</h2>
        <p>
          Every key below matches Hallow&apos;s strict <code>#[serde(deny_unknown_fields)]</code> configuration schema.
          Copy or download it and verify locally with <code>hallow validate -c hallow.toml</code> and{' '}
          <code>hallow doctor -c hallow.toml</code>.
        </p>
        <CodeBlock
          code={calc().toml}
          lang="toml"
          label="hallow.toml (live generated)"
          copyLabel="Copy TOML"
          onDownload={downloadToml}
          downloadLabel="Download .toml"
        />
      </section>
    </article>
  );
}
