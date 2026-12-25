import { For, Show, createEffect, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  fmtUsd,
  severityLabel,
  type PipelineTestSuiteReport,
  type PreviewInputEvent,
  type PreviewReport,
} from '../api';
import { JsonCodeView, TomlCodeView } from '../components/CodeView';
import VisualBuilder from '../components/VisualBuilder';

const PRESETS: Record<string, { label: string; toml: string }> = {
  pii_drop: {
    label: 'Mask PII + Drop Healthchecks',
    toml: `[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_ssn = true
detect_credit_card = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-healthchecks"
filter = 'body contains "/healthz" || body contains "healthcheck"'
pipeline = "drop_noise"
output = "null"

[[pipelines.routes]]
name = "parse-and-redact"
filter = 'true'
pipeline = "clean_siem"
output = "siem"

[[pipelines.pipelines]]
name = "drop_noise"
steps = [
  { type = "filter", expr = "false", drop_on_false = true }
]

[[pipelines.pipelines]]
name = "clean_siem"
steps = [
  { type = "parse_json" },
  { type = "drop_fields", fields = ["debug_blob", "raw_headers"] },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
`,
  },
  ocsf: {
    label: 'Normalize to OCSF Schema',
    toml: `[pipelines]
enabled = true

[[pipelines.routes]]
name = "ocsf-security"
filter = 'true'
pipeline = "to_ocsf"
output = "secops"

[[pipelines.pipelines]]
name = "to_ocsf"
steps = [
  { type = "parse_json" },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "serialize_json" }
]
`,
  },
  pii_only: {
    label: 'PII Compliance Firewall Only',
    toml: `[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_ssn = true
detect_credit_card = true
detect_jwt = true
`,
  },
};

const DEFAULT_SAMPLE_EVENTS: PreviewInputEvent[] = [
  {
    service: 'edge-gateway',
    severity: 9,
    body: 'GET /healthz 200 OK latency_ms=1',
  },
  {
    service: 'checkout-api',
    severity: 17,
    body: JSON.stringify({
      event: 'payment_failed',
      user: 'alice@example.com',
      order_id: 'ord_91827',
      debug_blob: 'verbose-stack-context-padding-'.repeat(5),
    }),
  },
  {
    service: 'auth-service',
    severity: 13,
    body: JSON.stringify({
      event: 'mfa_retry',
      user: 'bob@example.com',
      src_ip: '198.51.100.14',
      raw_headers: 'x-internal-trace-dump-'.repeat(4),
    }),
  },
];

const STARTER_TEST_SUITE_TOML = `# Declarative Pipeline Test Suite (hallow test)
# Runs against your real compiled [pii], [lookups], [pipelines], and [destinations] rules.

[[tests]]
name = "drop-healthcheck-probe"
signal = "logs"
[tests.input]
service = "edge-gateway"
severity = "INFO"
body = "GET /healthz 200 OK latency_ms=1"
[tests.expect]
dropped = true

[[tests]]
name = "mask-pii-and-extract-checkout-fields"
signal = "logs"
[tests.input]
service = "checkout-api"
severity = "ERROR"
body = '{"event":"payment_failed","user":"alice@example.com","order_id":"ord_91827","debug_blob":"stack-trace-dump"}'
[tests.expect]
dropped = false
service = "checkout-api"
min_severity = 17
route_output = "siem"
pii_redactions_min = 1
body_contains = ["payment_failed", "ord_91827"]
body_not_contains = ["alice@example.com", "debug_blob"]
absent_fields = ["debug_blob"]
[tests.expect.fields]
event = "payment_failed"
order_id = "ord_91827"

[[tests]]
name = "mask-auth-email-and-strip-raw-headers"
signal = "logs"
[tests.input]
service = "auth-service"
severity = "WARN"
body = '{"event":"mfa_retry","user":"bob@example.com","src_ip":"198.51.100.14","raw_headers":"x-internal-trace-dump"}'
[tests.expect]
dropped = false
route_output = "siem"
pii_redactions_min = 1
body_not_contains = ["bob@example.com", "raw_headers"]
absent_fields = ["raw_headers"]
[tests.expect.fields]
event = "mfa_retry"
src_ip = "198.51.100.14"
`;

interface PreviewViewProps {
  mode: () => 'leader' | 'standalone';
  seededEvents: () => PreviewInputEvent[];
  seededToml?: () => { toml: string; label?: string } | null;
  onClearSeededToml?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onApplied?: () => void;
}

export default function PreviewView(props: PreviewViewProps) {
  const [workbenchMode, setWorkbenchMode] = createSignal<'preview' | 'tests'>('preview');
  const [presetKey, setPresetKey] = createSignal('pii_drop');
  const [editorTab, setEditorTab] = createSignal<'visual' | 'toml' | 'events'>('visual');
  const [viewMode, setViewMode] = createSignal<'edit' | 'formatted'>('edit');
  const [diffFilter, setDiffFilter] = createSignal<'all' | 'kept' | 'dropped' | 'redacted'>('all');

  const [configToml, setConfigToml] = createSignal(PRESETS.pii_drop.toml);
  const [eventsJson, setEventsJson] = createSignal(
    JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2),
  );
  const [costPerGb, setCostPerGb] = createSignal(2.5);
  const [dailyGb, setDailyGb] = createSignal(1000);
  const [loading, setLoading] = createSignal(false);
  const [applying, setApplying] = createSignal(false);
  const [report, setReport] = createSignal<PreviewReport | null>(null);
  const [error, setError] = createSignal<string | null>(null);

  // In-browser `hallow test` state
  const [testsToml, setTestsToml] = createSignal(STARTER_TEST_SUITE_TOML);
  const [testEditorMode, setTestEditorMode] = createSignal<'edit' | 'formatted'>('edit');
  const [testConfigSource, setTestConfigSource] = createSignal<'workbench' | 'active'>('workbench');
  const [testRunning, setTestRunning] = createSignal(false);
  const [testError, setTestError] = createSignal<string | null>(null);
  const [testReport, setTestReport] = createSignal<PipelineTestSuiteReport | null>(null);
  const [testFilter, setTestFilter] = createSignal<'all' | 'passed' | 'failed'>('all');
  const [expandedCases, setExpandedCases] = createSignal<Record<string, boolean>>({});

  let previewTabBtn: HTMLButtonElement | undefined;
  let testsTabBtn: HTMLButtonElement | undefined;

  createEffect(() => {
    const incomingToml = props.seededToml?.();
    const incomingEvents = props.seededEvents();
    if (incomingToml) {
      setConfigToml(incomingToml.toml);
    }
    if (incomingEvents.length > 0) {
      setEventsJson(JSON.stringify(incomingEvents, null, 2));
      void runPreview(incomingEvents, incomingToml?.toml);
    } else if (incomingToml) {
      void runPreview(undefined, incomingToml.toml);
    }
  });

  onMount(() => {
    if (!report()) {
      void runPreview();
    }
  });

  function onWorkbenchTabKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next =
        e.key === 'Home'
          ? 'preview'
          : e.key === 'End'
            ? 'tests'
            : workbenchMode() === 'preview'
              ? 'tests'
              : 'preview';
      setWorkbenchMode(next);
      if (next === 'preview') previewTabBtn?.focus();
      else testsTabBtn?.focus();
    }
  }

  async function runPreview(explicitEvents?: PreviewInputEvent[], explicitToml?: string) {
    setLoading(true);
    setError(null);
    try {
      const parsed = explicitEvents ?? (JSON.parse(eventsJson()) as PreviewInputEvent[]);
      if (!Array.isArray(parsed)) {
        throw new Error('Sample events must be a JSON array');
      }
      const res = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: explicitToml ?? configToml(),
          events: parsed,
          use_captured: parsed.length === 0,
          cost_per_gb_usd: costPerGb(),
          daily_gb: dailyGb(),
          iterations: 20,
        }),
      });
      setReport(res);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      props.onNotify(msg, true);
    } finally {
      setLoading(false);
    }
  }

  async function runPipelineTests() {
    if (!testsToml().trim()) {
      setTestError('Test suite TOML cannot be empty. Click "Load Starter Suite" to populate examples.');
      return;
    }
    setTestRunning(true);
    setTestError(null);
    try {
      const res = await apiFetch<PipelineTestSuiteReport>('/api/v1/test', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: testConfigSource() === 'workbench' ? configToml() : '',
          tests_toml: testsToml(),
        }),
      });
      setTestReport(res);
      const nextExpanded: Record<string, boolean> = {};
      for (const c of res.cases ?? []) {
        nextExpanded[c.name] = !c.passed || (res.cases?.length ?? 0) <= 3;
      }
      setExpandedCases(nextExpanded);
      props.onNotify(
        res.all_passed
          ? `Pipeline tests passed (${res.passed}/${res.total} in ${res.elapsed_ms} ms)`
          : `Pipeline tests: ${res.passed}/${res.total} passed, ${res.failed} failed`,
        !res.all_passed,
      );
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setTestError(msg);
      props.onNotify(msg, true);
    } finally {
      setTestRunning(false);
    }
  }

  async function applyLivePolicy() {
    setApplying(true);
    setError(null);
    try {
      const res = await apiFetch<{ applied: boolean; version?: number }>(
        '/api/v1/config/apply',
        {
          method: 'POST',
          body: JSON.stringify({
            config_toml: configToml(),
            merge_destinations: true,
            group: 'default',
            description: 'Applied from Workbench',
            canary_pct: 100,
          }),
        },
      );
      props.onNotify(
        res.version
          ? `Deployed pipeline policy to fleet (bundle v${res.version})`
          : 'Applied pipeline policy live with zero downtime',
      );
      props.onApplied?.();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      props.onNotify(msg, true);
    } finally {
      setApplying(false);
    }
  }

  function applyPreset(key: string) {
    setPresetKey(key);
    const p = PRESETS[key];
    if (p) {
      setConfigToml(p.toml);
      void runPreview();
    }
  }

  const filteredDiffs = () => {
    const r = report();
    if (!r) return [];
    const f = diffFilter();
    if (f === 'kept') return r.diffs.filter((d) => !d.dropped);
    if (f === 'dropped') return r.diffs.filter((d) => d.dropped);
    if (f === 'redacted') return r.diffs.filter((d) => d.pii_redactions > 0);
    return r.diffs;
  };

  const filteredTestCases = () => {
    const r = testReport();
    if (!r) return [];
    const f = testFilter();
    if (f === 'passed') return r.cases.filter((c) => c.passed);
    if (f === 'failed') return r.cases.filter((c) => !c.passed);
    return r.cases;
  };

  const stagePcts = () => {
    const r = report();
    if (!r) return { tape: 0, vm: 0, pii: 0 };
    const tot = Math.max(1, r.avg_tape_load_ns + r.avg_pipeline_ns + r.avg_pii_ns);
    return {
      tape: (r.avg_tape_load_ns / tot) * 100,
      vm: (r.avg_pipeline_ns / tot) * 100,
      pii: (r.avg_pii_ns / tot) * 100,
    };
  };

  const fmtNs = (ns: number) =>
    ns >= 1_000 ? `${(ns / 1_000).toFixed(1)} µs` : `${ns} ns`;

  function toggleCaseExpanded(name: string) {
    setExpandedCases((prev) => ({ ...prev, [name]: !prev[name] }));
  }

  return (
    <>
      {/* Accessible Top-Level Workbench Tab Switcher */}
      <div
        class="nav-tabs"
        role="tablist"
        aria-label="Workbench mode"
        onKeyDown={onWorkbenchTabKeyDown}
      >
        <button
          ref={previewTabBtn}
          id="wb-tab-preview"
          type="button"
          role="tab"
          class="nav-tab"
          aria-selected={workbenchMode() === 'preview'}
          aria-controls="wb-panel-preview"
          tabindex={workbenchMode() === 'preview' ? 0 : -1}
          onClick={() => setWorkbenchMode('preview')}
        >
          <span>Live Preview</span>
        </button>
        <button
          ref={testsTabBtn}
          id="wb-tab-tests"
          type="button"
          role="tab"
          class="nav-tab"
          aria-selected={workbenchMode() === 'tests'}
          aria-controls="wb-panel-tests"
          tabindex={workbenchMode() === 'tests' ? 0 : -1}
          onClick={() => setWorkbenchMode('tests')}
        >
          <span>Pipeline Tests (hallow test)</span>
          <Show when={testReport()}>
            {(tr) => (
              <span
                class={`nav-tab-badge ${tr().all_passed ? 'tag-ok' : 'tag-danger'}`}
                style="border: 0"
              >
                {tr().passed}/{tr().total}
              </span>
            )}
          </Show>
        </button>
      </div>

      {/* TAB PANEL 1: Live Preview */}
      <Show when={workbenchMode() === 'preview'}>
        <div
          id="wb-panel-preview"
          role="tabpanel"
          aria-labelledby="wb-tab-preview"
          class="stack"
        >
          <div class="between">
            <div class="row">
              <label for="preset-select" class="sr-only">
                Pipeline Preset
              </label>
              <select
                id="preset-select"
                class="select"
                value={presetKey()}
                onChange={(e) => applyPreset(e.currentTarget.value)}
              >
                <For each={Object.entries(PRESETS)}>
                  {([k, v]) => <option value={k}>{v.label}</option>}
                </For>
              </select>
              <button
                type="button"
                class="btn"
                onClick={() => {
                  setEventsJson(JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2));
                  void runPreview(DEFAULT_SAMPLE_EVENTS);
                }}
              >
                Reset Samples
              </button>
            </div>

            <div class="row">
              <label for="wb-cost" class="muted">
                $/GB
              </label>
              <input
                id="wb-cost"
                class="input input-inline"
                type="number"
                step="0.25"
                min="0"
                value={costPerGb()}
                onInput={(e) => setCostPerGb(Number(e.currentTarget.value) || 0)}
              />
              <label for="wb-vol" class="muted">
                GB/day
              </label>
              <input
                id="wb-vol"
                class="input input-inline"
                type="number"
                step="100"
                min="0"
                value={dailyGb()}
                onInput={(e) => setDailyGb(Number(e.currentTarget.value) || 0)}
              />
              <button
                type="button"
                class="btn"
                disabled={loading()}
                onClick={() => void runPreview()}
              >
                {loading() ? 'Running…' : 'Run Preview'}
              </button>
              <button
                type="button"
                class="btn btn-primary"
                disabled={applying()}
                onClick={() => void applyLivePolicy()}
              >
                {applying()
                  ? 'Applying…'
                  : props.mode() === 'leader'
                    ? 'Deploy Live'
                    : 'Apply Live'}
              </button>
            </div>
          </div>

          <div aria-live="polite" aria-atomic="true">
            <Show when={error()}>
              {(err) => <div class="alert-inline">{err()}</div>}
            </Show>
          </div>

          <Show when={report()}>
            {(r) => (
              <div class="metric-ribbon">
                <div class="metric-cell">
                  <span class="metric-k">Est. Annual Savings</span>
                  <span class="metric-v" style="color: var(--ok)">
                    {fmtUsd(r().estimated_annual_savings_usd)}
                  </span>
                  <span class="metric-sub">
                    ${r().cost_per_gb_usd.toFixed(2)}/GB · {r().daily_gb.toLocaleString()} GB/day
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Byte Reduction</span>
                  <span class="metric-v">-{r().bytes_saved_pct.toFixed(1)}%</span>
                  <span class="metric-sub">
                    {fmtBytes(r().bytes_in)} → {fmtBytes(r().bytes_out)}
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Filter &amp; Compliance</span>
                  <span class="metric-v">
                    {r().events_dropped}/{r().events_in} dropped
                  </span>
                  <span class="metric-sub">
                    {r().pii_redactions_total} PII fields masked
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Engine Throughput</span>
                  <span class="metric-v">
                    {fmtNumber(r().estimated_single_core_eps)}/s
                  </span>
                  <span class="metric-sub">
                    {fmtNs(r().avg_total_ns)}/ev (1 core)
                  </span>
                </div>
              </div>
            )}
          </Show>

          <div class="ide-split">
            <div class="ide-left">
              <div class="panel-head">
                <div class="segmented" role="tablist" aria-label="Editor source">
                  <button
                    type="button"
                    role="tab"
                    class="seg-btn"
                    aria-selected={editorTab() === 'visual'}
                    onClick={() => setEditorTab('visual')}
                  >
                    Visual
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="seg-btn"
                    aria-selected={editorTab() === 'toml'}
                    onClick={() => setEditorTab('toml')}
                  >
                    TOML
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="seg-btn"
                    aria-selected={editorTab() === 'events'}
                    onClick={() => setEditorTab('events')}
                  >
                    Input JSON
                  </button>
                </div>
                <Show when={editorTab() !== 'visual'}>
                  <div class="row" style="gap: 8px">
                    <div class="segmented" role="group" aria-label="Editor view mode">
                      <button
                        type="button"
                        class="seg-btn"
                        aria-pressed={viewMode() === 'edit'}
                        onClick={() => setViewMode('edit')}
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        aria-pressed={viewMode() === 'formatted'}
                        onClick={() => setViewMode('formatted')}
                      >
                        Formatted
                      </button>
                    </div>
                    <span class="muted">⌘+Enter</span>
                  </div>
                </Show>
              </div>

              <Show
                when={editorTab() !== 'visual'}
                fallback={
                  <VisualBuilder
                    toml={configToml}
                    onChangeToml={(next) => setConfigToml(next)}
                    onRunPreview={() => void runPreview()}
                  />
                }
              >
                <Show
                  when={viewMode() === 'edit'}
                  fallback={
                    <div style="padding: 10px; flex: 1 1 auto; overflow: auto">
                      <Show
                        when={editorTab() === 'toml'}
                        fallback={<JsonCodeView code={eventsJson()} copyable />}
                      >
                        <TomlCodeView code={configToml()} copyable />
                      </Show>
                    </div>
                  }
                >
                  <Show
                    when={editorTab() === 'toml'}
                    fallback={
                      <textarea
                        aria-label="Sample events JSON"
                        class="ide-editor"
                        spellcheck={false}
                        value={eventsJson()}
                        onInput={(e) => setEventsJson(e.currentTarget.value)}
                        onKeyDown={(e) => {
                          if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                            e.preventDefault();
                            void runPreview();
                          }
                        }}
                      />
                    }
                  >
                    <textarea
                      aria-label="Candidate policy TOML"
                      class="ide-editor"
                      spellcheck={false}
                      value={configToml()}
                      onInput={(e) => setConfigToml(e.currentTarget.value)}
                      onKeyDown={(e) => {
                        if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                          e.preventDefault();
                          void runPreview();
                        }
                      }}
                    />
                  </Show>
                </Show>
              </Show>
            </div>

            <div class="ide-right">
              <div class="panel-head">
                <div class="segmented" role="group" aria-label="Filter diff results">
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={diffFilter() === 'all'}
                    onClick={() => setDiffFilter('all')}
                  >
                    All ({report()?.diffs.length ?? 0})
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={diffFilter() === 'kept'}
                    onClick={() => setDiffFilter('kept')}
                  >
                    Kept ({report()?.events_out ?? 0})
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={diffFilter() === 'dropped'}
                    onClick={() => setDiffFilter('dropped')}
                  >
                    Dropped ({report()?.events_dropped ?? 0})
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={diffFilter() === 'redacted'}
                    onClick={() => setDiffFilter('redacted')}
                  >
                    Redacted
                  </button>
                </div>

                <Show when={report()}>
                  {(r) => (
                    <div class="row" style="gap: 10px; font-size: 11px">
                      <span class="num muted">Tape {fmtNs(r().avg_tape_load_ns)}</span>
                      <span class="num muted">VM {fmtNs(r().avg_pipeline_ns)}</span>
                      <span class="num muted">PII {fmtNs(r().avg_pii_ns)}</span>
                    </div>
                  )}
                </Show>
              </div>

              <Show when={report()}>
                <div style="padding: 8px 14px; border-block-end: 1px solid var(--line)">
                  <div class="stage-bar" aria-label="Stage execution breakdown">
                    <div
                      class="stage-tape"
                      style={{ 'inline-size': `${Math.max(2, stagePcts().tape)}%` }}
                    />
                    <div
                      class="stage-vm"
                      style={{ 'inline-size': `${Math.max(2, stagePcts().vm)}%` }}
                    />
                    <div
                      class="stage-pii"
                      style={{ 'inline-size': `${Math.max(2, stagePcts().pii)}%` }}
                    />
                  </div>
                </div>
              </Show>

              <div class="diff-list">
                <Show
                  when={filteredDiffs().length > 0}
                  fallback={<div class="empty">No events match the selected filter.</div>}
                >
                  <For each={filteredDiffs()}>
                    {(d) => {
                      const pctDelta =
                        d.before_bytes > 0
                          ? Math.round(((d.before_bytes - d.after_bytes) / d.before_bytes) * 100)
                          : 0;
                      return (
                        <div class="diff-item">
                          <div class="between" style="flex-wrap: nowrap; gap: 10px">
                            <div class="row" style="min-inline-size: 0">
                              <span class="num muted">#{d.index + 1}</span>
                              <span class="tag">{d.before_service}</span>
                              <Show
                                when={d.dropped}
                                fallback={
                                  <span class={pctDelta >= 0 ? 'tag tag-ok' : 'tag'}>
                                    {fmtBytes(d.before_bytes)} → {fmtBytes(d.after_bytes)} (
                                    {pctDelta >= 0 ? `-${pctDelta}%` : `+${Math.abs(pctDelta)}%`})
                                  </span>
                                }
                              >
                                <span class="tag tag-danger">DROPPED (-100%)</span>
                              </Show>
                              <Show when={d.pii_redactions > 0}>
                                <span class="tag tag-warn">{d.pii_redactions} PII masked</span>
                              </Show>
                              <Show when={d.outputs.length > 0}>
                                <span class="tag tag-info">→ {d.outputs.join(', ')}</span>
                              </Show>
                            </div>
                            <span class="num muted" style="flex-shrink: 0">
                              {fmtNs(d.total_ns)}
                            </span>
                          </div>

                          <div class="diff-pair">
                            <div>
                              <div class="muted" style="margin-block-end: 4px">
                                Input
                              </div>
                              <JsonCodeView code={d.before_body} />
                            </div>
                            <div>
                              <div class="muted" style="margin-block-end: 4px">
                                Output
                              </div>
                              <Show
                                when={!d.dropped}
                                fallback={
                                  <div class="code-box dropped-box">
                                    <span class="dot dot-danger" />
                                    <span>Dropped before hot destination (-100% egress)</span>
                                  </div>
                                }
                              >
                                <JsonCodeView code={d.after_body} />
                              </Show>
                            </div>
                          </div>
                        </div>
                      );
                    }}
                  </For>
                </Show>
              </div>
            </div>
          </div>
        </div>
      </Show>

      {/* TAB PANEL 2: In-Browser `hallow test` Declarative Pipeline Test Runner */}
      <Show when={workbenchMode() === 'tests'}>
        <div
          id="wb-panel-tests"
          role="tabpanel"
          aria-labelledby="wb-tab-tests"
          class="stack"
        >
          <div class="between">
            <div class="row">
              <label for="wb-test-cfg-src" class="muted">
                Policy Target
              </label>
              <select
                id="wb-test-cfg-src"
                class="select"
                value={testConfigSource()}
                onChange={(e) =>
                  setTestConfigSource(
                    e.currentTarget.value === 'active' ? 'active' : 'workbench',
                  )
                }
              >
                <option value="workbench">Workbench Policy TOML</option>
                <option value="active">Active Running Node Config</option>
              </select>
              <button
                type="button"
                class="btn"
                onClick={() => {
                  setTestsToml(STARTER_TEST_SUITE_TOML);
                  setTestError(null);
                  props.onNotify('Loaded starter [[tests]] suite');
                }}
              >
                Load Starter Suite
              </button>
            </div>

            <div class="row">
              <span class="muted">POST /api/v1/test</span>
              <button
                type="button"
                class="btn btn-primary"
                disabled={testRunning()}
                onClick={() => void runPipelineTests()}
              >
                {testRunning() ? 'Running Tests…' : 'Run Tests'}
              </button>
            </div>
          </div>

          <div aria-live="polite" aria-atomic="true">
            <Show when={testError()}>
              {(err) => (
                <div id="wb-test-error" class="alert-inline">
                  {err()}
                </div>
              )}
            </Show>
          </div>

          <div class="ide-split">
            {/* Left Pane: Editable [[tests]] TOML Suite */}
            <div class="ide-left">
              <div class="panel-head">
                <label for="wb-tests-editor" class="panel-title">
                  Declarative Suite (<code>[[tests]]</code> TOML)
                </label>
                <div class="row" style="gap: 8px">
                  <div class="segmented" role="group" aria-label="Test suite view mode">
                    <button
                      type="button"
                      class="seg-btn"
                      aria-pressed={testEditorMode() === 'edit'}
                      onClick={() => setTestEditorMode('edit')}
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      class="seg-btn"
                      aria-pressed={testEditorMode() === 'formatted'}
                      onClick={() => setTestEditorMode('formatted')}
                    >
                      Formatted
                    </button>
                  </div>
                  <span class="muted">⌘+Enter</span>
                </div>
              </div>

              <Show
                when={testEditorMode() === 'edit'}
                fallback={
                  <div style="padding: 10px; flex: 1 1 auto; overflow: auto">
                    <TomlCodeView code={testsToml()} copyable />
                  </div>
                }
              >
                <textarea
                  id="wb-tests-editor"
                  class="ide-editor"
                  spellcheck={false}
                  aria-invalid={testError() ? 'true' : undefined}
                  aria-describedby={testError() ? 'wb-test-error' : undefined}
                  value={testsToml()}
                  onInput={(e) => {
                    setTestsToml(e.currentTarget.value);
                    if (testError()) setTestError(null);
                  }}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                      e.preventDefault();
                      void runPipelineTests();
                    }
                  }}
                />
              </Show>
            </div>

            {/* Right Pane: Crisp Summary Header + Expandable Test Result Cards */}
            <div class="ide-right">
              <div class="panel-head">
                <div class="row" role="status" aria-live="polite">
                  <Show
                    when={testReport()}
                    fallback={<span class="panel-title">Test Results</span>}
                  >
                    {(tr) => (
                      <>
                        <span
                          class={`tag ${tr().all_passed ? 'tag-ok' : 'tag-danger'}`}
                        >
                          {tr().passed}/{tr().total} Passed
                        </span>
                        <Show when={tr().failed > 0}>
                          <span class="tag tag-danger">{tr().failed} Failed</span>
                        </Show>
                        <span class="tag">{tr().elapsed_ms} ms</span>
                      </>
                    )}
                  </Show>
                </div>

                <Show when={testReport()}>
                  {(tr) => (
                    <div class="segmented" role="group" aria-label="Filter test cases">
                      <button
                        type="button"
                        class="seg-btn"
                        aria-pressed={testFilter() === 'all'}
                        onClick={() => setTestFilter('all')}
                      >
                        All ({tr().total})
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        aria-pressed={testFilter() === 'passed'}
                        onClick={() => setTestFilter('passed')}
                      >
                        Passed ({tr().passed})
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        aria-pressed={testFilter() === 'failed'}
                        onClick={() => setTestFilter('failed')}
                      >
                        Failed ({tr().failed})
                      </button>
                    </div>
                  )}
                </Show>
              </div>

              <div class="test-list">
                <Show
                  when={testReport()}
                  fallback={
                    <div class="empty">
                      Write declarative <code>[[tests]]</code> assertions on the left and click{' '}
                      <strong>Run Tests</strong> to verify PII redaction, field extraction, drop rules, and destination routing against Hallow's real compiled engine.
                    </div>
                  }
                >
                  <Show
                    when={filteredTestCases().length > 0}
                    fallback={<div class="empty">No test cases match the selected filter.</div>}
                  >
                    <For each={filteredTestCases()}>
                      {(tc) => {
                        const isOpen = () => Boolean(expandedCases()[tc.name]);
                        const sev = () => severityLabel(tc.final_severity);
                        return (
                          <article class="test-card">
                            <button
                              type="button"
                              class="test-card-trigger"
                              aria-expanded={isOpen()}
                              onClick={() => toggleCaseExpanded(tc.name)}
                            >
                              <div class="row" style="min-inline-size: 0; gap: 7px">
                                <span
                                  class={`tag ${tc.passed ? 'tag-ok' : 'tag-danger'}`}
                                >
                                  {tc.passed ? 'PASS' : 'FAIL'}
                                </span>
                                <span class="num" style="font-weight: 600">
                                  {tc.name}
                                </span>
                                <Show
                                  when={tc.dropped}
                                  fallback={<span class="tag">KEPT</span>}
                                >
                                  <span class="tag tag-warn">DROPPED</span>
                                </Show>
                                <Show when={tc.pii_redactions > 0}>
                                  <span class="tag tag-warn">
                                    {tc.pii_redactions} PII masked
                                  </span>
                                </Show>
                                <Show when={tc.route_output}>
                                  {(out) => (
                                    <span class="tag tag-info">→ {out()}</span>
                                  )}
                                </Show>
                              </div>
                              <span class="muted num" aria-hidden="true">
                                {isOpen() ? '▾' : '▸'}
                              </span>
                            </button>

                            <Show when={isOpen()}>
                              <div class="test-card-body">
                                <Show when={tc.failures.length > 0}>
                                  <ul class="test-failure-list" role="list">
                                    <For each={tc.failures}>
                                      {(f) => <li>{f}</li>}
                                    </For>
                                  </ul>
                                </Show>

                                <div class="kv-grid">
                                  <span class="kv-k">service</span>
                                  <span class="kv-v">{tc.final_service || '—'}</span>
                                  <span class="kv-k">severity</span>
                                  <span class="kv-v">
                                    <span class={`tag tag-${sev().tone}`}>
                                      {sev().label} ({tc.final_severity})
                                    </span>
                                  </span>
                                  <span class="kv-k">pii_redactions</span>
                                  <span class="kv-v">{tc.pii_redactions}</span>
                                  <span class="kv-k">route_output</span>
                                  <span class="kv-v">{tc.route_output ?? '—'}</span>
                                  <span class="kv-k">destinations</span>
                                  <span class="kv-v">
                                    <Show
                                      when={tc.matched_destinations.length > 0}
                                      fallback={<span class="muted">none matched</span>}
                                    >
                                      <span class="row" style="gap: 4px">
                                        <For each={tc.matched_destinations}>
                                          {(d) => <span class="tag tag-info">{d}</span>}
                                        </For>
                                      </span>
                                    </Show>
                                  </span>
                                </div>

                                <Show when={tc.final_fields && Object.keys(tc.final_fields).length > 0}>
                                  <div>
                                    <div class="muted" style="margin-block-end: 4px">
                                      Final Transformed Fields
                                    </div>
                                    <div class="kv-grid">
                                      <For each={Object.entries(tc.final_fields ?? {})}>
                                        {([k, v]) => (
                                          <>
                                            <span class="kv-k">{k}</span>
                                            <span class="kv-v">{v}</span>
                                          </>
                                        )}
                                      </For>
                                    </div>
                                  </div>
                                </Show>

                                <div>
                                  <div class="muted" style="margin-block-end: 4px">
                                    Final Transformed Event Body
                                  </div>
                                  <Show
                                    when={!tc.dropped}
                                    fallback={
                                      <div class="code-box dropped-box">
                                        <span class="dot dot-warn" />
                                        <span>Event dropped by pipeline</span>
                                      </div>
                                    }
                                  >
                                    <JsonCodeView code={tc.final_body} copyable />
                                  </Show>
                                </div>
                              </div>
                            </Show>
                          </article>
                        );
                      }}
                    </For>
                  </Show>
                </Show>
              </div>
            </div>
          </div>
        </div>
      </Show>
    </>
  );
}
