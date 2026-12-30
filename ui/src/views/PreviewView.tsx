import { For, Show, createEffect, createSignal, on, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  fmtUsd,
  severityLabel,
  type PipelineTestSuiteReport,
  type CapturedEvent,
  type PreviewInputEvent,
  type PreviewReport,
} from '../api';
import {
  askChange,
  draft,
  group,
  groups,
  isEdited,
  loadGroups,
  loadSettings,
  machinesText,
  planChange,
  setDraft,
  setGroup,
} from '../changes';
import { JsonCodeView, TomlCodeView } from '../components/CodeView';
import VisualBuilder from '../components/VisualBuilder';
import { can, needs } from '../session';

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

/** How long to wait after a change before the preview runs again. */
const PREVIEW_AFTER_MS = 500;

const EXAMPLE_TESTS = `# Each test is one log and what should happen to it.
# They run on the rules that are open in "Edit and preview".

[[tests]]
name = "errors-are-kept"
signal = "logs"
[tests.input]
service = "checkout-api"
severity = "ERROR"
body = '{"event":"payment_failed","order_id":"ord_91827"}'
[tests.expect]
dropped = false
body_contains = ["payment_failed", "ord_91827"]

[[tests]]
name = "email-addresses-are-hidden"
signal = "logs"
[tests.input]
service = "auth-service"
severity = "WARN"
body = '{"event":"mfa_retry","user":"bob@example.com"}'
[tests.expect]
dropped = false
body_not_contains = ["bob@example.com"]
`;

interface PreviewViewProps {
  mode: () => 'leader' | 'standalone';
  seededEvents: () => PreviewInputEvent[];
  /** A pack to add to the rules that are open. */
  seededPack: () => { id: string; name: string } | null;
  onSeeded: () => void;
  onAddPack: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function PreviewView(props: PreviewViewProps) {
  const [workbenchMode, setWorkbenchMode] = createSignal<'preview' | 'tests'>('preview');
  const [editorTab, setEditorTab] = createSignal<'visual' | 'toml' | 'events'>('visual');
  const [viewMode, setViewMode] = createSignal<'edit' | 'formatted'>('edit');
  const [diffFilter, setDiffFilter] = createSignal<'all' | 'kept' | 'dropped' | 'redacted'>('all');

  const configToml = () => draft()?.text ?? '';
  const setConfigToml = (text: string) => setDraft((d) => d && { ...d, text });
  const [eventsJson, setEventsJson] = createSignal(
    JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2),
  );
  /** Where the logs of the preview are from. */
  const [logsFrom, setLogsFrom] = createSignal<'live' | 'samples' | 'own'>('samples');
  const [costPerGb, setCostPerGb] = createSignal(2.5);
  const [dailyGb, setDailyGb] = createSignal(1000);
  const [loading, setLoading] = createSignal(false);
  const [report, setReport] = createSignal<PreviewReport | null>(null);
  const [error, setError] = createSignal<string | null>(null);

  // In-browser `hallow test` state
  const [testsToml, setTestsToml] = createSignal(EXAMPLE_TESTS);
  const [testEditorMode, setTestEditorMode] = createSignal<'edit' | 'formatted'>('edit');
  const [testRunning, setTestRunning] = createSignal(false);
  const [testError, setTestError] = createSignal<string | null>(null);
  const [testReport, setTestReport] = createSignal<PipelineTestSuiteReport | null>(null);
  const [testFilter, setTestFilter] = createSignal<'all' | 'passed' | 'failed'>('all');
  const [expandedCases, setExpandedCases] = createSignal<Record<string, boolean>>({});

  let previewTabBtn: HTMLButtonElement | undefined;
  let testsTabBtn: HTMLButtonElement | undefined;

  const say = (err: unknown) =>
    props.onNotify(err instanceof Error ? err.message : String(err), true);

  /** Open the settings that run now. */
  async function reload() {
    const from = await loadSettings();
    setDraft({ from, text: from.config_toml });
  }

  async function addPack(pack: { id: string; name: string }) {
    const plan = await planChange({ pack: pack.id, mode: 'add', onto: configToml() });
    setConfigToml(plan.config_toml);
    props.onNotify(`Added ${pack.name}. Nothing is sent yet.`);
  }

  function useLogs(events: PreviewInputEvent[], from: 'live' | 'samples' | 'own') {
    setEventsJson(JSON.stringify(events, null, 2));
    setLogsFrom(from);
  }

  /** Try the rules on the next logs that come in, if there are any. */
  async function takeLiveLogs(): Promise<boolean> {
    setLoading(true);
    setError(null);
    const query = new URLSearchParams({ signal: 'logs', max_events: '50', wait_ms: '2000' });
    if (props.mode() === 'leader') query.set('group', group());
    try {
      const { events } = await apiFetch<{ events: CapturedEvent[] }>(`/api/v1/capture?${query}`);
      if (events.length === 0) return false;
      const logs = events.map(({ service, severity, body, attributes }) => ({
        service,
        severity,
        body,
        fields: attributes,
      }));
      useLogs(logs, 'live');
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return false;
    } finally {
      setLoading(false);
    }
  }

  async function previewLiveLogs() {
    if (await takeLiveLogs()) await runPreview();
    else if (!error()) props.onNotify('No logs came in. Try again when the machines get some.', true);
  }

  // Not at each key.
  let soon: number | undefined;
  createEffect(
    on(
      configToml,
      () => {
        window.clearTimeout(soon);
        soon = window.setTimeout(() => void runPreview(true), PREVIEW_AFTER_MS);
      },
      { defer: true },
    ),
  );
  onCleanup(() => window.clearTimeout(soon));

  onMount(async () => {
    const pack = props.seededPack();
    const events = props.seededEvents();
    if (events.length > 0) useLogs(events, 'own');
    try {
      await loadGroups();
      if (!isEdited()) await reload();
      if (pack) await addPack(pack);
    } catch (err) {
      say(err);
    }
    props.onSeeded();
    if (events.length === 0) await takeLiveLogs();
    if (draft()) void runPreview();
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

  /** With `isQuiet` an error is only shown on the page, because someone is still typing. */
  async function runPreview(isQuiet = false) {
    window.clearTimeout(soon);
    setLoading(true);
    setError(null);
    try {
      const parsed = JSON.parse(eventsJson()) as PreviewInputEvent[];
      if (!Array.isArray(parsed)) {
        throw new Error('Sample events must be a JSON array');
      }
      const res = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: configToml(),
          events: parsed,
          use_captured: parsed.length === 0,
          group: group(),
          cost_per_gb_usd: costPerGb(),
          daily_gb: dailyGb(),
          iterations: 20,
        }),
      });
      setReport(res);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      if (!isQuiet) props.onNotify(msg, true);
    } finally {
      setLoading(false);
    }
  }

  async function runPipelineTests() {
    if (!testsToml().trim()) {
      setTestError('Write a test first, or load the example tests.');
      return;
    }
    setTestRunning(true);
    setTestError(null);
    try {
      const res = await apiFetch<PipelineTestSuiteReport>('/api/v1/test', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: configToml(),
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
          ? `All ${res.total} tests passed in ${res.elapsed_ms} ms`
          : `${res.failed} of ${res.total} tests failed`,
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

  function review() {
    const d = draft();
    if (!d) return;
    askChange({
      title: props.mode() === 'leader' ? 'Send these rules?' : 'Apply these rules?',
      change: { config_toml: d.text, mode: 'replace' },
      seen: d.from.version,
      onSent: () => void reload().catch(say),
    });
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
        aria-label="Rules views"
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
          <span>Edit and preview</span>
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
          <span>Tests</span>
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
              <Show when={props.mode() === 'leader'}>
                <label for="wb-group" class="sr-only">
                  Group
                </label>
                <select
                  id="wb-group"
                  class="select"
                  disabled={isEdited()}
                  title={isEdited() ? 'Send or discard your changes first' : undefined}
                  onChange={(e) => {
                    setGroup(e.currentTarget.value);
                    void reload().then(async () => {
                      await takeLiveLogs();
                      await runPreview();
                    }, say);
                  }}
                >
                  <For each={groups()}>
                    {(g) => (
                      <option value={g.name} selected={g.name === group()}>
                        {g.name} ({machinesText(g.worker_count)})
                      </option>
                    )}
                  </For>
                </select>
              </Show>
              <Show when={draft()}>
                {(d) => (
                  <span class="muted">
                    {props.mode() !== 'leader'
                      ? 'The settings of this machine'
                      : d().from.version > 0
                        ? `Version ${d().from.version}`
                        : 'Nothing sent yet'}
                  </span>
                )}
              </Show>
              <Show when={isEdited()}>
                <span class="tag tag-ink">Changed, not sent</span>
              </Show>
            </div>

            <div class="row">
              <button type="button" class="btn" onClick={() => props.onAddPack()}>
                Add a pack
              </button>
              <Show when={isEdited()}>
                <button
                  type="button"
                  class="btn"
                  onClick={() => void reload().then(() => runPreview(), say)}
                >
                  Discard changes
                </button>
              </Show>
              <button
                type="button"
                class="btn btn-primary"
                disabled={!can('editor') || !isEdited()}
                title={needs('editor')}
                onClick={review}
              >
                {props.mode() === 'leader' ? 'Review and send' : 'Review and apply'}
              </button>
            </div>
          </div>

          <div class="between">
            <div class="row">
              <button
                type="button"
                class="btn"
                disabled={loading()}
                onClick={() => void previewLiveLogs()}
              >
                Take live logs
              </button>
              <Show when={logsFrom() !== 'samples'}>
                <button
                  type="button"
                  class="btn"
                  onClick={() => {
                    useLogs(DEFAULT_SAMPLE_EVENTS, 'samples');
                    void runPreview();
                  }}
                >
                  Use samples
                </button>
              </Show>
              <span class="muted">
                {
                  {
                    live: 'Tried on logs that just came in.',
                    samples: 'Tried on three made-up logs.',
                    own: 'Tried on the logs that you chose.',
                  }[logsFrom()]
                }
              </span>
            </div>

            <div class="row">
              <label for="wb-cost" class="muted">
                Price per GB ($)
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
                GB per day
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
                {loading() ? 'Running…' : 'Preview'}
              </button>
            </div>
          </div>

          <div class="live-slot" aria-live="polite" aria-atomic="true">
            <Show when={error()}>
              {(err) => <div class="alert-inline">{err()}</div>}
            </Show>
          </div>

          <Show when={report()}>
            {(r) => (
              <div class="metric-ribbon">
                <div class="metric-cell">
                  <span class="metric-k">Saved per year at this price</span>
                  <span class="metric-v">
                    {fmtUsd(r().estimated_annual_savings_usd)}
                  </span>
                  <span class="metric-sub">
                    ${r().cost_per_gb_usd.toFixed(2)} per GB, {r().daily_gb.toLocaleString()} GB per day
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Smaller by</span>
                  <span class="metric-v">{r().bytes_saved_pct.toFixed(1)}%</span>
                  <span class="metric-sub">
                    {fmtBytes(r().bytes_in)} in, {fmtBytes(r().bytes_out)} out
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Logs removed</span>
                  <span class="metric-v">
                    {r().events_dropped} of {r().events_in}
                  </span>
                  <span class="metric-sub">
                    {r().pii_redactions_total} personal details hidden
                  </span>
                </div>
                <div class="metric-cell">
                  <span class="metric-k">Speed on one core</span>
                  <span class="metric-v">
                    {fmtNumber(r().estimated_single_core_eps)}/s
                  </span>
                  <span class="metric-sub">
                    {fmtNs(r().avg_total_ns)} per log, rules only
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
                    Sample logs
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
                        onInput={(e) => {
                          setEventsJson(e.currentTarget.value);
                          setLogsFrom('own');
                        }}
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
                    Removed ({report()?.events_dropped ?? 0})
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={diffFilter() === 'redacted'}
                    onClick={() => setDiffFilter('redacted')}
                  >
                    Personal data hidden
                  </button>
                </div>
              </div>

              <div class="diff-list">
                <Show
                  when={filteredDiffs().length > 0}
                  fallback={<div class="empty">No logs match this filter.</div>}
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
                                                            <span class="tag">{d.before_service}</span>
                              <Show
                                when={d.dropped}
                                fallback={
                                  <span class="tag">
                                    {pctDelta === 0
                                      ? 'Same size'
                                      : `${Math.abs(pctDelta)}% ${pctDelta > 0 ? 'smaller' : 'larger'}`}
                                  </span>
                                }
                              >
                                <span class="tag">Removed</span>
                              </Show>
                              <Show when={d.pii_redactions > 0}>
                                <span class="tag tag-ink">{d.pii_redactions} hidden</span>
                              </Show>
                              <Show when={d.outputs.filter((o) => o !== 'null').length > 0}>
                                <span class="muted">
                                  to {d.outputs.filter((o) => o !== 'null').join(', ')}
                                </span>
                              </Show>
                            </div>
                            <span class="num muted" style="flex-shrink: 0">
                              {fmtNs(d.total_ns)}
                            </span>
                          </div>

                          <div class="diff-pair">
                            <div>
                              <div class="muted" style="margin-block-end: 4px">
                                Before
                              </div>
                              <JsonCodeView code={d.before_body} />
                            </div>
                            <div>
                              <div class="muted" style="margin-block-end: 4px">
                                After
                              </div>
                              <Show
                                when={!d.dropped}
                                fallback={
                                  <div class="code-box dropped-box">
                                    <span>Removed, not sent</span>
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
              <button
                type="button"
                class="btn"
                onClick={() => {
                  setTestsToml(EXAMPLE_TESTS);
                  setTestError(null);
                  props.onNotify('Loaded the example tests');
                }}
              >
                Load examples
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
                {testRunning() ? 'Running…' : 'Run tests'}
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
                  Tests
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
                    fallback={<span class="panel-title">Results</span>}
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
                      Describe a log and what should happen to it on the left, then press Run tests. They run on the same engine that handles your live logs.
                    </div>
                  }
                >
                  <Show
                    when={filteredTestCases().length > 0}
                    fallback={<div class="empty">No tests match this filter.</div>}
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
                                  fallback={<span class="tag">Kept</span>}
                                >
                                  <span class="tag tag-warn">Dropped</span>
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
                                  <span class="kv-k">Service</span>
                                  <span class="kv-v">{tc.final_service || '—'}</span>
                                  <span class="kv-k">Severity</span>
                                  <span class="kv-v">
                                    <span class={`tag tag-${sev().tone}`}>
                                      {sev().label} ({tc.final_severity})
                                    </span>
                                  </span>
                                  <span class="kv-k">Values hidden</span>
                                  <span class="kv-v">{tc.pii_redactions}</span>
                                  <span class="kv-k">Route</span>
                                  <span class="kv-v">{tc.route_output ?? '—'}</span>
                                  <span class="kv-k">Sent to</span>
                                  <span class="kv-v">
                                    <Show
                                      when={tc.matched_destinations.length > 0}
                                      fallback={<span class="muted">Nothing</span>}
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
                                      Fields after the rules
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
                                    Log after the rules
                                  </div>
                                  <Show
                                    when={!tc.dropped}
                                    fallback={
                                      <div class="code-box dropped-box">
                                        <span class="dot dot-warn" />
                                        <span>Dropped by the rules</span>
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
