import {
  For,
  Match,
  Show,
  Switch,
  createEffect,
  createSignal,
  on,
  onCleanup,
  onMount,
} from 'solid-js';
import {
  apiFetch,
  type CapturedEvent,
  type PipelineTestSuiteReport,
  type PreviewInputEvent,
  type PreviewReport,
} from '../../api';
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
} from '../../changes';
import { ask } from '../../components/AskDialog';
import { PageActions } from '../../components/ui';
import { go, place } from '../../nav';
import {
  addRule,
  duplicatePipelineForRoute,
  movedTo,
  newId,
  newStep,
  readModel,
  removeRule,
  renamePipelineInModel,
  writeModel,
  type RouteModel,
  type StepModel,
  type VisualModel,
} from '../../rules';
import { can, needs } from '../../session';
import { writeToml } from '../../toml';
import '../../styles/rules.css';
import LogsPreview from './LogsPreview';
import PacksPanel, { type TelemetryPack } from './PacksPanel';
import RuleEditor from './RuleEditor';
import RulesList from './RulesList';
import TestsPanel, { EXAMPLE_TESTS } from './TestsPanel';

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

const PREVIEW_AFTER_MS = 500;

type RulesTab = 'rules' | 'packs' | 'tests';

const TABS: { id: RulesTab; label: string; sub: string }[] = [
  { id: 'rules', label: 'Your rules', sub: '' },
  { id: 'packs', label: 'Ready-made', sub: 'packs' },
  { id: 'tests', label: 'Tests', sub: 'tests' },
];

export interface RulesViewProps {
  mode: () => 'leader' | 'standalone';
  seededEvents: () => PreviewInputEvent[];
  onSeeded: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function RulesView(props: RulesViewProps) {
  const tab = (): RulesTab => {
    const sub = place().sub;
    if (sub === 'packs') return 'packs';
    if (sub === 'tests') return 'tests';
    return 'rules';
  };

  const configToml = () => draft()?.text ?? '';
  const setConfigToml = (text: string) => setDraft((d) => d && { ...d, text });

  let lastText = configToml();
  const [model, setModel] = createSignal<VisualModel>(readModel(lastText));
  const [editingRouteId, setEditingRouteId] = createSignal<number | null>(null);

  const [eventsJson, setEventsJson] = createSignal(
    JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2),
  );
  const [logsFrom, setLogsFrom] = createSignal<'live' | 'samples' | 'own'>('samples');
  const [costPerGb, setCostPerGb] = createSignal(2.5);
  const [dailyGb, setDailyGb] = createSignal(1000);
  const [loading, setLoading] = createSignal(false);
  const [report, setReport] = createSignal<PreviewReport | null>(null);
  const [error, setError] = createSignal<string | null>(null);

  const [testsToml, setTestsToml] = createSignal(EXAMPLE_TESTS);
  const [testReport, setTestReport] = createSignal<PipelineTestSuiteReport | null>(null);

  let tabRefs: HTMLButtonElement[] = [];

  const say = (err: unknown) =>
    props.onNotify(err instanceof Error ? err.message : String(err), true);

  // Sync visual model when draft text changes from outside (reload, discard, pack)
  createEffect(() => {
    const text = configToml();
    if (text === lastText) return;
    lastText = text;
    const next = readModel(text);
    setModel(next);
    const open = editingRouteId();
    if (open !== null && !next.routes.some((r) => r.id === open)) {
      setEditingRouteId(null);
    }
  });

  function commit(next: VisualModel) {
    if (!draft() || next.parseError) return;
    const all = writeModel(next);
    lastText = writeToml(configToml(), all);
    setModel({ ...next, all });
    setConfigToml(lastText);
  }

  async function reload() {
    const from = await loadSettings();
    setDraft({ from, text: from.config_toml });
  }

  function useLogs(events: PreviewInputEvent[], from: 'live' | 'samples' | 'own') {
    setEventsJson(JSON.stringify(events, null, 2));
    setLogsFrom(from);
  }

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
    else if (!error()) {
      props.onNotify('No logs came in. Try again when the machines get some.', true);
    }
  }

  let latestPreview = 0;
  async function runPreview(isQuiet = false) {
    window.clearTimeout(soon);
    latestPreview += 1;
    const mine = latestPreview;
    setLoading(true);
    setError(null);
    try {
      const parsed = JSON.parse(eventsJson()) as PreviewInputEvent[];
      if (!Array.isArray(parsed)) {
        throw new Error('Sample logs must be a JSON array');
      }
      const res = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: configToml(),
          events: parsed,
          use_captured: parsed.length === 0,
          ...(props.mode() === 'leader' ? { group: group() } : {}),
          cost_per_gb_usd: costPerGb(),
          daily_gb: dailyGb(),
          iterations: 20,
        }),
      });
      if (mine !== latestPreview) return;
      setReport(res);
    } catch (e) {
      if (mine !== latestPreview) return;
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      if (!isQuiet) props.onNotify(msg, true);
    } finally {
      if (mine === latestPreview) setLoading(false);
    }
  }

  // Re-run preview quietly shortly after edits
  let soon: number | undefined;
  createEffect(
    on(
      configToml,
      () => {
        if (tab() !== 'rules' || !draft()) return;
        window.clearTimeout(soon);
        soon = window.setTimeout(() => void runPreview(true), PREVIEW_AFTER_MS);
      },
      { defer: true },
    ),
  );
  onCleanup(() => window.clearTimeout(soon));

  // Accept logs sent from the Logs page
  createEffect(() => {
    const events = props.seededEvents();
    if (events.length === 0) return;
    useLogs(events, 'own');
    props.onSeeded();
    if (draft()) void runPreview(true);
  });

  // Load recent live logs the first time "Your rules" is shown with a loaded draft
  let startedPreview = false;
  createEffect(() => {
    if (tab() !== 'rules' || startedPreview || !draft()) return;
    startedPreview = true;
    if (logsFrom() === 'samples') {
      void takeLiveLogs().then(() => runPreview(true));
    } else {
      void runPreview(true);
    }
  });

  onMount(async () => {
    try {
      await loadGroups();
      if (!isEdited()) await reload();
    } catch (err) {
      say(err);
    }
  });

  async function tryPackInRules(pack: TelemetryPack) {
    try {
      if (!draft()) await reload();
      const plan = await planChange({ pack: pack.id, mode: 'add', onto: configToml() });
      setConfigToml(plan.config_toml);
      if (pack.sample_events.length > 0) useLogs(pack.sample_events, 'own');
      setEditingRouteId(null);
      go('rules');
      props.onNotify(`Added ${pack.name} to your draft. Nothing is sent yet.`);
      void runPreview(true);
    } catch (err) {
      say(err);
    }
  }

  function saveRules() {
    const d = draft();
    if (!d) return;
    askChange({
      title: props.mode() === 'leader' ? 'Send these rules?' : 'Apply these rules?',
      change: { config_toml: d.text, mode: 'replace' },
      seen: d.from.version,
      onSent: () => void reload().then(() => runPreview(true), say),
    });
  }

  function discardChanges() {
    setEditingRouteId(null);
    void reload().then(() => runPreview(true), say);
  }

  function pickGroup(name: string) {
    const switchTo = async () => {
      setEditingRouteId(null);
      setGroup(name);
      await reload();
      if (tab() === 'rules') {
        await takeLiveLogs();
        await runPreview(true);
      }
    };
    if (!isEdited()) {
      void switchTo().catch(say);
    } else {
      ask({
        title: 'Discard your changes?',
        text: `Changes for ${group()} are not saved yet.`,
        action: 'Discard',
        run: switchTo,
      });
    }
  }

  function onTabKeyDown(e: KeyboardEvent) {
    const idx = TABS.findIndex((t) => t.id === tab());
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    if (next < 0) return;
    e.preventDefault();
    go('rules', TABS[next].sub);
    tabRefs[next]?.focus();
  }

  // Rule mutations
  function handleAddRule() {
    const added = addRule(model());
    commit(added.model);
    setEditingRouteId(added.routeId);
  }

  function handleUpdateRoute(id: number, patch: Partial<RouteModel>) {
    const cur = model();
    commit({
      ...cur,
      routes: cur.routes.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    });
  }

  function handleRemoveRoute(id: number) {
    commit(removeRule(model(), id));
    if (editingRouteId() === id) setEditingRouteId(null);
  }

  function handleSetSteps(pipelineId: number, steps: StepModel[]) {
    const cur = model();
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) => (p.id === pipelineId ? { ...p, steps } : p)),
    });
  }

  function handleCreatePipelineForRoute(routeId: number) {
    const cur = model();
    const route = cur.routes.find((r) => r.id === routeId);
    if (!route) return;
    const name = route.pipeline || route.name || `rule-${cur.pipelines.length + 1}`;
    commit({
      ...cur,
      pipelines: [...cur.pipelines, { id: newId(), name, steps: [newStep('drop_fields')] }],
      routes: cur.routes.map((r) => (r.id === routeId ? { ...r, pipeline: name } : r)),
    });
  }

  const versionText = () => {
    const d = draft();
    if (!d) return '';
    if (props.mode() !== 'leader') return isEdited() ? 'Changed' : '';
    const ver = d.from.version > 0 ? `Version ${d.from.version}` : 'Nothing sent yet';
    return isEdited() ? `${ver}, changed` : ver;
  };

  return (
    <div class="rules-shell">
      <PageActions>
        <Show
          when={tab() !== 'packs'}
          fallback={
            <Show when={isEdited()}>
              <button type="button" class="btn btn-xs" onClick={() => go('rules')}>
                Unsaved rule changes
              </button>
            </Show>
          }
        >
          <button
            type="button"
            class="btn btn-ghost"
            disabled={!isEdited()}
            onClick={discardChanges}
          >
            Discard
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={!can('editor') || !isEdited()}
            title={needs('editor')}
            onClick={saveRules}
          >
            Save
          </button>
        </Show>
      </PageActions>

      <div class="rules-bar">
        <div
          class="segmented"
          role="tablist"
          aria-label="Rules sections"
          onKeyDown={onTabKeyDown}
        >
          <For each={TABS}>
            {(item, i) => (
              <button
                ref={(el) => (tabRefs[i()] = el)}
                id={`rules-tab-${item.id}`}
                type="button"
                role="tab"
                class="seg-btn"
                aria-selected={tab() === item.id}
                tabindex={tab() === item.id ? 0 : -1}
                onClick={() => go('rules', item.sub)}
              >
                {item.label}
                <Show when={item.id === 'tests' && testReport()}>
                  {(tr) => (
                    <span
                      class="rules-tab-count"
                      classList={{ 'is-ok': tr().all_passed, 'is-bad': !tr().all_passed }}
                    >
                      {tr().passed}/{tr().total}
                    </span>
                  )}
                </Show>
              </button>
            )}
          </For>
        </div>

        <div class="rules-bar-meta">
          <Show when={props.mode() === 'leader' && groups().length > 1}>
            <select
              class="select"
              aria-label="Group of machines"
              onChange={(e) => {
                const name = e.currentTarget.value;
                e.currentTarget.value = group();
                pickGroup(name);
              }}
            >
              <For each={groups()}>
                {(g) => (
                  <option value={g.name} selected={g.name === group()}>
                    {g.name}, {machinesText(g.worker_count)}
                  </option>
                )}
              </For>
            </select>
          </Show>
          <Show when={tab() !== 'packs' && versionText()}>
            {(text) => <span class="muted">{text()}</span>}
          </Show>
        </div>
      </div>

      <Switch>
        <Match when={tab() === 'rules'}>
          <div
            class="rules-split"
            role="tabpanel"
            aria-labelledby="rules-tab-rules"
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                void runPreview();
              }
            }}
          >
            <section class="rules-pane" aria-label="Your rules">
              <Show
                when={editingRouteId() !== null}
                fallback={
                  <RulesList
                    model={model}
                    ready={() => draft() !== null}
                    onToggleEnabled={(pipelinesEnabled) => commit({ ...model(), pipelinesEnabled })}
                    onSelect={(id) => setEditingRouteId(id)}
                    onMove={(from, to) =>
                      commit({ ...model(), routes: movedTo(model().routes, from, to) })
                    }
                    onAdd={handleAddRule}
                    onRemoveUnusedPipeline={(id) =>
                      commit({
                        ...model(),
                        pipelines: model().pipelines.filter((p) => p.id !== id),
                      })
                    }
                  />
                }
              >
                <RuleEditor
                  model={model}
                  routeId={() => editingRouteId() as number}
                  onBack={() => setEditingRouteId(null)}
                  onUpdateRoute={handleUpdateRoute}
                  onRemoveRoute={handleRemoveRoute}
                  onSetSteps={handleSetSteps}
                  onCreatePipelineForRoute={handleCreatePipelineForRoute}
                  onDuplicatePipeline={(routeId) =>
                    commit(duplicatePipelineForRoute(model(), routeId))
                  }
                  onRenamePipeline={(pipelineId, nextName) =>
                    commit(renamePipelineInModel(model(), pipelineId, nextName))
                  }
                />
              </Show>
            </section>

            <LogsPreview
              report={report}
              loading={loading}
              error={error}
              logsFrom={logsFrom}
              eventsJson={eventsJson}
              costPerGb={costPerGb}
              dailyGb={dailyGb}
              onEventsJson={(text) => {
                setEventsJson(text);
                setLogsFrom('own');
              }}
              onTakeLive={() => void previewLiveLogs()}
              onUseSamples={() => {
                useLogs(DEFAULT_SAMPLE_EVENTS, 'samples');
                void runPreview();
              }}
              onCostPerGb={setCostPerGb}
              onDailyGb={setDailyGb}
              onRunPreview={() => void runPreview()}
            />
          </div>
        </Match>

        <Match when={tab() === 'packs'}>
          <div
            class="rules-shell"
            role="tabpanel"
            aria-labelledby="rules-tab-packs"
          >
            <PacksPanel
              mode={props.mode}
              onNotify={props.onNotify}
              onTryInRules={(pack) => void tryPackInRules(pack)}
              onPackAdded={() => {
                if (!isEdited()) void reload().then(() => runPreview(true), say);
              }}
            />
          </div>
        </Match>

        <Match when={tab() === 'tests'}>
          <div
            class="rules-shell"
            role="tabpanel"
            aria-labelledby="rules-tab-tests"
          >
            <TestsPanel
              configToml={configToml}
              testsToml={testsToml}
              onTestsToml={setTestsToml}
              report={testReport}
              onReport={setTestReport}
              onNotify={props.onNotify}
            />
          </div>
        </Match>
      </Switch>
    </div>
  );
}
