import { For, Show, createMemo, createSignal } from 'solid-js';
import { apiFetch, type PipelineTestSuiteReport } from '../../api';
import { JsonCodeView, TomlCodeView } from '../../components/CodeView';
import { Icon } from '../../components/ui';
import { severityText } from '../../rules';
import { RULES_ICONS } from './StepList';

export const EXAMPLE_TESTS = `# Each test is one log and what should happen to it.
# They run on the rules that are open in "Your rules".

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

export interface TestsPanelProps {
  configToml: () => string;
  testsToml: () => string;
  onTestsToml: (text: string) => void;
  report: () => PipelineTestSuiteReport | null;
  onReport: (report: PipelineTestSuiteReport | null) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

/** Declarative rule tests run against the current rules in memory. */
export default function TestsPanel(props: TestsPanelProps) {
  const [editorMode, setEditorMode] = createSignal<'edit' | 'formatted'>('edit');
  const [running, setRunning] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [filter, setFilter] = createSignal<'all' | 'passed' | 'failed'>('all');
  const [expanded, setExpanded] = createSignal<Record<string, boolean>>({});

  async function runTests() {
    if (!props.testsToml().trim()) {
      setError('Write a test first, or load the example tests.');
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<PipelineTestSuiteReport>('/api/v1/test', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: props.configToml(),
          tests_toml: props.testsToml(),
        }),
      });
      props.onReport(res);
      const nextExpanded: Record<string, boolean> = {};
      for (const c of res.cases ?? []) {
        nextExpanded[c.name] = !c.passed || (res.cases?.length ?? 0) <= 3;
      }
      setExpanded(nextExpanded);
      props.onNotify(
        res.all_passed
          ? `All ${res.total} tests passed in ${res.elapsed_ms} ms`
          : `${res.failed} of ${res.total} tests failed`,
        !res.all_passed,
      );
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      props.onNotify(msg, true);
    } finally {
      setRunning(false);
    }
  }

  const filteredCases = createMemo(() => {
    const r = props.report();
    if (!r) return [];
    const f = filter();
    if (f === 'passed') return r.cases.filter((c) => c.passed);
    if (f === 'failed') return r.cases.filter((c) => !c.passed);
    return r.cases;
  });

  function toggleCase(name: string) {
    setExpanded((prev) => ({ ...prev, [name]: !prev[name] }));
  }

  return (
    <div class="rules-split rules-split-even">
      {/* Left pane: tests text */}
      <section class="rules-pane" aria-label="Rule tests">
        <div class="rules-preview-head">
          <div class="row">
            <label for="rules-tests-editor" class="rules-pack-label">
              Tests
            </label>
            <div class="segmented" role="group" aria-label="Test view mode">
              <button
                type="button"
                class="seg-btn"
                aria-pressed={editorMode() === 'edit'}
                onClick={() => setEditorMode('edit')}
              >
                Edit
              </button>
              <button
                type="button"
                class="seg-btn"
                aria-pressed={editorMode() === 'formatted'}
                onClick={() => setEditorMode('formatted')}
              >
                Formatted
              </button>
            </div>
          </div>

          <div class="row-nowrap">
            <button
              type="button"
              class="btn btn-xs"
              onClick={() => {
                props.onTestsToml(EXAMPLE_TESTS);
                setError(null);
                props.onNotify('Loaded the example tests');
              }}
            >
              Load examples
            </button>
            <button
              type="button"
              class="btn btn-xs"
              disabled={running()}
              onClick={() => void runTests()}
            >
              {running() ? 'Running…' : 'Run tests'}
            </button>
          </div>
        </div>

        <Show when={error()}>
          {(err) => (
            <p id="rules-test-error" class="alert-inline" role="alert">
              {err()}
            </p>
          )}
        </Show>

        <Show
          when={editorMode() === 'edit'}
          fallback={
            <div class="rules-test-code">
              <TomlCodeView code={props.testsToml()} copyable />
            </div>
          }
        >
          <textarea
            id="rules-tests-editor"
            class="rules-test-editor"
            spellcheck={false}
            aria-invalid={error() ? true : undefined}
            aria-describedby={error() ? 'rules-test-error' : undefined}
            value={props.testsToml()}
            onInput={(e) => {
              props.onTestsToml(e.currentTarget.value);
              if (error()) setError(null);
            }}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                void runTests();
              }
            }}
          />
        </Show>
      </section>

      {/* Right pane: results */}
      <aside class="rules-pane rules-pane-side" aria-label="Test results">
        <div class="rules-summary">
          <div class="row" role="status" aria-live="polite">
            <Show when={props.report()} fallback={<span class="rules-pack-label">Results</span>}>
              {(tr) => (
                <>
                  <span
                    class="tag"
                    classList={{
                      'rules-tag-ok': tr().all_passed,
                      'tag-danger': !tr().all_passed,
                    }}
                  >
                    {tr().passed} of {tr().total} passed
                  </span>
                  <Show when={tr().failed > 0}>
                    <span class="tag tag-danger">{tr().failed} failed</span>
                  </Show>
                  <span class="muted">{tr().elapsed_ms} ms</span>
                </>
              )}
            </Show>
          </div>

          <Show when={props.report()}>
            {(tr) => (
              <div class="segmented" role="group" aria-label="Filter test results">
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={filter() === 'all'}
                  onClick={() => setFilter('all')}
                >
                  All ({tr().total})
                </button>
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={filter() === 'passed'}
                  onClick={() => setFilter('passed')}
                >
                  Passed ({tr().passed})
                </button>
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={filter() === 'failed'}
                  onClick={() => setFilter('failed')}
                >
                  Failed ({tr().failed})
                </button>
              </div>
            )}
          </Show>
        </div>

        <section class="card" aria-label="Test cases">
          <Show
            when={props.report()}
            fallback={
              <div class="empty">
                Describe a log and what should happen to it on the left, then press Run tests. They
                run on the same engine that handles your live logs.
              </div>
            }
          >
            <Show
              when={filteredCases().length > 0}
              fallback={<div class="empty">No tests match this filter.</div>}
            >
              <For each={filteredCases()}>
                {(tc) => {
                  const isOpen = () => Boolean(expanded()[tc.name]);
                  const sev = () => severityText(tc.final_severity);
                  return (
                    <article class="rules-test-row">
                      <button
                        type="button"
                        class="rules-test-trigger"
                        aria-expanded={isOpen()}
                        onClick={() => toggleCase(tc.name)}
                      >
                        <div class="row" style={{ 'min-inline-size': '0', gap: '7px' }}>
                          <span
                            class="tag"
                            classList={{
                              'rules-tag-ok': tc.passed,
                              'tag-danger': !tc.passed,
                            }}
                          >
                            {tc.passed ? 'Passed' : 'Failed'}
                          </span>
                          <span class="rules-row-name">{tc.name}</span>
                          <Show
                            when={tc.dropped}
                            fallback={<span class="tag rules-tag-same">Kept</span>}
                          >
                            <span class="tag tag-warn">Dropped</span>
                          </Show>
                          <Show when={tc.pii_redactions > 0}>
                            <span class="tag">
                              {tc.pii_redactions} personal{' '}
                              {tc.pii_redactions === 1 ? 'value' : 'values'} hidden
                            </span>
                          </Show>
                          <Show when={tc.route_output}>
                            {(out) => <span class="tag">to {out()}</span>}
                          </Show>
                        </div>
                        <Icon
                          path={isOpen() ? RULES_ICONS.chevronDown : RULES_ICONS.chevronRight}
                          size={14}
                        />
                      </button>

                      <Show when={isOpen()}>
                        <div class="rules-test-body">
                          <Show when={tc.failures.length > 0}>
                            <ul class="rules-test-fails" role="list">
                              <For each={tc.failures}>{(f) => <li>{f}</li>}</For>
                            </ul>
                          </Show>

                          <div class="kv-grid">
                            <span class="kv-k">Service</span>
                            <span class="kv-v">{tc.final_service || '—'}</span>
                            <span class="kv-k">Severity</span>
                            <span class="kv-v">
                              <span
                                class="tag"
                                classList={{
                                  'tag-danger': sev().tone === 'danger',
                                  'tag-warn': sev().tone === 'warn',
                                }}
                              >
                                {sev().label} ({tc.final_severity})
                              </span>
                            </span>
                            <span class="kv-k">Personal values hidden</span>
                            <span class="kv-v">{tc.pii_redactions}</span>
                            <span class="kv-k">Route</span>
                            <span class="kv-v">{tc.route_output ?? '—'}</span>
                            <span class="kv-k">Sent to</span>
                            <span class="kv-v">
                              <Show
                                when={tc.matched_destinations.length > 0}
                                fallback={<span class="muted">Nothing</span>}
                              >
                                <span class="row" style={{ gap: '4px' }}>
                                  <For each={tc.matched_destinations}>
                                    {(d) => <span class="tag">{d}</span>}
                                  </For>
                                </span>
                              </Show>
                            </span>
                          </div>

                          <Show
                            when={tc.final_fields && Object.keys(tc.final_fields).length > 0}
                          >
                            <div class="rules-diff-block">
                              <span class="rules-diff-label">Fields after the rules</span>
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

                          <div class="rules-diff-block">
                            <span class="rules-diff-label">Log after the rules</span>
                            <Show
                              when={!tc.dropped}
                              fallback={<div class="dropped-box">Dropped by the rules</div>}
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
        </section>
      </aside>
    </div>
  );
}
