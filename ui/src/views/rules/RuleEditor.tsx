import { For, Show, createMemo, createSignal } from 'solid-js';
import { Icon } from '../../components/ui';
import {
  newStep,
  outputNames,
  type RouteModel,
  type StepModel,
  type Then,
  type VisualModel,
} from '../../rules';
import StepList, { RULES_ICONS, TextInput } from './StepList';

const THEN_OPTIONS: readonly (readonly [Then, string])[] = [
  ['stop', 'Stop here'],
  ['changed', 'Try the next rules, with the changes'],
  ['as_it_came', 'Try the next rules, as the log came'],
];

export interface RuleEditorProps {
  model: () => VisualModel;
  routeId: () => number;
  onBack: () => void;
  onUpdateRoute: (id: number, patch: Partial<RouteModel>) => void;
  onRemoveRoute: (id: number) => void;
  onSetSteps: (pipelineId: number, steps: StepModel[]) => void;
  onCreatePipelineForRoute: (routeId: number) => void;
  onDuplicatePipeline: (routeId: number) => void;
  onRenamePipeline: (pipelineId: number, nextName: string) => void;
}

/** Edits one rule in place of the list: Name, When, What it does, Where it goes next. */
export default function RuleEditor(props: RuleEditorProps) {
  const [showMore, setShowMore] = createSignal(false);

  const routeIndex = createMemo(() =>
    props.model().routes.findIndex((r) => r.id === props.routeId()),
  );
  const route = createMemo(() => props.model().routes[routeIndex()]);
  const pipeline = createMemo(() => {
    const r = route();
    return r ? props.model().pipelines.find((p) => p.name === r.pipeline) : undefined;
  });
  const sharedCount = createMemo(() => {
    const r = route();
    if (!r) return 0;
    return props.model().routes.filter((x) => x.pipeline === r.pipeline).length;
  });
  const pipelineNames = createMemo(() => props.model().pipelines.map((p) => p.name));

  return (
    <Show when={route()}>
      {(r) => (
        <>
          <div class="rules-edit-head">
            <div class="row">
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                onClick={() => props.onBack()}
              >
                <Icon path={RULES_ICONS.back} size={14} />
                All rules
              </button>
              <span class="muted">
                Rule {routeIndex() + 1} of {props.model().routes.length}
              </span>
            </div>
            <button
              type="button"
              class="btn btn-xs btn-danger"
              onClick={() => props.onRemoveRoute(r().id)}
            >
              Remove rule
            </button>
          </div>

          {/* Name and When */}
          <section class="card" aria-label="Rule name and condition">
            <div class="card-body">
              <div class="field">
                <label for={`rule-name-${r().id}`}>Name</label>
                <TextInput
                  id={`rule-name-${r().id}`}
                  value={r().name}
                  hint="drop-healthchecks"
                  mono={false}
                  onChange={(name) => props.onUpdateRoute(r().id, { name })}
                />
              </div>
              <div class="field">
                <label for={`rule-when-${r().id}`}>When</label>
                <TextInput
                  id={`rule-when-${r().id}`}
                  value={r().filter}
                  hint='body contains "/healthz" || severity >= 17'
                  onChange={(filter) => props.onUpdateRoute(r().id, { filter })}
                />
                <span class="rules-field-hint">Use true to match every log.</span>
              </div>
            </div>
          </section>

          {/* What it does */}
          <section class="card" aria-label="What this rule does">
            <div class="card-head">
              <h3>What it does</h3>
              <Show when={pipeline()}>
                {(p) => (
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() =>
                      props.onSetSteps(p().id, [...p().steps, newStep('drop_fields')])
                    }
                  >
                    Add step
                  </button>
                )}
              </Show>
            </div>

            <Show when={pipeline() && sharedCount() > 1}>
              <div class="rules-shared-note">
                <span>
                  Shared with {sharedCount() - 1} other{' '}
                  {sharedCount() - 1 === 1 ? 'rule' : 'rules'} ({pipeline()?.name}).
                </span>
                <button
                  type="button"
                  class="btn btn-xs"
                  onClick={() => props.onDuplicatePipeline(r().id)}
                >
                  Make a copy for this rule
                </button>
              </div>
            </Show>

            <Show
              when={pipeline()}
              fallback={
                <div class="card-body">
                  <p class="muted">
                    No steps found for{' '}
                    <span class="rules-mono">{r().pipeline || 'this rule'}</span>.
                  </p>
                  <div class="row">
                    <button
                      type="button"
                      class="btn btn-xs"
                      onClick={() => props.onCreatePipelineForRoute(r().id)}
                    >
                      Create steps
                    </button>
                    <Show when={pipelineNames().length > 0}>
                      <select
                        class="select"
                        aria-label="Use existing rule set"
                        value=""
                        onChange={(e) => {
                          if (e.currentTarget.value) {
                            props.onUpdateRoute(r().id, { pipeline: e.currentTarget.value });
                          }
                        }}
                      >
                        <option value="">Or pick an existing rule set…</option>
                        <For each={pipelineNames()}>
                          {(name) => <option value={name}>{name}</option>}
                        </For>
                      </select>
                    </Show>
                  </div>
                </div>
              }
            >
              {(p) => (
                <StepList
                  steps={p().steps}
                  set={(steps) => props.onSetSteps(p().id, steps)}
                  fallback={
                    <div class="empty">No steps yet. Matching logs stay as they came.</div>
                  }
                />
              )}
            </Show>
          </section>

          {/* Where it goes next */}
          <section class="card" aria-label="Where matching logs go next">
            <div class="card-head">
              <h3>Where it goes next</h3>
            </div>
            <div class="card-body">
              <datalist id="rules-output-list">
                <For each={outputNames(props.model().all)}>
                  {(o) => <option value={o} />}
                </For>
              </datalist>
              <div class="rules-form-grid">
                <div class="field">
                  <label for={`rule-output-${r().id}`}>Output</label>
                  <TextInput
                    id={`rule-output-${r().id}`}
                    value={r().output}
                    hint="default"
                    list="rules-output-list"
                    onChange={(output) => props.onUpdateRoute(r().id, { output })}
                  />
                  <span class="rules-field-hint">
                    Use default for normal routing, or null to drop.
                  </span>
                </div>
                <div class="field">
                  <label for={`rule-then-${r().id}`}>After this rule</label>
                  <select
                    id={`rule-then-${r().id}`}
                    class="select"
                    value={r().then}
                    onChange={(e) =>
                      props.onUpdateRoute(r().id, { then: e.currentTarget.value as Then })
                    }
                  >
                    <For each={THEN_OPTIONS}>
                      {([value, text]) => (
                        <option value={value} selected={value === r().then}>
                          {text}
                        </option>
                      )}
                    </For>
                  </select>
                </div>
              </div>
            </div>

            <div class="rules-more-toggle">
              <span class="rules-field-hint">
                Rule set: <span class="rules-mono">{r().pipeline || 'none'}</span>
              </span>
              <button
                type="button"
                class="btn btn-xs btn-ghost"
                aria-expanded={showMore()}
                onClick={() => setShowMore((v) => !v)}
              >
                {showMore() ? 'Hide' : 'More'}
              </button>
            </div>

            <Show when={showMore()}>
              <div class="rules-more-box">
                <div class="rules-form-grid">
                  <div class="field">
                    <label for={`rule-set-pick-${r().id}`}>Use rule set</label>
                    <select
                      id={`rule-set-pick-${r().id}`}
                      class="select rules-mono"
                      value={r().pipeline}
                      onChange={(e) =>
                        props.onUpdateRoute(r().id, { pipeline: e.currentTarget.value })
                      }
                    >
                      <Show when={!pipeline()}>
                        <option value={r().pipeline} selected>
                          {r().pipeline ? `${r().pipeline} (missing)` : 'None'}
                        </option>
                      </Show>
                      <For each={pipelineNames()}>
                        {(name) => (
                          <option value={name} selected={name === r().pipeline}>
                            {name}
                          </option>
                        )}
                      </For>
                    </select>
                  </div>
                  <Show when={pipeline()}>
                    {(p) => (
                      <div class="field">
                        <label for={`rule-set-name-${p().id}`}>Rule set name</label>
                        <TextInput
                          id={`rule-set-name-${p().id}`}
                          value={p().name}
                          hint="clean_siem"
                          onChange={(name) => props.onRenamePipeline(p().id, name)}
                        />
                      </div>
                    )}
                  </Show>
                </div>
              </div>
            </Show>
          </section>
        </>
      )}
    </Show>
  );
}
