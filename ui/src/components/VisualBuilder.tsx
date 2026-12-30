import { For, Show, createEffect, createSignal, mergeProps, type JSX } from 'solid-js';
import {
  STEP_GROUPS,
  STEP_TYPES,
  newId,
  newStep,
  readModel,
  stepType,
  writeModel,
  type PiiAction,
  type PiiModel,
  type PipelineModel,
  type RouteModel,
  type StepField,
  type StepModel,
  type Then,
  type VisualModel,
} from '../rules';
import { isTable, tablesIn, writeToml, type TomlTable, type TomlValue } from '../toml';

const PII_ACTIONS: readonly (readonly [PiiAction, string])[] = [
  ['mask', 'Black out'],
  ['sha256_hash', 'Replace with a hash'],
  ['ff1_encrypt', 'Encrypt'],
  ['drop_field', 'Remove the field'],
];

const PII_DETECTORS = [
  ['detect_email', 'Email'],
  ['detect_ssn', 'US social security'],
  ['detect_credit_card', 'Credit card'],
  ['detect_jwt', 'Login token'],
  ['detect_ipv4', 'IP address'],
  ['detect_phone', 'Phone'],
] as const;

const THEN: readonly (readonly [Then, string])[] = [
  ['stop', 'Stop here'],
  ['changed', 'Try the next routes, with the changes'],
  ['as_it_came', 'Try the next routes, as the log came'],
];

const NESTED = [
  { key: 'steps', label: 'Do this', empty: 'Nothing yet.' },
  { key: 'otherwise', label: 'With the other logs', empty: 'Nothing. They go on as they are.' },
] as const;

/** Outputs that the connections ask for, and the one that drops a log. */
const outputNames = (all: TomlTable): string[] => {
  const to = isTable(all.destinations) ? tablesIn(all.destinations.routes) : [];
  const asked = to.map((r) => r.match_output).filter((o) => typeof o === 'string' && o !== '');
  return [...new Set(['default', 'null', ...(asked as string[])])];
};

/** The list with the entry at `index` one place further up or down. */
function moved<T>(list: readonly T[], index: number, by: -1 | 1): T[] {
  const next = [...list];
  next.splice(index + by, 0, ...next.splice(index, 1));
  return next;
}

/** A list whose rows stay on the page, with the cursor, while what is in them changes. */
function Rows<T extends { id: number }>(props: {
  each: readonly T[];
  children: (row: T, index: () => number) => JSX.Element;
}) {
  return (
    <For each={props.each.map((row) => row.id)}>
      {(id, index) => {
        let last = props.each.find((row) => row.id === id) as T;
        const row = () => (last = props.each.find((one) => one.id === id) ?? last);
        return props.children(mergeProps(row) as T, index);
      }}
    </For>
  );
}

const asList = (text: string): string[] =>
  text
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s !== '');

/** Shows what is typed, also when it is not a value yet. */
function TextInput(props: {
  id: string;
  value: string;
  hint?: string;
  kind?: StepField['kind'];
  list?: string;
  onChange: (text: string) => void;
}) {
  const [typed, setTyped] = createSignal<string | null>(null);
  return (
    <input
      id={props.id}
      class="input mono"
      type={props.kind === 'count' ? 'number' : 'text'}
      min={props.kind === 'count' ? 1 : undefined}
      maxLength={props.kind === 'char' ? 1 : undefined}
      list={props.list}
      autocorrect="off"
      autocapitalize="none"
      spellcheck={false}
      placeholder={props.hint}
      value={typed() ?? props.value}
      onInput={(e) => {
        setTyped(e.currentTarget.value);
        props.onChange(e.currentTarget.value);
      }}
      onBlur={() => setTyped(null)}
    />
  );
}

function StepSetting(props: { step: StepModel; field: StepField; set: (value: TomlValue) => void }) {
  const { key, label, kind, std, options, above } = props.field;
  const id = `vb-${key}-${props.step.id}`;
  const value = () => props.step.values[key] ?? std ?? '';

  if (kind === 'check') {
    return (
      <div class="field">
        <span class="muted">{above}</span>
        <label class="vb-toggle" for={id}>
          <input
            id={id}
            type="checkbox"
            checked={value() === true}
            onChange={(e) => props.set(e.currentTarget.checked)}
          />
          <span>{label}</span>
        </label>
      </div>
    );
  }

  const typed = (text: string) => {
    if (kind === 'list') return props.set(asList(text));
    if (kind === 'char') return props.set(text || (std ?? ''));
    if (kind !== 'count') return props.set(text);
    const count = Math.round(Number(text));
    if (count >= 1) props.set(count);
  };
  const shown = () => {
    const now = value();
    return Array.isArray(now) ? now.join(', ') : String(now);
  };
  return (
    <div class="field">
      <label for={id}>{label}</label>
      <Show
        when={options}
        fallback={
          <TextInput
            id={id}
            value={shown()}
            hint={props.field.hint ?? String(props.field.start ?? std ?? '')}
            kind={kind}
            onChange={typed}
          />
        }
      >
        <select id={id} class="select" value={shown()} onChange={(e) => props.set(e.currentTarget.value)}>
          <For each={options}>{([name, text]) => <option value={name}>{text}</option>}</For>
        </select>
      </Show>
    </div>
  );
}

function StepList(props: {
  steps: readonly StepModel[];
  set: (steps: StepModel[]) => void;
  fallback: JSX.Element;
}) {
  const edit = (id: number, patch: Partial<StepModel>) =>
    props.set(props.steps.map((s) => (s.id === id ? { ...s, ...patch, raw: undefined } : s)));

  return (
    <Show when={props.steps.length > 0} fallback={props.fallback}>
      <Rows each={props.steps}>
        {(step, idx) => {
          const known = () => stepType(step.type);
          return (
            <div class="vb-card">
              <div class="vb-step-row">
                <span class="vb-step-idx">{idx() + 1}</span>
                <select
                  class="select"
                  aria-label={`What step ${idx() + 1} does`}
                  value={step.type}
                  onChange={(e) => {
                    const next = newStep(e.currentTarget.value, step);
                    props.set(props.steps.map((s) => (s.id === step.id ? next : s)));
                  }}
                >
                  <For each={STEP_GROUPS}>
                    {(group) => (
                      <optgroup label={group}>
                        <For each={STEP_TYPES.filter((t) => t.group === group)}>
                          {(t) => <option value={t.type}>{t.label}</option>}
                        </For>
                      </optgroup>
                    )}
                  </For>
                  <Show when={!known()}>
                    <option value={step.type}>{step.type}</option>
                  </Show>
                </select>
                <RowActions
                  name={`step ${idx() + 1}`}
                  index={idx()}
                  count={props.steps.length}
                  move={(by) => props.set(moved(props.steps, idx(), by))}
                  remove={() => props.set(props.steps.filter((s) => s.id !== step.id))}
                />
              </div>

              <Show when={known()?.fields.length}>
                <div class={known()?.fields.length === 1 ? undefined : 'vb-grid-2'}>
                  <For each={known()?.fields}>
                    {(field) => (
                      <StepSetting
                        step={step}
                        field={field}
                        set={(value) => edit(step.id, { values: { ...step.values, [field.key]: value } })}
                      />
                    )}
                  </For>
                </div>
              </Show>

              <Show when={step.type === 'when'}>
                <For each={NESTED}>
                  {({ key, label, empty }) => (
                    <div class="vb-nested" role="group" aria-label={label}>
                      <div class="between">
                        <span class="vb-nested-title">{label}</span>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => edit(step.id, { [key]: [...step[key], newStep('drop_fields')] })}
                        >
                          Add step
                        </button>
                      </div>
                      <StepList
                        steps={step[key]}
                        set={(steps) => edit(step.id, { [key]: steps })}
                        fallback={<span class="muted">{empty}</span>}
                      />
                    </div>
                  )}
                </For>
              </Show>

              <Show when={known() ? known()?.note : 'This step is only in the TOML tab.'}>
                {(note) => <span class="muted">{note()}</span>}
              </Show>
            </div>
          );
        }}
      </Rows>
    </Show>
  );
}

function RowActions(props: {
  name: string;
  index: number;
  count: number;
  move: (by: -1 | 1) => void;
  remove: () => void;
}) {
  return (
    <div class="vb-actions">
      <button
        type="button"
        class="btn btn-xs btn-ghost"
        aria-label={`Move ${props.name} up`}
        disabled={props.index === 0}
        onClick={() => props.move(-1)}
      >
        ↑
      </button>
      <button
        type="button"
        class="btn btn-xs btn-ghost"
        aria-label={`Move ${props.name} down`}
        disabled={props.index === props.count - 1}
        onClick={() => props.move(1)}
      >
        ↓
      </button>
      <button
        type="button"
        class="btn btn-xs btn-danger"
        aria-label={`Remove ${props.name}`}
        onClick={() => props.remove()}
      >
        Remove
      </button>
    </div>
  );
}

export default function VisualBuilder(props: {
  toml: () => string;
  onChangeToml: (nextToml: string) => void;
  onRunPreview: () => void;
}) {
  let lastText = props.toml();
  const [model, setModel] = createSignal<VisualModel>(readModel(lastText));
  const [selectedId, setSelectedId] = createSignal<number | null>(null);

  createEffect(() => {
    const text = props.toml();
    if (text === lastText) return;
    lastText = text;
    setModel(readModel(text));
  });

  function commit(patch: Partial<VisualModel>) {
    const next = { ...model(), ...patch };
    if (next.parseError) return;
    const all = writeModel(next);
    lastText = writeToml(props.toml(), all);
    setModel({ ...next, all });
    props.onChangeToml(lastText);
  }

  const updatePii = (patch: Partial<PiiModel>) => commit({ pii: { ...model().pii, ...patch } });

  const setRoutes = (routes: RouteModel[]) => commit({ routes });
  const updateRoute = (id: number, patch: Partial<RouteModel>) =>
    setRoutes(model().routes.map((r) => (r.id === id ? { ...r, ...patch } : r)));

  const names = () => model().pipelines.map((p) => p.name);
  const active = () => model().pipelines.find((p) => p.id === selectedId()) ?? model().pipelines[0];

  const newPipeline = (name: string): PipelineModel => ({
    id: newId(),
    name,
    steps: [newStep('parse_json')],
  });

  function addRoute() {
    const { routes, pipelines } = model();
    const pipeline = active() ?? newPipeline('main');
    commit({
      pipelinesEnabled: true,
      pipelines: pipelines.length > 0 ? pipelines : [pipeline],
      routes: [
        ...routes,
        {
          id: newId(),
          name: `route-${routes.length + 1}`,
          filter: 'true',
          pipeline: pipeline.name,
          output: 'default',
          then: 'stop',
        },
      ],
    });
  }

  function addPipeline() {
    let n = names().length + 1;
    while (names().includes(`pipeline_${n}`)) n += 1;
    const created = newPipeline(`pipeline_${n}`);
    setSelectedId(created.id);
    commit({ pipelinesEnabled: true, pipelines: [...model().pipelines, created] });
  }

  const updatePipeline = (id: number, patch: Partial<PipelineModel>) =>
    model().pipelines.map((p) => (p.id === id ? { ...p, ...patch } : p));

  function renamePipeline({ id, name: old }: PipelineModel, name: string) {
    const routes = model().routes.map((r) => (r.pipeline === old ? { ...r, pipeline: name } : r));
    commit({ pipelines: updatePipeline(id, { name }), routes });
  }

  const setSteps = (id: number, steps: StepModel[]) =>
    commit({ pipelines: updatePipeline(id, { steps }) });

  return (
    <div
      class="vb-root"
      onKeyDown={(e) => {
        if (!(e.metaKey || e.ctrlKey) || e.key !== 'Enter') return;
        e.preventDefault();
        props.onRunPreview();
      }}
    >
      <Show when={model().parseError}>
        {(err) => (
          <div class="vb-error" role="alert">
            <span>
              These settings have a mistake: <strong>{err()}</strong>. Fix it in the TOML tab.
            </span>
          </div>
        )}
      </Show>

      {/* 1. What holds for all logs */}
      <section class="panel vb-section" aria-label="Everywhere">
        <div class="panel-head">
          <div class="row">
            <span class={`dot ${model().pii.enabled ? 'dot-ok' : 'dot-muted'}`} />
            <span class="panel-title">Everywhere</span>
          </div>
        </div>

        <div class="panel-body">
          <div class="between">
            <div class="row">
              <label class="vb-toggle" for="vb-pii-enabled">
                <input
                  id="vb-pii-enabled"
                  type="checkbox"
                  checked={model().pii.enabled}
                  onChange={(e) => updatePii({ enabled: e.currentTarget.checked })}
                />
                <span>Hide personal data</span>
              </label>
              <select
                class="select"
                aria-label="How to hide it"
                value={model().pii.default_action}
                onChange={(e) => updatePii({ default_action: e.currentTarget.value as PiiAction })}
              >
                <For each={PII_ACTIONS}>{([name, text]) => <option value={name}>{text}</option>}</For>
              </select>
            </div>

            <div class="row" role="group" aria-label="What to hide">
              <For each={PII_DETECTORS}>
                {([key, label]) => (
                  <button
                    type="button"
                    class="vb-chip"
                    aria-pressed={model().pii[key]}
                    onClick={() => updatePii({ [key]: !model().pii[key] })}
                  >
                    {label}
                  </button>
                )}
              </For>
            </div>
          </div>

          <label class="vb-toggle" for="vb-pipelines-enabled">
            <input
              id="vb-pipelines-enabled"
              type="checkbox"
              checked={model().pipelinesEnabled}
              onChange={(e) => commit({ pipelinesEnabled: e.currentTarget.checked })}
            />
            <span>Use the rules below</span>
          </label>
        </div>
      </section>

      {/* 2. Routes ([[pipelines.routes]]) */}
      <section class="panel vb-section" aria-label="Routes">
        <div class="panel-head">
          <div class="row">
            <span class="panel-title">Routes</span>
            <span class="tag">{model().routes.length}</span>
          </div>
          <button type="button" class="btn btn-xs" onClick={addRoute}>
            Add route
          </button>
        </div>

        <div class="panel-body">
          <datalist id="vb-output-list">
            <For each={outputNames(model().all)}>{(o) => <option value={o} />}</For>
          </datalist>

          <Show
            when={model().routes.length > 0}
            fallback={
              <div class="empty">No routes yet. A route picks some logs and applies a rule set to them.</div>
            }
          >
            <Rows each={model().routes}>
              {(route, idx) => {
                const isOrphan = () => !names().includes(route.pipeline);
                const id = (key: string) => `vb-route-${key}-${route.id}`;
                const text = (key: 'name' | 'output' | 'filter', label: string, hint: string) => (
                  <div class="field">
                    <label for={id(key)}>{label}</label>
                    <TextInput
                      id={id(key)}
                      value={route[key]}
                      hint={hint}
                      list={key === 'output' ? 'vb-output-list' : undefined}
                      onChange={(value) => updateRoute(route.id, { [key]: value })}
                    />
                  </div>
                );
                return (
                  <div class="vb-card">
                    <div class="between">
                      <div class="row">
                        <span class="vb-step-idx">{idx() + 1}</span>
                        <span class="tag tag-info">
                          {route.output === 'null' ? 'Drop' : `Output ${route.output || 'default'}`}
                        </span>
                        <Show when={isOrphan()}>
                          <span class="tag tag-danger">Missing rule set</span>
                        </Show>
                      </div>
                      <RowActions
                        name={`route ${route.name || idx() + 1}`}
                        index={idx()}
                        count={model().routes.length}
                        move={(by) => setRoutes(moved(model().routes, idx(), by))}
                        remove={() => setRoutes(model().routes.filter((r) => r.id !== route.id))}
                      />
                    </div>

                    <div class="vb-grid-2">
                      {text('name', 'Name', 'drop-healthchecks')}
                      {text('output', 'Output (null drops the logs)', 'default')}
                    </div>
                    {text('filter', 'When', 'body contains "/healthz" || severity >= 17')}
                    <div class="vb-grid-2">
                      <div class="field">
                        <label for={id('pipeline')}>Apply</label>
                        <select
                          id={id('pipeline')}
                          class="select mono"
                          value={route.pipeline}
                          onChange={(e) => updateRoute(route.id, { pipeline: e.currentTarget.value })}
                        >
                          <Show when={isOrphan()}>
                            <option value={route.pipeline}>
                              {route.pipeline ? `${route.pipeline} (missing)` : 'No rule set'}
                            </option>
                          </Show>
                          <For each={names()}>
                            {(name) => (
                              <option value={name} selected={name === route.pipeline}>
                                {name}
                              </option>
                            )}
                          </For>
                        </select>
                      </div>
                      <div class="field">
                        <label for={id('then')}>After that</label>
                        <select
                          id={id('then')}
                          class="select"
                          value={route.then}
                          onChange={(e) => updateRoute(route.id, { then: e.currentTarget.value as Then })}
                        >
                          <For each={THEN}>{([name, text]) => <option value={name}>{text}</option>}</For>
                        </select>
                      </div>
                    </div>
                  </div>
                );
              }}
            </Rows>
          </Show>
        </div>
      </section>

      {/* 3. Rule sets ([[pipelines.pipelines]]) */}
      <section class="panel vb-section" aria-label="Rule sets">
        <div class="panel-head">
          <div class="row">
            <span class="panel-title">Rule sets</span>
            <span class="tag">{model().pipelines.length}</span>
          </div>
          <div class="row">
            <button type="button" class="btn btn-xs" onClick={addPipeline}>
              New rule set
            </button>
            <Show when={active()}>
              {(pipeline) => (
                <button
                  type="button"
                  class="btn btn-xs btn-danger"
                  onClick={() =>
                    commit({ pipelines: model().pipelines.filter((p) => p.id !== pipeline().id) })
                  }
                >
                  Remove
                </button>
              )}
            </Show>
          </div>
        </div>

        <div class="panel-body">
          <Show
            when={active()}
            fallback={
              <div class="empty">No rule sets yet. A rule set is a list of steps that run in order.</div>
            }
          >
            {(pipeline) => (
              <>
                <div class="vb-tabs" role="tablist" aria-label="Rule sets">
                  <For each={model().pipelines}>
                    {(p) => (
                      <button
                        type="button"
                        role="tab"
                        class="seg-btn"
                        aria-selected={pipeline().id === p.id}
                        onClick={() => setSelectedId(p.id)}
                      >
                        {p.name || '(unnamed)'} ({p.steps.length})
                      </button>
                    )}
                  </For>
                </div>
                <div class="between" style="align-items: end">
                  <div class="field" style="flex: 1 1 180px">
                    <label for="vb-pipe-name">Name</label>
                    <TextInput
                      id="vb-pipe-name"
                      value={pipeline().name}
                      hint="clean_siem"
                      onChange={(name) => renamePipeline(pipeline(), name)}
                    />
                  </div>
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() => setSteps(pipeline().id, [...pipeline().steps, newStep('drop_fields')])}
                  >
                    Add step
                  </button>
                </div>
                <StepList
                  steps={pipeline().steps}
                  set={(steps) => setSteps(pipeline().id, steps)}
                  fallback={<div class="empty">No steps yet.</div>}
                />
              </>
            )}
          </Show>
        </div>
      </section>
    </div>
  );
}
