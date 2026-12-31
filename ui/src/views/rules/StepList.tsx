import { For, Show, createSignal, mergeProps, type JSX } from 'solid-js';
import { Icon } from '../../components/ui';
import {
  STEP_GROUPS,
  STEP_TYPES,
  moved,
  newStep,
  stepType,
  type StepField,
  type StepModel,
} from '../../rules';
import type { TomlValue } from '../../toml';

export const RULES_ICONS = {
  back: 'M10 3.5 5.5 8 10 12.5',
  up: 'M8 12.5V3.5M4.5 7 8 3.5 11.5 7',
  down: 'M8 3.5v9M4.5 9 8 12.5 11.5 9',
  chevronRight: 'M6 3.5 10.5 8 6 12.5',
  chevronDown: 'M3.5 6 8 10.5 12.5 6',
};

const NESTED = [
  { key: 'steps', label: 'Do this', empty: 'Nothing yet.' },
  { key: 'otherwise', label: 'With the other logs', empty: 'Nothing. They go on as they are.' },
] as const;

const asList = (text: string): string[] =>
  text
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s !== '');

/** A list whose rows stay mounted, with cursor focus, while their values change. */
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

/** Shows what is typed, even while it is not a complete value yet. */
export function TextInput(props: {
  id: string;
  value: string;
  hint?: string;
  kind?: StepField['kind'];
  list?: string;
  mono?: boolean;
  onChange: (text: string) => void;
}) {
  const [typed, setTyped] = createSignal<string | null>(null);
  return (
    <input
      id={props.id}
      class="input"
      classList={{ mono: props.mono !== false }}
      type={props.kind === 'count' ? 'number' : 'text'}
      min={props.kind === 'count' ? 1 : undefined}
      maxLength={props.kind === 'char' ? 1 : undefined}
      list={props.list}
      autocomplete="off"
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

function StepSetting(props: {
  step: StepModel;
  field: StepField;
  set: (value: TomlValue) => void;
}) {
  const { key, label, kind, std, options, above } = props.field;
  const id = `rule-step-${key}-${props.step.id}`;
  const value = () => props.step.values[key] ?? std ?? '';

  if (kind === 'check') {
    return (
      <div class="field">
        <Show when={above}>
          <span class="rules-field-hint">{above}</span>
        </Show>
        <label class="rules-step-check" for={id}>
          <input
            id={id}
            type="checkbox"
            role="switch"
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
        <select
          id={id}
          class="select"
          value={shown()}
          onChange={(e) => props.set(e.currentTarget.value)}
        >
          <For each={options}>
            {([name, text]) => (
              <option value={name} selected={name === shown()}>
                {text}
              </option>
            )}
          </For>
        </select>
      </Show>
    </div>
  );
}

/** Ordered steps inside a rule, including nested steps for `when`. */
export default function StepList(props: {
  steps: readonly StepModel[];
  set: (steps: StepModel[]) => void;
  fallback: JSX.Element;
}) {
  const edit = (id: number, patch: Partial<StepModel>) =>
    props.set(props.steps.map((s) => (s.id === id ? { ...s, ...patch, raw: undefined } : s)));

  return (
    <Show when={props.steps.length > 0} fallback={props.fallback}>
      <div>
        <Rows each={props.steps}>
          {(step, idx) => {
            const known = () => stepType(step.type);
            return (
              <div class="rules-step">
                <div class="rules-step-head">
                  <span class="rules-step-num">{idx() + 1}</span>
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
                      {(groupName) => (
                        <optgroup label={groupName}>
                          <For each={STEP_TYPES.filter((t) => t.group === groupName)}>
                            {(t) => (
                              <option value={t.type} selected={t.type === step.type}>
                                {t.label}
                              </option>
                            )}
                          </For>
                        </optgroup>
                      )}
                    </For>
                    <Show when={!known()}>
                      <option value={step.type} selected>
                        {step.type}
                      </option>
                    </Show>
                  </select>
                  <div class="rules-row-move">
                    <button
                      type="button"
                      class="btn btn-xs btn-ghost btn-icon"
                      aria-label={`Move step ${idx() + 1} up`}
                      disabled={idx() === 0}
                      onClick={() => props.set(moved(props.steps, idx(), -1))}
                    >
                      <Icon path={RULES_ICONS.up} size={13} />
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs btn-ghost btn-icon"
                      aria-label={`Move step ${idx() + 1} down`}
                      disabled={idx() === props.steps.length - 1}
                      onClick={() => props.set(moved(props.steps, idx(), 1))}
                    >
                      <Icon path={RULES_ICONS.down} size={13} />
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs btn-ghost btn-danger"
                      aria-label={`Remove step ${idx() + 1}`}
                      onClick={() => props.set(props.steps.filter((s) => s.id !== step.id))}
                    >
                      Remove
                    </button>
                  </div>
                </div>

                <Show when={known()?.fields.length}>
                  <div class={known()?.fields.length === 1 ? undefined : 'rules-form-grid'}>
                    <For each={known()?.fields}>
                      {(field) => (
                        <StepSetting
                          step={step}
                          field={field}
                          set={(value) =>
                            edit(step.id, { values: { ...step.values, [field.key]: value } })
                          }
                        />
                      )}
                    </For>
                  </div>
                </Show>

                <Show when={step.type === 'when'}>
                  <For each={NESTED}>
                    {({ key, label, empty }) => (
                      <div class="rules-nested" role="group" aria-label={label}>
                        <div class="rules-nested-head">
                          <span class="rules-nested-title">{label}</span>
                          <button
                            type="button"
                            class="btn btn-xs"
                            onClick={() =>
                              edit(step.id, { [key]: [...step[key], newStep('drop_fields')] })
                            }
                          >
                            Add step
                          </button>
                        </div>
                        <StepList
                          steps={step[key]}
                          set={(steps) => edit(step.id, { [key]: steps })}
                          fallback={<span class="rules-field-hint">{empty}</span>}
                        />
                      </div>
                    )}
                  </For>
                </Show>

                <Show
                  when={
                    known()
                      ? known()?.note
                      : 'This step can only be edited in the settings file.'
                  }
                >
                  {(note) => <span class="rules-field-hint">{note()}</span>}
                </Show>
              </div>
            );
          }}
        </Rows>
      </div>
    </Show>
  );
}
