import { For, Show, createSignal, createUniqueId, type JSX, type ParentProps } from 'solid-js';
import { Portal } from 'solid-js/web';
import { secondsOf, wholeAmount } from '../edits';

const [bar, setBar] = createSignal<HTMLElement>();
/** The place in the bar at the top where a page puts its buttons */
export const setActionsBar = setBar;

/** Buttons of a page, in the bar at the top */
export const PageActions = (props: ParentProps) => (
  <Show when={bar()}>
    {(to) => (
      <Portal mount={to()} ref={(el) => (el.style.display = 'contents')}>
        {props.children}
      </Portal>
    )}
  </Show>
);

/** A small picture made of lines, 16 by 16 */
export const Icon = (props: { path: string; size?: number; class?: string }) => (
  <svg
    class={props.class}
    width={props.size ?? 16}
    height={props.size ?? 16}
    viewBox="0 0 16 16"
    fill="none"
    stroke="currentColor"
    stroke-width="1.35"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path d={props.path} />
  </svg>
);

export const ICONS = {
  find: 'M11.2 7A4.2 4.2 0 1 1 2.8 7a4.2 4.2 0 0 1 8.4 0ZM10.2 10.2 13.8 13.8',
  close: 'M4 4l8 8M12 4l-8 8',
  more: 'M3.5 8h.01M8 8h.01M12.5 8h.01',
};

/** The part of the settings that is open, with its name and what it is for */
export const PartHead = (props: { title: string; text?: JSX.Element }) => (
  <header class="part-head">
    <h2>{props.title}</h2>
    <Show when={props.text}>
      <p>{props.text}</p>
    </Show>
  </header>
);

/** One setting: its name on the left and its value on the right */
export const Setting = (
  props: ParentProps<{ title: string; text?: JSX.Element; for?: string; tall?: boolean }>,
) => (
  <div class="setting" classList={{ 'is-tall': props.tall }}>
    <div>
      <Show when={props.for} fallback={<span class="setting-name">{props.title}</span>}>
        <label class="setting-name" for={props.for}>
          {props.title}
        </label>
      </Show>
      <Show when={props.text}>
        <p class="setting-text">{props.text}</p>
      </Show>
    </div>
    <Show when={props.children}>
      <div class="setting-value">{props.children}</div>
    </Show>
  </div>
);

interface ValueProps<T> {
  title: string;
  text?: JSX.Element;
  value: T;
  onChange: (value: T) => void;
  disabled?: boolean;
  /** Why it cannot be changed */
  hint?: string;
}

/** A setting that is on or off */
export function SwitchSetting(props: ValueProps<boolean> & { before?: JSX.Element }) {
  const id = createUniqueId();
  return (
    <Setting title={props.title} text={props.text} for={id}>
      {props.before}
      <input
        id={id}
        type="checkbox"
        role="switch"
        checked={props.value}
        disabled={props.disabled}
        title={props.hint}
        onChange={(e) => props.onChange(e.currentTarget.checked)}
      />
    </Setting>
  );
}

/** A setting with a few values to choose from */
export function PickSetting<T extends string | number>(
  props: ValueProps<T> & { options: [T, string][]; width?: string },
) {
  const id = createUniqueId();
  // A value from the settings file that is none of the usual ones stays.
  const options = (): [T, string][] =>
    props.options.some(([v]) => v === props.value)
      ? props.options
      : [...props.options, [props.value, String(props.value)]];
  return (
    <Setting title={props.title} text={props.text} for={id}>
      <select
        id={id}
        class="select"
        style={{ 'inline-size': props.width ?? '210px' }}
        disabled={props.disabled}
        title={props.hint}
        onChange={(e) => props.onChange(options()[e.currentTarget.selectedIndex][0])}
      >
        <For each={options()}>
          {([value, text]) => <option selected={value === props.value}>{text}</option>}
        </For>
      </select>
    </Setting>
  );
}

/** A setting that someone types in. It counts when they leave the field or press Enter. */
export function TextSetting(
  props: ValueProps<string> & {
    placeholder?: string;
    mono?: boolean;
    width?: string;
    /** What is wrong with a value, if anything */
    check?: (value: string) => string | undefined;
  },
) {
  const id = createUniqueId();
  const [wrong, setWrong] = createSignal('');
  return (
    <Setting
      title={props.title}
      text={
        <Show when={wrong()} fallback={props.text}>
          <span class="bad" role="alert">
            {wrong()}
          </span>
        </Show>
      }
      for={id}
    >
      <input
        id={id}
        class="input"
        classList={{ mono: props.mono }}
        style={{ 'inline-size': props.width ?? '250px' }}
        value={props.value}
        placeholder={props.placeholder}
        disabled={props.disabled}
        title={props.hint}
        aria-invalid={wrong() !== ''}
        autocomplete="off"
        spellcheck={false}
        onChange={(e) => {
          const value = e.currentTarget.value.trim();
          const problem = props.check?.(value) ?? '';
          setWrong(problem);
          if (!problem) props.onChange(value);
        }}
      />
    </Setting>
  );
}

/** A number and its unit. `sizes` says how much one unit is. */
function UnitSetting(
  props: ValueProps<string> & {
    amount: () => number | undefined;
    units: { unit: string; name: string; size: number }[];
    min?: number;
  },
) {
  const id = createUniqueId();
  /** The largest unit that gives a whole number */
  const now = () => {
    const amount = props.amount() ?? 0;
    const fits = props.units.filter((u) => amount >= u.size && Number.isInteger(amount / u.size));
    const best = fits.at(-1) ?? props.units[0];
    return { number: Number((amount / best.size).toFixed(3)), ...best };
  };
  let number: HTMLInputElement | undefined;
  const send = (unit: string) => {
    const typed = Number(number?.value);
    if (!number?.value || !Number.isFinite(typed) || typed < (props.min ?? 1)) {
      if (number) number.value = String(now().number);
      return;
    }
    const size = props.units.find((u) => u.unit === unit)?.size ?? 1;
    props.onChange(wholeAmount(typed * size, props.units));
  };
  return (
    <Setting title={props.title} text={props.text} for={id}>
      <input
        ref={number}
        id={id}
        class="input input-inline"
        type="number"
        min={props.min ?? 1}
        step="any"
        inputmode="decimal"
        value={now().number}
        disabled={props.disabled}
        title={props.hint}
        onChange={() => send(now().unit)}
      />
      <select
        class="select"
        aria-label={`Unit of ${props.title}`}
        disabled={props.disabled}
        title={props.hint}
        onChange={(e) => send(props.units[e.currentTarget.selectedIndex].unit)}
      >
        <For each={props.units}>
          {(u) => <option selected={u.unit === now().unit}>{u.name}</option>}
        </For>
      </select>
    </Setting>
  );
}

const TIMES = [
  { unit: 'ms', name: 'milliseconds', size: 0.001 },
  { unit: 's', name: 'seconds', size: 1 },
  { unit: 'm', name: 'minutes', size: 60 },
  { unit: 'h', name: 'hours', size: 3600 },
];

/** A time, written as in the settings file: "10m" */
export const TimeSetting = (props: ValueProps<string> & { min?: number }) => (
  <UnitSetting {...props} amount={() => secondsOf(props.value)} units={TIMES} />
);

const SIZES = [
  { unit: 'KiB', name: 'KB', size: 1024 },
  { unit: 'MiB', name: 'MB', size: 1024 ** 2 },
  { unit: 'GiB', name: 'GB', size: 1024 ** 3 },
  { unit: 'TiB', name: 'TB', size: 1024 ** 4 },
];
const BYTES: Record<string, number> = {
  b: 1, k: 1024, kb: 1024, kib: 1024, m: 1024 ** 2, mb: 1024 ** 2, mib: 1024 ** 2,
  g: 1024 ** 3, gb: 1024 ** 3, gib: 1024 ** 3, t: 1024 ** 4, tb: 1024 ** 4, tib: 1024 ** 4,
};

/** A size, written as in the settings file: "2GiB" */
export const SizeSetting = (props: ValueProps<string> & { min?: number }) => (
  <UnitSetting
    {...props}
    amount={() => {
      const [, number, unit] = /^([\d.]+)\s*([a-z]*)$/i.exec(props.value.trim()) ?? [];
      return number ? Number(number) * (BYTES[unit.toLowerCase()] ?? 1) : undefined;
    }}
    units={SIZES}
  />
);

/** Settings that are a list of short texts */
export function ListSetting(
  props: ValueProps<string[]> & {
    placeholder: string;
    add?: string;
    check?: (value: string) => string | undefined;
  },
) {
  const [adding, setAdding] = createSignal(false);
  const [wrong, setWrong] = createSignal('');
  function add(e: SubmitEvent & { currentTarget: HTMLFormElement }) {
    e.preventDefault();
    const value = String(new FormData(e.currentTarget).get('value') ?? '').trim();
    const problem = value ? (props.check?.(value) ?? '') : '';
    setWrong(problem);
    if (problem) return;
    if (value && !props.value.includes(value)) props.onChange([...props.value, value]);
    setAdding(false);
  }
  return (
    <Setting
      title={props.title}
      text={
        <Show when={wrong()} fallback={props.text}>
          <span class="bad" role="alert">
            {wrong()}
          </span>
        </Show>
      }
    >
      <For each={props.value}>
        {(value) => (
          <span class="tag">
            {value}
            <Show when={!props.disabled}>
              <button
                type="button"
                class="tag-x"
                aria-label={`Remove ${value}`}
                onClick={() => props.onChange(props.value.filter((v) => v !== value))}
              >
                <Icon path={ICONS.close} size={10} />
              </button>
            </Show>
          </span>
        )}
      </For>
      <Show
        when={adding()}
        fallback={
          <button
            type="button"
            class="btn btn-xs"
            disabled={props.disabled}
            title={props.hint}
            onClick={() => setAdding(true)}
          >
            {props.add ?? 'Add'}
          </button>
        }
      >
        <form class="row-nowrap" onSubmit={add}>
          <input
            name="value"
            class="input mono"
            aria-label={props.title}
            placeholder={props.placeholder}
            autocomplete="off"
            spellcheck={false}
            ref={(el) => queueMicrotask(() => el.focus())}
            onKeyDown={(e) => {
              if (e.key !== 'Escape') return;
              setWrong('');
              setAdding(false);
            }}
          />
          <button type="submit" class="btn">
            Add
          </button>
        </form>
      </Show>
    </Setting>
  );
}

/** Pages say it when there is nothing to show, and what to do about it. */
export const Empty = (props: ParentProps<{ title: string; text?: JSX.Element }>) => (
  <div class="blank">
    <h2>{props.title}</h2>
    <Show when={props.text}>
      <p>{props.text}</p>
    </Show>
    {props.children}
  </div>
);

/** What was picked in a list, next to the list */
export const Side = (
  props: ParentProps<{
    title: string;
    picture?: JSX.Element;
    note?: JSX.Element;
    actions?: JSX.Element;
    foot?: JSX.Element;
    onClose: () => void;
  }>,
) => (
  <aside
    class="side"
    aria-label={props.title}
    onKeyDown={(e) => {
      if (e.key === 'Escape' && !e.defaultPrevented) props.onClose();
    }}
  >
    <header class="side-head">
      {props.picture}
      <h2>{props.title}</h2>
      {props.note}
      <div class="row-nowrap">
        {props.actions}
        <button
          type="button"
          class="btn btn-ghost btn-xs btn-icon"
          aria-label="Close"
          onClick={() => props.onClose()}
        >
          <Icon path={ICONS.close} size={14} />
        </button>
      </div>
    </header>
    <div class="side-body">{props.children}</div>
    <Show when={props.foot}>
      <footer class="side-foot">{props.foot}</footer>
    </Show>
  </aside>
);
