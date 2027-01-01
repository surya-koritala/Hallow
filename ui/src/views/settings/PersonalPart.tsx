import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  type CapturedEvent,
  type OverviewStats,
  type PreviewEventDiff,
  type PreviewReport,
} from '../../api';
import { group } from '../../changes';
import {
  ListSetting,
  PartHead,
  PickSetting,
  Setting,
  SwitchSetting,
  TextSetting,
} from '../../components/ui';
import type { Path } from '../../edits';
import { can, needs } from '../../session';
import { put, putAll, setting, staged } from '../../settings';
import { isTable, readToml, writeToml, type TomlTable } from '../../toml';

const PREVIEW_AFTER_MS = 400;

/** A kind of personal data: its settings, its name, and whether it is hidden when nothing is set */
const KINDS: { keys: string[]; title: string; usual: boolean }[] = [
  { keys: ['email'], title: 'Email addresses', usual: true },
  { keys: ['credit_card'], title: 'Credit cards', usual: true },
  { keys: ['ssn'], title: 'US social security numbers', usual: true },
  { keys: ['jwt', 'github_token'], title: 'Login tokens', usual: true },
  { keys: ['aws_key', 'gcp_key'], title: 'Cloud keys', usual: true },
  { keys: ['ipv4'], title: 'IP addresses', usual: false },
  { keys: ['phone'], title: 'Phone numbers', usual: false },
];

const number = new Intl.NumberFormat('en-US');
const at = (key: string): Path => ['pii', key];

const HIDDEN = /(\[REDACTED(?::[A-Za-z0-9_]+)?\])/;
/** A log in pieces. Every second one stands where something was hidden. */
const pieces = (text: string): string[] => text.split(HIDDEN);

/** Which personal data is hidden, and how that looks on logs that come in now */
export default function PersonalPart(props: { leader: boolean; overview: OverviewStats | null }) {
  const isOn = () => setting(at('enabled'), false);
  const kindOn = (k: (typeof KINDS)[number]) => k.keys.some((key) => setting(at(`detect_${key}`), k.usual));
  const hidden = (k: (typeof KINDS)[number]) =>
    k.keys.reduce((n, key) => n + (props.overview?.pii_by_kind?.[key] ?? 0), 0);

  const turn = (k: (typeof KINDS)[number], on: boolean) =>
    putAll(
      'personal-data',
      k.keys.map((key) => [at(`detect_${key}`), on, k.usual]),
      `${k.title} ${on ? 'hidden' : 'not hidden any more'}`,
    );

  const rules = () => setting<TomlTable[]>(at('custom_rules'), []).filter(isTable);

  // Logs that come in now, as they are with these settings
  const [logs, setLogs] = createSignal<CapturedEvent[]>([]);
  const [report, setReport] = createSignal<PreviewReport | null>(null);
  const [shown, setShown] = createSignal(0);
  const [state, setState] = createSignal<'waiting' | 'none' | 'ready'>('waiting');

  onMount(async () => {
    const query = new URLSearchParams({ signal: 'logs', max_events: '50', wait_ms: '2000' });
    if (props.leader) query.set('group', group());
    try {
      const { events } = await apiFetch<{ events: CapturedEvent[] }>(`/api/v1/capture?${query}`);
      setLogs(events);
      if (events.length === 0) setState('none');
    } catch {
      setState('none');
    }
  });

  let latest = 0;
  async function look() {
    const now = staged();
    if (!now || logs().length === 0) return;
    latest += 1;
    const mine = latest;
    try {
      // Only what hides personal data, so that rules do not change these logs too.
      const { pii } = readToml(now.config_toml);
      const next = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: writeToml('', { pii: isTable(pii) ? pii : {} }),
          events: logs().map(({ service, severity, body, attributes }) => ({
            service,
            severity,
            body,
            fields: attributes,
          })),
          ...(props.leader ? { group: group() } : {}),
          iterations: 1,
        }),
      });
      if (mine !== latest) return;
      setReport(next);
      setState('ready');
    } catch {
      if (mine === latest) setState('none');
    }
  }
  let soon: number | undefined;
  createEffect(
    on([() => staged()?.config_toml, logs], () => {
      window.clearTimeout(soon);
      soon = window.setTimeout(() => void look(), PREVIEW_AFTER_MS);
    }),
  );
  onCleanup(() => window.clearTimeout(soon));

  // What was hidden when a log came in stays hidden here too.
  const isHidden = (d: PreviewEventDiff) => d.pii_redactions > 0 || HIDDEN.test(d.after_body);
  /** Logs in which something is hidden come first. */
  const samples = createMemo<PreviewEventDiff[]>(() => {
    const all = report()?.diffs ?? [];
    return [...all.filter(isHidden), ...all.filter((d) => !isHidden(d))];
  });
  const sample = () => samples()[shown() % Math.max(1, samples().length)];
  const changed = () => samples().filter(isHidden).length;

  return (
    <div class="part-split">
      <div class="part">
        <PartHead title="Personal data" text="Hidden before a log leaves your network." />
        <div class="card">
          <SwitchSetting
            title="Hide personal data"
            value={isOn()}
            disabled={!can('editor')}
            hint={needs('editor')}
            onChange={(v) =>
              put('personal-data', at('enabled'), v, false, `Personal data ${v ? 'hidden' : 'not hidden any more'}`)
            }
          />
          <PickSetting
            title="How"
            text="Take it out, or keep something to compare by."
            value={setting(at('default_action'), 'mask')}
            options={[
              ['mask', 'Black out'],
              ['sha256_hash', 'Same code for the same value'],
              ['ff1_encrypt', 'Encrypt, keep the form'],
              ['drop_field', 'Drop the whole field'],
            ]}
            disabled={!can('editor') || !isOn()}
            hint={needs('editor')}
            onChange={(v) => put('personal-data', at('default_action'), v, 'mask', 'How personal data is hidden')}
          />
          <Show when={setting(at('default_action'), 'mask') === 'ff1_encrypt'}>
            <TextSetting
              title="Key"
              text="The name of the variable that has it on each machine, with 32 or 64 hex digits."
              mono
              value={setting(at('ff1_key_env'), '')}
              placeholder="HALLOW_FF1_KEY"
              disabled={!can('editor') || !isOn()}
              hint={needs('editor')}
              onChange={(v) => put('personal-data', at('ff1_key_env'), v, '', 'Key for personal data')}
            />
          </Show>
        </div>

        <div class="card">
          <For each={KINDS}>
            {(k) => (
              <SwitchSetting
                title={k.title}
                text={hidden(k) > 0 ? `${number.format(hidden(k))} hidden since the start` : undefined}
                value={kindOn(k)}
                disabled={!can('editor') || !isOn()}
                hint={needs('editor')}
                onChange={(v) => turn(k, v)}
              />
            )}
          </For>
        </div>

        <div class="card">
          <PatternSetting
            rules={rules()}
            disabled={!can('editor') || !isOn()}
            onChange={(next, text) => put('personal-data', at('custom_rules'), next, [], text)}
          />
          <ListSetting
            title="Leave these fields alone"
            value={setting<string[]>(at('skip_fields'), ['trace_id', 'span_id'])}
            placeholder="order_id"
            disabled={!can('editor') || !isOn()}
            hint={needs('editor')}
            onChange={(v) =>
              put('personal-data', at('skip_fields'), v, ['trace_id', 'span_id'], 'Fields that are left alone')
            }
          />
        </div>
      </div>

      <section class="card part-look" aria-label="Your logs with these settings">
        <div class="card-head">
          <h3>Your logs with these settings</h3>
          <Show when={sample()}>{(s) => <span class="muted">{s().after_service}</span>}</Show>
        </div>
        <Show
          when={state() === 'ready' && sample()}
          fallback={
            <p class="muted card-body">
              {state() === 'waiting' ? 'Waiting for logs…' : 'No logs came in to show it on.'}
            </p>
          }
        >
          {(s) => (
            <div class="look">
              <code>
                <For each={pieces(s().after_body)}>
                  {(piece, i) => (i() % 2 === 1 ? <mark class="look-is">{piece}</mark> : piece)}
                </For>
              </code>
            </div>
          )}
        </Show>
        <Show when={state() === 'ready'}>
          <div class="look-foot">
            <span class="muted">
              Something is hidden in {changed()} of the last {samples().length} logs
            </span>
            <button type="button" class="btn btn-xs" onClick={() => setShown((n) => n + 1)}>
              Next
            </button>
          </div>
        </Show>
      </section>
    </div>
  );
}

/** Patterns that someone wrote, such as the one of a customer number */
function PatternSetting(props: {
  rules: TomlTable[];
  disabled: boolean;
  onChange: (next: TomlTable[], text: string) => void;
}) {
  const [adding, setAdding] = createSignal(false);
  const [wrong, setWrong] = createSignal('');
  function add(e: SubmitEvent & { currentTarget: HTMLFormElement }) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const [name, pattern] = ['name', 'pattern'].map((key) => String(data.get(key) ?? '').trim());
    if (!name || !pattern) return;
    if (props.rules.some((r) => r.name === name)) {
      setWrong('There is one with this name already.');
      return;
    }
    setWrong('');
    setAdding(false);
    props.onChange([...props.rules, { name, pattern }], `Pattern ${name} added`);
  }
  return (
    <>
      <Setting title="Your own patterns" text="For example a customer number.">
        <button
          type="button"
          class="btn btn-xs"
          disabled={props.disabled || adding()}
          title={needs('editor')}
          onClick={() => setAdding(true)}
        >
          Add a pattern
        </button>
      </Setting>
      <For each={props.rules}>
        {(r) => (
          <Setting title={String(r.name)} text={<code>{String(r.pattern)}</code>}>
            <button
              type="button"
              class="btn btn-xs btn-ghost"
              disabled={props.disabled}
              onClick={() =>
                props.onChange(
                  props.rules.filter((x) => x !== r),
                  `Pattern ${String(r.name)} removed`,
                )
              }
            >
              Remove
            </button>
          </Setting>
        )}
      </For>
      <Show when={adding()}>
        <form class="setting pattern-form" onSubmit={add}>
          <input
            name="name"
            class="input"
            required
            aria-label="Name"
            placeholder="Customer number"
            autocomplete="off"
            ref={(el) => queueMicrotask(() => el.focus())}
          />
          <input
            name="pattern"
            class="input mono"
            required
            aria-label="Regular expression"
            placeholder="CUST-[0-9]{8}"
            autocomplete="off"
            spellcheck={false}
          />
          <button type="submit" class="btn">
            Add
          </button>
          <button type="button" class="btn btn-ghost" onClick={() => setAdding(false)}>
            Cancel
          </button>
          <Show when={wrong()}>
            <p class="field-error" role="alert">
              {wrong()}
            </p>
          </Show>
        </form>
      </Show>
    </>
  );
}
