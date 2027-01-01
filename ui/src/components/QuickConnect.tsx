import { For, Show, createEffect, createSignal, on } from 'solid-js';
import { ApiError, apiFetch, type ConnectionTestResult } from '../api';
import {
  askChange,
  group,
  groups,
  loadGroups,
  loadSettings,
  notKept,
  planChange,
  sendChange,
  setGroup,
  type Settings,
} from '../changes';
import { withEntry } from '../connections';
import {
  certificateIn,
  connected,
  entryFor,
  fingerprintText,
  freeName,
  noAnswer,
  stepsOf,
  type Step,
  type Tool,
} from '../quick';
import { can, needs, whoami } from '../session';
import type { TomlTable } from '../toml';
import { ConnectorIcon } from './ConnectorIcon';
import { Icon, ICONS } from './ui';

interface Props {
  tool: Tool | null;
  /** Other settings to change together with it. */
  also?: (now: Settings) => Settings;
  onClose: () => void;
  onAllSettings: (tool: Tool, address: string) => void;
  onSent: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}

const EMPTY: Settings = { mode: 'standalone', version: 0, machines: 0, config_toml: '' };

export const StepMark = (props: { ok: boolean }) => (
  <svg class="step-mark" classList={{ bad: !props.ok }} viewBox="0 0 20 20" aria-hidden="true">
    <circle cx="10" cy="10" r="10" />
    <path d={props.ok ? 'M6 10.4 8.8 13 14 7.4' : 'M7 7l6 6M13 7l-6 6'} />
  </svg>
);

/** An address, a token and a test log. Everything else has a value that usually fits. */
export default function QuickConnect(props: Props) {
  let dialog: HTMLDialogElement | undefined;
  const [address, setAddress] = createSignal('');
  const [user, setUser] = createSignal('');
  const [token, setToken] = createSignal('');
  const [steps, setSteps] = createSignal<Step[]>([]);
  /** The settings that a test log arrived with. */
  const [works, setWorks] = createSignal<TomlTable | null>(null);
  /** A certificate that someone has to decide about. */
  const [unknown, setUnknown] = createSignal('');
  const [trusted, setTrusted] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  const onLeader = () => whoami()?.mode === 'leader';

  function forget() {
    setSteps([]);
    setWorks(null);
    setUnknown('');
  }

  createEffect(
    on(
      () => props.tool,
      (tool) => {
        if (!tool) return;
        forget();
        setTrusted('');
        setAddress(tool.sites?.[0].value ?? '');
        setUser('');
        setToken('');
        dialog?.showModal();
        void loadGroups().catch(() => {});
      },
    ),
  );

  const failed = (err: unknown) => {
    const more = err instanceof Error ? err.message : String(err);
    setSteps([...steps().filter((s) => s.ok), { ok: false, text: 'That did not work', more }]);
  };

  async function test(tool: Tool) {
    const [first, ...others] = tool.addresses(address());
    if (!first) return;
    setSteps([]);
    const attempt = async (endpoint: string) => {
      const entry = entryFor(tool, 'test', endpoint, {
        token: token(),
        user: user(),
        trusted: trusted(),
      });
      const settings = withEntry(EMPTY, 'test', entry).config_toml;
      const body = { kind: tool.id, endpoint, group: group(), name: '', settings };
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      return { endpoint, entry, res };
    };
    let best = await attempt(first);
    for (const other of others) {
      if (!noAnswer(best.res)) break;
      const next = await attempt(other);
      if (!noAnswer(next.res)) best = next;
    }
    setSteps(stepsOf(tool, best.endpoint, token().trim() !== '', best.res));
    setUnknown(certificateIn(best.res));
    setWorks(best.res.delivered ? best.entry : null);
  }

  async function start(tool: Tool, entry: TomlTable) {
    const change = (now: Settings) =>
      connected(props.also?.(now) ?? now, { ...entry, name: freeName(now, tool) });
    const send = async () => {
      const now = await loadSettings();
      const next = change(now);
      const plan = await planChange(next);
      if (plan.warnings.length > 0) return false;
      const done = await sendChange({
        ...next,
        based_on: plan.based_on,
        description: `Connected ${tool.name}`,
        ...(onLeader() ? { canary_pct: 100 } : { save: now.can_save === true }),
      });
      const problem = notKept(now, done);
      props.onNotify(problem || `Your logs go to ${tool.name} now`, problem !== '');
      return true;
    };
    const sent = await send().catch((err) => {
      // Someone else changed the settings in between.
      if (err instanceof ApiError && err.status === 409) return send();
      throw err;
    });
    dialog?.close();
    if (sent) props.onSent();
    else {
      askChange({
        title: `Send logs to ${tool.name}?`,
        change,
        description: `Connected ${tool.name}`,
        onSent: props.onSent,
      });
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const { tool } = props;
    if (!tool || busy()) return;
    setBusy(true);
    try {
      const entry = works();
      await (entry ? start(tool, entry) : test(tool));
    } catch (err) {
      failed(err);
    } finally {
      setBusy(false);
    }
  }

  function trust() {
    setTrusted(unknown());
    setUnknown('');
    (dialog?.querySelector('form') as HTMLFormElement | null)?.requestSubmit();
  }

  const typed = (set: (text: string) => void) => (e: { currentTarget: { value: string } }) => {
    set(e.currentTarget.value);
    forget();
    // The certificate belongs to the server.
    if (set === setAddress) setTrusted('');
  };

  const label = () => {
    if (busy()) return works() ? 'Starting…' : 'Sending a test log…';
    if (works()) return 'Start sending';
    return steps().length > 0 ? 'Try again' : 'Connect';
  };

  return (
    <dialog ref={dialog} aria-labelledby="qc-title" onClose={() => props.onClose()}>
      <Show when={props.tool}>
        {(tool) => (
          <form onSubmit={(e) => void submit(e)}>
            <div class="dlg-head dlg-head-tool">
              <ConnectorIcon kind={tool().id} size={40} />
              <h1 id="qc-title" class="conn-dlg-title">
                Connect {tool().name}
              </h1>
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                aria-label="Close"
                onClick={() => dialog?.close()}
              >
                <Icon path={ICONS.close} size={14} />
              </button>
            </div>
            <div class="dlg-body">
              <Show when={onLeader() && groups().length > 1}>
                <div class="field">
                  <label for="qc-group">Machines that send to it</label>
                  <select
                    id="qc-group"
                    class="select"
                    onChange={(e) => {
                      setGroup(e.currentTarget.value);
                      forget();
                    }}
                  >
                    <For each={groups()}>
                      {(g) => (
                        <option value={g.name} selected={g.name === group()}>
                          All of {g.name}
                        </option>
                      )}
                    </For>
                  </select>
                </div>
              </Show>
              <div class="field">
                <label for="qc-address">{tool().addressLabel}</label>
                <Show
                  when={tool().sites}
                  fallback={
                    <input
                      id="qc-address"
                      class="input mono"
                      required
                      autofocus
                      autocomplete="off"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder={tool().example}
                      value={address()}
                      onInput={typed(setAddress)}
                    />
                  }
                >
                  {(sites) => (
                    <select id="qc-address" class="select" onChange={typed(setAddress)}>
                      <For each={sites()}>
                        {(site) => (
                          <option value={site.value} selected={site.value === address()}>
                            {site.text}
                          </option>
                        )}
                      </For>
                    </select>
                  )}
                </Show>
              </div>
              <Show when={tool().userLabel}>
                <div class="field">
                  <label for="qc-user">{tool().userLabel} (optional)</label>
                  <input
                    id="qc-user"
                    class="input mono"
                    autocomplete="off"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    value={user()}
                    onInput={typed(setUser)}
                  />
                </div>
              </Show>
              <div class="field">
                <label for="qc-token">
                  {tool().tokenLabel}
                  {tool().open ? ' (optional)' : ''}
                </label>
                <input
                  id="qc-token"
                  class="input mono"
                  type="password"
                  required={!tool().open}
                  autocomplete="off"
                  value={token()}
                  onInput={typed(setToken)}
                />
                <span class="muted">{tool().where}</span>
              </div>

              <div role="status" aria-live="polite">
                <Show when={steps().length > 0}>
                  <ul class="steps">
                    <For each={steps()}>
                      {(step) => (
                        <li>
                          <StepMark ok={step.ok} />
                          <strong>{step.text}</strong>
                          <Show when={step.more}>
                            <span classList={{ 'step-help': !step.ok }}>{step.more}</span>
                          </Show>
                        </li>
                      )}
                    </For>
                  </ul>
                </Show>
              </div>
              <Show when={unknown()}>
                <div class="steps-trust">
                  <p>
                    If this is the SHA-256 fingerprint of your server, you can trust it. Hallow then
                    takes this one certificate and no other.
                  </p>
                  <code>{fingerprintText(unknown())}</code>
                  <button type="button" class="btn" disabled={busy()} onClick={trust}>
                    Trust this certificate
                  </button>
                </div>
              </Show>
            </div>
            <div class="dlg-foot dlg-foot-split">
              <button
                type="button"
                class="btn btn-ghost"
                onClick={() => {
                  const at = tool().addresses(address())[0] ?? '';
                  const chosen = tool();
                  dialog?.close();
                  props.onAllSettings(chosen, at);
                }}
              >
                All settings
              </button>
              <button
                type="submit"
                class="btn"
                classList={{ 'btn-primary': works() !== null || steps().length === 0 }}
                disabled={busy() || !can('editor')}
                title={needs('editor')}
              >
                {label()}
              </button>
            </div>
          </form>
        )}
      </Show>
    </dialog>
  );
}
