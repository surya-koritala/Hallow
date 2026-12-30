import { For, Show, createEffect, createMemo, createSignal, on } from 'solid-js';
import { apiFetch } from '../api';
import {
  group,
  loadGroups,
  loadSettings,
  notKept,
  planChange,
  sendChange,
  type Settings,
} from '../changes';
import { addMachine } from '../components/AddMachine';
import { CopyButton } from '../components/CodeView';
import { CONNECTOR_CATALOG, ConnectorIcon } from '../components/ConnectorIcon';
import { TOOLS, type Tool } from '../quick';
import { can, needs } from '../session';
import {
  aboutLock,
  aboutOf,
  isRead,
  listOf,
  rateText,
  titleOf,
  UNLOCK,
  withSources,
  type Found,
  type Look,
} from '../start';

interface Props {
  onLeader: boolean;
  /** Machines that report to the leader. */
  machines: number;
  onConnect: (tool: Tool, also: (now: Settings) => Settings) => void;
  onOpen: (page: 'destinations' | 'tail') => void;
  onNotify: (text: string, isError?: boolean) => void;
}

const TOOLS_IN_CATALOG = CONNECTOR_CATALOG.filter((c) => c.category === 'destination').length;

/** The first page while logs go nowhere: what there is to read, and where it can go. */
export default function StartView(props: Props) {
  const [look, setLook] = createSignal<Look | null>(null);
  const [now, setNow] = createSignal<Settings | null>(null);
  const [left, setLeft] = createSignal<string[]>([]);
  const [error, setError] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  const noMachine = createMemo(() => props.onLeader && props.machines === 0);

  async function search() {
    if (noMachine()) return;
    setError('');
    setLook(null);
    try {
      await loadGroups();
      const body = JSON.stringify(props.onLeader ? { group: group() } : {});
      const [settings, seen] = await Promise.all([
        loadSettings(),
        apiFetch<Look>('/api/v1/found', { method: 'POST', body }),
      ]);
      setNow(settings);
      setLook(seen);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }
  // (again when the first machine is here)
  createEffect(on(noMachine, () => void search()));

  const found = () => look()?.found ?? [];
  const reads = (f: Found) => {
    const settings = now();
    return settings !== null && isRead(settings, f);
  };
  const locked = () => found().filter((f) => f.locked && !reads(f));
  const chosen = () => found().filter((f) => !f.locked && !reads(f) && !left().includes(f.id));
  const isReading = () => found().some(reads);

  const also = (settings: Settings): Settings => {
    const seen = look();
    return seen ? withSources(settings, seen, chosen()) : settings;
  };

  const headline = () => {
    if (noMachine()) return 'Add your first machine.';
    if (error()) return 'Hallow could not look for logs.';
    if (!look()) return 'Looking for logs…';
    if (found().length === 0) return 'No logs found here yet.';
    const kinds = `${found().length} ${found().length === 1 ? 'kind' : 'kinds'} of logs`;
    return `Hallow found ${kinds}${props.onLeader ? ` on ${look()?.tested_by}` : ' here'}.`;
  };
  const below = () => {
    if (noMachine()) return 'You get one command to run on it. It shows up here by itself.';
    if (error()) return error();
    if (!look()) return '';
    if (found().length === 0) return 'Choose a source, or let your programs send their logs here.';
    if (isReading()) return 'Hallow reads them already. Choose where they go.';
    return 'Nothing has been sent anywhere yet. You decide.';
  };

  function toggle(f: Found, on: boolean) {
    setLeft((ids) => (on ? ids.filter((id) => id !== f.id) : [...ids, f.id]));
  }

  async function keepHere() {
    setBusy(true);
    try {
      const settings = await loadSettings();
      const next = also(settings);
      const change = { mode: 'replace' as const, config_toml: next.config_toml };
      const plan = await planChange(change);
      const done = await sendChange({
        ...change,
        based_on: plan.based_on,
        description: 'Reads the logs of this machine',
        ...(props.onLeader ? { canary_pct: 100 } : { save: settings.can_save === true }),
      });
      const problem = notKept(settings, done);
      if (problem) props.onNotify(problem, true);
      props.onOpen('tail');
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="first">
      <header>
        <h2>{headline()}</h2>
        <p>{below()}</p>
        <Show when={noMachine()}>
          <button
            type="button"
            class="btn btn-primary"
            disabled={!can('admin')}
            title={needs('admin')}
            onClick={addMachine}
          >
            Add a machine
          </button>
        </Show>
        <Show when={error()}>
          <button type="button" class="btn" onClick={() => void search()}>
            Look again
          </button>
        </Show>
        <Show when={look() && found().length === 0}>
          <button type="button" class="btn btn-primary" onClick={() => props.onOpen('destinations')}>
            All sources
          </button>
        </Show>
      </header>

      <Show when={found().length > 0}>
        <div class="first-grid">
          <section aria-labelledby="first-read">
            <h3 id="first-read">Read these</h3>
            <ul class="first-found">
              <For each={found()}>
                {(f) => (
                  <li>
                    <label>
                      <input
                        type="checkbox"
                        checked={reads(f) || (!f.locked && !left().includes(f.id))}
                        disabled={reads(f) || f.locked}
                        onChange={(e) => toggle(f, e.currentTarget.checked)}
                      />
                      <span>
                        <strong>{titleOf(f)}</strong>
                        <span class="muted">{aboutOf(f)}</span>
                      </span>
                      <span class="muted">{f.locked && !reads(f) ? 'locked' : rateText(f)}</span>
                    </label>
                  </li>
                )}
              </For>
            </ul>
            <Show when={locked().length > 0}>
              <div class="first-locked">
                <p>
                  Only root may read {listOf(locked().map((f) => aboutLock(f)))}.{' '}
                  {look()?.is_service
                    ? 'To add them, run this on the machine. Hallow can then read every file on it, and still change none.'
                    : 'To add them, start Hallow with sudo.'}
                </p>
                <Show when={look()?.is_service}>
                  <div class="secret">
                    <pre>{UNLOCK}</pre>
                    <CopyButton text={() => UNLOCK} label="Copy" />
                  </div>
                </Show>
                <button type="button" class="btn btn-xs" onClick={() => void search()}>
                  Look again
                </button>
              </div>
            </Show>
          </section>

          <section aria-labelledby="first-send">
            <h3 id="first-send">Send them to</h3>
            <div class="first-tools">
              <For each={TOOLS}>
                {(tool) => (
                  <button
                    type="button"
                    disabled={!can('editor')}
                    title={needs('editor')}
                    onClick={() => props.onConnect(tool, also)}
                  >
                    <ConnectorIcon kind={tool.id} size={40} />
                    {tool.name}
                  </button>
                )}
              </For>
              <button type="button" class="first-all" onClick={() => props.onOpen('destinations')}>
                <strong>{TOOLS_IN_CATALOG}</strong>
                All tools
              </button>
            </div>
            <Show when={!isReading()}>
              <div class="first-keep">
                <div>
                  <strong>Just keep them here for now</strong>
                  <span class="muted">
                    {look()?.archive
                      ? 'Search them and try rules. Nothing leaves this machine.'
                      : 'Watch them live and try rules. Nothing leaves this machine.'}
                  </span>
                </div>
                <button
                  type="button"
                  class="btn btn-primary"
                  disabled={busy() || chosen().length === 0 || !can('editor')}
                  title={needs('editor')}
                  onClick={() => void keepHere()}
                >
                  {busy() ? 'Starting…' : 'Start'}
                </button>
              </div>
            </Show>
          </section>
        </div>
      </Show>
    </div>
  );
}
