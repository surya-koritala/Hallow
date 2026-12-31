import { For, Show, createEffect, createSignal, on, onCleanup } from 'solid-js';
import { ApiError } from '../api';
import {
  askChange,
  asked,
  group,
  groups,
  loadGroups,
  loadSettings,
  machinesText,
  planChange,
  sendChange,
  setGroup,
  type Change,
  type Plan,
  type Settings,
} from '../changes';
import { can, needs } from '../session';
import { DiffCodeView } from './CodeView';

interface ChangeDialogProps {
  mode: () => 'leader' | 'standalone';
  onNotify: (msg: string, isError?: boolean) => void;
  onSent: () => void;
}

const SHARES = [100, 50, 25, 10];

const KINDS = { added: 'Added', changed: 'Changed', removed: 'Removed' };

/** Shows what a change does, and sends it. Every page that changes settings opens this. */
export default function ChangeDialog(props: ChangeDialogProps) {
  let dialog: HTMLDialogElement | undefined;
  let latest = 0;
  let timer: number | undefined;

  const [now, setNow] = createSignal<Settings | null>(null);
  const [change, setChange] = createSignal<Change>({});
  const [plan, setPlan] = createSignal<Plan | null>(null);
  const [service, setService] = createSignal('');
  const [share, setShare] = createSignal(100);
  const [note, setNote] = createSignal('');
  const [save, setSave] = createSignal(true);
  const [error, setError] = createSignal('');
  const [moved, setMoved] = createSignal(false);
  const [busy, setBusy] = createSignal(false);

  const leader = () => props.mode() === 'leader';
  const machines = () => plan()?.machines ?? 0;
  const nothing = () => plan()?.diff === '' && !now()?.canary_version;

  async function look() {
    const ask = asked();
    if (!ask) return;
    latest += 1;
    const mine = latest;
    try {
      const settings = await loadSettings();
      const change = typeof ask.change === 'function' ? ask.change(settings) : ask.change;
      const only = service().trim();
      const next = await planChange({ ...change, ...(only ? { service: only } : {}) });
      if (mine !== latest) return;
      setNow(settings);
      setChange(change);
      setPlan(next);
      setError('');
    } catch (err) {
      if (mine !== latest) return;
      setPlan(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  function lookSoon() {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => void look(), 300);
  }
  onCleanup(() => window.clearTimeout(timer));

  createEffect(
    on(asked, (ask) => {
      if (!ask) return;
      setNow(null);
      setPlan(null);
      setChange(typeof ask.change === 'function' ? {} : ask.change);
      setService('');
      setShare(100);
      setNote(ask.description ?? '');
      setSave(true);
      setError('');
      setMoved(false);
      dialog?.showModal();
      void loadGroups().then(look, look);
    }),
  );

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const ask = asked();
    const seen = plan();
    if (!ask || !seen) return;
    setBusy(true);
    try {
      const done = await sendChange({
        ...change(),
        ...(service().trim() ? { service: service().trim() } : {}),
        based_on: seen.based_on,
        ...(leader()
          ? { description: note().trim(), canary_pct: share() }
          : { save: save() && now()?.can_save === true }),
      });
      dialog?.close();
      if (done.save_error) {
        props.onNotify(`It runs now, but it was not saved: ${done.save_error}`, true);
      } else if (!leader()) {
        props.onNotify(done.saved ? 'It runs now, and it is saved' : 'It runs now');
      } else if (share() < 100 && machines() > 1) {
        props.onNotify(
          `Version ${done.version} is on ${share()}% of ${group()}. Send it to the rest under Fleet.`,
        );
      } else {
        props.onNotify(`Version ${done.version} is on its way to ${machinesText(machines())}`);
      }
      ask.onSent?.(done);
      props.onSent();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setMoved(true);
        await look();
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  }

  function goBack() {
    const back = asked()?.back;
    dialog?.close();
    back?.();
  }

  const sendText = () => {
    if (busy()) return 'Sending…';
    if (!leader()) return now()?.can_save && save() ? 'Save' : 'Use now';
    if (machines() < 2) return 'Send';
    return share() === 100 ? `Send to ${machines()} machines` : `Send to ${share()}% first`;
  };

  return (
    <dialog
      ref={dialog}
      class="dlg-wide"
      aria-labelledby="dlg-change-title"
      onClose={() => askChange(null)}
    >
      <form onSubmit={(e) => void submit(e)}>
        <h1 id="dlg-change-title" class="dlg-head">
          {asked()?.title}
        </h1>
        <div class="dlg-body change-body">
          <Show when={leader() || change().pack}>
            <div class="change-fields">
              <Show when={leader()}>
                <div class="field">
                  <label for="ch-group">Group</label>
                  <select
                    id="ch-group"
                    class="select"
                    disabled={
                      asked()?.oneGroup || asked()?.seen !== undefined || change().version !== undefined
                    }
                    onChange={(e) => {
                      setGroup(e.currentTarget.value);
                      void look();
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
                </div>
              </Show>
              <Show when={leader() && machines() > 1}>
                <div class="field">
                  <label for="ch-share">Send to</label>
                  <select
                    id="ch-share"
                    class="select"
                    value={share()}
                    onChange={(e) => setShare(Number(e.currentTarget.value))}
                  >
                    <For each={SHARES}>
                      {(pct) => (
                        <option value={pct}>
                          {pct === 100 ? 'All machines at once' : `${pct}% of them first`}
                        </option>
                      )}
                    </For>
                  </select>
                </div>
              </Show>
              <Show when={change().pack}>
                <div class="field">
                  <label for="ch-service">Only for this service</label>
                  <input
                    id="ch-service"
                    class="input"
                    placeholder="All services"
                    title="For example web, or web* for all that start with web"
                    autocomplete="off"
                    spellcheck={false}
                    value={service()}
                    onInput={(e) => {
                      setService(e.currentTarget.value);
                      lookSoon();
                    }}
                  />
                </div>
              </Show>
              <Show when={leader() && change().version === undefined}>
                <div class="field change-note">
                  <label for="ch-note">What is it for?</label>
                  <input
                    id="ch-note"
                    class="input"
                    placeholder="Stands next to the version"
                    value={note()}
                    onInput={(e) => setNote(e.currentTarget.value)}
                  />
                </div>
              </Show>
            </div>
          </Show>

          <div aria-live="polite" class="change-live">
            <Show when={error()}>
              <p class="alert-inline">{error()}</p>
            </Show>
            <Show when={moved() && asked()?.seen === undefined}>
              <p class="note-warn">
                Someone changed the settings while this was open. This is what your change does now.
              </p>
            </Show>
            <Show
              when={
                asked()?.seen !== undefined && plan() !== null && plan()?.based_on !== asked()?.seen
              }
            >
              <p class="note-warn">
                The settings changed while you were writing. Sending yours takes those changes back
                out. Look for lines below that you did not write.
              </p>
            </Show>
            <Show
              when={plan()}
              fallback={
                <Show when={!error()}>
                  <p class="muted">Working out what changes…</p>
                </Show>
              }
            >
              {(p) => (
                <>
                  <For each={p().warnings}>{(text) => <p class="note-warn">{text}</p>}</For>
                  <Show
                    when={p().diff !== ''}
                    fallback={<p>These are already the settings. Nothing changes.</p>}
                  >
                    <ul class="change-list">
                      <For each={p().changes}>
                        {(c) => (
                          <li>
                            <span class="tag">{KINDS[c.kind]}</span>
                            <span>
                              <strong>{c.what}</strong> <span class="muted">{c.detail}</span>
                            </span>
                          </li>
                        )}
                      </For>
                      <For each={p().kept}>
                        {(text) => (
                          <li>
                            <span class="tag">Kept</span>
                            <span class="muted">{text}</span>
                          </li>
                        )}
                      </For>
                    </ul>
                    <DiffCodeView diff={p().diff} />
                  </Show>
                </>
              )}
            </Show>
          </div>

          <Show when={!leader() && now()}>
            {(s) => (
              <Show
                when={s().can_save}
                fallback={
                  <p class="muted">
                    {s().path
                      ? `Hallow may not write ${s().path}, so this is gone after a restart.`
                      : 'Hallow runs without a settings file, so this is gone after a restart.'}
                  </p>
                }
              >
                <label class="choice">
                  <input
                    type="checkbox"
                    checked={save()}
                    onChange={(e) => setSave(e.currentTarget.checked)}
                  />
                  <span>
                    <strong>Keep it after a restart</strong>
                    <span class="muted">
                      Saves it to {s().path}. The file from before stays next to it.
                    </span>
                  </span>
                </label>
              </Show>
            )}
          </Show>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn" onClick={goBack}>
            {asked()?.back ? 'Back' : 'Cancel'}
          </button>
          <button
            type="submit"
            class="btn btn-primary"
            disabled={!can('editor') || busy() || !plan() || nothing()}
            title={needs('editor')}
          >
            {sendText()}
          </button>
        </div>
      </form>
    </dialog>
  );
}
