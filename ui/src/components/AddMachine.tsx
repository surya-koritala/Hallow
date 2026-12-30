import { For, Show, createEffect, createSignal, on, onCleanup } from 'solid-js';
import { apiFetch, type WorkerRow } from '../api';
import { group, groups, loadGroups } from '../changes';
import { forKubernetes, forServer } from '../machines';
import { CopyButton } from './CodeView';

const PLACES = [
  { id: 'server', title: 'Linux or macOS', commands: forServer },
  { id: 'kubernetes', title: 'Kubernetes, on every node', commands: forKubernetes },
] as const;

const LOOK_EVERY_MS = 3000;
/** The choice for a group that is not there yet. No group can have this name. */
const NEW = '+';

const [isOpen, setOpen] = createSignal(false);

/** Show what to run on a new machine. */
export const addMachine = () => setOpen(true);

const names = async () =>
  (await apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers')).workers.map((w) => w.worker_id);

/** Makes a key, shows the commands with it, and waits until the machine is here. */
export default function AddMachine() {
  const [place, setPlace] = createSignal<string>(PLACES[0].id);
  const [to, setTo] = createSignal('');
  const [newGroup, setNewGroup] = createSignal('');
  const [key, setKey] = createSignal('');
  const [arrived, setArrived] = createSignal<string[]>([]);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal('');
  let dialog: HTMLDialogElement | undefined;
  let before: string[] = [];

  const commands = () =>
    (PLACES.find((p) => p.id === place()) ?? PLACES[0]).commands(location.origin, to(), key());

  // (only when it opens: a new group changes the list and must not start the form again)
  createEffect(
    on(isOpen, (open) => {
      if (!open) return;
      setKey('');
      setError('');
      setNewGroup('');
      setArrived([]);
      setTo('');
      void loadGroups().then(() => setTo((chosen) => chosen || group()));
      dialog?.showModal();
    }),
  );

  createEffect(() => {
    if (!key()) return;
    const timer = window.setInterval(async () => {
      const now = await names().catch(() => before);
      setArrived(now.filter((name) => !before.includes(name)));
    }, LOOK_EVERY_MS);
    onCleanup(() => window.clearInterval(timer));
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      before = await names();
      if (to() === NEW) {
        const name = newGroup().trim();
        await apiFetch('/api/v1/groups', { method: 'POST', body: JSON.stringify({ name }) });
        await loadGroups();
        setTo(name);
      }
      const made = await apiFetch<{ key: string }>('/api/v1/keys', {
        method: 'POST',
        body: JSON.stringify({ name: `Machines of ${to()}`, role: 'machine', groups: [to()], days: 0 }),
      });
      setKey(made.key);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function closed() {
    setKey('');
    setOpen(false);
  }

  return (
    <dialog ref={dialog} aria-labelledby="dlg-machine-title" onClose={closed}>
      <form onSubmit={(e) => void submit(e)}>
        <h1 id="dlg-machine-title" class="dlg-head">
          Add a machine
        </h1>
        <div class="dlg-body">
          <Show
            when={key()}
            fallback={
              <div class="two-col">
                <div class="field">
                  <label for="am-place">Where it runs</label>
                  <select
                    id="am-place"
                    class="select"
                    value={place()}
                    onChange={(e) => setPlace(e.currentTarget.value)}
                  >
                    <For each={PLACES}>{(p) => <option value={p.id}>{p.title}</option>}</For>
                  </select>
                </div>
                <div class="field">
                  <label for="am-group">Group</label>
                  <select
                    id="am-group"
                    class="select"
                    onChange={(e) => setTo(e.currentTarget.value)}
                  >
                    <For each={groups()}>
                      {(g) => (
                        <option value={g.name} selected={g.name === to()}>
                          {g.name}
                        </option>
                      )}
                    </For>
                    <option value={NEW} selected={to() === NEW}>
                      A new group
                    </option>
                  </select>
                  <span class="muted">Machines of a group get the same settings.</span>
                </div>
                <Show when={to() === NEW}>
                  <div class="field">
                    <label for="am-new">Name of the new group</label>
                    <input
                      id="am-new"
                      class="input"
                      required
                      placeholder="payments"
                      value={newGroup()}
                      onInput={(e) => setNewGroup(e.currentTarget.value)}
                    />
                  </div>
                </Show>
              </div>
            }
          >
            <p class="muted">
              Run this on the machine. It has a key that is shown only now, and it works for every
              machine of {to()}.
            </p>
            <div class="secret">
              <pre>{commands()}</pre>
              <CopyButton text={commands} label="Copy" />
            </div>
            <p class="row" role="status">
              <span class={`dot ${arrived().length > 0 ? 'dot-ok' : 'dot-muted'}`} />
              {arrived().length > 0
                ? `${arrived().join(', ')} ${arrived().length === 1 ? 'is' : 'are'} here.`
                : 'Waiting for the machine to report.'}
            </p>
          </Show>
          <Show when={error()}>
            <p class="alert-inline" role="alert">
              {error()}
            </p>
          </Show>
        </div>
        <div class="dlg-foot">
          <Show
            when={key()}
            fallback={
              <>
                <button type="button" class="btn" onClick={() => dialog?.close()}>
                  Cancel
                </button>
                <button type="submit" class="btn btn-primary" disabled={busy() || !to()}>
                  Show the commands
                </button>
              </>
            }
          >
            <button type="button" class="btn btn-primary" onClick={() => dialog?.close()}>
              Done
            </button>
          </Show>
        </div>
      </form>
    </dialog>
  );
}
