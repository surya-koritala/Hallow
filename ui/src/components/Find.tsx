import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import type { WorkerRow } from '../api';
import type { Connection } from '../connections';
import { go, PAGES, SECTIONS } from '../nav';
import { can } from '../session';
import { Icon, ICONS } from './ui';

interface Found {
  text: string;
  where: string;
  open: () => void;
}

const MOST = 9;

const [open, setOpen] = createSignal(false);
/** Opens the search for pages, settings, connections and machines. */
export const find = () => setOpen(true);

export default function Find(props: {
  leader: boolean;
  connections: Connection[];
  workers: WorkerRow[];
}) {
  let dialog: HTMLDialogElement | undefined;
  let field: HTMLInputElement | undefined;
  const [typed, setTyped] = createSignal('');
  const [picked, setPicked] = createSignal(0);

  const all = createMemo<Found[]>(() => {
    if (!open()) return [];
    const sections = SECTIONS.flatMap((s) => s.items).filter(
      (s) => (props.leader || !s.leader) && (!s.role || can(s.role)),
    );
    return [
      ...PAGES.map((p) => ({ text: p.title, where: 'Page', open: () => go(p.id) })),
      ...sections.map((s) => ({
        text: s.title,
        where: 'Settings',
        open: () => go('settings', s.id),
      })),
      ...props.connections.map((c) => ({
        text: c.name,
        where: 'Connection',
        open: () => go('connections', encodeURIComponent(c.name)),
      })),
      ...props.workers.map((w) => ({
        text: w.worker_id,
        where: 'Machine',
        open: () => go('machines', encodeURIComponent(w.worker_id)),
      })),
      ...sections.flatMap((s) =>
        s.has.map((text) => ({ text, where: s.title, open: () => go('settings', s.id) })),
      ),
    ];
  });

  const found = createMemo(() => {
    const words = typed().toLowerCase().split(/\s+/).filter(Boolean);
    const hits = all().filter((f) => {
      const text = `${f.text} ${f.where}`.toLowerCase();
      return words.every((w) => text.includes(w));
    });
    const first = words[0] ?? '';
    const rank = (f: Found) => (f.text.toLowerCase().startsWith(first) ? 0 : 1);
    return hits.sort((a, b) => rank(a) - rank(b)).slice(0, MOST);
  });

  function show() {
    if (dialog?.open) return;
    setTyped('');
    setPicked(0);
    dialog?.showModal();
    field?.focus();
  }
  createEffect(() => {
    if (open()) show();
  });
  onMount(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || !(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
      // Another dialog is open.
      if (document.querySelector('dialog:modal') && !dialog?.open) return;
      e.preventDefault();
      if (dialog?.open) dialog.close();
      else setOpen(true);
    };
    window.addEventListener('keydown', onKey);
    onCleanup(() => window.removeEventListener('keydown', onKey));
  });

  const take = (f: Found | undefined) => {
    if (!f) return;
    dialog?.close();
    f.open();
  };
  const move = (by: number) => {
    const n = found().length;
    if (n > 0) setPicked((picked() + by + n) % n);
  };

  return (
    <dialog
      ref={dialog}
      class="find"
      aria-label="Find anything"
      onClose={() => setOpen(false)}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <input
        ref={field}
        type="text"
        role="combobox"
        aria-expanded="true"
        aria-controls="find-list"
        aria-activedescendant={found().length > 0 ? `find-${picked()}` : undefined}
        aria-label="Find anything"
        placeholder="Find a page, a setting, a connection or a machine"
        autocomplete="off"
        spellcheck={false}
        value={typed()}
        onInput={(e) => {
          setTyped(e.currentTarget.value);
          setPicked(0);
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') move(1);
          else if (e.key === 'ArrowUp') move(-1);
          else if (e.key === 'Enter') take(found()[picked()]);
          else return;
          e.preventDefault();
        }}
      />
      <Show when={found().length > 0} fallback={<p class="muted">Nothing has that name.</p>}>
        <ul id="find-list" role="listbox">
          <For each={found()}>
            {(f, i) => (
              <li
                id={`find-${i()}`}
                role="option"
                aria-selected={i() === picked()}
                onPointerMove={() => setPicked(i())}
                onClick={() => take(f)}
              >
                {f.text}
                <span class="muted">{f.where}</span>
              </li>
            )}
          </For>
        </ul>
      </Show>
    </dialog>
  );
}

/** Opens the search. It stands at the top of the menu. */
export const FindButton = () => (
  <button type="button" class="find-btn" onClick={find}>
    <Icon path={ICONS.find} size={14} />
    Find anything
    <kbd>{/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd>
  </button>
);
