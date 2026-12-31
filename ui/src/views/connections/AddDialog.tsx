import { For, Show, createEffect, createMemo, createSignal, onMount } from 'solid-js';
import {
  CONNECTOR_CATALOG,
  ConnectorIcon,
  type ConnectorInfo,
} from '../../components/ConnectorIcon';
import { closeOutside } from '../../components/dialogs';
import { Icon, ICONS } from '../../components/ui';

interface Props {
  open: boolean;
  onClose: () => void;
  onPick: (info: ConnectorInfo) => void;
}

const DESTINATIONS = CONNECTOR_CATALOG.filter((c) => c.category === 'destination');
const SOURCES = CONNECTOR_CATALOG.filter((c) => c.category === 'source');

function matches(c: ConnectorInfo, q: string): boolean {
  if (!q) return true;
  return (
    c.name.toLowerCase().includes(q) ||
    c.shortName.toLowerCase().includes(q) ||
    c.id.toLowerCase().includes(q) ||
    c.protocol.toLowerCase().includes(q) ||
    c.summary.toLowerCase().includes(q)
  );
}

/** Dialog with one search field and all tools and sources grouped by direction. */
export default function AddDialog(props: Props) {
  let dialog: HTMLDialogElement | undefined;
  let searchInput: HTMLInputElement | undefined;
  const [query, setQuery] = createSignal('');

  onMount(() => {
    if (dialog) closeOutside(dialog);
  });

  createEffect(() => {
    if (props.open) {
      setQuery('');
      if (dialog && !dialog.open) dialog.showModal();
      queueMicrotask(() => searchInput?.focus());
    } else if (dialog?.open) {
      dialog.close();
    }
  });

  const q = () => query().trim().toLowerCase();
  const destinations = createMemo(() => DESTINATIONS.filter((c) => matches(c, q())));
  const sources = createMemo(() => SOURCES.filter((c) => matches(c, q())));

  function pick(info: ConnectorInfo) {
    dialog?.close();
    props.onPick(info);
  }

  return (
    <dialog
      ref={dialog}
      class="add-dlg"
      aria-labelledby="add-conn-title"
      onClose={() => props.onClose()}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div class="add-head">
        <h1 id="add-conn-title">Add connection</h1>
        <button
          type="button"
          class="btn btn-ghost btn-xs btn-icon"
          aria-label="Close"
          onClick={() => dialog?.close()}
        >
          <Icon path={ICONS.close} size={14} />
        </button>
      </div>

      <div class="add-search-wrap">
        <div class="add-search">
          <Icon path={ICONS.find} size={14} />
          <input
            ref={searchInput}
            type="search"
            class="conn-filter-input"
            aria-label="Search tools and sources"
            placeholder="Search tools and sources"
            autocomplete="off"
            autocorrect="off"
            autocapitalize="none"
            spellcheck={false}
            value={query()}
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
        </div>
      </div>

      <div class="add-body">
        <Show
          when={destinations().length > 0 || sources().length > 0}
          fallback={<p class="empty">No tool or source matches "{query().trim()}".</p>}
        >
          <Show when={destinations().length > 0}>
            <section class="add-group" aria-labelledby="add-dests-head">
              <h2 id="add-dests-head" class="add-group-title">
                Send logs to
              </h2>
              <div class="add-grid">
                <For each={destinations()}>
                  {(c) => (
                    <button type="button" class="add-item" onClick={() => pick(c)}>
                      <ConnectorIcon kind={c.id} size={24} />
                      <span class="add-item-meta">
                        <span class="add-item-name">{c.name}</span>
                        <span class="add-item-desc">{c.summary}</span>
                      </span>
                    </button>
                  )}
                </For>
              </div>
            </section>
          </Show>

          <Show when={sources().length > 0}>
            <section class="add-group" aria-labelledby="add-sources-head">
              <h2 id="add-sources-head" class="add-group-title">
                Get logs from
              </h2>
              <div class="add-grid">
                <For each={sources()}>
                  {(c) => (
                    <button type="button" class="add-item" onClick={() => pick(c)}>
                      <ConnectorIcon kind={c.id} size={24} />
                      <span class="add-item-meta">
                        <span class="add-item-name">{c.name}</span>
                        <span class="add-item-desc">{c.summary}</span>
                      </span>
                    </button>
                  )}
                </For>
              </div>
            </section>
          </Show>
        </Show>
      </div>
    </dialog>
  );
}
