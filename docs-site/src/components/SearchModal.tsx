import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show } from 'solid-js';
import { SEARCH_INDEX, type PageId, type SearchEntry } from '../data/nav';

interface SearchModalProps {
  open: boolean;
  onClose: () => void;
  onSelect: (page: PageId, anchor?: string) => void;
}

export function SearchModal(props: SearchModalProps) {
  let dialogRef: HTMLDialogElement | undefined;
  let inputRef: HTMLInputElement | undefined;

  const [query, setQuery] = createSignal('');
  const [activeIdx, setActiveIdx] = createSignal(0);

  const results = createMemo<SearchEntry[]>(() => {
    const q = query().trim().toLowerCase();
    if (!q) return SEARCH_INDEX.slice(0, 8);
    const terms = q.split(/\s+/).filter(Boolean);
    return SEARCH_INDEX.filter((entry) => {
      const hay = `${entry.category} ${entry.title} ${entry.summary} ${entry.keywords}`.toLowerCase();
      return terms.every((t) => hay.includes(t));
    });
  });

  createEffect(() => {
    const list = results();
    if (activeIdx() >= list.length) {
      setActiveIdx(0);
    }
  });

  createEffect(() => {
    const dialog = dialogRef;
    if (!dialog) return;
    if (props.open) {
      if (!dialog.open) {
        dialog.showModal();
      }
      queueMicrotask(() => inputRef?.focus());
    } else if (dialog.open) {
      dialog.close();
    }
  });

  onMount(() => {
    const dialog = dialogRef;
    if (!dialog) return;

    const onDialogClose = () => {
      dialog.returnValue = '';
      setQuery('');
      setActiveIdx(0);
      props.onClose();
    };
    dialog.addEventListener('close', onDialogClose);

    // Light-dismiss fallback for browsers without <dialog closedby="any"> (e.g. Safari)
    let cleanupFallback: (() => void) | undefined;
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const isOutside = (e: PointerEvent) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOutside = false;
      const onDown = (e: PointerEvent) => {
        pressedOutside = isOutside(e);
      };
      const onUp = (e: PointerEvent) => {
        if (pressedOutside && isOutside(e)) {
          dialog.close();
        }
        pressedOutside = false;
      };
      dialog.addEventListener('pointerdown', onDown);
      dialog.addEventListener('pointerup', onUp);
      cleanupFallback = () => {
        dialog.removeEventListener('pointerdown', onDown);
        dialog.removeEventListener('pointerup', onUp);
      };
    }

    onCleanup(() => {
      dialog.removeEventListener('close', onDialogClose);
      cleanupFallback?.();
    });
  });

  function choose(entry: SearchEntry) {
    dialogRef?.close();
    props.onSelect(entry.page, entry.anchor);
  }

  function onInputKeyDown(e: KeyboardEvent) {
    const list = results();
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (list.length > 0) setActiveIdx((activeIdx() + 1) % list.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (list.length > 0) setActiveIdx((activeIdx() - 1 + list.length) % list.length);
    } else if (e.key === 'Enter' && !e.isComposing) {
      const target = list[activeIdx()];
      if (target) {
        e.preventDefault();
        choose(target);
      }
    }
  }

  return (
    <dialog
      ref={dialogRef}
      class="search-dialog"
      aria-labelledby="search-dialog-title"
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div class="search-shell">
        <h1 id="search-dialog-title" class="sr-only">
          Search Hallow Documentation
        </h1>
        <div class="search-input-row">
          <svg class="search-icon" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <circle cx="7" cy="7" r="4.75" stroke="currentColor" stroke-width="1.5" />
            <path d="M10.75 10.75L14 14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
          </svg>
          <input
            ref={inputRef}
            type="search"
            class="search-input"
            placeholder="Search guides, CLI flags, benchmarks, TOML keys…"
            aria-label="Search Hallow documentation"
            autofocus
            value={query()}
            onInput={(e) => setQuery(e.currentTarget.value)}
            onKeyDown={onInputKeyDown}
          />
          <button
            type="button"
            class="search-close-btn"
            aria-label="Close search"
            onClick={() => dialogRef?.close()}
          >
            Esc
          </button>
        </div>

        <div class="search-results" role="listbox" aria-label="Search results">
          <Show
            when={results().length > 0}
            fallback={
              <div class="search-empty">
                No matching sections for <code>{query()}</code>. Try <code>cribl</code>, <code>vector</code>,{' '}
                <code>512 MiB</code>, <code>wal</code>, or <code>fuzz</code>.
              </div>
            }
          >
            <For each={results()}>
              {(entry, idx) => (
                <button
                  type="button"
                  role="option"
                  aria-selected={activeIdx() === idx() ? 'true' : 'false'}
                  class="search-item"
                  classList={{ active: activeIdx() === idx() }}
                  onMouseEnter={() => setActiveIdx(idx())}
                  onClick={() => choose(entry)}
                >
                  <div class="search-item-head">
                    <span class="search-item-title">{entry.title}</span>
                    <span class="search-item-cat">{entry.category}</span>
                  </div>
                  <p class="search-item-summary">{entry.summary}</p>
                </button>
              )}
            </For>
          </Show>
        </div>

        <div class="search-footer">
          <span>
            <kbd>↑</kbd> <kbd>↓</kbd> navigate · <kbd>↵</kbd> open · <kbd>Esc</kbd> close
          </span>
          <span>Offline instant index · {SEARCH_INDEX.length} sections</span>
        </div>
      </div>
    </dialog>
  );
}
