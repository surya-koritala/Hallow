import { For, Show, createEffect, createSignal, onCleanup } from 'solid-js';
import { Portal } from 'solid-js/web';
import { Icon, ICONS } from '../../components/ui';

export interface MoreItem {
  label: string;
  danger?: boolean;
  disabled?: boolean;
  hint?: string;
  onClick: () => void;
}

/** Small accessible row menu that renders above overflow-clipped tables. */
export default function MoreMenu(props: { label: string; items: MoreItem[] }) {
  const [open, setOpen] = createSignal(false);
  const [pos, setPos] = createSignal<{ top: number; right: number }>({ top: 0, right: 0 });
  let trigger: HTMLButtonElement | undefined;
  let menu: HTMLDivElement | undefined;

  function place() {
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const estHeight = props.items.length * 34 + 10;
    const top =
      window.innerHeight - rect.bottom < estHeight && rect.top > estHeight
        ? Math.max(8, rect.top - estHeight - 4)
        : rect.bottom + 4;
    const right = Math.max(8, window.innerWidth - rect.right);
    setPos({ top, right });
  }

  function close(restoreFocus = false) {
    setOpen(false);
    if (restoreFocus) trigger?.focus();
  }

  function toggle(e: MouseEvent) {
    e.stopPropagation();
    if (open()) {
      close();
    } else {
      place();
      setOpen(true);
      queueMicrotask(() => {
        const first = menu?.querySelector<HTMLButtonElement>('button:not(:disabled)');
        first?.focus();
      });
    }
  }

  createEffect(() => {
    if (!open()) return;
    const onPointerDown = (e: PointerEvent) => {
      const t = e.target;
      if (t instanceof Node && (menu?.contains(t) || trigger?.contains(t))) return;
      close();
    };
    const onDismiss = () => close();
    window.addEventListener('pointerdown', onPointerDown, true);
    window.addEventListener('scroll', onDismiss, true);
    window.addEventListener('resize', onDismiss);
    onCleanup(() => {
      window.removeEventListener('pointerdown', onPointerDown, true);
      window.removeEventListener('scroll', onDismiss, true);
      window.removeEventListener('resize', onDismiss);
    });
  });

  function onMenuKeyDown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      close(true);
      return;
    }
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') {
      return;
    }
    const items = [...(menu?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? [])];
    if (items.length === 0) return;
    e.preventDefault();
    const cur = items.indexOf(document.activeElement as HTMLButtonElement);
    const next =
      e.key === 'Home'
        ? 0
        : e.key === 'End'
          ? items.length - 1
          : e.key === 'ArrowDown'
            ? (cur + 1) % items.length
            : (cur - 1 + items.length) % items.length;
    items[next]?.focus();
  }

  return (
    <>
      <button
        ref={trigger}
        type="button"
        class="btn btn-ghost btn-xs btn-icon"
        aria-label={props.label}
        aria-haspopup="menu"
        aria-expanded={open()}
        onClick={toggle}
      >
        <Icon path={ICONS.more} size={14} />
      </button>
      <Show when={open()}>
        <Portal>
          <div
            ref={menu}
            class="more-menu"
            role="menu"
            aria-label={props.label}
            style={{ top: `${pos().top}px`, right: `${pos().right}px` }}
            onKeyDown={onMenuKeyDown}
            onClick={(e) => e.stopPropagation()}
          >
            <For each={props.items}>
              {(item) => (
                <button
                  type="button"
                  role="menuitem"
                  class="more-menu-item"
                  classList={{ 'is-danger': item.danger }}
                  disabled={item.disabled}
                  title={item.hint}
                  onClick={() => {
                    close();
                    item.onClick();
                  }}
                >
                  {item.label}
                </button>
              )}
            </For>
          </div>
        </Portal>
      </Show>
    </>
  );
}
