import { Show, createEffect, createSignal, onCleanup } from 'solid-js';
import { Icon, ICONS } from '../../components/ui';
import { can, needs } from '../../session';

interface Props {
  onOpenDlq: () => void;
  onOpenStored: () => void;
}

/** Page-level actions for saved and stored logs across all destinations. */
export default function MoreMenu(props: Props) {
  const [open, setOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;

  createEffect(() => {
    if (!open()) return;
    const onPointerDown = (e: PointerEvent) => {
      if (root && e.target instanceof Node && !root.contains(e.target)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    onCleanup(() => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    });
  });

  return (
    <div class="conn-more" ref={root}>
      <button
        type="button"
        class="btn"
        aria-haspopup="menu"
        aria-expanded={open()}
        onClick={() => setOpen((v) => !v)}
      >
        <Icon path={ICONS.more} size={14} />
        More
      </button>
      <Show when={open()}>
        <div class="conn-menu" role="menu" aria-label="More actions">
          <button
            type="button"
            role="menuitem"
            class="conn-menu-item"
            disabled={!can('operator')}
            title={needs('operator')}
            onClick={() => {
              setOpen(false);
              props.onOpenDlq();
            }}
          >
            Send saved logs again
          </button>
          <button
            type="button"
            role="menuitem"
            class="conn-menu-item"
            disabled={!can('operator')}
            title={needs('operator')}
            onClick={() => {
              setOpen(false);
              props.onOpenStored();
            }}
          >
            Send stored logs
          </button>
        </div>
      </Show>
    </div>
  );
}
