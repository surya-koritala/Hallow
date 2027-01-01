import { createSignal } from 'solid-js';

export type Theme = 'dark' | 'light' | 'system';

const NAME = 'color-scheme';

function stored(): Theme {
  try {
    const v = localStorage.getItem(NAME);
    if (v === 'light' || v === 'system') return v;
  } catch {
    // The browser keeps nothing.
  }
  return 'dark';
}

const [theme, set] = createSignal<Theme>(stored());
export { theme };

function show(next: Theme) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) meta.content = next === 'system' ? 'light dark' : next;
  set(next);
}

export function setTheme(next: Theme) {
  show(next);
  try {
    localStorage.setItem(NAME, next);
  } catch {
    // The browser keeps nothing.
  }
}

/** Other tabs follow. */
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (e) => {
    if (e.key === NAME) show(stored());
  });
}
