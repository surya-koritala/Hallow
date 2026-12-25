import { createSignal } from 'solid-js';

export type ResolvedTheme = 'light' | 'dark';

const STORAGE_KEY = 'color-scheme';

function getSystemTheme(): ResolvedTheme {
  if (typeof window === 'undefined' || !window.matchMedia) return 'light';
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function readStoredScheme(): ResolvedTheme | null {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    return val === 'light' || val === 'dark' ? val : null;
  } catch {
    return null;
  }
}

function applyMetaScheme(override: ResolvedTheme | null): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = override ?? 'light dark';
  }
}

const [storedScheme, setStoredScheme] = createSignal<ResolvedTheme | null>(readStoredScheme());
const [systemTheme, setSystemTheme] = createSignal<ResolvedTheme>(getSystemTheme());

export function resolvedTheme(): ResolvedTheme {
  return storedScheme() ?? systemTheme();
}

export function initThemeListeners(): () => void {
  applyMetaScheme(storedScheme());

  const mq = window.matchMedia('(prefers-color-scheme: dark)');
  const onMediaChange = (event: MediaQueryListEvent) => {
    // Only update observed OS preference; never delete a user's stored pin.
    setSystemTheme(event.matches ? 'dark' : 'light');
  };
  mq.addEventListener('change', onMediaChange);

  const onStorage = (event: StorageEvent) => {
    if (event.key !== STORAGE_KEY) return;
    const next = event.newValue === 'light' || event.newValue === 'dark' ? event.newValue : null;
    setStoredScheme(next);
    applyMetaScheme(next);
  };
  window.addEventListener('storage', onStorage);

  return () => {
    mq.removeEventListener('change', onMediaChange);
    window.removeEventListener('storage', onStorage);
  };
}

/**
 * Two-state color-scheme toggle:
 * 1. Target is the opposite of the currently rendered scheme.
 * 2. If target differs from the current OS preference, persist it literally.
 * 3. If target matches the current OS preference, clear storage so the site follows OS again.
 */
export function toggleTheme(): void {
  const current = resolvedTheme();
  const target: ResolvedTheme = current === 'dark' ? 'light' : 'dark';
  const sys = getSystemTheme();
  setSystemTheme(sys);

  if (target === sys) {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Still apply in-memory even if storage is unavailable.
    }
    setStoredScheme(null);
    applyMetaScheme(null);
  } else {
    try {
      localStorage.setItem(STORAGE_KEY, target);
    } catch {
      // Still apply in-memory even if storage is unavailable.
    }
    setStoredScheme(target);
    applyMetaScheme(target);
  }
}
