import { Show } from 'solid-js';
import { resolvedTheme, toggleTheme } from '../theme';

export function ThemeToggle() {
  const isDark = () => resolvedTheme() === 'dark';

  return (
    <button
      type="button"
      class="icon-btn"
      onClick={toggleTheme}
      aria-label={isDark() ? 'Switch to light theme' : 'Switch to dark theme'}
      title={isDark() ? 'Switch to light theme' : 'Switch to dark theme'}
    >
      <Show
        when={isDark()}
        fallback={
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path
              d="M13.3 9.7A5.6 5.6 0 0 1 6.3 2.7a5.7 5.7 0 1 0 7 7Z"
              stroke="currentColor"
              stroke-width="1.4"
              stroke-linejoin="round"
            />
          </svg>
        }
      >
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="3.1" stroke="currentColor" stroke-width="1.4" />
          <path
            d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1"
            stroke="currentColor"
            stroke-width="1.4"
            stroke-linecap="round"
          />
        </svg>
      </Show>
    </button>
  );
}
