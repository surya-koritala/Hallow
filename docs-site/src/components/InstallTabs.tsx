import { createSignal, For } from 'solid-js';
import { INSTALL_TABS } from '../data/snippets';
import { CodeBlock } from './CodeBlock';

export function InstallTabs() {
  const [activeId, setActiveId] = createSignal(INSTALL_TABS[0].id);
  const tabRefs: HTMLButtonElement[] = [];

  function selectByIndex(index: number, focusTab: boolean) {
    const clamped = (index + INSTALL_TABS.length) % INSTALL_TABS.length;
    setActiveId(INSTALL_TABS[clamped].id);
    const btn = tabRefs[clamped];
    if (btn) {
      if (focusTab) btn.focus();
      btn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }

  function onKeyDown(e: KeyboardEvent, idx: number) {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      selectByIndex(idx + 1, true);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      selectByIndex(idx - 1, true);
    } else if (e.key === 'Home') {
      e.preventDefault();
      selectByIndex(0, true);
    } else if (e.key === 'End') {
      e.preventDefault();
      selectByIndex(INSTALL_TABS.length - 1, true);
    }
  }

  return (
    <div class="tabs-shell">
      <div
        class="tabs-list"
        role="tablist"
        aria-label="Hallow installation methods"
        {...({ focusgroup: 'tablist nomemory' } as Record<string, string>)}
      >
        <For each={INSTALL_TABS}>
          {(tab, idx) => {
            const selected = () => activeId() === tab.id;
            return (
              <button
                ref={(el) => {
                  tabRefs[idx()] = el;
                }}
                type="button"
                role="tab"
                id={`install-tab-${tab.id}`}
                class="tab-btn"
                aria-selected={selected() ? 'true' : 'false'}
                tabindex={selected() ? 0 : -1}
                {...(selected() ? ({ focusgroupstart: '' } as Record<string, string>) : {})}
                onClick={() => selectByIndex(idx(), false)}
                onKeyDown={(e) => onKeyDown(e, idx())}
              >
                {tab.label}
              </button>
            );
          }}
        </For>
      </div>

      <div class="tabs-panels">
        <For each={INSTALL_TABS}>
          {(tab) => {
            const isSelected = () => activeId() === tab.id;
            return (
              <div
                role="tabpanel"
                aria-labelledby={`install-tab-${tab.id}`}
                hidden={!isSelected()}
              >
                <div class="tab-panel-inner">
                  <CodeBlock code={tab.code} lang={tab.lang} label={tab.filename} copyLabel="Copy install" />
                  <p class="tab-note">{tab.note}</p>
                </div>
              </div>
            );
          }}
        </For>
      </div>
    </div>
  );
}
