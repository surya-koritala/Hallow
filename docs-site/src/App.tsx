import { createEffect, createMemo, createSignal, For, Match, onCleanup, onMount, Show, Switch } from 'solid-js';
import { BrandMark } from './components/BrandMark';
import { SearchModal } from './components/SearchModal';
import { ThemeToggle } from './components/ThemeToggle';
import { getNavItem, NAV_GROUPS, NAV_ITEMS, parseHashToRoute, type PageId } from './data/nav';
import { RELEASES_URL, REPO_URL, SCHEMA_URL } from './data/snippets';
import { CriblMigrationPage } from './pages/CriblMigrationPage';
import { ProofPage } from './pages/ProofPage';
import { QuickstartPage } from './pages/QuickstartPage';
import { ReferencePage } from './pages/ReferencePage';
import { SizingCalculatorPage } from './pages/SizingCalculatorPage';
import { VectorMigrationPage } from './pages/VectorMigrationPage';
import { initThemeListeners } from './theme';

export function App() {
  const initial = parseHashToRoute(window.location.hash);
  const [activePage, setActivePage] = createSignal<PageId>(initial.page);
  const [searchOpen, setSearchOpen] = createSignal(false);
  let mobileDialogRef: HTMLDialogElement | undefined;
  let mainRef: HTMLElement | undefined;

  const currentNav = createMemo(() => getNavItem(activePage()));
  const currentIdx = createMemo(() => NAV_ITEMS.findIndex((i) => i.id === activePage()));
  const prevNav = createMemo(() => (currentIdx() > 0 ? NAV_ITEMS[currentIdx() - 1] : null));
  const nextNav = createMemo(() =>
    currentIdx() >= 0 && currentIdx() < NAV_ITEMS.length - 1 ? NAV_ITEMS[currentIdx() + 1] : null,
  );

  function scrollToAnchor(anchor?: string) {
    if (!anchor) {
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }
    requestAnimationFrame(() => {
      const target = document.getElementById(anchor);
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  }

  function navigate(page: PageId, anchor?: string) {
    const nextHash = anchor ? `#${page}/${anchor}` : page === 'quickstart' ? '#quickstart' : `#${page}`;
    if (window.location.hash !== nextHash) {
      window.history.pushState(null, '', nextHash);
    }
    setActivePage(page);
    if (mobileDialogRef?.open) {
      mobileDialogRef.close();
    }
    scrollToAnchor(anchor);
  }

  createEffect(() => {
    document.title = `${currentNav().title} · Hallow Documentation`;
  });

  onMount(() => {
    const cleanupTheme = initThemeListeners();

    if (initial.anchor) {
      scrollToAnchor(initial.anchor);
    }

    const onHashChange = () => {
      const parsed = parseHashToRoute(window.location.hash);
      setActivePage(parsed.page);
      scrollToAnchor(parsed.anchor);
    };
    window.addEventListener('hashchange', onHashChange);
    window.addEventListener('popstate', onHashChange);

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const active = document.activeElement as HTMLElement | null;
        const tag = active?.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || active?.isContentEditable) {
          return;
        }
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);

    // Light-dismiss fallback for mobile nav <dialog> on browsers without closedby
    let cleanupDrawerFallback: (() => void) | undefined;
    const drawer = mobileDialogRef;
    if (drawer && !('closedBy' in HTMLDialogElement.prototype)) {
      const isOutside = (e: PointerEvent) => {
        const r = drawer.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let downOutside = false;
      const onDown = (e: PointerEvent) => {
        downOutside = isOutside(e);
      };
      const onUp = (e: PointerEvent) => {
        if (downOutside && isOutside(e)) drawer.close();
        downOutside = false;
      };
      drawer.addEventListener('pointerdown', onDown);
      drawer.addEventListener('pointerup', onUp);
      cleanupDrawerFallback = () => {
        drawer.removeEventListener('pointerdown', onDown);
        drawer.removeEventListener('pointerup', onUp);
      };
    }

    onCleanup(() => {
      cleanupTheme();
      window.removeEventListener('hashchange', onHashChange);
      window.removeEventListener('popstate', onHashChange);
      window.removeEventListener('keydown', onKeyDown);
      cleanupDrawerFallback?.();
    });
  });

  function renderNavLinks() {
    return (
      <For each={NAV_GROUPS}>
        {(group) => {
          const items = NAV_ITEMS.filter((i) => i.group === group);
          return (
            <div class="nav-group">
              <div class="nav-group-label">{group}</div>
              <ul class="nav-list">
                <For each={items}>
                  {(item) => {
                    const isCurrent = () => activePage() === item.id;
                    return (
                      <li>
                        <a
                          href={item.hash}
                          class="nav-link"
                          aria-current={isCurrent() ? 'page' : undefined}
                          onClick={(e) => {
                            e.preventDefault();
                            navigate(item.id);
                          }}
                        >
                          {item.shortTitle}
                        </a>
                      </li>
                    );
                  }}
                </For>
              </ul>
            </div>
          );
        }}
      </For>
    );
  }

  return (
    <div class="site-shell">
      <a class="skip-link" href="#main-content">
        Skip to main content
      </a>

      <header class="top-header">
        <div class="header-inner">
          <div class="header-left">
            <button
              type="button"
              class="icon-btn mobile-menu-btn"
              aria-label="Open documentation navigation"
              onClick={() => mobileDialogRef?.showModal()}
            >
              <svg width="17" height="17" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M2.25 4h11.5M2.25 8h11.5M2.25 12h11.5"
                  stroke="currentColor"
                  stroke-width="1.5"
                  stroke-linecap="round"
                />
              </svg>
            </button>

            <a
              href="#quickstart"
              class="brand-link"
              onClick={(e) => {
                e.preventDefault();
                navigate('quickstart');
              }}
            >
              <BrandMark size={20} />
              <span class="brand-name">Hallow</span>
              <span class="brand-divider" aria-hidden="true">
                /
              </span>
              <span class="brand-sub">Docs</span>
              <span class="version-pill">v0.28.4</span>
            </a>
          </div>

          <div class="header-right">
            <button
              type="button"
              class="search-trigger"
              onClick={() => setSearchOpen(true)}
              aria-label="Search documentation (Command K or slash)"
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <circle cx="7" cy="7" r="4.75" stroke="currentColor" stroke-width="1.5" />
                <path d="M10.75 10.75L14 14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
              </svg>
              <span class="search-trigger-text">Search docs…</span>
              <kbd class="search-kbd">⌘K</kbd>
            </button>

            <a href={REPO_URL} target="_blank" rel="noreferrer" class="header-ext-link">
              GitHub
            </a>
            <a href={RELEASES_URL} target="_blank" rel="noreferrer" class="header-ext-link">
              Releases
            </a>
            <ThemeToggle />
          </div>
        </div>
      </header>

      <div class="docs-frame">
        <aside class="sidebar" aria-label="Documentation sections">
          <nav class="sidebar-nav" aria-label="Primary documentation">
            {renderNavLinks()}
          </nav>
          <div class="sidebar-footer">
            <a href={SCHEMA_URL} target="_blank" rel="noreferrer" class="sidebar-meta-link">
              hallow-config.schema.json ↗
            </a>
            <span class="sidebar-meta">Free under $100M revenue · Rust 1.97+</span>
          </div>
        </aside>

        <main id="main-content" ref={mainRef} class="doc-main" tabindex="-1">
          <Switch>
            <Match when={activePage() === 'quickstart'}>
              <QuickstartPage onNavigate={navigate} />
            </Match>
            <Match when={activePage() === 'cribl-migration'}>
              <CriblMigrationPage />
            </Match>
            <Match when={activePage() === 'vector-migration'}>
              <VectorMigrationPage />
            </Match>
            <Match when={activePage() === 'sizing-calculator'}>
              <SizingCalculatorPage />
            </Match>
            <Match when={activePage() === 'reference'}>
              <ReferencePage />
            </Match>
            <Match when={activePage() === 'proof'}>
              <ProofPage />
            </Match>
          </Switch>

          <nav class="pager" aria-label="Previous and next pages">
            <Show when={prevNav()} fallback={<div />}>
              {(prev) => (
                <a
                  href={prev().hash}
                  class="pager-link"
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(prev().id);
                  }}
                >
                  <span class="pager-dir">← Previous</span>
                  <span class="pager-title">{prev().title}</span>
                </a>
              )}
            </Show>
            <Show when={nextNav()}>
              {(next) => (
                <a
                  href={next().hash}
                  class="pager-link pager-next"
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(next().id);
                  }}
                >
                  <span class="pager-dir">Next →</span>
                  <span class="pager-title">{next().title}</span>
                </a>
              )}
            </Show>
          </nav>

          <footer class="doc-footer">
            <div>
              <strong>Hallow</strong> · Telemetry router written in Rust (<code>#![forbid(unsafe_code)]</code>)
            </div>
            <div class="footer-links">
              <a href={REPO_URL} target="_blank" rel="noreferrer">
                Source
              </a>
              <a href={`${REPO_URL}/blob/main/CHANGELOG.md`} target="_blank" rel="noreferrer">
                Changelog
              </a>
              <a href={`${REPO_URL}/blob/main/SECURITY.md`} target="_blank" rel="noreferrer">
                Security
              </a>
              <a href={`${REPO_URL}/blob/main/LICENSE`} target="_blank" rel="noreferrer">
                License
              </a>
            </div>
          </footer>
        </main>

        <aside class="toc-rail" aria-label="On this page">
          <div class="toc-sticky">
            <div class="toc-title">On this page</div>
            <ul class="toc-list">
              <For each={currentNav().headings}>
                {(h) => (
                  <li>
                    <a
                      href={`#${activePage()}/${h.id}`}
                      class="toc-link"
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(activePage(), h.id);
                      }}
                    >
                      {h.label}
                    </a>
                  </li>
                )}
              </For>
            </ul>
          </div>
        </aside>
      </div>

      <dialog
        ref={mobileDialogRef}
        class="mobile-drawer"
        aria-labelledby="mobile-nav-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div class="mobile-drawer-inner">
          <div class="mobile-drawer-head">
            <h1 id="mobile-nav-title" class="mobile-drawer-title">
              <BrandMark size={18} />
              <span>Hallow Docs</span>
            </h1>
            <button
              type="button"
              class="icon-btn"
              aria-label="Close navigation menu"
              onClick={() => mobileDialogRef?.close()}
            >
              ✕
            </button>
          </div>
          <nav class="sidebar-nav" aria-label="Mobile documentation navigation">
            {renderNavLinks()}
          </nav>
        </div>
      </dialog>

      <SearchModal
        open={searchOpen()}
        onClose={() => setSearchOpen(false)}
        onSelect={(page, anchor) => navigate(page, anchor)}
      />
    </div>
  );
}
