import {
  For,
  Match,
  Show,
  Switch,
  createEffect,
  createSignal,
  onCleanup,
  onMount,
} from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtDateTimeNs,
  fmtTimestampNs,
  getAuthToken,
  openStream,
  setAuthToken,
  severityLabel,
  type AlertEvent,
  type AuditQueryResponse,
  type AuditVerifyReport,
  type CaptureSnapshot,
  type CapturedEvent,
  type DestinationRow,
  type OverviewStats,
  type PreviewInputEvent,
  type WhoAmI,
  type WorkerRow,
} from './api';
import { CopyButton, JsonCodeView, StructuredTailSummary } from './components/CodeView';
import ConnectionsView from './views/ConnectionsView';
import PacksView, { type TelemetryPack } from './views/PacksView';
import PreviewView from './views/PreviewView';
import OverviewView, { type RatePoint } from './views/OverviewView';
import SearchView from './views/SearchView';
import FleetView from './views/FleetView';

type PageId =
  | 'topology'
  | 'tail'
  | 'search'
  | 'workbench'
  | 'packs'
  | 'destinations'
  | 'fleet'
  | 'governance';
type ThemeMode = 'system' | 'light' | 'dark';

/** Page id, its address (`#/logs`), name and menu icon, in menu order. */
const PAGES: { id: PageId; slug: string; title: string; icon: string }[][] = [
  [
    { id: 'topology', slug: 'overview', title: 'Overview', icon: 'M2.5 13.5v-4M6.2 13.5v-7M9.8 13.5V8.8M13.5 13.5v-11' },
    { id: 'tail', slug: 'logs', title: 'Live logs', icon: 'M2 4h12M2 8h8.5M2 12h10.5' },
    { id: 'search', slug: 'search', title: 'Search', icon: 'M11.2 7A4.2 4.2 0 1 1 2.8 7a4.2 4.2 0 0 1 8.4 0ZM10.2 10.2 13.8 13.8' },
  ],
  [
    { id: 'workbench', slug: 'rules', title: 'Rules', icon: 'M2 4.5h6.2M12.4 4.5H14M2 11.5h1.6M7.8 11.5H14M12.4 4.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0ZM7.8 11.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0Z' },
    { id: 'packs', slug: 'packs', title: 'Packs', icon: 'M8 2 2.5 5v6L8 14l5.5-3V5L8 2ZM2.5 5 8 8l5.5-3M8 8v6' },
    { id: 'destinations', slug: 'connections', title: 'Connections', icon: 'M2 8h9m0 0L8 5m3 3-3 3M13.8 3v10' },
  ],
  [
    { id: 'fleet', slug: 'fleet', title: 'Fleet', icon: 'M3 2.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1ZM3 9.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1Z' },
    { id: 'governance', slug: 'audit', title: 'Audit', icon: 'M8 2 3 4.2v3.6c0 3 2.1 5.1 5 6.2 2.9-1.1 5-3.2 5-6.2V4.2L8 2Z' },
  ],
];
const ALL_PAGES = PAGES.flat();
const pageInfo = (id: PageId) => ALL_PAGES.find((p) => p.id === id) ?? ALL_PAGES[0];
const pageFromUrl = (): PageId =>
  ALL_PAGES.find((p) => `#/${p.slug}` === location.hash)?.id ?? 'topology';

function applyColorScheme(mode: ThemeMode) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = mode === 'system' ? 'light dark' : mode;
  }
  try {
    if (mode === 'system') localStorage.removeItem('color-scheme');
    else localStorage.setItem('color-scheme', mode);
  } catch {
    // ignore
  }
}

function readStoredTheme(): ThemeMode {
  try {
    const v = localStorage.getItem('color-scheme');
    if (v === 'light' || v === 'dark') return v;
  } catch {
    // ignore
  }
  return 'system';
}

export default function App() {
  const [page, setPageSignal] = createSignal<PageId>(pageFromUrl());
  const setPage = (next: PageId) => {
    if (next === page()) return;
    history.pushState(null, '', `#/${pageInfo(next).slug}`);
    setPageSignal(next);
    window.scrollTo(0, 0);
  };
  const [theme, setTheme] = createSignal<ThemeMode>(readStoredTheme());
  const [toast, setToast] = createSignal<{ text: string; isError: boolean } | null>(null);
  let toastTimer: number | undefined;

  // Live telemetry state
  const [whoami, setWhoami] = createSignal<WhoAmI | null>(null);
  const [overview, setOverview] = createSignal<OverviewStats | null>(null);
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [alerts, setAlerts] = createSignal<AlertEvent[]>([]);
  const [destinations, setDestinations] = createSignal<DestinationRow[]>([]);
  const [rateSeries, setRateSeries] = createSignal<RatePoint[]>([]);
  let prevSample: { ts: number; totalIn: number; totalOut: number } | null = null;

  // Live Tail SSE state
  const [tailLive, setTailLive] = createSignal(false);
  const [tailSignal, setTailSignal] = createSignal('');
  const [tailService, setTailService] = createSignal('');
  const [tailMinSev, setTailMinSev] = createSignal(0);
  const [tailRegex, setTailRegex] = createSignal('');
  const [tailEvents, setTailEvents] = createSignal<CapturedEvent[]>([]);
  const [selectedEvent, setSelectedEvent] = createSignal<CapturedEvent | null>(null);
  let tailStop: AbortController | null = null;

  // Workbench seed & Fleet staged bundle
  const [workbenchSeed, setWorkbenchSeed] = createSignal<PreviewInputEvent[]>([]);
  const [workbenchTomlSeed, setWorkbenchTomlSeed] = createSignal<{
    toml: string;
    label?: string;
  } | null>(null);
  const [stagedBundle, setStagedBundle] = createSignal<{ toml: string; desc: string } | null>(null);

  // Governance state
  const [auditData, setAuditData] = createSignal<AuditQueryResponse | null>(null);
  const [auditVerify, setAuditVerify] = createSignal<AuditVerifyReport | null>(null);
  const [auditActor, setAuditActor] = createSignal('');
  const [auditAction, setAuditAction] = createSignal('');

  // Dialog refs & forms
  let authDialogRef: HTMLDialogElement | undefined;
  let dlqDialogRef: HTMLDialogElement | undefined;
  let replayDialogRef: HTMLDialogElement | undefined;
  let mobileDrawerRef: HTMLDialogElement | undefined;
  let drawerScrollerRef: HTMLDivElement | undefined;
  let drawerSheetRef: HTMLDivElement | undefined;
  const [drawerOpen, setDrawerOpen] = createSignal(false);
  let drawerEnteredViewport = false;
  const [tokenInput, setTokenInput] = createSignal(getAuthToken());
  const [dlqDest, setDlqDest] = createSignal('');
  const [dlqWorker, setDlqWorker] = createSignal('');
  const [replaySource, setReplaySource] = createSignal('file:///tmp/hallow-cold');
  const [replayKind, setReplayKind] = createSignal('clickhouse');
  const [replayEndpoint, setReplayEndpoint] = createSignal('http://127.0.0.1:8123');
  const [replayService, setReplayService] = createSignal('');
  const [replayMinSev, setReplayMinSev] = createSignal(0);
  const [busy, setBusy] = createSignal(false);

  const mode = () => whoami()?.mode ?? overview()?.mode ?? 'standalone';

  function notify(text: string, isError = false) {
    setToast({ text, isError });
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => setToast(null), 4500);
  }

  function updateTheme(next: ThemeMode) {
    setTheme(next);
    applyColorScheme(next);
  }

  createEffect(() => {
    document.title = `${pageInfo(page()).title} · Hallow`;
  });

  async function refreshCore() {
    try {
      const [me, ov, dst] = await Promise.all([
        apiFetch<WhoAmI>('/api/v1/whoami'),
        apiFetch<OverviewStats>('/api/v1/overview'),
        apiFetch<{ destinations: DestinationRow[] }>('/api/v1/destinations'),
      ]);
      setWhoami(me);
      setOverview(ov);
      setDestinations(dst.destinations);

      const now = Date.now();
      const totalIn = ov.events_received;
      const totalOut = Math.max(0, totalIn - ov.events_removed);
      if (prevSample && now > prevSample.ts) {
        const dt = (now - prevSample.ts) / 1000;
        const inRate = Math.max(0, (totalIn - prevSample.totalIn) / dt);
        const outRate = Math.max(0, (totalOut - prevSample.totalOut) / dt);
        setRateSeries((prev) => [...prev.slice(-89), { ts: now, inRate, outRate }]);
      }
      prevSample = { ts: now, totalIn, totalOut };

      if (me.mode === 'leader') {
        const [al, wk] = await Promise.all([
          apiFetch<{ alerts: AlertEvent[] }>('/api/v1/alerts'),
          apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
        ]);
        setAlerts(al.alerts);
        setWorkers(wk.workers);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.toLowerCase().includes('unauthorized') || msg.toLowerCase().includes('missing')) {
        notify('Sign in to see this. Add an access token from the menu.', true);
      }
    }
  }

  async function refreshGovernance() {
    if (mode() !== 'leader') return;
    try {
      const qs = new URLSearchParams({ limit: '100' });
      if (auditActor().trim()) qs.set('actor', auditActor().trim());
      if (auditAction().trim()) qs.set('action', auditAction().trim());
      const [logRes, verRes] = await Promise.all([
        apiFetch<AuditQueryResponse>(`/api/v1/audit?${qs.toString()}`),
        apiFetch<AuditVerifyReport>('/api/v1/audit/verify'),
      ]);
      setAuditData(logRes);
      setAuditVerify(verRes);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  }

  function buildTailQuery(): string {
    const qs = new URLSearchParams({ max_events: '120' });
    if (tailSignal().trim()) qs.set('signal', tailSignal().trim());
    if (tailService().trim()) qs.set('service', tailService().trim());
    if (tailMinSev() > 0) qs.set('min_severity', String(tailMinSev()));
    if (tailRegex().trim()) qs.set('regex', tailRegex().trim());
    return qs.toString();
  }

  async function loadTailSnapshot() {
    try {
      const snap = await apiFetch<CaptureSnapshot>(`/api/v1/capture?${buildTailQuery()}`);
      setTailEvents(snap.events);
      if (!selectedEvent() && snap.events.length > 0) {
        setSelectedEvent(snap.events[0]);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  }

  function stopTail() {
    tailStop?.abort();
    tailStop = null;
    setTailLive(false);
  }

  function addTailEvent(data: string) {
    try {
      const ev = JSON.parse(data) as CapturedEvent;
      setTailEvents((prev) => {
        if (prev.some((p) => p.seq === ev.seq && p.timestamp_ns === ev.timestamp_ns)) {
          return prev;
        }
        const next = [ev, ...prev].slice(0, 200);
        if (!selectedEvent()) setSelectedEvent(ev);
        return next;
      });
    } catch {
      // ignore
    }
  }

  async function startTail() {
    stopTail();
    const stop = new AbortController();
    tailStop = stop;
    setTailLive(true);
    const path = `/api/v1/capture/stream?${buildTailQuery()}`;
    while (!stop.signal.aborted) {
      try {
        await openStream(path, stop.signal, addTailEvent);
      } catch (err) {
        if (stop.signal.aborted) return;
        // (a TypeError is a lost connection, everything else is Hallow's answer)
        if (!(err instanceof TypeError)) {
          stopTail();
          notify(err instanceof Error ? err.message : String(err), true);
          return;
        }
      }
      await new Promise((resolve) => window.setTimeout(resolve, 3000));
    }
  }

  function loadPackIntoWorkbench(pack: TelemetryPack) {
    setWorkbenchTomlSeed({ toml: pack.config_toml, label: pack.name });
    setWorkbenchSeed(pack.sample_events);
    setPage('workbench');
    notify(`Opened the ${pack.name} pack in Rules`);
  }

  function openInWorkbench(ev: CapturedEvent) {
    setWorkbenchSeed([
      {
        service: ev.service,
        severity: ev.severity,
        body: ev.body,
        fields: ev.attributes,
      },
    ]);
    setPage('workbench');
    notify(`Opened a ${ev.service} log in Rules`);
  }

  async function submitDlqReplay(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const qs = new URLSearchParams();
      if (dlqDest().trim()) qs.set('dest', dlqDest().trim());
      if (dlqWorker().trim()) qs.set('worker', dlqWorker().trim());
      const res = await apiFetch<{ scanned: number; replayed: number; failed: number }>(
        `/api/v1/dlq/replay?${qs.toString()}`,
        { method: 'POST' },
      );
      dlqDialogRef?.close();
      notify(`Sent ${res.replayed} of ${res.scanned} saved logs${res.failed ? `, ${res.failed} failed` : ''}`);
      await refreshCore();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function submitColdReplay(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiFetch<{
        rows_replayed: number;
        rows_scanned: number;
        elapsed_ms: number;
        failures: number;
      }>('/api/v1/replay', {
        method: 'POST',
        body: JSON.stringify({
          source: replaySource(),
          allow_http: true,
          signal: 'logs',
          service: replayService(),
          min_severity: replayMinSev(),
          target: {
            name: 'console_replay',
            kind: replayKind(),
            endpoint: replayEndpoint(),
          },
        }),
      });
      replayDialogRef?.close();
      notify(
        `Sent ${res.rows_replayed} of ${res.rows_scanned} logs in ${res.elapsed_ms} ms`,
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  function submitAuthToken(e: SubmitEvent) {
    e.preventDefault();
    setAuthToken(tokenInput());
    authDialogRef?.close();
    notify(tokenInput().trim() ? 'Token saved' : 'Token cleared');
    void refreshCore();
    void refreshGovernance();
  }

  async function openDrawer() {
    const drawer = mobileDrawerRef;
    const scroller = drawerScrollerRef;
    if (!drawer || !scroller || drawer.open) return;

    drawerEnteredViewport = false;
    drawer.showModal();

    if (!CSS.supports('scroll-initial-target', 'nearest')) {
      scroller.scrollTo({ left: scroller.offsetWidth, behavior: 'instant' });
      await new Promise<void>((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
      );
    }

    if (drawer.open) {
      scroller.scrollTo({ left: 0, behavior: 'auto' });
    }
  }

  function closeDrawer() {
    const drawer = mobileDrawerRef;
    const scroller = drawerScrollerRef;
    if (!drawer || !drawer.open) {
      setDrawerOpen(false);
      return;
    }
    if (!scroller || scroller.offsetWidth <= 0) {
      drawer.close();
      drawerEnteredViewport = false;
      setDrawerOpen(false);
      return;
    }
    drawerEnteredViewport = true;
    scroller.scrollTo({ left: scroller.offsetWidth, behavior: 'auto' });
  }

  function selectMobilePage(next: PageId) {
    setPage(next);
    closeDrawer();
  }

  function openAuthFromDrawer() {
    if (mobileDrawerRef?.open) {
      mobileDrawerRef.close();
    }
    drawerEnteredViewport = false;
    setDrawerOpen(false);
    authDialogRef?.showModal();
  }

  onMount(() => {
    void refreshCore();
    const timer = window.setInterval(() => void refreshCore(), 2000);
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === 'color-scheme') {
        const next = readStoredTheme();
        setTheme(next);
        applyColorScheme(next);
      }
    };
    window.addEventListener('storage', onStorage);
    const onPop = () => setPageSignal(pageFromUrl());
    window.addEventListener('popstate', onPop);

    if (!('closedBy' in HTMLDialogElement.prototype)) {
      for (const dlg of [authDialogRef, dlqDialogRef, replayDialogRef]) {
        if (!dlg) continue;
        let downOutside = false;
        const outside = (e: PointerEvent) => {
          const r = dlg.getBoundingClientRect();
          return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        };
        dlg.addEventListener('pointerdown', (e) => {
          downOutside = outside(e);
        });
        dlg.addEventListener('pointerup', (e) => {
          if (downOutside && outside(e)) dlg.close();
        });
      }
    }

    const drawer = mobileDrawerRef;
    const scroller = drawerScrollerRef;
    const sheet = drawerSheetRef;
    let drawerObserver: IntersectionObserver | undefined;
    let removeScrollFallback: (() => void) | undefined;
    let removeDrawerListeners: (() => void) | undefined;
    let removeDesktopMediaListener: (() => void) | undefined;

    if (drawer && scroller && sheet) {
      const supportsScrollTimeline = CSS.supports('animation-timeline: scroll()');

      const onDrawerOpened = () => {
        if (!supportsScrollTimeline) {
          drawer.style.setProperty('--drawer-backdrop', '1');
        }
        setDrawerOpen(true);
      };

      const onDrawerClosed = () => {
        if (!supportsScrollTimeline) {
          drawer.style.setProperty('--drawer-backdrop', '0');
        }
        if (drawer.open) {
          drawer.close();
        }
        drawerEnteredViewport = false;
        setDrawerOpen(false);
      };

      const visibleThreshold = Math.min(0.05, 1 / Math.max(window.innerWidth || 320, 320));
      drawerObserver = new IntersectionObserver(
        (entries) => {
          const entry = entries.at(-1);
          if (!entry) return;
          if (entry.intersectionRatio >= visibleThreshold) {
            drawerEnteredViewport = true;
          }
          if (entry.intersectionRatio >= 0.99) {
            onDrawerOpened();
          } else if (entry.intersectionRatio < visibleThreshold && drawerEnteredViewport) {
            onDrawerClosed();
          }
        },
        { root: drawer, threshold: [visibleThreshold, 0.99, 1] },
      );
      drawerObserver.observe(sheet);

      if (!supportsScrollTimeline) {
        const onDrawerScroll = () => {
          const w = sheet.offsetWidth || 1;
          const ratio = Math.max(0, Math.min(1, 1 - scroller.scrollLeft / w));
          drawer.style.setProperty('--drawer-backdrop', String(ratio));
        };
        scroller.addEventListener('scroll', onDrawerScroll, { passive: true });
        removeScrollFallback = () => scroller.removeEventListener('scroll', onDrawerScroll);
      }

      const onBackdropClick = (event: MouseEvent) => {
        if (event.target instanceof Node && !sheet.contains(event.target)) {
          closeDrawer();
        }
      };

      const onCancel = (event: Event) => {
        if (event.cancelable) {
          event.preventDefault();
          closeDrawer();
        }
      };

      const onNativeClose = () => {
        drawerEnteredViewport = false;
        setDrawerOpen(false);
      };

      drawer.addEventListener('click', onBackdropClick);
      drawer.addEventListener('cancel', onCancel);
      drawer.addEventListener('close', onNativeClose);
      removeDrawerListeners = () => {
        drawer.removeEventListener('click', onBackdropClick);
        drawer.removeEventListener('cancel', onCancel);
        drawer.removeEventListener('close', onNativeClose);
      };

      const desktopMq = window.matchMedia('(min-width: 900px)');
      const onDesktopChange = (ev: MediaQueryListEvent) => {
        if (ev.matches && drawer.open) {
          drawer.close();
          drawerEnteredViewport = false;
          setDrawerOpen(false);
        }
      };
      desktopMq.addEventListener('change', onDesktopChange);
      removeDesktopMediaListener = () => desktopMq.removeEventListener('change', onDesktopChange);
    }

    onCleanup(() => {
      window.clearInterval(timer);
      window.clearTimeout(toastTimer);
      window.removeEventListener('storage', onStorage);
      window.removeEventListener('popstate', onPop);
      drawerObserver?.disconnect();
      removeScrollFallback?.();
      removeDrawerListeners?.();
      removeDesktopMediaListener?.();
      stopTail();
    });
  });

  createEffect(() => {
    if (page() === 'governance') void refreshGovernance();
    if (page() === 'tail' && !tailLive()) void loadTailSnapshot();
  });

  const navCount = (id: PageId): string => {
    if (id === 'destinations') return String(destinations().length || '');
    if (id === 'fleet' && mode() === 'leader') return String(overview()?.workers_total || '');
    return '';
  };

  const renderNavGroups = (onSelect: (id: PageId) => void) => (
    <For each={PAGES}>
      {(group) => (
        <div class="nav-group">
          <For each={group}>
            {(p) => (
              <button
                type="button"
                class="rail-item"
                aria-current={page() === p.id ? 'page' : undefined}
                onClick={() => onSelect(p.id)}
              >
                <span class="rail-item-left">
                  <svg
                    class="rail-icon"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.5"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    aria-hidden="true"
                  >
                    <path d={p.icon} />
                  </svg>
                  {p.title}
                </span>
                <span class="rail-count">{navCount(p.id)}</span>
              </button>
            )}
          </For>
        </div>
      )}
    </For>
  );

  const renderThemeSwitch = () => (
    <div class="theme-switch" role="group" aria-label="Color theme">
      <button
        type="button"
        class="theme-icon-btn"
        aria-label="System theme"
        aria-pressed={theme() === 'system'}
        onClick={() => updateTheme('system')}
      >
        <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" />
          <path d="M8 2.5v11" />
        </svg>
      </button>
      <button
        type="button"
        class="theme-icon-btn"
        aria-label="Light theme"
        aria-pressed={theme() === 'light'}
        onClick={() => updateTheme('light')}
      >
        <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <circle cx="8" cy="8" r="3" />
          <path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4" stroke-linecap="round" />
        </svg>
      </button>
      <button
        type="button"
        class="theme-icon-btn"
        aria-label="Dark theme"
        aria-pressed={theme() === 'dark'}
        onClick={() => updateTheme('dark')}
      >
        <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <path d="M12.5 9.8A5.2 5.2 0 1 1 6.2 3.5a4.2 4.2 0 0 0 6.3 6.3Z" stroke-linejoin="round" />
        </svg>
      </button>
    </div>
  );

  return (
    <div class="workspace">
      <a href="#main-view" class="sr-only">
        Skip to main content
      </a>

      {/* Left Instrument Sidebar (desktop >= 900px) */}
      <aside class="rail">
        <div class="rail-top">
          <div class="rail-brand">
            <div class="brand-lockup">
              <svg class="brand-mark" viewBox="0 0 128 128" aria-hidden="true">
                <path
                  fill="currentColor"
                  d="M 95.20 24.93 A 50.0 50.0 0 1 0 111.98 49.92 A 15.5 15.5 0 0 1 104.86 54.37 A 34.5 34.5 0 1 1 89.43 28.65 A 15.5 15.5 0 0 1 95.20 24.93 Z"
                />
              </svg>
              <span>Hallow</span>
            </div>
            <span class="brand-ver">v{overview()?.version ?? '0.28.4'}</span>
          </div>

          <nav class="rail-nav" aria-label="Primary">
            {renderNavGroups((id) => setPage(id))}
          </nav>
        </div>

        <div class="rail-footer">
          <button
            type="button"
            class="identity-btn"
            onClick={() => authDialogRef?.showModal()}
          >
            <span class={`dot ${whoami() ? 'dot-ok' : 'dot-warn'}`} />
            <span class="identity-name">
              {whoami() ? whoami()!.subject : 'Sign in'}
            </span>
          </button>

          {renderThemeSwitch()}
        </div>
      </aside>

      {/* Top-Layer Collapsible Navigation Drawer (< 900px) */}
      <dialog
        ref={mobileDrawerRef}
        class="Drawer"
        id="mobile-nav-drawer"
        aria-label="Navigation drawer"
      >
        <div ref={drawerScrollerRef} class="Drawer-scroller">
          <div ref={drawerSheetRef} class="Drawer-sheet">
            <div class="Drawer-header">
              <div class="brand-lockup">
                <svg class="brand-mark" viewBox="0 0 128 128" aria-hidden="true">
                  <path
                    fill="currentColor"
                    d="M 95.20 24.93 A 50.0 50.0 0 1 0 111.98 49.92 A 15.5 15.5 0 0 1 104.86 54.37 A 34.5 34.5 0 1 1 89.43 28.65 A 15.5 15.5 0 0 1 95.20 24.93 Z"
                  />
                </svg>
                <span>Hallow</span>
                <span class="brand-ver">v{overview()?.version ?? '0.28.4'}</span>
              </div>
              <button
                type="button"
                class="btn btn-ghost btn-xs drawer-close-btn"
                aria-label="Close navigation menu"
                autofocus
                onClick={closeDrawer}
              >
                <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
                  <path d="M4 4l8 8M12 4l-8 8" stroke-linecap="round" />
                </svg>
              </button>
            </div>

            <nav class="rail-nav Drawer-nav" aria-label="Mobile navigation">
              {renderNavGroups(selectMobilePage)}
            </nav>

            <div class="rail-footer">
              <button
                type="button"
                class="identity-btn"
                onClick={openAuthFromDrawer}
              >
                <span class={`dot ${whoami() ? 'dot-ok' : 'dot-warn'}`} />
                <span class="identity-name">
                  {whoami() ? whoami()!.subject : 'Sign in'}
                </span>
              </button>

              {renderThemeSwitch()}
            </div>
          </div>
        </div>
      </dialog>

      {/* Main Content Workspace */}
      <div class="main-pane">
        <header class="context-bar">
          <div class="context-left">
            <button
              type="button"
              class="drawer-menu-btn"
              aria-label="Open navigation menu"
              aria-controls="mobile-nav-drawer"
              aria-expanded={drawerOpen()}
              onClick={() => void openDrawer()}
            >
              <svg class="drawer-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
                <path d="M2.5 4h11M2.5 8h11M2.5 12h11" stroke-linecap="round" />
              </svg>
            </button>

            <h1 id="main-view" class="page-title" tabindex="-1">
              {pageInfo(page()).title}
            </h1>
          </div>

          <Show when={overview()}>
            {(ov) => (
              <div class="context-meta">
                <span class="context-status">
                  <span class={`dot ${ov().workers_stale > 0 ? 'dot-danger' : 'dot-ok'}`} />
                  {ov().workers_total === 0
                    ? 'No machines yet'
                    : ov().workers_stale > 0
                      ? `${ov().workers_stale} of ${ov().workers_total} machines not reporting`
                      : ov().workers_total === 1
                        ? 'Running'
                        : `All ${ov().workers_total} machines running`}
                </span>
                <Show when={alerts().length > 0}>
                  <span class="tag tag-danger">
                    {alerts().length} {alerts().length === 1 ? 'alert' : 'alerts'}
                  </span>
                </Show>
              </div>
            )}
          </Show>
        </header>

        <main class="view-body">
          <Switch>
            <Match when={page() === 'topology'}>
              <OverviewView
                overview={overview()}
                rates={rateSeries()}
                destinations={destinations()}
                workers={workers()}
                alerts={alerts()}
                standalone={mode() === 'standalone'}
                onOpen={setPage}
              />
            </Match>

            {/* 2. LIVE TAIL: Master-Detail Wire Tap + Structured Inspector */}
            <Match when={page() === 'tail'}>
              <section class="panel">
                <div class="filter-bar">
                  <label for="tail-sig" class="sr-only">
                    Signal
                  </label>
                  <select
                    id="tail-sig"
                    class="select"
                    value={tailSignal()}
                    onChange={(e) => setTailSignal(e.currentTarget.value)}
                  >
                    <option value="">Logs and traces</option>
                    <option value="logs">Logs</option>
                    <option value="traces">Traces</option>
                  </select>

                  <label for="tail-svc" class="sr-only">
                    Service filter
                  </label>
                  <input
                    id="tail-svc"
                    class="input mono"
                    style="inline-size: 270px"
                    placeholder="Service, for example checkout*"
                    value={tailService()}
                    onInput={(e) => setTailService(e.currentTarget.value)}
                  />

                  <label for="tail-sev" class="sr-only">
                    Minimum severity
                  </label>
                  <select
                    id="tail-sev"
                    class="select"
                    value={tailMinSev()}
                    onChange={(e) => setTailMinSev(Number(e.currentTarget.value))}
                  >
                    <option value={0}>Any severity</option>
                    <option value={9}>Info and above</option>
                    <option value={13}>Warnings and errors</option>
                    <option value={17}>Errors only</option>
                  </select>

                  <label for="tail-re" class="sr-only">
                    Regex filter
                  </label>
                  <input
                    id="tail-re"
                    class="input mono"
                    style="flex: 1 1 130px; min-inline-size: 120px"
                    placeholder="Match text (regex)"
                    value={tailRegex()}
                    onInput={(e) => setTailRegex(e.currentTarget.value)}
                  />

                  <Show
                    when={tailLive()}
                    fallback={
                      <button
                        type="button"
                        class="btn btn-primary"
                        onClick={startTail}
                      >
                        Start
                      </button>
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-primary"
                      onClick={stopTail}
                    >
                      Stop
                    </button>
                  </Show>
                  <button
                    type="button"
                    class="btn"
                    onClick={() => {
                      setTailEvents([]);
                      setSelectedEvent(null);
                    }}
                  >
                    Clear
                  </button>
                </div>

                <div class="tail-split">
                  <div class="tail-list" role="listbox" aria-label="Captured live events">
                    <Show
                      when={tailEvents().length > 0}
                      fallback={
                        <div class="empty">
                          Press Start to watch logs as they arrive. Nothing is captured while this is stopped.
                        </div>
                      }
                    >
                      <For each={tailEvents()}>
                        {(ev) => {
                          const sev = severityLabel(ev.severity);
                          const isSel = () =>
                            selectedEvent()?.seq === ev.seq &&
                            selectedEvent()?.timestamp_ns === ev.timestamp_ns;
                          return (
                            <button
                              type="button"
                              role="option"
                              aria-selected={isSel()}
                              class={`tail-row tail-row-${sev.tone}`}
                              onClick={() => setSelectedEvent(ev)}
                            >
                              <span class="tail-time">{fmtTimestampNs(ev.timestamp_ns)}</span>
                              <span class={`tail-sev tail-chip-${sev.tone}`}>{sev.label}</span>
                              <span class="tail-service">
                                {ev.service}
                              </span>
                              <StructuredTailSummary body={ev.body} />
                            </button>
                          );
                        }}
                      </For>
                    </Show>
                  </div>

                  <aside class="inspector-pane" aria-label="Selected event inspector">
                    <Show
                      when={selectedEvent()}
                      fallback={
                        <div class="empty">Pick a log to see all of its fields.</div>
                      }
                    >
                      {(ev) => (
                        <>
                          <div class="between">
                            <span class="panel-title">{ev().service}</span>
                            <button
                              type="button"
                              class="btn btn-primary btn-xs"
                              onClick={() => openInWorkbench(ev())}
                            >
                              Use in Rules
                            </button>
                          </div>

                          <div class="kv-grid">
                            <span class="kv-k">Time</span>
                            <span class="kv-v">{fmtDateTimeNs(ev().timestamp_ns)}</span>
                            <span class="kv-k">Type</span>
                            <span class="kv-v">{ev().signal}</span>
                            <span class="kv-k">Service</span>
                            <span class="kv-v">{ev().service}</span>
                            <span class="kv-k">Severity</span>
                            <span class="kv-v">
                              <span class={`tag tag-${severityLabel(ev().severity).tone}`}>
                                {severityLabel(ev().severity).label} ({ev().severity})
                              </span>
                            </span>
                            <span class="kv-k">Size</span>
                            <span class="kv-v">{fmtBytes(ev().raw_bytes)}</span>
                            <For each={Object.entries(ev().attributes)}>
                              {([k, v]) => (
                                <>
                                  <span class="kv-k">{k}</span>
                                  <span class="kv-v">{v}</span>
                                </>
                              )}
                            </For>
                          </div>

                          <div>
                            <JsonCodeView code={ev().body} copyable />
                          </div>
                        </>
                      )}
                    </Show>
                  </aside>
                </div>
              </section>
            </Match>

            {/* 2b. LAKE SEARCH: Cold Lake Search-in-Place */}
            <Match when={page() === 'search'}>
              <SearchView mode={mode} onNotify={notify} />
            </Match>

            {/* 3. WORKBENCH: Visual Pipeline Builder + TOML IDE + Cost Simulator */}
            <Match when={page() === 'workbench'}>
              <PreviewView
                mode={mode}
                seededEvents={workbenchSeed}
                seededToml={workbenchTomlSeed}
                onClearSeededToml={() => setWorkbenchTomlSeed(null)}
                onNotify={notify}
                onApplied={() => void refreshCore()}
              />
            </Match>

            {/* 3b. SOLUTION PACKS: Pre-Built Cribl-Parity Telemetry Packs */}
            <Match when={page() === 'packs'}>
              <PacksView
                mode={mode}
                onNotify={notify}
                onLoadIntoWorkbench={loadPackIntoWorkbench}
                onInstalled={() => void refreshCore()}
              />
            </Match>

            {/* 4. CONNECTIONS: Active Sinks, Brand Catalog, Live Connectivity Probe & Replay */}
            <Match when={page() === 'destinations'}>
              <ConnectionsView
                mode={mode}
                destinations={destinations}
                onNotify={notify}
                onOpenDlq={(dest, worker) => {
                  setDlqDest(dest);
                  setDlqWorker(worker);
                  dlqDialogRef?.showModal();
                }}
                onOpenColdReplay={() => replayDialogRef?.showModal()}
                onApplyToFleet={(toml, desc) => {
                  setStagedBundle({ toml, desc });
                  setPage('fleet');
                }}
              />
            </Match>

            {/* 5. FLEET & PROGRESSIVE ROLLOUTS */}
            <Match when={page() === 'fleet'}>
              <FleetView
                mode={mode}
                stagedBundle={stagedBundle}
                onClearStaged={() => setStagedBundle(null)}
                onNotify={notify}
              />
            </Match>

            {/* 6. GOVERNANCE & CRYPTOGRAPHIC AUDIT LEDGER */}
            <Match when={page() === 'governance'}>
              <div class="two-col">
                <section class="panel">
                  <div class="panel-head">
                    <h2 class="panel-title">Change log</h2>
                    <Show when={mode() === 'leader'}>
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => void refreshGovernance()}
                      >
                        Check again
                      </button>
                    </Show>
                  </div>
                  <div class="panel-body">
                    <Show
                      when={auditVerify()}
                      fallback={
                        <span class="muted">
                          The change log is kept when machines are managed by <code>hallow leader</code>.
                        </span>
                      }
                    >
                      {(v) => (
                        <>
                          <div class="row">
                            <span class={`dot ${v().valid ? 'dot-ok' : 'dot-danger'}`} />
                            <strong style={{ color: v().valid ? 'var(--ok)' : 'var(--danger)' }}>
                              {v().valid
                                ? `No tampering found in ${v().entries_checked} entries`
                                : `Entry ${v().broken_at_seq ?? '?'} was changed after it was written`}
                            </strong>
                          </div>
                          <div class="kv-grid">
                            <span class="kv-k">Last entry hash (SHA-256)</span>
                            <span class="kv-v row" style="gap: 8px">
                              <span style="word-break: break-all">{v().head_hash}</span>
                              <CopyButton text={() => v().head_hash} label="Copy head SHA-256 hash" />
                            </span>
                          </div>
                        </>
                      )}
                    </Show>
                  </div>
                </section>

                <section class="panel">
                  <div class="panel-head">
                    <h2 class="panel-title">Your access</h2>
                    <div class="row" style="gap: 6px">
                      <Show when={mode() === 'leader'}>
                        <a
                          href="/api/v1/auth/saml/metadata"
                          target="_blank"
                          rel="noopener noreferrer"
                          class="btn btn-xs"
                          style="text-decoration: none"
                        >
                          SAML metadata
                        </a>
                      </Show>
                      <Show when={whoami()?.saml_enabled}>
                        <a
                          href="/api/v1/auth/saml/login"
                          class="btn btn-xs btn-primary"
                          style="text-decoration: none"
                        >
                          Sign in with SSO
                        </a>
                      </Show>
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => authDialogRef?.showModal()}
                      >
                        Change token
                      </button>
                    </div>
                  </div>
                  <div class="panel-body">
                    <div class="kv-grid">
                      <span class="kv-k">Signed in as</span>
                      <span class="kv-v">{whoami()?.subject ?? 'unauthenticated'}</span>
                      <span class="kv-k">Role</span>
                      <span class="kv-v">{whoami()?.role ?? 'none'}</span>
                      <span class="kv-k">Method</span>
                      <span class="kv-v">{whoami()?.auth_method ?? '—'}</span>
                      <span class="kv-k">Groups</span>
                      <span class="kv-v">{whoami()?.groups.join(', ') ?? '—'}</span>
                      <span class="kv-k">Sign-in options</span>
                      <span class="kv-v row" style="gap: 5px; flex-wrap: wrap">
                        <span class={`tag ${whoami()?.saml_enabled ? 'tag-ok' : ''}`}>
                          SAML {whoami()?.saml_enabled ? 'on' : 'off'}
                        </span>
                        <span class={`tag ${whoami()?.mtls_enabled ? 'tag-ok' : ''}`}>
                          mTLS {whoami()?.mtls_enabled ? 'on' : 'off'}
                        </span>
                        <span class={`tag ${whoami()?.jwt_enabled ? 'tag-ok' : ''}`}>
                          OIDC {whoami()?.jwt_enabled ? 'on' : 'off'}
                        </span>
                      </span>
                      <span class="kv-k">Encryption library</span>
                      <span class="kv-v">
                        <span class="tag tag-info">
                          {whoami()?.crypto_provider ?? 'ring'}
                        </span>
                      </span>
                    </div>
                  </div>
                </section>
              </div>

              <Show when={mode() === 'leader'}>
                <section class="panel">
                  <div class="filter-bar">
                    <label for="aud-actor" class="sr-only">
                      Actor
                    </label>
                    <input
                      id="aud-actor"
                      class="input mono"
                      style="inline-size: 290px"
                      placeholder="Person, for example local-admin"
                      value={auditActor()}
                      onInput={(e) => setAuditActor(e.currentTarget.value)}
                    />
                    <label for="aud-act" class="sr-only">
                      Action
                    </label>
                    <input
                      id="aud-act"
                      class="input mono"
                      style="inline-size: 310px"
                      placeholder="Action, for example bundle.deploy"
                      value={auditAction()}
                      onInput={(e) => setAuditAction(e.currentTarget.value)}
                    />
                    <button
                      type="button"
                      class="btn"
                      onClick={() => void refreshGovernance()}
                    >
                      Filter
                    </button>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">#</th>
                          <th scope="col">Time (UTC)</th>
                          <th scope="col">Person</th>
                          <th scope="col">Role</th>
                          <th scope="col">Action</th>
                          <th scope="col">On</th>
                          <th scope="col">Details</th>
                          <th scope="col">Hash</th>
                        </tr>
                      </thead>
                      <tbody>
                        <Show
                          when={(auditData()?.entries.length ?? 0) > 0}
                          fallback={
                            <tr>
                              <td colspan="8" class="empty">
                                No changes recorded yet.
                              </td>
                            </tr>
                          }
                        >
                          <For each={auditData()?.entries ?? []}>
                            {(e) => (
                              <tr>
                                <th scope="row" class="num">
                                  {e.seq}
                                </th>
                                <td class="num muted" title={fmtDateTimeNs(e.timestamp_ns)}>
                                  {fmtTimestampNs(e.timestamp_ns)}
                                </td>
                                <td class="num">{e.actor}</td>
                                <td>
                                  {e.role}
                                </td>
                                <td>
                                  {e.action}
                                </td>
                                <td class="num">{e.resource}</td>
                                <td class="mono-trunc" style="max-inline-size: 180px">{e.details}</td>
                                <td class="num muted">{e.entry_hash.slice(0, 12)}…</td>
                              </tr>
                            )}
                          </For>
                        </Show>
                      </tbody>
                    </table>
                  </div>
                </section>
              </Show>
            </Match>
          </Switch>
        </main>
      </div>

      {/* Floating Non-Intrusive Toast */}
      <Show when={toast()}>
        {(t) => (
          <div
            class={`toast ${t().isError ? 'toast-err' : ''}`}
            role={t().isError ? 'alert' : 'status'}
            aria-live={t().isError ? 'assertive' : 'polite'}
          >
            <span class={`dot ${t().isError ? 'dot-danger' : 'dot-ok'}`} />
            <span>{t().text}</span>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              onClick={() => setToast(null)}
            >
              ×
            </button>
          </div>
        )}
      </Show>

      {/* Native Modal Dialogs */}
      <dialog
        ref={authDialogRef}
        aria-labelledby="dlg-auth-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={submitAuthToken}>
          <h1 id="dlg-auth-title" class="dlg-head">
            Access token
          </h1>
          <div class="dlg-body">
            <p class="muted">
              Paste a bearer token or a JWT. It stays in this browser tab and is cleared when you close it.
            </p>
            <div class="field">
              <label for="auth-tok">Token</label>
              <input
                id="auth-tok"
                class="input mono"
                type="password"
                autocomplete="off"
                value={tokenInput()}
                onInput={(e) => setTokenInput(e.currentTarget.value)}
              />
            </div>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" autofocus onClick={() => authDialogRef?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary">
              Save token
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={dlqDialogRef}
        aria-labelledby="dlg-dlq-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void submitDlqReplay(e)}>
          <h1 id="dlg-dlq-title" class="dlg-head">
            Send saved logs again
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="dlq-d">Destination (optional)</label>
              <input
                id="dlq-d"
                class="input mono"
                placeholder="clickhouse"
                value={dlqDest()}
                onInput={(e) => setDlqDest(e.currentTarget.value)}
              />
            </div>
            <Show when={mode() === 'leader'}>
              <div class="field">
                <label for="dlq-w">Machine (optional)</label>
                <input
                  id="dlq-w"
                  class="input mono"
                  placeholder="worker-01"
                  value={dlqWorker()}
                  onInput={(e) => setDlqWorker(e.currentTarget.value)}
                />
              </div>
            </Show>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" autofocus onClick={() => dlqDialogRef?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              {busy() ? 'Sending…' : 'Send again'}
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={replayDialogRef}
        aria-labelledby="dlg-cold-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void submitColdReplay(e)}>
          <h1 id="dlg-cold-title" class="dlg-head">
            Send stored logs to a tool
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="cr-src">Where the logs are stored (file, s3, gs or az address)</label>
              <input
                id="cr-src"
                class="input mono"
                required
                value={replaySource()}
                onInput={(e) => setReplaySource(e.currentTarget.value)}
              />
            </div>
            <div class="two-col">
              <div class="field">
                <label for="cr-kind">Send to</label>
                <select
                  id="cr-kind"
                  class="select"
                  value={replayKind()}
                  onChange={(e) => setReplayKind(e.currentTarget.value)}
                >
                  <option value="clickhouse">clickhouse</option>
                  <option value="splunk_hec">splunk_hec</option>
                  <option value="datadog_logs">datadog_logs</option>
                  <option value="loki">loki</option>
                  <option value="elastic_bulk">elastic_bulk</option>
                  <option value="opensearch">opensearch</option>
                  <option value="cloudwatch_logs">cloudwatch_logs</option>
                  <option value="gcp_logging">gcp_logging</option>
                  <option value="azure_monitor">azure_monitor</option>
                  <option value="otlp_http">otlp_http</option>
                  <option value="otlp_grpc">otlp_grpc</option>
                </select>
              </div>
              <div class="field">
                <label for="cr-ep">Address</label>
                <input
                  id="cr-ep"
                  class="input mono"
                  required
                  value={replayEndpoint()}
                  onInput={(e) => setReplayEndpoint(e.currentTarget.value)}
                />
              </div>
            </div>
            <div class="two-col">
              <div class="field">
                <label for="cr-svc">Service (optional)</label>
                <input
                  id="cr-svc"
                  class="input mono"
                  placeholder="checkout*"
                  value={replayService()}
                  onInput={(e) => setReplayService(e.currentTarget.value)}
                />
              </div>
              <div class="field">
                <label for="cr-sev">Lowest severity (0 to 24)</label>
                <input
                  id="cr-sev"
                  class="input mono"
                  type="number"
                  min="0"
                  max="24"
                  value={replayMinSev()}
                  onInput={(e) => setReplayMinSev(Number(e.currentTarget.value) || 0)}
                />
              </div>
            </div>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" autofocus onClick={() => replayDialogRef?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              {busy() ? 'Sending…' : 'Send'}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
