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
  fmtNumber,
  fmtTimestampNs,
  getAuthToken,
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
import { ConnectorIcon, getConnectorInfo } from './components/ConnectorIcon';
import { CopyButton, JsonCodeView, StructuredTailSummary } from './components/CodeView';
import ConnectionsView from './views/ConnectionsView';
import PacksView, { type TelemetryPack } from './views/PacksView';
import PreviewView from './views/PreviewView';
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

interface RatePoint {
  ts: number;
  inRate: number;
  outRate: number;
}

const PAGE_META: Record<PageId, { title: string; section: string }> = {
  topology: { title: 'Topology', section: 'Observe' },
  tail: { title: 'Live Tail', section: 'Observe' },
  search: { title: 'Lake Search', section: 'Observe' },
  workbench: { title: 'Workbench', section: 'Transform' },
  packs: { title: 'Solution Packs', section: 'Transform' },
  destinations: { title: 'Connections', section: 'Delivery' },
  fleet: { title: 'Fleet & Rollouts', section: 'Control' },
  governance: { title: 'Audit & Access', section: 'Control' },
};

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
  const [page, setPage] = createSignal<PageId>('topology');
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
  let sseSource: EventSource | null = null;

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
    document.title = `${PAGE_META[page()].title} · Hallow`;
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
      const totalIn = ov.logs_ingested + ov.spans_ingested;
      const totalCut = ov.logs_folded + ov.traces_dropped;
      const totalOut = Math.max(0, totalIn - totalCut);
      if (prevSample && now > prevSample.ts) {
        const dt = (now - prevSample.ts) / 1000;
        const inRate = Math.max(0, (totalIn - prevSample.totalIn) / dt);
        const outRate = Math.max(0, (totalOut - prevSample.totalOut) / dt);
        setRateSeries((prev) => [...prev.slice(-29), { ts: now, inRate, outRate }]);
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
        notify('Authentication required — configure a Bearer token or JWT.', true);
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
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    setTailLive(false);
  }

  function startTail() {
    stopTail();
    const es = new EventSource(`/api/v1/capture/stream?${buildTailQuery()}`);
    sseSource = es;
    setTailLive(true);
    es.addEventListener('telemetry', (evt) => {
      try {
        const ev = JSON.parse((evt as MessageEvent).data) as CapturedEvent;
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
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) setTailLive(false);
    };
  }

  function loadPackIntoWorkbench(pack: TelemetryPack) {
    setWorkbenchTomlSeed({ toml: pack.config_toml, label: pack.name });
    setWorkbenchSeed(pack.sample_events);
    setPage('workbench');
    notify(`Loaded Pack "${pack.name}" into Workbench`);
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
    notify(`Loaded event #${ev.seq} (${ev.service}) into Workbench`);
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
      notify(`DLQ replay: ${res.replayed}/${res.scanned} restored (${res.failed} failed)`);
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
        `Replayed ${res.rows_replayed}/${res.rows_scanned} rows in ${res.elapsed_ms} ms`,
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
    notify(tokenInput().trim() ? 'Session token updated' : 'Session token cleared');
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

  // Derived real metrics for Topology
  const totalIn = () => (overview()?.logs_ingested ?? 0) + (overview()?.spans_ingested ?? 0);
  const totalCut = () => (overview()?.logs_folded ?? 0) + (overview()?.traces_dropped ?? 0);
  const totalForwarded = () => Math.max(0, totalIn() - totalCut());
  const latestRate = () => rateSeries()[rateSeries().length - 1] ?? { ts: 0, inRate: 0, outRate: 0 };
  const piiPct = () => (totalIn() > 0 ? ((overview()?.pii_redactions ?? 0) / totalIn()) * 100 : 0);

  // Dual-series SVG chart geometry (920 x 144 edge-to-edge with Y-axis ticks & time labels)
  const chartModel = () => {
    const pts = rateSeries();
    const maxVal = Math.max(4, ...pts.map((p) => Math.max(p.inRate, p.outRate)));
    const niceMax = Math.ceil(maxVal / 2) * 2;
    const x0 = 36;
    const x1 = 910;
    const y0 = 10;
    const y1 = 122;
    const w = x1 - x0;
    const h = y1 - y0;

    const toCoords = (vals: number[]) => {
      if (vals.length === 0) return '';
      if (vals.length === 1) {
        const y = y1 - (vals[0] / niceMax) * h;
        return `${x0},${y.toFixed(1)} ${x1},${y.toFixed(1)}`;
      }
      const step = w / (vals.length - 1);
      return vals
        .map((v, i) => `${(x0 + i * step).toFixed(1)},${(y1 - (v / niceMax) * h).toFixed(1)}`)
        .join(' ');
    };

    const inLine = toCoords(pts.map((p) => p.inRate));
    const outLine = toCoords(pts.map((p) => p.outRate));
    const outArea = outLine ? `${x0},${y1} ${outLine} ${x1},${y1}` : '';

    return { niceMax, midVal: niceMax / 2, x0, x1, y0, y1, yMid: (y0 + y1) / 2, inLine, outLine, outArea };
  };

  const renderNavGroups = (onSelect: (id: PageId) => void) => (
    <>
      <div class="nav-group">
        <span class="nav-group-label">Observe</span>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'topology' ? 'page' : undefined}
          onClick={() => onSelect('topology')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <rect x="1.5" y="5.5" width="3.5" height="5" rx="1" />
              <rect x="6.25" y="2.5" width="3.5" height="11" rx="1" />
              <rect x="11" y="5.5" width="3.5" height="5" rx="1" />
            </svg>
            Topology
          </span>
        </button>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'tail' ? 'page' : undefined}
          onClick={() => onSelect('tail')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <path d="M2 4h12M2 8h8M2 12h10" stroke-linecap="round" />
            </svg>
            Live Tail
          </span>
          <Show when={tailLive()}>
            <span class="dot dot-ok" aria-label="Streaming live" />
          </Show>
        </button>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'search' ? 'page' : undefined}
          onClick={() => onSelect('search')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <circle cx="7" cy="7" r="4.5" />
              <path d="M10.5 10.5 14 14" stroke-linecap="round" />
            </svg>
            Lake Search
          </span>
        </button>
      </div>

      <div class="nav-group">
        <span class="nav-group-label">Transform</span>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'workbench' ? 'page' : undefined}
          onClick={() => onSelect('workbench')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <path d="M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            Workbench
          </span>
        </button>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'packs' ? 'page' : undefined}
          onClick={() => onSelect('packs')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <path d="M8 2 2.5 5v6L8 14l5.5-3V5L8 2Z" stroke-linejoin="round" />
              <path d="M2.5 5 8 8l5.5-3M8 8v6" stroke-linejoin="round" />
            </svg>
            Packs
          </span>
          <span class="rail-count">8</span>
        </button>
      </div>

      <div class="nav-group">
        <span class="nav-group-label">Delivery</span>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'destinations' ? 'page' : undefined}
          onClick={() => onSelect('destinations')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <path d="M2 8h9m0 0-3-3m3 3-3 3M13.5 3v10" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            Connections
          </span>
          <span class="rail-count">{destinations().length}</span>
        </button>
      </div>

      <div class="nav-group">
        <span class="nav-group-label">Control</span>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'fleet' ? 'page' : undefined}
          onClick={() => onSelect('fleet')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <rect x="2" y="2.5" width="12" height="4" rx="1" />
              <rect x="2" y="9.5" width="12" height="4" rx="1" />
            </svg>
            Fleet
          </span>
          <span class="rail-count">
            {overview()?.workers_healthy ?? 0}/{overview()?.workers_total ?? 0}
          </span>
        </button>
        <button
          type="button"
          class="rail-item"
          aria-current={page() === 'governance' ? 'page' : undefined}
          onClick={() => onSelect('governance')}
        >
          <span class="rail-item-left">
            <svg class="rail-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
              <path d="M8 2 3 4.2v3.6c0 3 2.1 5.1 5 6.2 2.9-1.1 5-3.2 5-6.2V4.2L8 2Z" stroke-linejoin="round" />
            </svg>
            Audit &amp; Access
          </span>
        </button>
      </div>
    </>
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
            <span class="brand-ver">v{overview()?.version ?? '0.27.0'}</span>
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
                <span class="brand-ver">v{overview()?.version ?? '0.27.0'}</span>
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
              <span class="drawer-menu-label">Menu</span>
            </button>

            <div class="breadcrumb">
              <span class="crumb-root">{PAGE_META[page()].section}</span>
              <span class="crumb-sep">/</span>
              <h1 id="main-view" class="crumb-current" tabindex="-1">
                {PAGE_META[page()].title}
              </h1>
            </div>
          </div>

          <div class="context-meta">
            <span class="context-status">
              <span class="dot dot-ok" />
              <span class="context-status-text">
                {mode() === 'leader' ? 'Leader' : 'Standalone'}
                <span class="context-status-health">
                  {' '}· {overview()?.workers_healthy ?? 0}/{overview()?.workers_total ?? 0} healthy
                </span>
              </span>
            </span>
            <Show when={alerts().length > 0}>
              <span class="tag tag-danger">{alerts().length} alerts</span>
            </Show>
            <Show when={page() === 'topology'}>
              <button
                type="button"
                class="btn btn-primary btn-xs context-quick-cta"
                onClick={() => setPage('workbench')}
              >
                Open Workbench
              </button>
            </Show>
          </div>
        </header>

        <main class="view-body">
          <Switch>
            {/* 1. TOPOLOGY: Live Data Pipeline Flow + Dual-Series Throughput + Fleet Summary */}
            <Match when={page() === 'topology'}>
              <div class="metric-ribbon">
                <div class="metric-cell">
                  <span class="metric-k">Ingress Rate</span>
                  <span class="metric-v">{latestRate().inRate.toFixed(1)} ev/s</span>
                  <span class="metric-sub">
                    {fmtNumber(totalIn())} total ({fmtNumber(overview()?.logs_ingested ?? 0)} logs ·{' '}
                    {fmtNumber(overview()?.spans_ingested ?? 0)} spans)
                  </span>
                </div>

                <div class="metric-cell">
                  <span class="metric-k">Hot Volume Cut</span>
                  <span class="metric-v" style="color: var(--ok)">
                    {(overview()?.hot_reduction_pct ?? 0).toFixed(1)}%
                  </span>
                  <div class="ratio-track">
                    <div
                      class="ratio-fill"
                      style={{
                        'inline-size': `${Math.min(100, overview()?.hot_reduction_pct ?? 0)}%`,
                      }}
                    />
                  </div>
                  <span class="metric-sub">
                    {fmtNumber(totalCut())} suppressed · {fmtNumber(totalForwarded())} forwarded
                  </span>
                </div>

                <div class="metric-cell">
                  <span class="metric-k">PII Redacted</span>
                  <span class="metric-v">{fmtNumber(overview()?.pii_redactions ?? 0)}</span>
                  <span class="metric-sub">
                    {piiPct().toFixed(1)}% of ingested records
                  </span>
                </div>

                <div class="metric-cell">
                  <span class="metric-k">Delivery &amp; DLQ</span>
                  <span class="metric-v">
                    {fmtNumber(overview()?.dest_events_sent ?? 0)}
                  </span>
                  <span class="metric-sub">
                    {overview()?.dest_dlq_written ?? 0} DLQ · {overview()?.dest_failures ?? 0} failed
                  </span>
                </div>
              </div>

              {/* Interactive Live Pipeline Strip */}
              <section class="panel">
                <div class="panel-head">
                  <h2 class="panel-title">Live Telemetry Pipeline</h2>
                  <span class="muted">Click any stage to inspect</span>
                </div>
                <div class="flow-strip">
                  <button
                    type="button"
                    class="flow-node"
                    onClick={() => setPage('tail')}
                  >
                    <div class="flow-node-head">
                      <span>1 · Ingress</span>
                      <span class="dot dot-ok" />
                    </div>
                    <div class="flow-node-stat">{fmtNumber(totalIn())} events</div>
                    <div class="flow-node-meta">
                      <span>Logs {fmtNumber(overview()?.logs_ingested ?? 0)}</span>
                      <span>Spans {fmtNumber(overview()?.spans_ingested ?? 0)}</span>
                    </div>
                  </button>

                  <div class="flow-arrow" aria-hidden="true">→</div>

                  <button
                    type="button"
                    class="flow-node"
                    onClick={() => setPage('workbench')}
                  >
                    <div class="flow-node-head">
                      <span>2 · Hallow Firewall</span>
                      <span class="tag tag-ok">
                        -{(overview()?.hot_reduction_pct ?? 0).toFixed(1)}%
                      </span>
                    </div>
                    <div class="flow-node-stat">{fmtNumber(totalCut())} cut</div>
                    <div class="flow-node-meta">
                      <span>Drain folded {fmtNumber(overview()?.logs_folded ?? 0)}</span>
                      <span>Traces dropped {fmtNumber(overview()?.traces_dropped ?? 0)}</span>
                      <span>PII {fmtNumber(overview()?.pii_redactions ?? 0)}</span>
                    </div>
                  </button>

                  <div class="flow-arrow" aria-hidden="true">→</div>

                  <button
                    type="button"
                    class="flow-node"
                    onClick={() => setPage('destinations')}
                  >
                    <div class="flow-node-head">
                      <span>3 · Egress &amp; Lake</span>
                      <span
                        class={`dot ${(overview()?.dest_failures ?? 0) > 0 ? 'dot-danger' : 'dot-ok'}`}
                      />
                    </div>
                    <div class="flow-node-stat">{fmtNumber(totalForwarded())} hot</div>
                    <div class="flow-node-meta">
                      <span>Sinks {destinations().length}</span>
                      <span>DLQ {overview()?.dest_dlq_written ?? 0}</span>
                      <span>Errors {overview()?.dest_failures ?? 0}</span>
                    </div>
                  </button>
                </div>
              </section>

              {/* Real Dual-Series Throughput Chart with Axes */}
              <section class="panel">
                <div class="panel-head">
                  <h2 class="panel-title">Throughput: Ingested vs Forwarded to Hot (ev/s)</h2>
                  <div class="chart-legend">
                    <span>
                      <span class="legend-dot" style="background: var(--text-primary)" />
                      Ingested {latestRate().inRate.toFixed(1)}/s
                    </span>
                    <span>
                      <span class="legend-dot" style="background: var(--ok)" />
                      Forwarded {latestRate().outRate.toFixed(1)}/s
                    </span>
                  </div>
                </div>
                <div class="chart-frame">
                  {(() => {
                    const m = chartModel();
                    return (
                      <svg
                        class="chart-svg"
                        viewBox="0 0 920 144"
                        role="img"
                        aria-label="Ingested versus forwarded telemetry rate per second"
                      >
                        <line x1={m.x0} y1={m.y0} x2={m.x1} y2={m.y0} stroke="var(--line)" stroke-dasharray="2 3" />
                        <line x1={m.x0} y1={m.yMid} x2={m.x1} y2={m.yMid} stroke="var(--line)" stroke-dasharray="2 3" />
                        <line x1={m.x0} y1={m.y1} x2={m.x1} y2={m.y1} stroke="var(--line-strong)" />

                        <text x="30" y={m.y0 + 4} text-anchor="end" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          {m.niceMax}
                        </text>
                        <text x="30" y={m.yMid + 4} text-anchor="end" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          {m.midVal}
                        </text>
                        <text x="30" y={m.y1 + 3} text-anchor="end" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          0
                        </text>

                        <text x={m.x0} y="140" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          -60s
                        </text>
                        <text x={(m.x0 + m.x1) / 2} y="140" text-anchor="middle" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          -30s
                        </text>
                        <text x={m.x1} y="140" text-anchor="end" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">
                          now
                        </text>

                        <Show when={m.outArea}>
                          <polygon points={m.outArea} fill="var(--ok-bg)" />
                        </Show>
                        <Show when={m.inLine}>
                          <polyline
                            fill="none"
                            stroke="var(--text-primary)"
                            stroke-width="1.75"
                            stroke-linejoin="round"
                            points={m.inLine}
                          />
                        </Show>
                        <Show when={m.outLine}>
                          <polyline
                            fill="none"
                            stroke="var(--ok)"
                            stroke-width="1.75"
                            stroke-linejoin="round"
                            points={m.outLine}
                          />
                        </Show>
                      </svg>
                    );
                  })()}
                </div>
              </section>

              {/* Bottom Operational Split: Workers + Destinations/Alerts */}
              <div class="two-col">
                <section class="panel">
                  <div class="panel-head">
                    <h2 class="panel-title">Workers ({workers().length})</h2>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => setPage('fleet')}
                    >
                      Manage →
                    </button>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">Worker</th>
                          <th scope="col">Group</th>
                          <th scope="col">Bundle</th>
                          <th scope="col">Events</th>
                        </tr>
                      </thead>
                      <tbody>
                        <Show
                          when={workers().length > 0}
                          fallback={
                            <tr>
                              <td colspan="4" class="empty">
                                {mode() === 'standalone'
                                  ? 'Running in standalone node mode'
                                  : 'Waiting for worker heartbeats…'}
                              </td>
                            </tr>
                          }
                        >
                          <For each={workers()}>
                            {(w) => (
                              <tr>
                                <th scope="row" class="num">
                                  <span class="row" style="gap: 6px">
                                    <span
                                      class={`dot ${w.status === 'healthy' ? 'dot-ok' : 'dot-danger'}`}
                                    />
                                    {w.worker_id}
                                  </span>
                                </th>
                                <td>
                                  <span class="tag">{w.group}</span>
                                </td>
                                <td class="num">
                                  v{w.applied_version}
                                  <Show when={w.canary_assigned}>
                                    {' '}
                                    <span class="tag tag-warn">canary</span>
                                  </Show>
                                </td>
                                <td class="num">
                                  {fmtNumber(w.logs_ingested + w.spans_ingested)}
                                </td>
                              </tr>
                            )}
                          </For>
                        </Show>
                      </tbody>
                    </table>
                  </div>
                </section>

                <section class="panel">
                  <div class="panel-head">
                    <h2 class="panel-title">Destinations &amp; Alerts</h2>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => setPage('destinations')}
                    >
                      Configure →
                    </button>
                  </div>
                  <Show when={alerts().length > 0}>
                    <div class="panel-body" style="border-block-end: 1px solid var(--line)">
                      <For each={alerts()}>
                        {(a) => (
                          <div class="row" style="color: var(--danger); font-size: 12px">
                            <span class="dot dot-danger" />
                            <strong>{a.worker_id}</strong>
                            <span>{a.message}</span>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">Sink</th>
                          <th scope="col">Connector</th>
                          <th scope="col">Sent</th>
                          <th scope="col">DLQ</th>
                        </tr>
                      </thead>
                      <tbody>
                        <Show
                          when={destinations().length > 0}
                          fallback={
                            <tr>
                              <td colspan="4" class="empty">
                                No active destination connectors configured on workers.
                              </td>
                            </tr>
                          }
                        >
                          <For each={destinations()}>
                            {(d) => {
                              const info = getConnectorInfo(d.kind);
                              return (
                                <tr>
                                  <th scope="row">
                                    <div class="conn-cell">
                                      <ConnectorIcon kind={d.kind} size={20} />
                                      <span>{d.name}</span>
                                    </div>
                                  </th>
                                  <td>
                                    <span class="tag">{info.shortName}</span>
                                  </td>
                                  <td class="num">{fmtNumber(d.events_sent)}</td>
                                  <td class="num">{d.dlq_written}</td>
                                </tr>
                              );
                            }}
                          </For>
                        </Show>
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>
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
                    <option value="">All signals</option>
                    <option value="logs">logs</option>
                    <option value="traces">traces</option>
                  </select>

                  <label for="tail-svc" class="sr-only">
                    Service filter
                  </label>
                  <input
                    id="tail-svc"
                    class="input mono"
                    style="inline-size: 168px"
                    placeholder="service (e.g. checkout*)"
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
                    <option value={0}>sev ≥ 0 (All)</option>
                    <option value={9}>sev ≥ 9 (INFO)</option>
                    <option value={13}>sev ≥ 13 (WARN)</option>
                    <option value={17}>sev ≥ 17 (ERROR)</option>
                  </select>

                  <label for="tail-re" class="sr-only">
                    Regex filter
                  </label>
                  <input
                    id="tail-re"
                    class="input mono"
                    style="flex: 1 1 130px; min-inline-size: 120px"
                    placeholder="/regex/ (linear-time)"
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
                        Start Live Tail
                      </button>
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-danger"
                      onClick={stopTail}
                    >
                      Stop Tail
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
                          Wire tap is idle (zero hot-path overhead). Click <strong>Start Live Tail</strong> to stream incoming OTLP / Syslog / HEC events over SSE.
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
                              <span class="muted">{fmtTimestampNs(ev.timestamp_ns)}</span>
                              <span class={`tag tag-${sev.tone}`}>{sev.label}</span>
                              <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500">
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
                        <div class="empty">Select any event row to inspect structured fields and raw payload.</div>
                      }
                    >
                      {(ev) => (
                        <>
                          <div class="between">
                            <span class="panel-title">Event #{ev().seq}</span>
                            <button
                              type="button"
                              class="btn btn-primary btn-xs"
                              onClick={() => openInWorkbench(ev())}
                            >
                              Open in Workbench →
                            </button>
                          </div>

                          <div class="kv-grid">
                            <span class="kv-k">timestamp</span>
                            <span class="kv-v">{fmtDateTimeNs(ev().timestamp_ns)}</span>
                            <span class="kv-k">signal</span>
                            <span class="kv-v">{ev().signal}</span>
                            <span class="kv-k">service</span>
                            <span class="kv-v">{ev().service}</span>
                            <span class="kv-k">severity</span>
                            <span class="kv-v">
                              <span class={`tag tag-${severityLabel(ev().severity).tone}`}>
                                {severityLabel(ev().severity).label} ({ev().severity})
                              </span>
                            </span>
                            <span class="kv-k">raw_bytes</span>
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
                            <div class="muted" style="margin-block-end: 6px">
                              Structured Payload
                            </div>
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
                    <h2 class="panel-title">Cryptographic Audit Chain</h2>
                    <Show when={mode() === 'leader'}>
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => void refreshGovernance()}
                      >
                        Verify Chain
                      </button>
                    </Show>
                  </div>
                  <div class="panel-body">
                    <Show
                      when={auditVerify()}
                      fallback={
                        <span class="muted">
                          Fleet audit ledger is available when connected to <code>hallow leader</code>.
                        </span>
                      }
                    >
                      {(v) => (
                        <>
                          <div class="row">
                            <span class={`dot ${v().valid ? 'dot-ok' : 'dot-danger'}`} />
                            <strong style={{ color: v().valid ? 'var(--ok)' : 'var(--danger)' }}>
                              {v().valid
                                ? `SHA-256 Chain Intact (${v().entries_checked} entries)`
                                : `Tampering detected at seq #${v().broken_at_seq ?? '?'}`}
                            </strong>
                          </div>
                          <div class="kv-grid">
                            <span class="kv-k">head_hash</span>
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
                    <h2 class="panel-title">Access &amp; RBAC Identity</h2>
                    <div class="row" style="gap: 6px">
                      <Show when={mode() === 'leader'}>
                        <a
                          href="/api/v1/auth/saml/metadata"
                          target="_blank"
                          rel="noopener noreferrer"
                          class="btn btn-xs"
                          style="text-decoration: none"
                        >
                          SAML Metadata
                        </a>
                      </Show>
                      <Show when={whoami()?.saml_enabled}>
                        <a
                          href="/api/v1/auth/saml/login"
                          class="btn btn-xs btn-primary"
                          style="text-decoration: none"
                        >
                          SAML SSO Login
                        </a>
                      </Show>
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => authDialogRef?.showModal()}
                      >
                        Configure Token
                      </button>
                    </div>
                  </div>
                  <div class="panel-body">
                    <div class="kv-grid">
                      <span class="kv-k">subject</span>
                      <span class="kv-v">{whoami()?.subject ?? 'unauthenticated'}</span>
                      <span class="kv-k">role</span>
                      <span class="kv-v">{whoami()?.role ?? 'none'}</span>
                      <span class="kv-k">auth</span>
                      <span class="kv-v">{whoami()?.auth_method ?? '—'}</span>
                      <span class="kv-k">groups</span>
                      <span class="kv-v">{whoami()?.groups.join(', ') ?? '—'}</span>
                      <span class="kv-k">providers</span>
                      <span class="kv-v row" style="gap: 5px; flex-wrap: wrap">
                        <span class={`tag ${whoami()?.saml_enabled ? 'tag-ok' : ''}`}>
                          SAML 2.0 {whoami()?.saml_enabled ? 'On' : 'Off'}
                        </span>
                        <span class={`tag ${whoami()?.mtls_enabled ? 'tag-ok' : ''}`}>
                          mTLS RBAC {whoami()?.mtls_enabled ? 'On' : 'Off'}
                        </span>
                        <span class={`tag ${whoami()?.jwt_enabled ? 'tag-ok' : ''}`}>
                          OIDC/JWT {whoami()?.jwt_enabled ? 'On' : 'Off'}
                        </span>
                      </span>
                      <span class="kv-k">crypto</span>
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
                      style="min-inline-size: 200px"
                      placeholder="actor (e.g. local-admin)"
                      value={auditActor()}
                      onInput={(e) => setAuditActor(e.currentTarget.value)}
                    />
                    <label for="aud-act" class="sr-only">
                      Action
                    </label>
                    <input
                      id="aud-act"
                      class="input mono"
                      style="min-inline-size: 220px"
                      placeholder="action (e.g. bundle.deploy)"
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
                          <th scope="col">Seq</th>
                          <th scope="col">Time (UTC)</th>
                          <th scope="col">Actor</th>
                          <th scope="col">Role</th>
                          <th scope="col">Action</th>
                          <th scope="col">Resource</th>
                          <th scope="col">Details</th>
                          <th scope="col">SHA-256</th>
                        </tr>
                      </thead>
                      <tbody>
                        <Show
                          when={(auditData()?.entries.length ?? 0) > 0}
                          fallback={
                            <tr>
                              <td colspan="8" class="empty">
                                No audit entries recorded yet.
                              </td>
                            </tr>
                          }
                        >
                          <For each={auditData()?.entries ?? []}>
                            {(e) => (
                              <tr>
                                <th scope="row" class="num">
                                  #{e.seq}
                                </th>
                                <td class="num muted" title={fmtDateTimeNs(e.timestamp_ns)}>
                                  {fmtTimestampNs(e.timestamp_ns)}
                                </td>
                                <td class="num">{e.actor}</td>
                                <td>
                                  <span class="tag">{e.role}</span>
                                </td>
                                <td>
                                  <span class="tag tag-info">{e.action}</span>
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
            API Token / OIDC JWT
          </h1>
          <div class="dlg-body">
            <p class="muted">
              Enter a static Bearer token, OIDC JWT (<code>HS256</code> / <code>RS256</code>), or SAML 2.0 session JWT. Stored in sessionStorage only.
            </p>
            <div class="field">
              <label for="auth-tok">Bearer Token</label>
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
              Apply Token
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
            Replay Dead-Letter Queue
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="dlq-d">Destination Name (optional)</label>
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
                <label for="dlq-w">Worker ID (optional)</label>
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
              {busy() ? 'Replaying…' : 'Run DLQ Replay'}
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
            Cold Parquet / NDJSON Replay
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="cr-src">Archive URI (file://, s3://, gs://, az://)</label>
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
                <label for="cr-kind">Target Connector</label>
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
                <label for="cr-ep">Endpoint URL</label>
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
                <label for="cr-svc">Service Filter</label>
                <input
                  id="cr-svc"
                  class="input mono"
                  placeholder="checkout*"
                  value={replayService()}
                  onInput={(e) => setReplayService(e.currentTarget.value)}
                />
              </div>
              <div class="field">
                <label for="cr-sev">Min Severity (0–24)</label>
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
              {busy() ? 'Replaying…' : 'Start Replay'}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
