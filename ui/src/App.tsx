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
  fmtNumber,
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
} from './api';
import PreviewView from './views/PreviewView';
import FleetView from './views/FleetView';

type PageId = 'overview' | 'capture' | 'preview' | 'routes' | 'fleet' | 'governance';
type ThemeMode = 'system' | 'light' | 'dark';

const NAV_ITEMS: { id: PageId; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'capture', label: 'Live Capture' },
  { id: 'preview', label: 'Preview & Profiler' },
  { id: 'routes', label: 'Routes & Replay' },
  { id: 'fleet', label: 'Fleet & Canary' },
  { id: 'governance', label: 'Governance' },
];

function applyColorScheme(mode: ThemeMode) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = mode === 'system' ? 'light dark' : mode;
  }
  try {
    if (mode === 'system') {
      localStorage.removeItem('color-scheme');
    } else {
      localStorage.setItem('color-scheme', mode);
    }
  } catch {
    // Ignore restricted storage
  }
}

function readStoredTheme(): ThemeMode {
  try {
    const v = localStorage.getItem('color-scheme');
    if (v === 'light' || v === 'dark') return v;
  } catch {
    // Ignore
  }
  return 'system';
}

export default function App() {
  const [page, setPage] = createSignal<PageId>('overview');
  const [theme, setTheme] = createSignal<ThemeMode>(readStoredTheme());
  const [notice, setNotice] = createSignal<{ text: string; isError: boolean } | null>(null);

  // Live API states
  const [whoami, setWhoami] = createSignal<WhoAmI | null>(null);
  const [overview, setOverview] = createSignal<OverviewStats | null>(null);
  const [throughputHistory, setThroughputHistory] = createSignal<number[]>([0]);
  const [alerts, setAlerts] = createSignal<AlertEvent[]>([]);
  const [destinations, setDestinations] = createSignal<DestinationRow[]>([]);

  // Live Capture SSE state
  const [capturing, setCapturing] = createSignal(false);
  const [captureSignal, setCaptureSignal] = createSignal('');
  const [captureService, setCaptureService] = createSignal('');
  const [captureMinSev, setCaptureMinSev] = createSignal(0);
  const [captureRegex, setCaptureRegex] = createSignal('');
  const [capturedEvents, setCapturedEvents] = createSignal<CapturedEvent[]>([]);
  let sseSource: EventSource | null = null;

  // Preview handoff state
  const [previewSeed, setPreviewSeed] = createSignal<PreviewInputEvent[]>([]);

  // Governance state
  const [auditData, setAuditData] = createSignal<AuditQueryResponse | null>(null);
  const [auditVerify, setAuditVerify] = createSignal<AuditVerifyReport | null>(null);
  const [auditActorFilter, setAuditActorFilter] = createSignal('');
  const [auditActionFilter, setAuditActionFilter] = createSignal('');

  // Dialog refs & forms
  let authDialogRef: HTMLDialogElement | undefined;
  let dlqDialogRef: HTMLDialogElement | undefined;
  let replayDialogRef: HTMLDialogElement | undefined;
  const [tokenInput, setTokenInput] = createSignal(getAuthToken());
  const [dlqDest, setDlqDest] = createSignal('');
  const [dlqWorker, setDlqWorker] = createSignal('');
  const [replaySource, setReplaySource] = createSignal('file:///tmp/hallow-cold');
  const [replayKind, setReplayKind] = createSignal('clickhouse');
  const [replayEndpoint, setReplayEndpoint] = createSignal('http://127.0.0.1:8123');
  const [replayService, setReplayService] = createSignal('');
  const [replayMinSev, setReplayMinSev] = createSignal(0);
  const [replayBusy, setReplayBusy] = createSignal(false);

  const mode = () => whoami()?.mode ?? overview()?.mode ?? 'standalone';

  function notify(text: string, isError = false) {
    setNotice({ text, isError });
  }

  function updateTheme(next: ThemeMode) {
    setTheme(next);
    applyColorScheme(next);
  }

  // Update SPA document title on view transitions (WCAG 2.4.2)
  createEffect(() => {
    const label = NAV_ITEMS.find((n) => n.id === page())?.label ?? 'Console';
    document.title = `${label} | Hallow Console`;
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
      const totalEvents = ov.logs_ingested + ov.spans_ingested;
      setThroughputHistory((prev) => [...prev.slice(-29), totalEvents]);

      if (me.mode === 'leader') {
        const al = await apiFetch<{ alerts: AlertEvent[] }>('/api/v1/alerts');
        setAlerts(al.alerts);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.toLowerCase().includes('unauthorized') || msg.toLowerCase().includes('missing')) {
        notify('Authentication required — click Sign In to configure a Bearer token or JWT.', true);
      }
    }
  }

  async function refreshGovernance() {
    if (mode() !== 'leader') return;
    try {
      const qs = new URLSearchParams();
      if (auditActorFilter().trim()) qs.set('actor', auditActorFilter().trim());
      if (auditActionFilter().trim()) qs.set('action', auditActionFilter().trim());
      qs.set('limit', '100');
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

  async function loadCaptureSnapshot() {
    try {
      const qs = buildCaptureQuery();
      const snap = await apiFetch<CaptureSnapshot>(`/api/v1/capture?${qs}`);
      setCapturedEvents(snap.events);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  }

  function buildCaptureQuery(): string {
    const qs = new URLSearchParams();
    if (captureSignal().trim()) qs.set('signal', captureSignal().trim());
    if (captureService().trim()) qs.set('service', captureService().trim());
    if (captureMinSev() > 0) qs.set('min_severity', String(captureMinSev()));
    if (captureRegex().trim()) qs.set('regex', captureRegex().trim());
    qs.set('max_events', '100');
    return qs.toString();
  }

  function stopCapture() {
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    setCapturing(false);
  }

  function startCapture() {
    stopCapture();
    const qs = buildCaptureQuery();
    const url = `/api/v1/capture/stream?${qs}`;
    const es = new EventSource(url);
    sseSource = es;
    setCapturing(true);
    notify('Live Capture SSE stream connected — zero-overhead tap active');
    es.addEventListener('telemetry', (evt) => {
      try {
        const ev = JSON.parse((evt as MessageEvent).data) as CapturedEvent;
        setCapturedEvents((prev) => {
          if (prev.some((p) => p.seq === ev.seq && p.timestamp_ns === ev.timestamp_ns)) {
            return prev;
          }
          return [ev, ...prev].slice(0, 150);
        });
      } catch {
        // Ignore malformed frame
      }
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setCapturing(false);
      }
    };
  }

  function sendToPreview(ev: CapturedEvent) {
    setPreviewSeed([
      {
        service: ev.service,
        severity: ev.severity,
        body: ev.body,
        fields: ev.attributes,
      },
    ]);
    setPage('preview');
    notify(`Loaded event #${ev.seq} (${ev.service}) into Pipeline Preview`);
  }

  async function submitDlqReplay(e: SubmitEvent) {
    e.preventDefault();
    setReplayBusy(true);
    try {
      const qs = new URLSearchParams();
      if (dlqDest().trim()) qs.set('dest', dlqDest().trim());
      if (dlqWorker().trim()) qs.set('worker', dlqWorker().trim());
      const res = await apiFetch<{ scanned: number; replayed: number; failed: number }>(
        `/api/v1/dlq/replay?${qs.toString()}`,
        { method: 'POST' },
      );
      dlqDialogRef?.close();
      notify(`DLQ replay finished: ${res.replayed}/${res.scanned} restored (${res.failed} failed)`);
      await refreshCore();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setReplayBusy(false);
    }
  }

  async function submitColdReplay(e: SubmitEvent) {
    e.preventDefault();
    setReplayBusy(true);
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
        `Cold replay complete: ${res.rows_replayed} / ${res.rows_scanned} rows in ${res.elapsed_ms} ms (${res.failures} failures)`,
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setReplayBusy(false);
    }
  }

  function submitAuthToken(e: SubmitEvent) {
    e.preventDefault();
    setAuthToken(tokenInput());
    authDialogRef?.close();
    notify(tokenInput().trim() ? 'Updated session authentication token' : 'Cleared session token');
    void refreshCore();
    void refreshGovernance();
  }

  // Safari fallback for <dialog closedby="any"> light dismiss (modern-web-guidance)
  onMount(() => {
    void refreshCore();
    const timer = window.setInterval(() => void refreshCore(), 2500);
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === 'color-scheme') {
        const next = readStoredTheme();
        setTheme(next);
        applyColorScheme(next);
      }
    };
    window.addEventListener('storage', onStorage);

    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const attachBackdropClose = (dlg?: HTMLDialogElement) => {
        if (!dlg) return;
        let downOutside = false;
        const isOutside = (e: PointerEvent) => {
          const r = dlg.getBoundingClientRect();
          return (
            e.clientX < r.left ||
            e.clientX > r.right ||
            e.clientY < r.top ||
            e.clientY > r.bottom
          );
        };
        dlg.addEventListener('pointerdown', (e) => {
          downOutside = isOutside(e);
        });
        dlg.addEventListener('pointerup', (e) => {
          if (downOutside && isOutside(e)) dlg.close();
        });
      };
      attachBackdropClose(authDialogRef);
      attachBackdropClose(dlqDialogRef);
      attachBackdropClose(replayDialogRef);
    }

    onCleanup(() => {
      window.clearInterval(timer);
      window.removeEventListener('storage', onStorage);
      stopCapture();
    });
  });

  createEffect(() => {
    if (page() === 'governance') {
      void refreshGovernance();
    }
    if (page() === 'capture' && !capturing()) {
      void loadCaptureSnapshot();
    }
  });

  const sparklinePoints = () => {
    const pts = throughputHistory();
    if (pts.length < 2) return '0,80 600,80';
    const deltas = pts.slice(1).map((v, idx) => Math.max(0, v - pts[idx]));
    const maxV = Math.max(1, ...deltas);
    const stepX = 600 / Math.max(1, deltas.length - 1);
    return deltas
      .map((d, i) => `${(i * stepX).toFixed(1)},${(84 - (d / maxV) * 72).toFixed(1)}`)
      .join(' ');
  };

  return (
    <div class="app-shell">
      <a href="#main-heading" class="skip-link visually-hidden">
        Skip to content
      </a>

      <header class="topbar">
        <div class="brand">
          <svg
            class="brand-mark"
            viewBox="0 0 128 128"
            aria-hidden="true"
          >
            <path
              fill="currentColor"
              d="M 95.20 24.93 A 50.0 50.0 0 1 0 111.98 49.92 A 15.5 15.5 0 0 1 104.86 54.37 A 34.5 34.5 0 1 1 89.43 28.65 A 15.5 15.5 0 0 1 95.20 24.93 Z"
            />
          </svg>
          <span>Hallow</span>
          <span class="brand-pill">
            {mode() === 'leader' ? 'Fleet Leader' : 'Node'} · v{overview()?.version ?? '0.10.0'}
          </span>
        </div>

        <nav class="primary-nav" aria-label="Primary">
          <For each={NAV_ITEMS}>
            {(item) => (
              <button
                type="button"
                class="nav-btn"
                aria-current={page() === item.id ? 'page' : undefined}
                onClick={() => setPage(item.id)}
              >
                {item.label}
              </button>
            )}
          </For>
        </nav>

        <div class="topbar-actions">
          <div class="theme-group" role="group" aria-label="Color theme">
            <button
              type="button"
              class="theme-btn"
              aria-pressed={theme() === 'system'}
              onClick={() => updateTheme('system')}
            >
              Auto
            </button>
            <button
              type="button"
              class="theme-btn"
              aria-pressed={theme() === 'light'}
              onClick={() => updateTheme('light')}
            >
              Light
            </button>
            <button
              type="button"
              class="theme-btn"
              aria-pressed={theme() === 'dark'}
              onClick={() => updateTheme('dark')}
            >
              Dark
            </button>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            onClick={() => authDialogRef?.showModal()}
          >
            {whoami() ? `${whoami()!.subject} (${whoami()!.role})` : 'Sign In'}
          </button>
        </div>
      </header>

      <main class="main-content">
        <Show when={notice()}>
          {(n) => (
            <div
              class={`status-banner ${n().isError ? 'status-error' : 'status-ok'}`}
              role={n().isError ? 'alert' : 'status'}
              aria-live={n().isError ? 'assertive' : 'polite'}
            >
              <div class="card-header">
                <span>{n().text}</span>
                <button
                  type="button"
                  class="btn btn-sm"
                  onClick={() => setNotice(null)}
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}
        </Show>

        <Switch>
          <Match when={page() === 'overview'}>
            <div class="page-header">
              <div>
                <h1 id="main-heading" class="page-title" tabindex="-1">
                  Telemetry Overview
                </h1>
                <p class="page-subtitle">
                  Real-time ingestion volume, hot spend reduction, PII compliance, and destination health.
                </p>
              </div>
              <div class="row-inline">
                <button
                  type="button"
                  class="btn"
                  onClick={() => setPage('capture')}
                >
                  Open Live Capture
                </button>
                <button
                  type="button"
                  class="btn btn-primary"
                  onClick={() => setPage('preview')}
                >
                  Test Pipeline Savings
                </button>
              </div>
            </div>

            <div class="kpi-grid">
              <div class="card">
                <span class="kpi-label">Events Ingested</span>
                <span class="kpi-value">
                  {fmtNumber((overview()?.logs_ingested ?? 0) + (overview()?.spans_ingested ?? 0))}
                </span>
                <span class="kpi-meta">
                  {fmtNumber(overview()?.logs_ingested ?? 0)} logs ·{' '}
                  {fmtNumber(overview()?.spans_ingested ?? 0)} spans
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">Hot Volume Cut</span>
                <span class="kpi-value" style="color: var(--ok)">
                  {(overview()?.hot_reduction_pct ?? 0).toFixed(1)}%
                </span>
                <span class="kpi-meta">
                  {fmtNumber(overview()?.logs_folded ?? 0)} folded ·{' '}
                  {fmtNumber(overview()?.traces_dropped ?? 0)} healthy dropped
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">PII Redactions</span>
                <span class="kpi-value">
                  {fmtNumber(overview()?.pii_redactions ?? 0)}
                </span>
                <span class="kpi-meta">Zero-leak single-pass compliance firewall</span>
              </div>
              <div class="card">
                <span class="kpi-label">Fleet &amp; Delivery</span>
                <span class="kpi-value">
                  {overview()?.workers_healthy ?? 0} / {overview()?.workers_total ?? 0}
                </span>
                <span class="kpi-meta">
                  {fmtNumber(overview()?.dest_events_sent ?? 0)} delivered ·{' '}
                  {overview()?.dest_dlq_written ?? 0} DLQ ·{' '}
                  {overview()?.dest_failures ?? 0} failed
                </span>
              </div>
            </div>

            <section class="card">
              <div class="card-header">
                <h2 class="card-title">Live Ingestion Activity</h2>
                <span class="badge badge-info">Polling every 2.5s</span>
              </div>
              <div class="sparkline-box">
                <svg
                  viewBox="0 0 600 90"
                  preserveAspectRatio="none"
                  style="inline-size: 100%; block-size: 100%"
                  role="img"
                  aria-label="Live telemetry event delta sparkline"
                >
                  <polyline
                    fill="none"
                    stroke="var(--accent)"
                    stroke-width="2.5"
                    stroke-linejoin="round"
                    stroke-linecap="round"
                    points={sparklinePoints()}
                  />
                </svg>
              </div>
            </section>

            <Show when={alerts().length > 0}>
              <section class="card">
                <div class="card-header">
                  <h2 class="card-title">Active Fleet Alerts</h2>
                  <span class="badge badge-danger">{alerts().length} active</span>
                </div>
                <For each={alerts()}>
                  {(a) => (
                    <div class="status-banner status-error">
                      <strong>[{a.severity.toUpperCase()}] {a.worker_id}</strong> ({a.group}):{' '}
                      {a.message}
                    </div>
                  )}
                </For>
              </section>
            </Show>
          </Match>

          <Match when={page() === 'capture'}>
            <div class="page-header">
              <div>
                <h1 id="main-heading" class="page-title" tabindex="-1">
                  Live Data Capture
                </h1>
                <p class="page-subtitle">
                  Zero-overhead wire tap streaming live logs and spans via Server-Sent Events (SSE).
                </p>
              </div>
              <div class="row-inline">
                <Show
                  when={capturing()}
                  fallback={
                    <button
                      type="button"
                      class="btn btn-primary"
                      onClick={startCapture}
                    >
                      Start Live Stream
                    </button>
                  }
                >
                  <button
                    type="button"
                    class="btn btn-danger"
                    onClick={stopCapture}
                  >
                    Stop Stream
                  </button>
                </Show>
                <button
                  type="button"
                  class="btn"
                  onClick={() => void loadCaptureSnapshot()}
                >
                  Refresh Snapshot
                </button>
                <button
                  type="button"
                  class="btn"
                  onClick={() => setCapturedEvents([])}
                >
                  Clear
                </button>
              </div>
            </div>

            <section class="card">
              <div class="toolbar">
                <div class="field">
                  <label for="cap-signal">Signal</label>
                  <select
                    id="cap-signal"
                    class="select"
                    value={captureSignal()}
                    onChange={(e) => setCaptureSignal(e.currentTarget.value)}
                  >
                    <option value="">All signals</option>
                    <option value="logs">Logs</option>
                    <option value="traces">Traces</option>
                  </select>
                </div>
                <div class="field field-grow">
                  <label for="cap-service">Service (exact or prefix*)</label>
                  <input
                    id="cap-service"
                    class="input"
                    placeholder="checkout*"
                    value={captureService()}
                    onInput={(e) => setCaptureService(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="cap-sev">Min Severity</label>
                  <select
                    id="cap-sev"
                    class="select"
                    value={captureMinSev()}
                    onChange={(e) => setCaptureMinSev(Number(e.currentTarget.value))}
                  >
                    <option value={0}>Any (0+)</option>
                    <option value={9}>INFO (9+)</option>
                    <option value={13}>WARN (13+)</option>
                    <option value={17}>ERROR (17+)</option>
                  </select>
                </div>
                <div class="field field-grow">
                  <label for="cap-regex">Linear-Time Regex Filter</label>
                  <input
                    id="cap-regex"
                    class="input"
                    placeholder="timeout|declined"
                    value={captureRegex()}
                    onInput={(e) => setCaptureRegex(e.currentTarget.value)}
                  />
                </div>
              </div>

              <div
                tabindex="0"
                role="region"
                aria-labelledby="capture-table-caption"
                class="table-wrapper"
              >
                <table>
                  <caption id="capture-table-caption">
                    {capturing()
                      ? `Live SSE stream active · ${capturedEvents().length} captured events`
                      : `Capture idle · ${capturedEvents().length} buffered events`}
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Seq</th>
                      <th scope="col">Signal</th>
                      <th scope="col">Service</th>
                      <th scope="col">Severity</th>
                      <th scope="col">Payload</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    <Show
                      when={capturedEvents().length > 0}
                      fallback={
                        <tr>
                          <td colspan="6" class="empty-state">
                            No captured events yet. Click <strong>Start Live Stream</strong> to activate the wire tap while telemetry flows through Hallow.
                          </td>
                        </tr>
                      }
                    >
                      <For each={capturedEvents()}>
                        {(ev) => {
                          const sev = severityLabel(ev.severity);
                          return (
                            <tr>
                              <th scope="row" class="num-cell">#{ev.seq}</th>
                              <td>
                                <span class="badge badge-muted">{ev.signal}</span>
                              </td>
                              <td>{ev.service}</td>
                              <td>
                                <span class={`badge badge-${sev.tone}`}>{sev.label}</span>
                              </td>
                              <td class="mono-cell" title={ev.body}>
                                {ev.body}
                              </td>
                              <td>
                                <button
                                  type="button"
                                  class="btn btn-sm"
                                  onClick={() => sendToPreview(ev)}
                                >
                                  Test in Preview
                                </button>
                              </td>
                            </tr>
                          );
                        }}
                      </For>
                    </Show>
                  </tbody>
                </table>
              </div>
            </section>
          </Match>

          <Match when={page() === 'preview'}>
            <PreviewView seededEvents={previewSeed} onNotify={notify} />
          </Match>

          <Match when={page() === 'routes'}>
            <div class="page-header">
              <div>
                <h1 id="main-heading" class="page-title" tabindex="-1">
                  Destinations, DLQ &amp; Cold Replay
                </h1>
                <p class="page-subtitle">
                  Isolated per-destination delivery pools, dead-letter recovery, and Parquet data-lake replay.
                </p>
              </div>
              <div class="row-inline">
                <button
                  type="button"
                  class="btn"
                  onClick={() => dlqDialogRef?.showModal()}
                >
                  Replay DLQ
                </button>
                <button
                  type="button"
                  class="btn btn-primary"
                  onClick={() => replayDialogRef?.showModal()}
                >
                  Cold Parquet Replay
                </button>
              </div>
            </div>

            <section class="card">
              <div
                tabindex="0"
                role="region"
                aria-labelledby="dest-table-caption"
                class="table-wrapper"
              >
                <table>
                  <caption id="dest-table-caption">
                    Live destination connector delivery, failure, and DLQ recovery metrics
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Destination</th>
                      <th scope="col">Kind</th>
                      <th scope="col">Worker</th>
                      <th scope="col">Events Sent</th>
                      <th scope="col">Bytes</th>
                      <th scope="col">Failures</th>
                      <th scope="col">DLQ</th>
                    </tr>
                  </thead>
                  <tbody>
                    <Show
                      when={destinations().length > 0}
                      fallback={
                        <tr>
                          <td colspan="7" class="empty-state">
                            No active destination sinks reported yet. Configure <code>[destinations]</code> on worker nodes.
                          </td>
                        </tr>
                      }
                    >
                      <For each={destinations()}>
                        {(d) => (
                          <tr>
                            <th scope="row">{d.name}</th>
                            <td>
                              <span class="badge badge-info">{d.kind}</span>
                            </td>
                            <td>{d.worker_id}</td>
                            <td class="num-cell">{fmtNumber(d.events_sent)}</td>
                            <td class="num-cell">{fmtBytes(d.bytes_sent)}</td>
                            <td class="num-cell">
                              <span
                                class={
                                  d.failures > 0 ? 'badge badge-danger' : 'badge badge-ok'
                                }
                              >
                                {d.failures}
                              </span>
                            </td>
                            <td class="num-cell">
                              {d.dlq_written} written · {d.dlq_replayed} replayed
                            </td>
                          </tr>
                        )}
                      </For>
                    </Show>
                  </tbody>
                </table>
              </div>
            </section>
          </Match>

          <Match when={page() === 'fleet'}>
            <FleetView mode={mode} onNotify={notify} />
          </Match>

          <Match when={page() === 'governance'}>
            <div class="page-header">
              <div>
                <h1 id="main-heading" class="page-title" tabindex="-1">
                  Governance, RBAC &amp; Audit Chain
                </h1>
                <p class="page-subtitle">
                  Cryptographically SHA-256 hash-chained audit trail with live tamper verification and OIDC/RBAC identity.
                </p>
              </div>
              <div class="row-inline">
                <button
                  type="button"
                  class="btn"
                  onClick={() => authDialogRef?.showModal()}
                >
                  Configure Token / JWT
                </button>
                <Show when={mode() === 'leader'}>
                  <button
                    type="button"
                    class="btn btn-primary"
                    onClick={() => void refreshGovernance()}
                  >
                    Re-Verify Hash Chain
                  </button>
                </Show>
              </div>
            </div>

            <div class="kpi-grid">
              <div class="card">
                <span class="kpi-label">Current Identity</span>
                <span class="kpi-value" style="font-size: 1.35rem">
                  {whoami()?.subject ?? 'unauthenticated'}
                </span>
                <span class="kpi-meta">
                  Role: <strong>{whoami()?.role ?? 'none'}</strong> · Auth:{' '}
                  {whoami()?.auth_method ?? '—'}
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">Audit Chain Integrity</span>
                <Show
                  when={auditVerify()}
                  fallback={<span class="kpi-meta">Leader mode required for fleet audit log</span>}
                >
                  {(v) => (
                    <>
                      <span
                        class="kpi-value"
                        style={{
                          'font-size': '1.35rem',
                          color: v().valid ? 'var(--ok)' : 'var(--danger)',
                        }}
                      >
                        {v().valid ? 'Verified OK' : `BROKEN at #${v().broken_at_seq ?? '?'}`}
                      </span>
                      <span class="kpi-meta mono-cell">
                        {v().entries_checked} entries · head {v().head_hash.slice(0, 16)}…
                      </span>
                    </>
                  )}
                </Show>
              </div>
            </div>

            <Show when={mode() === 'leader'}>
              <section class="card">
                <div class="toolbar">
                  <div class="field field-grow">
                    <label for="audit-actor">Filter by Actor</label>
                    <input
                      id="audit-actor"
                      class="input"
                      placeholder="ops-admin"
                      value={auditActorFilter()}
                      onInput={(e) => setAuditActorFilter(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field field-grow">
                    <label for="audit-action">Filter by Action</label>
                    <input
                      id="audit-action"
                      class="input"
                      placeholder="bundle.deploy"
                      value={auditActionFilter()}
                      onInput={(e) => setAuditActionFilter(e.currentTarget.value)}
                    />
                  </div>
                  <button
                    type="button"
                    class="btn"
                    onClick={() => void refreshGovernance()}
                  >
                    Filter
                  </button>
                </div>

                <div
                  tabindex="0"
                  role="region"
                  aria-labelledby="audit-table-caption"
                  class="table-wrapper"
                >
                  <table>
                    <caption id="audit-table-caption">
                      Append-only SHA-256 hash-chained control plane audit events
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Seq</th>
                        <th scope="col">Actor</th>
                        <th scope="col">Role</th>
                        <th scope="col">Action</th>
                        <th scope="col">Resource</th>
                        <th scope="col">Details</th>
                        <th scope="col">Entry SHA-256</th>
                      </tr>
                    </thead>
                    <tbody>
                      <Show
                        when={(auditData()?.entries.length ?? 0) > 0}
                        fallback={
                          <tr>
                            <td colspan="7" class="empty-state">
                              No audit events recorded yet.
                            </td>
                          </tr>
                        }
                      >
                        <For each={auditData()?.entries ?? []}>
                          {(e) => (
                            <tr>
                              <th scope="row" class="num-cell">#{e.seq}</th>
                              <td>{e.actor}</td>
                              <td>
                                <span class="badge badge-muted">{e.role}</span>
                              </td>
                              <td>
                                <span class="badge badge-info">{e.action}</span>
                              </td>
                              <td>{e.resource}</td>
                              <td class="mono-cell">{e.details}</td>
                              <td class="mono-cell">{e.entry_hash.slice(0, 14)}…</td>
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

      {/* Native <dialog> Modals */}
      <dialog
        ref={authDialogRef}
        aria-labelledby="auth-dialog-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form class="dialog-inner" onSubmit={submitAuthToken}>
          <h1 id="auth-dialog-title" class="dialog-title">
            Console Authentication
          </h1>
          <p class="muted">
            Provide a Hallow API Token or OIDC JWT (`HS256` / `RS256`). Stored in sessionStorage only.
          </p>
          <div class="field">
            <label for="auth-token-input">Bearer Token / JWT</label>
            <input
              id="auth-token-input"
              class="input code-input"
              type="password"
              autocomplete="off"
              value={tokenInput()}
              onInput={(e) => setTokenInput(e.currentTarget.value)}
            />
          </div>
          <div class="dialog-actions">
            <button
              type="button"
              class="btn"
              autofocus
              onClick={() => authDialogRef?.close()}
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary">
              Save Token
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={dlqDialogRef}
        aria-labelledby="dlq-dialog-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form class="dialog-inner" onSubmit={(e) => void submitDlqReplay(e)}>
          <h1 id="dlq-dialog-title" class="dialog-title">
            Replay Dead-Letter Queue (DLQ)
          </h1>
          <div class="field">
            <label for="dlq-dest">Destination Name (blank = all)</label>
            <input
              id="dlq-dest"
              class="input"
              placeholder="clickhouse"
              value={dlqDest()}
              onInput={(e) => setDlqDest(e.currentTarget.value)}
            />
          </div>
          <Show when={mode() === 'leader'}>
            <div class="field">
              <label for="dlq-worker">Target Worker ID (blank = first healthy)</label>
              <input
                id="dlq-worker"
                class="input"
                placeholder="worker-01"
                value={dlqWorker()}
                onInput={(e) => setDlqWorker(e.currentTarget.value)}
              />
            </div>
          </Show>
          <div class="dialog-actions">
            <button
              type="button"
              class="btn"
              autofocus
              onClick={() => dlqDialogRef?.close()}
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={replayBusy()}>
              {replayBusy() ? 'Replaying…' : 'Trigger DLQ Replay'}
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={replayDialogRef}
        aria-labelledby="cold-replay-dialog-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form class="dialog-inner" onSubmit={(e) => void submitColdReplay(e)}>
          <h1 id="cold-replay-dialog-title" class="dialog-title">
            Cold Parquet / NDJSON Replay
          </h1>
          <div class="field">
            <label for="cold-source">Cold Archive URI (`file://`, `s3://`, `gs://`, `az://`)</label>
            <input
              id="cold-source"
              class="input"
              required
              value={replaySource()}
              onInput={(e) => setReplaySource(e.currentTarget.value)}
            />
          </div>
          <div class="toolbar">
            <div class="field">
              <label for="cold-kind">Target Connector</label>
              <select
                id="cold-kind"
                class="select"
                value={replayKind()}
                onChange={(e) => setReplayKind(e.currentTarget.value)}
              >
                <option value="clickhouse">ClickHouse</option>
                <option value="splunk_hec">Splunk HEC</option>
                <option value="datadog_logs">Datadog Logs</option>
                <option value="loki">Grafana Loki</option>
                <option value="elastic_bulk">Elasticsearch / OpenSearch</option>
                <option value="otlp_http">OTLP HTTP</option>
              </select>
            </div>
            <div class="field field-grow">
              <label for="cold-endpoint">Target Endpoint</label>
              <input
                id="cold-endpoint"
                class="input"
                required
                value={replayEndpoint()}
                onInput={(e) => setReplayEndpoint(e.currentTarget.value)}
              />
            </div>
          </div>
          <div class="toolbar">
            <div class="field field-grow">
              <label for="cold-svc">Service Filter (optional)</label>
              <input
                id="cold-svc"
                class="input"
                placeholder="checkout*"
                value={replayService()}
                onInput={(e) => setReplayService(e.currentTarget.value)}
              />
            </div>
            <div class="field">
              <label for="cold-sev">Min Severity</label>
              <input
                id="cold-sev"
                class="input"
                type="number"
                min="0"
                max="24"
                value={replayMinSev()}
                onInput={(e) => setReplayMinSev(Number(e.currentTarget.value) || 0)}
              />
            </div>
          </div>
          <div class="dialog-actions">
            <button
              type="button"
              class="btn"
              autofocus
              onClick={() => replayDialogRef?.close()}
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={replayBusy()}>
              {replayBusy() ? 'Replaying…' : 'Start Cold Replay'}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
