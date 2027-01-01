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
import { createStore, reconcile } from 'solid-js/store';
import {
  ApiError,
  apiFetch,
  type AlertEvent,
  type ArchiveUse,
  type CapturedEvent,
  type Destinations,
  type OverviewStats,
  type PreviewInputEvent,
  type WhoAmI,
  type WorkerRow,
} from './api';
import ConnectionsView from './views/ConnectionsView';
import RulesView from './views/rules/RulesView';
import AgentsView from './views/AgentsView';
import AlertsView from './views/AlertsView';
import StartView from './views/StartView';
import LogsView from './views/logs/LogsView';
import MachinesView from './views/machines/MachinesView';
import HomeView from './views/home/HomeView';
import SettingsView from './views/SettingsView';
import { createLiveLogs } from './live';
import type { Settings } from './changes';
import { connectionsOf, type Connection } from './connections';
import type { Tool } from './quick';
import { edits, openSettings } from './settings';
import { addressOf, followAddress, go, PAGES, place, type PageId } from './nav';
import Account, { openAccount } from './components/Account';
import AddMachine from './components/AddMachine';
import AskDialog from './components/AskDialog';
import ChangeDialog from './components/ChangeDialog';
import { closeOutside } from './components/dialogs';
import Find, { FindButton } from './components/Find';
import Logo from './components/Logo';
import QuickConnect from './components/QuickConnect';
import PlaceSelect, { askFor } from './components/PlaceSelect';
import SendStored from './components/SendStored';
import { Icon, ICONS, setActionsBar } from './components/ui';
import type { RatePoint } from './components/RateChart';
import { roleTitle, setWhoami, whoami } from './session';
/** Pages with parts that scroll on their own */
const FULL: PageId[] = ['logs', 'connections', 'rules', 'agents', 'machines', 'settings'];
const titleOf = (id: PageId): string => PAGES.find((p) => p.id === id)?.title ?? '';

export default function App(props: { open: boolean; onAccountChange: () => void }) {
  const page = () => place().page;
  const [toast, setToast] = createSignal<{ text: string; isError: boolean } | null>(null);
  let toastTimer: number | undefined;

  // Live telemetry state
  const [overview, setOverview] = createSignal<OverviewStats | null>(null);
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [alerts, setAlerts] = createSignal<AlertEvent[]>([]);
  const [connections, setConnections] = createStore<Connection[]>([]);
  const [archiveUse, setArchiveUse] = createStore<ArchiveUse[]>([]);
  const [rateSeries, setRateSeries] = createSignal<RatePoint[]>([]);
  let prevSample: { ts: number; totalIn: number; totalOut: number } | null = null;

  const live = createLiveLogs();

  // What another page opens in Rules
  const [workbenchSeed, setWorkbenchSeed] = createSignal<PreviewInputEvent[]>([]);

  /** The tool that someone connects, and what else changes with it. */
  const [quick, setQuick] = createSignal<{
    tool: Tool;
    also?: (now: Settings) => Settings;
  } | null>(null);
  /** Someone connected a tool. The machines report it a little later. */
  const [hasSent, setHasSent] = createSignal(false);
  /** The connection that the full form should open with. */
  const [fullForm, setFullForm] = createSignal<{ id: string; address: string } | null>(null);

  // Dialog refs & forms
  let dlqDialogRef: HTMLDialogElement | undefined;
  let storedDialogRef: HTMLDialogElement | undefined;
  let mobileDrawerRef: HTMLDialogElement | undefined;
  let drawerScrollerRef: HTMLDivElement | undefined;
  let drawerSheetRef: HTMLDivElement | undefined;
  const [drawerOpen, setDrawerOpen] = createSignal(false);
  let drawerEnteredViewport = false;
  const [dlqDest, setDlqDest] = createSignal('');
  const [dlqPlace, setDlqPlace] = createSignal('');
  const [busy, setBusy] = createSignal(false);
  const [lost, setLost] = createSignal(false);

  const mode = () => whoami()?.mode ?? overview()?.mode ?? 'standalone';

  function notify(text: string, isError = false) {
    setToast({ text, isError });
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => setToast(null), 4500);
  }

  createEffect(() => {
    document.title = `${titleOf(page())} · Hallow`;
  });

  async function refreshCore() {
    try {
      const [me, ov, dst] = await Promise.all([
        apiFetch<WhoAmI>('/api/v1/whoami'),
        apiFetch<OverviewStats>('/api/v1/overview'),
        apiFetch<Destinations>('/api/v1/destinations'),
      ]);
      setWhoami(me);
      setOverview(ov);
      setConnections(reconcile(connectionsOf(dst.destinations, dst.stopped)));
      setArchiveUse(reconcile(dst.groups, { key: 'name' }));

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
      setLost(false);
    } catch (err) {
      // Someone who was signed out goes to the sign-in page; everything else means no answer.
      if (!(err instanceof ApiError)) setLost(true);
    }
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
    go('rules');
    notify(`Opened a ${ev.service} log in Rules`);
  }

  async function submitDlqReplay(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const qs = new URLSearchParams();
      if (dlqDest().trim()) qs.set('dest', dlqDest().trim());
      askFor(qs, dlqPlace());
      const res = await apiFetch<{
        scanned: number;
        replayed: number;
        failed: number;
        machines?: number;
        answered?: number;
      }>(`/api/v1/dlq/replay?${qs.toString()}`, { method: 'POST' });
      dlqDialogRef?.close();
      const { machines = 0, answered = 0 } = res;
      const text = [
        `Sent ${res.replayed} of ${res.scanned} saved logs`,
        res.failed > 0 && `${res.failed} failed`,
        answered < machines && `${machines - answered} of ${machines} machines did not answer`,
      ];
      notify(text.filter(Boolean).join(', '), answered < machines || res.failed > 0);
      await refreshCore();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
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
    go(next);
    closeDrawer();
  }

  function openAuthFromDrawer() {
    if (mobileDrawerRef?.open) {
      mobileDrawerRef.close();
    }
    drawerEnteredViewport = false;
    setDrawerOpen(false);
    openAccount();
  }

  onMount(() => {
    void refreshCore();
    const timer = window.setInterval(() => void refreshCore(), 2000);
    const unfollow = followAddress();
    // An address from before 0.31 becomes the new one.
    history.replaceState(null, '', addressOf(place()));
    for (const dialog of [dlqDialogRef, storedDialogRef]) {
      if (dialog) closeOutside(dialog);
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
      unfollow();
      drawerObserver?.disconnect();
      removeScrollFallback?.();
      removeDrawerListeners?.();
      removeDesktopMediaListener?.();
      live.stop();
    });
  });

  /** Problems that nobody muted */
  const problems = () => alerts().filter((a) => !a.muted_until_ms);
  /** Nothing goes anywhere yet, so there is nothing to save. */
  const isConnected = () => connections.length > 0 || hasSent();
  const isFirst = () => page() === 'home' && overview() !== null && !isConnected();
  /** Known at once. An alert waits until a problem lasts. */
  const broken = () => connections.filter((c) => c.failing > 0);

  const navCount = (id: PageId): string => {
    if (id === 'connections') return String(connections.length || '');
    if (id === 'alerts') return String(problems().length || '');
    if (id === 'machines' && mode() === 'leader') return String(overview()?.workers_total || '');
    return '';
  };

  const menu = (onPick: (id: PageId) => void) => (
    <For each={PAGES.filter((p) => mode() === 'leader' || p.id !== 'alerts')}>
      {(p) => (
        <>
          <Show when={p.id === 'settings'}>
            <span class="rail-gap" />
          </Show>
          <button
            type="button"
            class="rail-item"
            aria-current={page() === p.id ? 'page' : undefined}
            onClick={() => onPick(p.id)}
          >
            <Icon class="rail-icon" path={p.icon} />
            {p.title}
            <Show when={navCount(p.id)}>
              <span class="rail-count" classList={{ bad: p.id === 'alerts' }}>
                {navCount(p.id)}
              </span>
            </Show>
            <Show when={p.id === 'settings' && edits().length > 0}>
              <span class="rail-unsaved" title="Some changes are not saved yet" />
            </Show>
          </button>
        </>
      )}
    </For>
  );

  const me = (onOpen: () => void) => (
    <button type="button" class="identity-btn" onClick={onOpen}>
      <span class="identity-mark" aria-hidden="true">
        {(whoami()?.subject ?? '?').slice(0, 2)}
      </span>
      <span class="identity-name">
        {whoami()?.subject ?? 'Sign in'}
        <Show when={whoami()}>{(w) => <small>{roleTitle(w().role)}</small>}</Show>
      </span>
    </button>
  );

  /** What is wrong right now, on every page */
  const trouble = () => (
    <>
      <Show when={props.open && mode() === 'leader'}>
        <span class="tag tag-warn">No sign-in: everyone here is an admin</span>
      </Show>
      <Show when={lost()}>
        <span class="tag tag-danger">Hallow does not answer</span>
      </Show>
      <Show when={(overview()?.workers_stale ?? 0) > 0}>
        <button type="button" class="tag tag-danger" onClick={() => go('machines')}>
          {overview()?.workers_stale} of {overview()?.workers_total} machines not reporting
        </button>
      </Show>
      <Show when={problems().length === 0 && broken().length > 0}>
        <button type="button" class="tag tag-warn" onClick={() => go('connections')}>
          {broken().length === 1
            ? `${broken()[0].name} gets no logs`
            : `${broken().length} connections get no logs`}
        </button>
      </Show>
      <Show when={problems().length > 0 && page() !== 'alerts'}>
        <button type="button" class="tag tag-danger" onClick={() => go('alerts')}>
          {problems().length === 1 ? '1 problem' : `${problems().length} problems`}
        </button>
      </Show>
    </>
  );

  return (
    <div class="workspace">
      <a href="#main-view" class="sr-only">
        Skip to main content
      </a>

      <aside class="rail">
        <div class="rail-brand">
          <Logo />
          <span class="brand-ver">{overview()?.version}</span>
        </div>
        <FindButton />
        <nav class="rail-nav" aria-label="Pages">
          {menu(go)}
        </nav>
        {me(openAccount)}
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
                <span class="brand-ver">{overview()?.version}</span>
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

            <nav class="rail-nav Drawer-nav" aria-label="Pages">
              {menu(selectMobilePage)}
            </nav>
            {me(openAuthFromDrawer)}
          </div>
        </div>
      </dialog>

      <div class="main-pane">
        <header class="top-bar">
          <button
            type="button"
            class="drawer-menu-btn"
            aria-label="Open the menu"
            aria-controls="mobile-nav-drawer"
            aria-expanded={drawerOpen()}
            onClick={() => void openDrawer()}
          >
            <svg class="drawer-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
              <path d="M2.5 4h11M2.5 8h11M2.5 12h11" stroke-linecap="round" />
            </svg>
          </button>
          <h1 id="main-view" class="page-title" tabindex="-1">
            {isFirst() ? 'Start' : titleOf(page())}
          </h1>
          <div class="top-state">{trouble()}</div>
          <div class="page-actions" ref={setActionsBar} />
        </header>

        <main class="view-body" classList={{ 'is-full': FULL.includes(page()) }}>
          <Switch>
            <Match when={page() === 'home'}>
              <Show
                when={isFirst()}
                fallback={
                  <HomeView
                    leader={mode() === 'leader'}
                    overview={overview()}
                    rates={rateSeries()}
                    connections={connections}
                    workers={workers()}
                    problems={problems()}
                    onNotify={notify}
                  />
                }
              >
                <StartView
                  onLeader={mode() === 'leader'}
                  machines={overview()?.workers_healthy ?? 0}
                  onConnect={(tool, also) => setQuick({ tool, also })}
                  onOpen={(to) => go(to === 'tail' ? 'logs' : 'connections')}
                  onNotify={notify}
                />
              </Show>
            </Match>

            <Match when={page() === 'alerts'}>
              <AlertsView
                onLeader={mode() === 'leader'}
                open={alerts()}
                onChanged={() => void refreshCore()}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'logs'}>
              <LogsView
                live={live}
                mode={mode}
                workers={workers}
                onUse={openInWorkbench}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'agents'}>
              <AgentsView
                onLeader={mode() === 'leader'}
                alerts={problems()}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'rules'}>
              <RulesView
                mode={mode}
                seededEvents={workbenchSeed}
                onSeeded={() => setWorkbenchSeed([])}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'connections'}>
              <ConnectionsView
                mode={mode}
                connections={() => connections}
                archives={() => archiveUse}
                inRate={() => rateSeries().at(-1)?.inRate ?? null}
                eventsReceived={() => overview()?.events_received ?? 0}
                onNotify={notify}
                onOpenDlq={(dest, group) => {
                  setDlqDest(dest);
                  setDlqPlace(group ? `group=${group}` : '');
                  dlqDialogRef?.showModal();
                }}
                onOpenStored={() => storedDialogRef?.showModal()}
                onConnect={(tool) => setQuick({ tool })}
                fullForm={fullForm()}
                onFullFormOpen={() => setFullForm(null)}
              />
            </Match>

            <Match when={page() === 'machines'}>
              <MachinesView
                mode={mode}
                overview={overview()}
                onShowLogs={(id) => {
                  live.setFilter('place', `worker=${id}`);
                  go('logs');
                }}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'settings'}>
              <SettingsView
                leader={mode() === 'leader'}
                version={overview()?.version ?? ''}
                overview={overview()}
                connections={connections}
                archives={archiveUse}
                onChanged={() => void refreshCore()}
                onNotify={notify}
              />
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
              class="btn btn-ghost btn-xs btn-icon"
              aria-label="Close"
              onClick={() => setToast(null)}
            >
              <Icon path={ICONS.close} size={12} />
            </button>
          </div>
        )}
      </Show>

      {/* Native Modal Dialogs */}
      <AskDialog onNotify={notify} />
      <AddMachine />
      <QuickConnect
        tool={quick()?.tool ?? null}
        also={quick()?.also}
        onClose={() => setQuick(null)}
        onAllSettings={(tool, address) => {
          setFullForm({ id: tool.id, address });
          go('connections');
        }}
        onSent={() => {
          setHasSent(true);
          void refreshCore();
        }}
        onNotify={notify}
      />
      <ChangeDialog
        mode={mode}
        onNotify={notify}
        onSent={() => {
          void refreshCore();
          void openSettings();
        }}
      />
      <Find leader={mode() === 'leader'} connections={connections} workers={workers()} />
      <Account
        open={props.open}
        version={overview()?.version ?? ''}
        onAccountChange={props.onAccountChange}
        onNotify={notify}
      />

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
                <label for="dlq-w">From</label>
                <PlaceSelect
                  id="dlq-w"
                  value={dlqPlace()}
                  workers={workers()}
                  onPick={setDlqPlace}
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

      <SendStored
        connections={connections}
        leader={mode() === 'leader'}
        dialogRef={(el) => (storedDialogRef = el)}
        onNotify={notify}
      />
    </div>
  );
}
