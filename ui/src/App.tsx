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
  fmtAgoNs,
  fmtDateTimeNs,
  setAuthToken,
  type AlertEvent,
  type ArchiveUse,
  type AuditQueryResponse,
  type AuditVerifyReport,
  type CapturedEvent,
  type Destinations,
  type OverviewStats,
  type PasskeyInfo,
  type PreviewInputEvent,
  type Role,
  type WhoAmI,
  type WorkerRow,
} from './api';
import { CopyButton } from './components/CodeView';
import ConnectionsView from './views/ConnectionsView';
import PacksView, { type TelemetryPack } from './views/PacksView';
import PreviewView from './views/PreviewView';
import OverviewView from './views/OverviewView';
import AgentsView from './views/AgentsView';
import AlertsView from './views/AlertsView';
import SavingsView from './views/SavingsView';
import StartView from './views/StartView';
import SearchView from './views/SearchView';
import FleetView from './views/FleetView';
import LiveView from './views/LiveView';
import PeopleView from './views/PeopleView';
import { createLiveLogs } from './live';
import type { Settings } from './changes';
import { connectionsOf, type Connection } from './connections';
import type { Tool } from './quick';
import AddMachine from './components/AddMachine';
import AskDialog from './components/AskDialog';
import ChangeDialog from './components/ChangeDialog';
import Logo from './components/Logo';
import QuickConnect from './components/QuickConnect';
import PasswordForm from './components/PasswordForm';
import PlaceSelect, { askFor } from './components/PlaceSelect';
import SendStored from './components/SendStored';
import type { RatePoint } from './components/RateChart';
import { can, roleTitle, setWhoami, whoami } from './session';
import {
  browserCanPasskey,
  defaultPasskeyName,
  passkeyError,
  registerPasskey,
} from './passkeys';

type PageId =
  | 'savings'
  | 'topology'
  | 'alerts'
  | 'tail'
  | 'search'
  | 'agents'
  | 'workbench'
  | 'packs'
  | 'destinations'
  | 'fleet'
  | 'governance'
  | 'people';
type ThemeMode = 'system' | 'light' | 'dark';

/** Page id, its address (`#/logs`), name and menu icon, in menu order. */
const PAGES: { id: PageId; slug: string; title: string; icon: string }[][] = [
  [
    { id: 'savings', slug: 'savings', title: 'Savings', icon: 'M8 1.8v12.4M11.2 4.6C10.6 3.7 9.5 3.2 8 3.2c-1.9 0-3.2.9-3.2 2.3C4.8 8.7 11.4 7 11.4 10.4c0 1.5-1.4 2.4-3.4 2.4-1.7 0-2.9-.6-3.5-1.7' },
    { id: 'topology', slug: 'overview', title: 'Overview', icon: 'M2.5 13.5v-4M6.2 13.5v-7M9.8 13.5V8.8M13.5 13.5v-11' },
    { id: 'alerts', slug: 'alerts', title: 'Alerts', icon: 'M3 11.5h10c-1-1-1.4-2-1.4-4.6A3.6 3.6 0 0 0 8 3.2a3.6 3.6 0 0 0-3.6 3.7C4.4 9.5 4 10.5 3 11.5ZM6.7 13.7a1.5 1.5 0 0 0 2.6 0' },
    { id: 'tail', slug: 'logs', title: 'Live logs', icon: 'M2 4h12M2 8h8.5M2 12h10.5' },
    { id: 'search', slug: 'search', title: 'Search', icon: 'M11.2 7A4.2 4.2 0 1 1 2.8 7a4.2 4.2 0 0 1 8.4 0ZM10.2 10.2 13.8 13.8' },
    { id: 'agents', slug: 'agents', title: 'AI agents', icon: 'M8 1.8v2.7M4 4.5h8A1.5 1.5 0 0 1 13.5 6v6a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 12V6A1.5 1.5 0 0 1 4 4.5ZM6 8.2v1.6M10 8.2v1.6' },
  ],
  [
    { id: 'workbench', slug: 'rules', title: 'Rules', icon: 'M2 4.5h6.2M12.4 4.5H14M2 11.5h1.6M7.8 11.5H14M12.4 4.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0ZM7.8 11.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0Z' },
    { id: 'packs', slug: 'packs', title: 'Packs', icon: 'M8 2 2.5 5v6L8 14l5.5-3V5L8 2ZM2.5 5 8 8l5.5-3M8 8v6' },
    { id: 'destinations', slug: 'connections', title: 'Connections', icon: 'M2 8h9m0 0L8 5m3 3-3 3M13.8 3v10' },
  ],
  [
    { id: 'fleet', slug: 'fleet', title: 'Fleet', icon: 'M3 2.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1ZM3 9.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1Z' },
    { id: 'governance', slug: 'audit', title: 'Audit', icon: 'M8 2 3 4.2v3.6c0 3 2.1 5.1 5 6.2 2.9-1.1 5-3.2 5-6.2V4.2L8 2Z' },
    { id: 'people', slug: 'people', title: 'People and keys', icon: 'M6 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM1.5 13.5c0-2.5 2-4 4.5-4s4.5 1.5 4.5 4M11 7.3a2.2 2.2 0 0 0 0-4.4M12.2 9.8c1.4.5 2.3 1.8 2.3 3.7' },
  ],
];
const ALL_PAGES = PAGES.flat();
const pageInfo = (id: PageId) => ALL_PAGES.find((p) => p.id === id) ?? ALL_PAGES[0];
const pageFromUrl = (): PageId =>
  ALL_PAGES.find((p) => `#/${p.slug}` === location.hash)?.id ?? 'savings';

function applyColorScheme(mode: ThemeMode) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = mode === 'system' ? 'light dark' : mode;
  }
  try {
    localStorage.setItem('color-scheme', mode);
  } catch {
    // ignore
  }
}

function readStoredTheme(): ThemeMode {
  try {
    const v = localStorage.getItem('color-scheme');
    if (v === 'light' || v === 'dark' || v === 'system') return v;
  } catch {
    // ignore
  }
  return 'dark';
}

const SIGNED_IN_WITH: Record<string, string> = {
  password: 'Name and password',
  passkey: 'Passkey',
  link: 'Sign-in link',
  company: 'Company login',
  token: 'Access token',
  key: 'Key',
  mtls: 'Certificate',
  standalone: 'Access token',
};

/** What the change log calls an action. */
const ACTIONS: Record<string, string> = {
  'auth.sign_in': 'Signed in',
  'auth.sign_out': 'Signed out',
  'auth.sign_out_all': 'Signed out everywhere',
  'auth.password': 'Changed their password',
  'user.add': 'Added a person',
  'user.change': 'Changed a person',
  'user.link': 'Made a sign-in link',
  'user.remove': 'Removed a person',
  'passkey.add': 'Added a passkey',
  'passkey.remove': 'Removed a passkey',
  'key.add': 'Added a key',
  'key.remove': 'Removed a key',
  'machines.access': 'Changed who may connect',
  'group.create': 'Made a group',
  'bundle.upload': 'Saved a version',
  'bundle.deploy': 'Sent a version',
  'bundle.rollback': 'Went back a version',
  'gitops.pull': 'Pulled from Git',
  'gitops.push': 'Pushed to Git',
  'connection.test': 'Tested a connection',
  'collector.test': 'Tested a source',
  'pipeline.preview': 'Tried rules',
  'pipeline.test': 'Tested rules',
  'logs.watch': 'Watched live logs',
  'dlq.replay': 'Sent saved logs again',
  'cold.replay': 'Sent archived logs again',
  'cold.search': 'Searched',
  'cold.search.save': 'Saved a search',
  'cold.search.delete': 'Removed a search',
  'cold.alerts.save': 'Saved an alert',
  'cold.alerts.delete': 'Removed an alert',
  'cold.alerts.evaluate': 'Checked an alert',
  'agents.prices': 'Changed the prices of models',
  'savings.price': 'Changed the price of a destination',
  'alerts.evaluate': 'Checked the alerts',
  'alerts.mute': 'Muted a problem',
  'alerts.channel.save': 'Saved an alert channel',
  'alerts.channel.remove': 'Removed an alert channel',
  'alerts.channel.test': 'Tested an alert channel',
  'machine.remove': 'Removed a machine',
  'upgrade.start': 'Upgraded machines',
  'upgrade.stop': 'Stopped an upgrade',
  refused: 'Tried something not allowed',
};

export default function App(props: { open: boolean; onAccountChange: () => void }) {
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
  const [workbenchPack, setWorkbenchPack] = createSignal<TelemetryPack | null>(null);

  /** The tool that someone connects, and what else changes with it. */
  const [quick, setQuick] = createSignal<{
    tool: Tool;
    also?: (now: Settings) => Settings;
  } | null>(null);
  /** Someone connected a tool. The machines report it a little later. */
  const [hasSent, setHasSent] = createSignal(false);
  /** The connection that the full form should open with. */
  const [fullForm, setFullForm] = createSignal<{ id: string; address: string } | null>(null);

  // Governance state
  const [auditData, setAuditData] = createSignal<AuditQueryResponse | null>(null);
  const [auditVerify, setAuditVerify] = createSignal<AuditVerifyReport | null>(null);
  const [auditActor, setAuditActor] = createSignal('');
  const [auditAction, setAuditAction] = createSignal('');

  // Dialog refs & forms
  let accountDialogRef: HTMLDialogElement | undefined;
  let dlqDialogRef: HTMLDialogElement | undefined;
  let storedDialogRef: HTMLDialogElement | undefined;
  let mobileDrawerRef: HTMLDialogElement | undefined;
  let drawerScrollerRef: HTMLDivElement | undefined;
  let drawerSheetRef: HTMLDivElement | undefined;
  const [drawerOpen, setDrawerOpen] = createSignal(false);
  let drawerEnteredViewport = false;
  const [newPassword, setNewPassword] = createSignal(false);
  const [myPasskeys, setMyPasskeys] = createSignal<PasskeyInfo[]>([]);
  const [myHasPassword, setMyHasPassword] = createSignal(true);
  const [pkName, setPkName] = createSignal(defaultPasskeyName());
  const [pkBusy, setPkBusy] = createSignal(false);
  const [pkError, setPkError] = createSignal('');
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

  function loadPackIntoWorkbench(pack: TelemetryPack) {
    setWorkbenchPack(pack);
    setWorkbenchSeed(pack.sample_events);
    setPage('workbench');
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

  const localAccount = () =>
    mode() === 'leader' &&
    !props.open &&
    ['password', 'passkey', 'link'].includes(whoami()?.auth_method ?? '');

  async function loadMyPasskeys() {
    if (!localAccount()) return;
    try {
      const res = await apiFetch<{ passkeys: PasskeyInfo[]; has_password: boolean }>(
        '/api/v1/auth/passkeys',
      );
      setMyPasskeys(res.passkeys);
      setMyHasPassword(res.has_password);
    } catch {
      // ignore when unavailable
    }
  }

  async function addMyPasskey(e: SubmitEvent) {
    e.preventDefault();
    setPkBusy(true);
    setPkError('');
    try {
      await registerPasskey(pkName());
      setPkName(defaultPasskeyName());
      await loadMyPasskeys();
      notify('Passkey added.');
    } catch (err) {
      setPkError(passkeyError(err));
    } finally {
      setPkBusy(false);
    }
  }

  async function removeMyPasskey(pk: PasskeyInfo) {
    setPkBusy(true);
    setPkError('');
    try {
      await apiFetch(`/api/v1/auth/passkeys?id=${encodeURIComponent(pk.id)}`, {
        method: 'DELETE',
      });
      await loadMyPasskeys();
      notify(`Removed passkey ${pk.name}.`);
    } catch (err) {
      setPkError(err instanceof Error ? err.message : String(err));
    } finally {
      setPkBusy(false);
    }
  }

  async function signOut(everywhere = false) {
    setAuthToken('');
    accountDialogRef?.close();
    if (mode() === 'leader') {
      await apiFetch(everywhere ? '/api/v1/auth/logout?everywhere=1' : '/api/v1/auth/logout', {
        method: 'POST',
      });
    }
    setWhoami(null);
    props.onAccountChange();
  }

  function openAccount() {
    setNewPassword(false);
    setPkError('');
    setPkName(defaultPasskeyName());
    void loadMyPasskeys();
    accountDialogRef?.showModal();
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
    openAccount();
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
      for (const dlg of [accountDialogRef, dlqDialogRef, storedDialogRef]) {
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
      live.stop();
    });
  });

  createEffect(() => {
    if (page() === 'governance') void refreshGovernance();
  });

  /** Problems that nobody muted */
  const problems = () => alerts().filter((a) => !a.muted_until_ms);
  /** Nothing goes anywhere yet, so there is nothing to save. */
  const isConnected = () => connections.length > 0 || hasSent();
  const isFirst = () => page() === 'savings' && overview() !== null && !isConnected();
  /** Known at once. An alert waits until a problem lasts. */
  const broken = () => connections.filter((c) => c.failing > 0);

  /** Pages that only make sense on a leader, and people only for admins. */
  const isShown = (id: PageId) =>
    mode() === 'leader' ? id !== 'people' || can('admin') : id !== 'people' && id !== 'alerts';

  const navCount = (id: PageId): string => {
    if (id === 'destinations') return String(connections.length || '');
    if (id === 'alerts') return String(problems().length || '');
    if (id === 'fleet' && mode() === 'leader') return String(overview()?.workers_total || '');
    return '';
  };

  const renderNavGroups = (onSelect: (id: PageId) => void) => (
    <For each={PAGES}>
      {(group) => (
        <div class="nav-group">
          <For each={group.filter((p) => isShown(p.id))}>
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
                <span class="rail-count" classList={{ bad: p.id === 'alerts' }}>
                  {navCount(p.id)}
                </span>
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
            <Logo />
            <span class="brand-ver">v{overview()?.version ?? '0.29.0'}</span>
          </div>

          <nav class="rail-nav" aria-label="Primary">
            {renderNavGroups((id) => setPage(id))}
          </nav>
        </div>

        <div class="rail-footer">
          <button
            type="button"
            class="identity-btn"
            onClick={openAccount}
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
                <span class="brand-ver">v{overview()?.version ?? '0.29.0'}</span>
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
              {isFirst() ? 'Start' : pageInfo(page()).title}
            </h1>
          </div>

          <Show when={overview()}>
            {(ov) => (
              <div class="context-meta">
                <span class="context-status">
                  <span
                    class={`dot ${
                      ov().workers_stale > 0
                        ? 'dot-danger'
                        : broken().length + problems().length > 0
                          ? 'dot-warn'
                          : 'dot-ok'
                    }`}
                  />
                  {ov().workers_total === 0
                    ? 'No machines yet'
                    : ov().workers_stale > 0
                      ? `${ov().workers_stale} of ${ov().workers_total} machines not reporting`
                      : ov().workers_stopped
                        ? `${ov().workers_healthy} of ${ov().workers_total} machines running`
                        : ov().workers_total === 1
                          ? 'Running'
                          : `All ${ov().workers_total} machines running`}
                </span>
                <Show when={props.open && mode() === 'leader'}>
                  <span class="tag tag-warn">No sign-in: everyone here is an admin</span>
                </Show>
                <Show when={lost()}>
                  <span class="tag tag-danger">Hallow does not answer</span>
                </Show>
                <Show when={problems().length === 0 && broken().length > 0}>
                  <button type="button" class="tag tag-warn" onClick={() => setPage('destinations')}>
                    {broken().length === 1
                      ? `${broken()[0].name} gets no logs`
                      : `${broken().length} connections get no logs`}
                  </button>
                </Show>
                <Show when={problems().length > 0 && page() !== 'alerts'}>
                  <button type="button" class="tag tag-danger" onClick={() => setPage('alerts')}>
                    {problems().length === 1 ? '1 problem' : `${problems().length} problems`}
                  </button>
                </Show>
              </div>
            )}
          </Show>
        </header>

        <main class="view-body">
          <Switch>
            <Match when={page() === 'savings'}>
              <Show
                when={isFirst()}
                fallback={
                  <SavingsView
                    onLeader={mode() === 'leader'}
                    connected={isConnected()}
                    onOpen={setPage}
                    onNotify={notify}
                  />
                }
              >
                <StartView
                  onLeader={mode() === 'leader'}
                  machines={overview()?.workers_healthy ?? 0}
                  onConnect={(tool, also) => setQuick({ tool, also })}
                  onOpen={setPage}
                  onNotify={notify}
                />
              </Show>
            </Match>

            <Match when={page() === 'topology'}>
              <OverviewView
                overview={overview()}
                rates={rateSeries()}
                connections={connections}
                workers={workers()}
                alerts={problems()}
                standalone={mode() === 'standalone'}
                onOpen={setPage}
              />
            </Match>

            <Match when={page() === 'alerts'}>
              <AlertsView
                onLeader={mode() === 'leader'}
                open={alerts()}
                onChanged={() => void refreshCore()}
                onNotify={notify}
              />
            </Match>

            <Match when={page() === 'tail'}>
              <LiveView
                live={live}
                onLeader={() => mode() === 'leader'}
                workers={workers}
                onUse={openInWorkbench}
              />
            </Match>

            {/* 2b. LAKE SEARCH: Cold Lake Search-in-Place */}
            <Match when={page() === 'search'}>
              <SearchView mode={mode} onNotify={notify} />
            </Match>

            <Match when={page() === 'agents'}>
              <AgentsView
                onLeader={mode() === 'leader'}
                alerts={problems()}
                onNotify={notify}
              />
            </Match>

            {/* 3. WORKBENCH: Visual Pipeline Builder + TOML IDE + Cost Simulator */}
            <Match when={page() === 'workbench'}>
              <PreviewView
                mode={mode}
                seededEvents={workbenchSeed}
                seededPack={workbenchPack}
                onSeeded={() => {
                  setWorkbenchPack(null);
                  setWorkbenchSeed([]);
                }}
                onAddPack={() => setPage('packs')}
                onNotify={notify}
              />
            </Match>

            {/* 3b. SOLUTION PACKS: Pre-Built Cribl-Parity Telemetry Packs */}
            <Match when={page() === 'packs'}>
              <PacksView
                mode={mode}
                onNotify={notify}
                onLoadIntoWorkbench={loadPackIntoWorkbench}
              />
            </Match>

            {/* 4. CONNECTIONS: Active Sinks, Brand Catalog, Live Connectivity Probe & Replay */}
            <Match when={page() === 'destinations'}>
              <ConnectionsView
                mode={mode}
                connections={() => connections}
                archives={() => archiveUse}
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

            {/* 5. FLEET & PROGRESSIVE ROLLOUTS */}
            <Match when={page() === 'fleet'}>
              <FleetView
                mode={mode}
                onChangeSettings={() => setPage('workbench')}
                onNotify={notify}
              />
            </Match>

            {/* 6. GOVERNANCE & CRYPTOGRAPHIC AUDIT LEDGER */}
            <Match when={page() === 'governance'}>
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

              <Show when={mode() === 'leader'}>
                <section class="panel">
                  <div class="filter-bar">
                    <label for="aud-actor" class="sr-only">
                      Actor
                    </label>
                    <input
                      id="aud-actor"
                      type="search"
                      class="input"
                      style="inline-size: 290px"
                      placeholder="Person or key"
                      value={auditActor()}
                      onInput={(e) => setAuditActor(e.currentTarget.value)}
                      onChange={() => void refreshGovernance()}
                    />
                    <label for="aud-act" class="sr-only">
                      Action
                    </label>
                    <select
                      id="aud-act"
                      class="select"
                      value={auditAction()}
                      onChange={(e) => {
                        setAuditAction(e.currentTarget.value);
                        void refreshGovernance();
                      }}
                    >
                      <option value="">All actions</option>
                      <For each={Object.entries(ACTIONS)}>
                        {([id, title]) => <option value={id}>{title}</option>}
                      </For>
                    </select>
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
                          <For each={[...(auditData()?.entries ?? [])].reverse()}>
                            {(e) => (
                              <tr>
                                <th scope="row" class="num">
                                  {e.seq}
                                </th>
                                <td class="num muted">
                                  {fmtDateTimeNs(e.timestamp_ns).replace('Z', '')}
                                </td>
                                <td class="num">{e.actor}</td>
                                <td>
                                  {e.action === 'auth.sign_in' && e.outcome === 'denied'
                                    ? '—'
                                    : roleTitle(e.role as Role)}
                                </td>
                                <td title={e.action}>
                                  <span class="row-nowrap">
                                    {ACTIONS[e.action] ?? e.action}
                                    <Show when={e.outcome === 'denied'}>
                                      <span class="tag tag-warn">Refused</span>
                                    </Show>
                                  </span>
                                </td>
                                <td class="num">{e.resource}</td>
                                <td class="mono-trunc" style="max-inline-size: 180px" title={e.details}>
                                  {e.details}
                                </td>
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

            <Match when={page() === 'people' && can('admin')}>
              <PeopleView onNotify={notify} />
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
      <AskDialog onNotify={notify} />
      <AddMachine />
      <QuickConnect
        tool={quick()?.tool ?? null}
        also={quick()?.also}
        onClose={() => setQuick(null)}
        onAllSettings={(tool, address) => {
          setFullForm({ id: tool.id, address });
          setPage('destinations');
        }}
        onSent={() => {
          setHasSent(true);
          void refreshCore();
        }}
        onNotify={notify}
      />
      <ChangeDialog mode={mode} onNotify={notify} onSent={() => void refreshCore()} />

      <dialog
        ref={accountDialogRef}
        aria-labelledby="dlg-account-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <h1 id="dlg-account-title" class="dlg-head">
          {newPassword()
            ? myHasPassword()
              ? 'Change your password'
              : 'Set your password'
            : (whoami()?.subject ?? 'Your account')}
        </h1>
        <div class="dlg-body">
          <Show
            when={newPassword()}
            fallback={
              <>
                <div class="kv-grid">
                  <span class="kv-k">Role</span>
                  <span class="kv-v">{roleTitle(whoami()?.role ?? 'viewer')}</span>
                  <span class="kv-k">Groups</span>
                  <span class="kv-v">
                    {whoami()?.groups.includes('*') ? 'All groups' : whoami()?.groups.join(', ')}
                  </span>
                  <span class="kv-k">Signed in with</span>
                  <span class="kv-v">
                    {props.open
                      ? 'No sign-in is needed here'
                      : (SIGNED_IN_WITH[whoami()?.auth_method ?? ''] ?? whoami()?.auth_method)}
                  </span>
                  <span class="kv-k">This program</span>
                  <span class="kv-v">
                    Hallow {overview()?.version},{' '}
                    <a href="https://github.com/surya-koritala/Hallow">source code</a>
                  </span>
                </div>
                <Show when={localAccount()}>
                  <section class="passkey-section" aria-labelledby="dlg-passkeys-head">
                    <h2 id="dlg-passkeys-head" class="passkey-heading">
                      Passkeys ({myPasskeys().length}/10)
                    </h2>
                    <Show when={pkError()}>
                      <p class="alert-inline" role="alert" aria-live="assertive">
                        {pkError()}
                      </p>
                    </Show>
                    <Show
                      when={myPasskeys().length > 0}
                      fallback={
                        <p class="muted">
                          No passkeys yet. Add one to sign in without typing a password.
                        </p>
                      }
                    >
                      <ul class="passkey-list">
                        <For each={myPasskeys()}>
                          {(pk) => (
                            <li class="passkey-row">
                              <div class="passkey-meta">
                                <strong>{pk.name}</strong>
                                <span class="muted">
                                  Last used:{' '}
                                  {pk.last_used_ns > 0 ? fmtAgoNs(pk.last_used_ns) : 'Never'}
                                </span>
                              </div>
                              <button
                                type="button"
                                class="btn btn-xs btn-danger"
                                disabled={pkBusy()}
                                aria-label={`Remove passkey ${pk.name}`}
                                onClick={() => void removeMyPasskey(pk)}
                              >
                                Remove
                              </button>
                            </li>
                          )}
                        </For>
                      </ul>
                    </Show>
                    <Show when={browserCanPasskey() && myPasskeys().length < 10}>
                      <form class="passkey-add" onSubmit={(e) => void addMyPasskey(e)}>
                        <label for="acct-pk-name" class="sr-only">
                          New passkey name
                        </label>
                        <input
                          id="acct-pk-name"
                          class="input"
                          maxlength="64"
                          placeholder="Passkey name"
                          value={pkName()}
                          onInput={(e) => setPkName(e.currentTarget.value)}
                        />
                        <button type="submit" class="btn" disabled={pkBusy()}>
                          {pkBusy() ? 'Waiting…' : 'Add a passkey'}
                        </button>
                      </form>
                    </Show>
                  </section>
                </Show>
              </>
            }
          >
            <PasswordForm
              currentLabel="Current password"
              skipCurrent={
                whoami()?.auth_method === 'link' ||
                (whoami()?.auth_method === 'passkey' && !myHasPassword())
              }
              onCancel={() => setNewPassword(false)}
              onDone={() => {
                accountDialogRef?.close();
                notify('Your password is changed. Other browsers are signed out.');
              }}
            />
          </Show>
        </div>
        <Show when={!newPassword()}>
          <div class="dlg-foot">
            <Show when={localAccount()}>
              <button type="button" class="btn" onClick={() => setNewPassword(true)}>
                {myHasPassword() ? 'Change password' : 'Set a password'}
              </button>
            </Show>
            <Show when={localAccount()}>
              <button type="button" class="btn" onClick={() => void signOut(true)}>
                Sign out everywhere
              </button>
            </Show>
            <Show when={!props.open || mode() === 'standalone'}>
              <button type="button" class="btn" onClick={() => void signOut(false)}>
                Sign out
              </button>
            </Show>
            <button
              type="button"
              class="btn btn-primary"
              autofocus
              onClick={() => accountDialogRef?.close()}
            >
              Close
            </button>
          </div>
        </Show>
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
