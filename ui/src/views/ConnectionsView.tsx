import {
  Match,
  Show,
  Switch,
  createEffect,
  createMemo,
  createSignal,
  on,
  onCleanup,
  onMount,
} from 'solid-js';
import type { ArchiveUse, ConnectionTestResult } from '../api';
import {
  asked,
  group,
  groups,
  loadGroups,
  loadSettings,
  setGroup,
} from '../changes';
import { getConnectorInfo, type ConnectorInfo } from '../components/ConnectorIcon';
import { Empty, Icon, ICONS, PageActions } from '../components/ui';
import {
  entryIn,
  outputsIn,
  whichLogs,
  whichText,
  type Connection,
  type Which,
} from '../connections';
import {
  buildToml,
  canApplyLive,
  chosenWhich,
  defaultForm,
  destinationEntryFrom,
  formFromDestination,
  formFromSource,
  reportedEntry,
  sourceEntryFrom,
  type FormValues,
} from '../connectionForm';
import { go, place } from '../nav';
import { toolOf, type Tool } from '../quick';
import {
  fullCopyIn,
  ratesFrom,
  sourcesIn,
  type ActiveSource,
  type FullCopyInfo,
  type RateSnapshot,
} from '../sources';
import type { TomlTable } from '../toml';
import '../styles/connections.css';
import AddDialog from './connections/AddDialog';
import DestinationSide from './connections/DestinationSide';
import MoreMenu from './connections/MoreMenu';
import SourceSide from './connections/SourceSide';
import Tables from './connections/Tables';

interface ConnectionsViewProps {
  mode: () => 'leader' | 'standalone';
  connections: () => Connection[];
  archives: () => ArchiveUse[];
  inRate?: () => number | null;
  eventsReceived?: () => number;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenDlq: (dest: string, group: string) => void;
  onOpenStored: () => void;
  onConnect: (tool: Tool) => void;
  /** The tool and address that the full form should open with, if someone comes from elsewhere. */
  fullForm: { id: string; address: string } | null;
  onFullFormOpen: () => void;
}

type PanelState =
  | {
      kind: 'destination';
      key: string;
      isNew: boolean;
      info: ConnectorInfo;
      connectionId: string | null;
      initial: FormValues;
      opened: { name: string; entry: TomlTable; form: TomlTable; logs: Which } | null;
      outputs: string[];
    }
  | {
      kind: 'source';
      key: string;
      isNew: boolean;
      info: ConnectorInfo;
      source: ActiveSource | null;
      initial: FormValues;
      beforeTable: TomlTable | null;
    };

function safeDecode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

export default function ConnectionsView(props: ConnectionsViewProps) {
  const [filter, setFilter] = createSignal('');
  const [addOpen, setAddOpen] = createSignal(false);
  const [panel, setPanel] = createSignal<PanelState | null>(null);
  const [gets, setGets] = createSignal<Record<string, string>>({});
  const [sources, setSources] = createSignal<ActiveSource[]>([]);
  const [fullCopy, setFullCopy] = createSignal<FullCopyInfo>({
    enabled: false,
    destination: '',
    icon: 's3_lake',
  });
  const [settingsLoaded, setSettingsLoaded] = createSignal(false);
  const [rates, setRates] = createSignal<Record<string, number | null>>({});
  const [probes, setProbes] = createSignal<Record<string, ConnectionTestResult>>({});

  let pickedGroup = '';
  let loadSeq = 0;
  let openSeq = 0;
  let prevSnap: RateSnapshot | null = null;

  const leader = () => props.mode() === 'leader';

  const groupsKey = createMemo(() => {
    const names = new Set<string>();
    if (leader()) {
      for (const g of groups()) if (g.name) names.add(g.name);
      for (const c of props.connections()) if (c.group) names.add(c.group);
    }
    return [...names].sort().join('\n');
  });

  const multiGroup = createMemo(() => {
    if (!leader()) return false;
    const names = new Set<string>();
    for (const g of groups()) if (g.name) names.add(g.name);
    for (const c of props.connections()) if (c.group) names.add(c.group);
    for (const s of sources()) if (s.group) names.add(s.group);
    return names.size > 1;
  });

  async function refreshSettings() {
    const seq = ++loadSeq;
    try {
      if (leader()) await loadGroups().catch(() => {});
      const groupNames = leader()
        ? [
            ...new Set([
              ...groups().map((g) => g.name),
              ...props.connections().map((c) => c.group),
            ]),
          ].filter(Boolean)
        : [''];
      const list = groupNames.length > 0 ? groupNames : [group() || 'default'];
      const loaded = await Promise.all(
        list.map(async (name) => ({
          name,
          settings: await loadSettings(name).catch(() => null),
        })),
      );
      if (seq !== loadSeq) return;

      const allGets: Record<string, string> = {};
      const allSources: ActiveSource[] = [];
      let copy: FullCopyInfo = { enabled: false, destination: '', icon: 's3_lake' };

      for (const { name, settings } of loaded) {
        if (!settings) continue;
        for (const c of props.connections()) {
          if (leader() && c.group !== name) continue;
          // Machines of a leader can have it in their own files.
          allGets[c.id] = entryIn(settings, c.name)
            ? whichText(whichLogs(settings, c.name))
            : leader()
              ? 'Set on the machine'
              : '';
        }
        allSources.push(...sourcesIn(settings, leader() ? name : ''));
        const tap = fullCopyIn(settings);
        if (tap.enabled || (!copy.enabled && tap.destination)) copy = tap;
      }

      setGets(allGets);
      setSources(allSources);
      setFullCopy(copy);
    } finally {
      if (seq === loadSeq) setSettingsLoaded(true);
    }
  }

  onMount(() => {
    void refreshSettings();
    // Without new logs the counts do not change, and the rate goes to nothing.
    const timer = window.setInterval(() => {
      if (prevSnap && Date.now() - prevSnap.ts > 5500) sampleRates();
    }, 1000);
    onCleanup(() => window.clearInterval(timer));
  });

  // Reload settings when groups change or after a change dialog closes.
  createEffect(
    on(
      [groupsKey, asked],
      ([, open]) => {
        if (!open) void refreshSettings();
      },
      { defer: true },
    ),
  );

  // Track destination logs/second across refreshes.
  function sampleRates() {
    const events: Record<string, number> = {};
    for (const c of props.connections()) events[c.id] = c.events;
    const now = Date.now();
    if (!prevSnap) {
      prevSnap = { ts: now, events };
      return;
    }
    if (now - prevSnap.ts < 500) return;
    const next: RateSnapshot = { ts: now, events };
    setRates(ratesFrom(prevSnap, next));
    prevSnap = next;
  }

  const countsKey = createMemo(() =>
    props
      .connections()
      .map((c) => `${c.id}:${c.events}`)
      .join('|'),
  );
  createEffect(on(countsKey, () => sampleRates()));

  async function openExistingDestination(c: Connection) {
    const seq = ++openSeq;
    const info = getConnectorInfo(c.kind, c.endpoint);
    try {
      if (c.group) setGroup(c.group);
      const from = await loadSettings(c.group || group());
      if (seq !== openSeq) return;
      const known = entryIn(from, c.name);
      const e = known ?? reportedEntry(c, info);
      let logs = whichLogs(from, c.name);
      if (!known) logs = { ...logs, only: logs.only === 'all' && leader() ? 'kept' : 'all' };
      const kept = logs.only === 'kept' ? (known ? 'settings' : 'machines') : '';
      const initial = formFromDestination(info, c.name, e, logs, kept);
      const opened = known
        ? {
            name: c.name,
            entry: known,
            form: destinationEntryFrom(buildToml(info, initial, true)),
            logs: chosenWhich(initial),
          }
        : null;
      setPanel({
        kind: 'destination',
        key: `dest:${c.id}`,
        isNew: false,
        info,
        connectionId: c.id,
        initial,
        opened,
        outputs: outputsIn(from),
      });
    } catch (err) {
      if (seq === openSeq) {
        props.onNotify(err instanceof Error ? err.message : String(err), true);
      }
    }
  }

  function openExistingSource(s: ActiveSource) {
    openSeq += 1;
    const info = getConnectorInfo(s.connectorId);
    if (s.group) setGroup(s.group);
    const initial = formFromSource(info, s.raw);
    const beforeTable = sourceEntryFrom(buildToml(info, initial, true), s.section);
    setPanel({
      kind: 'source',
      key: `src:${s.key}`,
      isNew: false,
      info,
      source: s,
      initial,
      beforeTable,
    });
  }

  function openNewConnector(info: ConnectorInfo, prefillEndpoint = '') {
    openSeq += 1;
    const initial = defaultForm(info);
    if (prefillEndpoint) initial.endpoint = prefillEndpoint;
    if (info.category === 'source') {
      setPanel({
        kind: 'source',
        key: `new:src:${info.id}`,
        isNew: true,
        info,
        source: null,
        initial,
        beforeTable: null,
      });
      void loadGroups().catch(() => {});
      return;
    }
    const key = `new:dest:${info.id}`;
    setPanel({
      kind: 'destination',
      key,
      isNew: true,
      info,
      connectionId: null,
      initial,
      opened: null,
      outputs: [],
    });
    void loadGroups().catch(() => {});
    loadSettings().then(
      (from) => {
        setPanel((cur) =>
          cur && cur.kind === 'destination' && cur.key === key
            ? { ...cur, outputs: outputsIn(from) }
            : cur,
        );
      },
      () => {},
    );
  }

  // Open from QuickConnect's "All settings" link.
  createEffect(() => {
    const wanted = props.fullForm;
    if (!wanted) return;
    if (place().sub) go('connections');
    openNewConnector(getConnectorInfo(wanted.id), wanted.address);
    props.onFullFormOpen();
  });

  // Match URL #/connections/NAME to a destination or source (also lets Find open one).
  const urlTarget = createMemo(() => {
    if (place().page !== 'connections') return null;
    const raw = place().sub;
    if (!raw) return null;
    const sub = safeDecode(raw);
    if (sub.startsWith('source:')) {
      const key = sub.slice('source:'.length);
      const src = sources().find((s) => s.key === key);
      return src ? ({ kind: 'source' as const, key: `src:${src.key}`, src }) : null;
    }
    const conns = props.connections();
    const conn =
      (pickedGroup && conns.find((c) => c.name === sub && c.group === pickedGroup)) ||
      conns.find((c) => c.name === sub);
    if (conn) return { kind: 'destination' as const, key: `dest:${conn.id}`, conn };
    const src = sources().find((s) => s.key === sub || s.name === sub);
    if (src) return { kind: 'source' as const, key: `src:${src.key}`, src };
    return null;
  });

  createEffect(
    on(
      [() => place().sub, urlTarget],
      ([sub, target]) => {
        if (!sub) {
          const cur = panel();
          if (cur && !cur.isNew) setPanel(null);
          return;
        }
        if (!target) return;
        if (panel()?.key === target.key) return;
        if (target.kind === 'destination') void openExistingDestination(target.conn);
        else openExistingSource(target.src);
      },
    ),
  );

  function selectDestination(c: Connection) {
    pickedGroup = c.group;
    const encoded = encodeURIComponent(c.name);
    if (place().sub === encoded) {
      if (panel()?.key !== `dest:${c.id}`) void openExistingDestination(c);
    } else {
      go('connections', encoded);
    }
  }

  function selectSource(s: ActiveSource) {
    const encoded = encodeURIComponent(`source:${s.key}`);
    if (place().sub === encoded) {
      if (panel()?.key !== `src:${s.key}`) openExistingSource(s);
    } else {
      go('connections', encoded);
    }
  }

  function closePanel() {
    pickedGroup = '';
    setPanel(null);
    if (place().sub) go('connections');
  }

  function handlePickAdd(info: ConnectorInfo) {
    const tool = toolOf(info.id);
    if (tool) {
      props.onConnect(tool);
      return;
    }
    pickedGroup = '';
    if (place().sub) go('connections');
    openNewConnector(info);
  }

  const isEmpty = () =>
    settingsLoaded() &&
    props.connections().length === 0 &&
    sources().length === 0 &&
    !fullCopy().enabled &&
    props.archives().every((a) => a.keep_all === 0);

  const hasSideSave = () => {
    const p = panel();
    return p !== null && canApplyLive(p.info);
  };

  const selectedSourceKey = () => {
    const p = panel();
    return p?.kind === 'source' && p.source ? p.source.key : '';
  };

  const selectedConnectionId = () => {
    const p = panel();
    return p?.kind === 'destination' && p.connectionId ? p.connectionId : '';
  };

  const destPanel = createMemo(() => {
    const p = panel();
    return p && p.kind === 'destination' ? p : null;
  });

  const srcPanel = createMemo(() => {
    const p = panel();
    return p && p.kind === 'source' ? p : null;
  });

  return (
    <>
      <PageActions>
        <Show when={!isEmpty() || panel() !== null}>
          <div class="conn-filter">
            <Icon path={ICONS.find} size={14} />
            <input
              type="search"
              class="conn-filter-input"
              aria-label="Filter connections"
              placeholder="Filter"
              autocomplete="off"
              autocorrect="off"
              autocapitalize="none"
              spellcheck={false}
              value={filter()}
              onInput={(e) => setFilter(e.currentTarget.value)}
            />
          </div>
        </Show>
        <MoreMenu
          onOpenDlq={() => props.onOpenDlq('', '')}
          onOpenStored={() => props.onOpenStored()}
        />
        <Show when={!isEmpty()}>
          <button
            type="button"
            class={hasSideSave() ? 'btn' : 'btn btn-primary'}
            onClick={() => setAddOpen(true)}
          >
            Add connection
          </button>
        </Show>
      </PageActions>

      <div class="with-side" classList={{ 'is-open': panel() !== null }}>
        <div class="side-main">
          <Show
            when={!isEmpty()}
            fallback={
              <Empty
                title="Nothing is connected yet"
                text="Choose where logs come from and where they go."
              >
                <button
                  type="button"
                  class={panel() !== null ? 'btn' : 'btn btn-primary'}
                  onClick={() => setAddOpen(true)}
                >
                  Add connection
                </button>
              </Empty>
            }
          >
            <Tables
              sources={sources()}
              connections={props.connections()}
              gets={gets()}
              rates={rates()}
              fullCopy={fullCopy()}
              archives={props.archives()}
              inRate={props.inRate ? props.inRate() : null}
              eventsReceived={props.eventsReceived ? props.eventsReceived() : 0}
              multiGroup={multiGroup()}
              filter={filter()}
              selectedSourceKey={selectedSourceKey()}
              selectedConnectionId={selectedConnectionId()}
              onSelectSource={selectSource}
              onSelectConnection={selectDestination}
              onOpenFullCopy={() => go('settings', 'full-copy')}
            />
          </Show>
        </div>

        <Switch>
          <Match when={destPanel()}>
            {(p) => {
              const liveConn = () => {
                const id = p().connectionId;
                return id ? (props.connections().find((c) => c.id === id) ?? null) : null;
              };
              return (
                <DestinationSide
                  info={p().info}
                  connection={liveConn()}
                  initial={p().initial}
                  opened={p().opened}
                  outputs={p().outputs}
                  archives={props.archives()}
                  leader={leader()}
                  lastProbe={probes()[p().key] ?? null}
                  onProbeResult={(res) => {
                    const key = p().key;
                    setProbes((all) => ({ ...all, [key]: res }));
                  }}
                  onSaved={(name) => {
                    void refreshSettings();
                    if (p().isNew) {
                      closePanel();
                    } else {
                      const updated = liveConn();
                      if (updated) {
                        const encoded = encodeURIComponent(name);
                        if (place().sub !== encoded) go('connections', encoded);
                        void openExistingDestination({ ...updated, name });
                      }
                    }
                  }}
                  onOpenDlq={props.onOpenDlq}
                  onOpenStored={props.onOpenStored}
                  onNotify={props.onNotify}
                  onClose={closePanel}
                />
              );
            }}
          </Match>

          <Match when={srcPanel()}>
            {(p) => (
              <SourceSide
                info={p().info}
                source={p().source}
                initial={p().initial}
                beforeTable={p().beforeTable}
                leader={leader()}
                onNotify={props.onNotify}
                onSaved={() => {
                  const wasNew = p().isNew;
                  const oldKey = p().source?.key ?? '';
                  void refreshSettings().then(() => {
                    if (wasNew) {
                      closePanel();
                    } else if (oldKey) {
                      const refreshed = sources().find((s) => s.key === oldKey);
                      if (refreshed) openExistingSource(refreshed);
                      else closePanel();
                    }
                  });
                }}
                onClose={closePanel}
              />
            )}
          </Match>
        </Switch>
      </div>

      <AddDialog
        open={addOpen()}
        onClose={() => setAddOpen(false)}
        onPick={handlePickAdd}
      />
    </>
  );
}
