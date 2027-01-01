import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  on,
  onCleanup,
  onMount,
  type Accessor,
} from 'solid-js';
import {
  apiFetch,
  fmtDateTimeNs,
  fmtNumber,
  fmtTimestampNs,
  type CapturedEvent,
  type ColdAlertRule,
  type SavedLakeQuery,
  type SearchReport,
  type SearchTimechartBucket,
  type WorkerRow,
} from '../../api';
import { archives, findArchive, loadArchives } from '../../archives';
import { Empty, Icon, ICONS, PageActions } from '../../components/ui';
import { queryOf, type LiveLogs } from '../../live';
import {
  LOG_TIMES,
  addFieldToQuery,
  buildEntriesExport,
  buildHistogram,
  buildStatsExport,
  countSearch,
  entryFromHit,
  entryFromLive,
  fmtLogCount,
  histogramFrom,
  isPipeError,
  linePreview,
  matchesLivePredicates,
  parseLiveInput,
  readLocalSavedQueries,
  safeIsoFilenameTimestamp,
  severityInfo,
  similarQuery,
  splitSearchInput,
  timeBoundsNs,
  toCapturedEvent,
  toLocalInputValue,
  withNewestFirst,
  type LogEntry,
  type QueryPreset,
  type TimeRangeId,
} from '../../logs';
import { go } from '../../nav';
import { can, needs } from '../../session';
import '../../styles/logs.css';
import AlertDialog, { type AlertPrefill } from './AlertDialog';
import { SmallHistogram, StatsResults } from './LogChart';
import LogDetail from './LogDetail';
import MoreBar, { type SignalChoice } from './MoreBar';
import SavedDialog from './SavedDialog';

/** How long to wait after someone stops typing before restarting the live stream. */
const LIVE_DEBOUNCE_MS = 500;

const machinesText = (n: number) => (n === 1 ? '1 machine' : `${fmtNumber(n)} machines`);

function triggerBlobDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export interface LogsViewProps {
  live: LiveLogs;
  mode: () => 'leader' | 'standalone';
  workers: Accessor<WorkerRow[]>;
  onUse: (event: CapturedEvent) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function LogsView(props: LogsViewProps) {
  const live = props.live;

  // Top bar state
  const [searchText, setSearchText] = createSignal('');
  const [timeRange, setTimeRange] = createSignal<TimeRangeId>('live');
  const [customFrom, setCustomFrom] = createSignal(toLocalInputValue(Date.now() - 3_600_000));
  const [customTo, setCustomTo] = createSignal(toLocalInputValue(Date.now()));
  const [moreOpen, setMoreOpen] = createSignal(false);

  // Full-copy and extra filter options (behind "More")
  const [archivesLoaded, setArchivesLoaded] = createSignal(false);
  const [source, setSource] = createSignal('');
  const [sourceInvalid, setSourceInvalid] = createSignal(false);
  const [endpoint, setEndpoint] = createSignal('');
  const [region, setRegion] = createSignal('');
  const [allowHttp, setAllowHttp] = createSignal(false);
  const [signal, setSignal] = createSignal<SignalChoice>('logs');
  const [service, setService] = createSignal('');
  const [traceId, setTraceId] = createSignal('');
  const [minSev, setMinSev] = createSignal(0);
  const [groupBy, setGroupBy] = createSignal('');
  const [distributed, setDistributed] = createSignal(false);
  const [limit, setLimit] = createSignal(100);
  const [offset, setOffset] = createSignal(0);

  // Full-copy search results
  const [busy, setBusy] = createSignal(false);
  const [searchError, setSearchError] = createSignal<string | null>(null);
  const [report, setReport] = createSignal<SearchReport | null>(null);
  const [lastBounds, setLastBounds] = createSignal<{ fromMs?: number; toMs?: number }>({});
  /** How many logs there were over time, of all that the search found */
  const [counted, setCounted] = createSignal<{
    timeline: SearchTimechartBucket[];
    spanMs: number;
  } | null>(null);
  const [resultsTab, setResultsTab] = createSignal<'stats' | 'logs'>('logs');
  let activeFromNs: string | undefined;
  let activeToNs: string | undefined;
  let startedLiveQuery = '';

  function startLive() {
    startedLiveQuery = queryOf(live.filter);
    live.start();
  }

  // Selection and right-hand Side panel
  const [selectedKey, setSelectedKey] = createSignal<string | null>(null);
  const [detailOpen, setDetailOpen] = createSignal(false);
  const [openedSnapshot, setOpenedSnapshot] = createSignal<LogEntry | null>(null);
  let listRef: HTMLDivElement | undefined;

  // Saved searches and alerts dialogs
  const [savedOpen, setSavedOpen] = createSignal(false);
  const [savedQueries, setSavedQueries] = createSignal<SavedLakeQuery[]>([]);
  const [alerts, setAlerts] = createSignal<ColdAlertRule[]>([]);
  const [alertsLoading, setAlertsLoading] = createSignal(false);
  const [alertsError, setAlertsError] = createSignal<string | null>(null);
  const [alertOpen, setAlertOpen] = createSignal(false);
  const [editingAlert, setEditingAlert] = createSignal<ColdAlertRule | null>(null);
  const [alertPrefill, setAlertPrefill] = createSignal<AlertPrefill>({
    query: '',
    source: '',
    signal: 'logs',
    distributed: false,
  });

  const isLeader = () => props.mode() === 'leader';
  const isLiveMode = () => timeRange() === 'live';
  const fullCopyOff = () => archivesLoaded() && archives().length === 0 && !source().trim();
  const firingAlertCount = createMemo(
    () => alerts().filter((r) => r.last_status === 'firing').length,
  );

  const hasMoreActive = createMemo(
    () =>
      signal() !== 'logs' ||
      minSev() > 0 ||
      service().trim() !== '' ||
      traceId().trim() !== '' ||
      groupBy() !== '' ||
      distributed() ||
      live.filter.place !== '' ||
      limit() !== 100,
  );

  const parsedLive = createMemo(() => parseLiveInput(searchText()));

  function syncLiveFilter() {
    const parsed = parsedLive();
    const effSignal =
      parsed.signal ||
      (signal() === 'logs' || signal() === 'traces' ? signal() : '');
    const effService = parsed.service || service().trim();
    const effSeverity = Math.max(parsed.severity, minSev());
    live.setFilter({
      signal: effSignal,
      service: effService,
      severity: effSeverity,
      text: parsed.text,
    });
  }

  function pickSource(next: string) {
    setSource(next);
    setSourceInvalid(false);
    const known = findArchive(next);
    if (known) {
      setRegion(known.region);
      setEndpoint(known.endpoint);
      setAllowHttp(known.allow_http);
    }
  }

  async function refreshAlerts(silent = false) {
    setAlertsLoading(true);
    if (!silent) setAlertsError(null);
    try {
      const res = await apiFetch<{ alerts: ColdAlertRule[] }>('/api/v1/search/alerts');
      setAlerts(res.alerts ?? []);
      setAlertsError(null);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!silent) {
        setAlertsError(msg);
        props.onNotify(msg, true);
      }
    } finally {
      setAlertsLoading(false);
    }
  }

  onMount(() => {
    syncLiveFilter();
    if (!live.isOn()) startLive();

    const onWindowKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (document.querySelector('dialog:modal')) return;
      const target = e.target as HTMLElement | null;
      if (target && target.closest('input, textarea, select, a, button, [contenteditable]')) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter') {
        if (!hideList() && displayedEntries().length > 0) onListKeyDown(e);
      }
    };
    window.addEventListener('keydown', onWindowKey);
    onCleanup(() => window.removeEventListener('keydown', onWindowKey));

    void loadArchives().then((all) => {
      if (!source() && all.length > 0) pickSource(all[0].source);
      setArchivesLoaded(true);
    });
    void (async () => {
      try {
        const res = await apiFetch<{ queries: SavedLakeQuery[] }>('/api/v1/search/saved');
        setSavedQueries(res.queries ?? []);
      } catch {
        setSavedQueries(readLocalSavedQueries());
      }
    })();
    void refreshAlerts(true);
  });

  onCleanup(() => {
    live.stop();
  });

  // Keep live stream filters synced with the search input and More options.
  createEffect(
    on(
      [searchText, signal, service, minSev],
      () => {
        if (isLiveMode()) syncLiveFilter();
      },
      { defer: true },
    ),
  );

  // Restart the live stream shortly after filter changes while live is running.
  createEffect(
    on(
      () => queryOf(live.filter),
      (q) => {
        if (!isLiveMode() || !live.isOn() || q === startedLiveQuery) return;
        const timer = window.setTimeout(startLive, LIVE_DEBOUNCE_MS);
        onCleanup(() => window.clearTimeout(timer));
      },
      { defer: true },
    ),
  );

  const liveEntries = createMemo<LogEntry[]>(() => {
    const preds = parsedLive().predicates;
    const all = live.events().map(entryFromLive);
    return preds.length === 0 ? all : all.filter((e) => matchesLivePredicates(e, preds));
  });

  const searchEntries = createMemo<LogEntry[]>(() =>
    (report()?.hits ?? []).map((hit, idx) => entryFromHit(hit, idx)),
  );

  const displayedEntries = createMemo<LogEntry[]>(() =>
    isLiveMode() ? liveEntries() : searchEntries(),
  );

  const selectedIndex = createMemo(() => {
    const key = selectedKey();
    if (!key) return -1;
    return displayedEntries().findIndex((e) => e.key === key);
  });

  const activeEntry = createMemo<LogEntry | null>(() => {
    const idx = selectedIndex();
    if (idx >= 0) return displayedEntries()[idx];
    return detailOpen() ? openedSnapshot() : null;
  });

  const hasStatsRows = createMemo(
    () => !isLiveMode() && (report()?.stats_rows?.length ?? 0) > 0,
  );
  const hasTimeline = createMemo(
    () => !isLiveMode() && (report()?.timeline?.length ?? 0) > 0,
  );
  const hasBuckets = createMemo(
    () => !isLiveMode() && (report()?.buckets?.length ?? 0) > 0,
  );
  const showStatsSection = createMemo(() => hasStatsRows() || hasTimeline() || hasBuckets());
  const hideList = createMemo(
    () =>
      !isLiveMode() &&
      ((hasStatsRows() && resultsTab() === 'stats') ||
        (showStatsSection() && searchEntries().length === 0)),
  );

  const includeDateOnAxis = createMemo(() => {
    if (isLiveMode()) return false;
    const r = timeRange();
    if (r === '7d') return true;
    const b = lastBounds();
    return Boolean(b.fromMs && b.toMs && b.toMs - b.fromMs > 86_400_000);
  });

  const histogramModel = createMemo(() => {
    if (isLiveMode()) return buildHistogram(liveEntries(), 60);
    const b = lastBounds();
    const all = counted();
    if (all && b.fromMs !== undefined && b.toMs !== undefined) {
      return histogramFrom(all.timeline, all.spanMs, b.fromMs, b.toMs);
    }
    return buildHistogram(searchEntries(), 60, b.fromMs, b.toMs);
  });

  const cameIn = () => Object.values(live.rates()).reduce((sum, r) => sum + r.came_in, 0);
  const isSampledLive = () => Object.values(live.rates()).some((r) => r.more);

  const liveSummary = createMemo(() => {
    if (live.problem()) return live.problem();
    const count = liveEntries().length;
    if (!live.isOn()) {
      return count > 0
        ? `${fmtLogCount(count)}, paused`
        : 'Live logs paused';
    }
    const parts: string[] = [];
    const { running, watched } = live.machines();
    if (isLeader()) {
      if (watched === 0 && count === 0) return 'Waiting for machines';
      if (watched > 0) {
        parts.push(
          watched < running
            ? `Watching ${watched} of ${machinesText(running)}`
            : `Watching ${machinesText(watched)}`,
        );
      }
    }
    if (Object.keys(live.rates()).length > 0) {
      parts.push(`${fmtNumber(cameIn())} a second`);
      if (isSampledLive()) parts.push('showing a sample');
    } else if (count > 0) {
      parts.push(`${fmtLogCount(count)}, live`);
    } else {
      parts.push('Watching live logs');
    }
    if (live.silent().length > 0) {
      parts.push(`no answer from ${live.silent().join(', ')}`);
    }
    return parts.join(', ');
  });

  const searchSummary = createMemo(() => {
    if (busy()) return 'Searching your full copy…';
    const r = report();
    if (!r) return 'From your full copy';
    const where = r.distributed
      ? `from ${machinesText(r.workers_queried)}`
      : 'from your full copy';
    return `${fmtLogCount(r.rows_matched)}, ${where}`;
  });

  const searchSummaryTitle = createMemo(() => {
    const r = report();
    if (!r) return undefined;
    return [
      `${fmtNumber(r.files_scanned)} files read`,
      r.files_pruned > 0 && `${fmtNumber(r.files_pruned)} skipped by index`,
      `${r.elapsed_ms} ms`,
    ]
      .filter(Boolean)
      .join(', ');
  });

  let latestCount = 0;
  async function runSearch(nextOffset: number, rangeOverride?: TimeRangeId) {
    const activeRange = rangeOverride ?? timeRange();
    if (!source().trim() && !archivesLoaded()) {
      const all = await loadArchives();
      if (all.length > 0) pickSource(all[0].source);
      setArchivesLoaded(true);
    }
    if (!source().trim()) {
      if (archives().length === 0) {
        setTimeRange('live');
        syncLiveFilter();
        startLive();
        return;
      }
      setSourceInvalid(true);
      setSearchError(
        can('admin')
          ? 'Enter where the full copy is stored in More.'
          : 'Full copy is off for your groups.',
      );
      return;
    }

    if (nextOffset === 0) {
      const bounds = timeBoundsNs(activeRange, Date.now(), customFrom(), customTo());
      if (bounds.error) {
        setSearchError(bounds.error);
        return;
      }
      activeFromNs = bounds.fromNs;
      activeToNs = bounds.toNs;
      setLastBounds({ fromMs: bounds.fromMs, toMs: bounds.toMs });
    }

    const split = splitSearchInput(searchText());
    if (nextOffset === 0) setCounted(null);
    setSourceInvalid(false);
    setBusy(true);
    setSearchError(null);
    setOffset(nextOffset);

    try {
      const body: Record<string, unknown> = {
        source: source().trim(),
        endpoint: endpoint().trim(),
        region: region().trim(),
        allow_http: allowHttp(),
        signal: signal(),
        from_ns: activeFromNs,
        ...(activeToNs ? { to_ns: activeToNs } : {}),
        service: service().trim(),
        trace_id_hex: traceId().trim(),
        min_severity: minSev(),
        body_regex: split.bodyRegex,
        group_by: groupBy(),
        query: withNewestFirst(split.query),
        distributed: distributed(),
        limit: limit(),
        offset: nextOffset,
        top_k: 20,
      };
      const { fromMs, toMs = Date.now() } = lastBounds();
      if (nextOffset === 0 && fromMs !== undefined) {
        const { spanMs, ...count } = countSearch(searchText(), fromMs, toMs);
        setLastBounds({ fromMs, toMs });
        latestCount += 1;
        const mine = latestCount;
        void apiFetch<SearchReport>('/api/v1/search', {
          method: 'POST',
          body: JSON.stringify({
            ...body,
            query: count.query,
            body_regex: count.bodyRegex,
            group_by: '',
            limit: 1,
          }),
        }).then(
          (r) => {
            if (mine === latestCount) setCounted({ timeline: r.timeline ?? [], spanMs });
          },
          // Then the chart only shows the logs of the list.
          () => {},
        );
      }
      const res = await apiFetch<SearchReport>('/api/v1/search', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      const normalized: SearchReport = {
        ...res,
        hits: res.hits ?? [],
        buckets: res.buckets ?? [],
        stats_rows: res.stats_rows ?? [],
        timeline: res.timeline ?? [],
        distributed: Boolean(res.distributed),
        workers_queried: res.workers_queried ?? 0,
      };
      setReport(normalized);
      setResultsTab(normalized.stats_rows.length > 0 ? 'stats' : 'logs');
      setDetailOpen(false);
      setOpenedSnapshot(null);
      setSelectedKey(normalized.hits.length > 0 ? entryFromHit(normalized.hits[0], 0).key : null);
    } catch (err) {
      setSearchError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function handleSearchSubmit(e: SubmitEvent) {
    e.preventDefault();
    if (fullCopyOff()) {
      setTimeRange('live');
      syncLiveFilter();
      startLive();
      return;
    }
    const nextRange: TimeRangeId = isLiveMode() ? '15m' : timeRange();
    if (isLiveMode()) setTimeRange(nextRange);
    live.stop();
    void runSearch(0, nextRange);
  }

  function handleTimeChange(next: TimeRangeId, selectEl: HTMLSelectElement) {
    if (next === 'live') {
      setTimeRange('live');
      setSearchError(null);
      syncLiveFilter();
      startLive();
      return;
    }
    if (fullCopyOff()) {
      selectEl.value = 'live';
      setTimeRange('live');
      props.onNotify('Full copy is off. Turn it on in Settings to search past logs.');
      return;
    }
    setTimeRange(next);
    live.stop();
    if (next === 'custom') {
      if (!customFrom()) setCustomFrom(toLocalInputValue(Date.now() - 3_600_000));
      if (!customTo()) setCustomTo(toLocalInputValue(Date.now()));
    }
    void runSearch(0, next);
  }

  function toggleLiveButton() {
    if (isLiveMode()) {
      if (live.isOn()) {
        live.stop();
      } else {
        syncLiveFilter();
        startLive();
      }
      return;
    }
    setTimeRange('live');
    setSearchError(null);
    syncLiveFilter();
    startLive();
  }

  function focusRow(index: number) {
    const entries = displayedEntries();
    if (index < 0 || index >= entries.length) return;
    const entry = entries[index];
    setSelectedKey(entry.key);
    if (detailOpen()) setOpenedSnapshot(entry);
    const buttons = listRef?.querySelectorAll<HTMLButtonElement>('[role="option"]');
    const target = buttons?.[index];
    if (target) {
      target.focus();
      target.scrollIntoView({ block: 'nearest' });
    }
  }

  function openEntry(entry: LogEntry) {
    setSelectedKey(entry.key);
    setOpenedSnapshot(entry);
    setDetailOpen(true);
  }

  function closeDetail() {
    const idx = selectedIndex();
    setDetailOpen(false);
    setOpenedSnapshot(null);
    if (idx >= 0) {
      queueMicrotask(() => {
        const buttons = listRef?.querySelectorAll<HTMLButtonElement>('[role="option"]');
        buttons?.[idx]?.focus();
      });
    }
  }

  function onListKeyDown(e: KeyboardEvent) {
    const entries = displayedEntries();
    if (entries.length === 0) return;
    const cur = selectedIndex();
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      focusRow(cur < 0 ? 0 : Math.min(entries.length - 1, cur + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      focusRow(cur <= 0 ? 0 : cur - 1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      focusRow(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      focusRow(entries.length - 1);
    } else if (e.key === 'Enter') {
      const idx = cur >= 0 ? cur : 0;
      if (entries[idx]) {
        e.preventDefault();
        openEntry(entries[idx]);
      }
    } else if (e.key === 'Escape' && detailOpen()) {
      e.preventDefault();
      closeDetail();
    }
  }

  function addFieldFromDetail(expr: string) {
    setSearchText((cur) => addFieldToQuery(cur, expr));
    if (!isLiveMode()) {
      void runSearch(0);
    }
  }

  function showLogsLike(entry: LogEntry) {
    const q = similarQuery(entry);
    if (!q) return;
    setSearchText(q);
    if (!fullCopyOff() && source().trim()) {
      const nextRange: TimeRangeId = isLiveMode() ? '15m' : timeRange();
      if (isLiveMode()) setTimeRange(nextRange);
      live.stop();
      void runSearch(0, nextRange);
    } else {
      syncLiveFilter();
      if (live.isOn()) startLive();
    }
  }

  function openNewAlert(prefill?: AlertPrefill) {
    const normalizedSignal: 'logs' | 'traces' | 'metrics' =
      signal() === 'traces' || signal() === 'metrics'
        ? (signal() as 'traces' | 'metrics')
        : 'logs';
    setEditingAlert(null);
    setAlertPrefill(
      prefill ?? {
        query: searchText().trim(),
        source: source().trim(),
        signal: normalizedSignal,
        distributed: distributed(),
      },
    );
    setAlertOpen(true);
  }

  function openEditAlert(rule: ColdAlertRule) {
    setEditingAlert(rule);
    setAlertOpen(true);
  }

  function applySavedQuery(saved: SavedLakeQuery) {
    setSearchText(saved.query);
    if (saved.source.trim()) pickSource(saved.source);
    setSignal(saved.signal);
    setDistributed(Boolean(saved.distributed));
    setSearchError(null);
    if (!fullCopyOff() || saved.source.trim()) {
      const nextRange: TimeRangeId = isLiveMode() ? '1h' : timeRange();
      if (isLiveMode()) setTimeRange(nextRange);
      live.stop();
      void runSearch(0, nextRange);
    }
  }

  function applyPreset(preset: QueryPreset) {
    setSignal(preset.signal);
    setSearchText(preset.query);
    setSearchError(null);
    if (!fullCopyOff()) {
      const nextRange: TimeRangeId = isLiveMode() ? '1h' : timeRange();
      if (isLiveMode()) setTimeRange(nextRange);
      live.stop();
      void runSearch(0, nextRange);
    }
  }

  function resetAllFilters() {
    setSearchText('');
    setService('');
    setTraceId('');
    setMinSev(0);
    setGroupBy('');
    setDistributed(false);
    setSignal('logs');
    setLimit(100);
    setOffset(0);
    setSourceInvalid(false);
    setSearchError(null);
    live.setFilter('place', '');
    if (isLiveMode()) {
      syncLiveFilter();
      if (live.isOn()) startLive();
    }
  }

  const hasExportable = createMemo(() => {
    if (!isLiveMode()) {
      const r = report();
      return Boolean(r && (r.hits.length > 0 || r.stats_rows.length > 0));
    }
    return liveEntries().length > 0;
  });

  function exportResults(format: 'csv' | 'json') {
    const filename = `hallow-logs-${signal()}-${safeIsoFilenameTimestamp()}.${format}`;
    const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8';
    const r = report();
    if (!isLiveMode() && r && r.stats_rows.length > 0 && hideList()) {
      triggerBlobDownload(filename, buildStatsExport(r.stats_rows, format), mime);
      props.onNotify(
        `Exported ${r.stats_rows.length} ${r.stats_rows.length === 1 ? 'row' : 'rows'} to ${filename}`,
      );
      return;
    }
    const entries = displayedEntries();
    if (entries.length === 0) return;
    triggerBlobDownload(filename, buildEntriesExport(entries, format), mime);
    props.onNotify(
      `Exported ${entries.length} ${entries.length === 1 ? 'log' : 'logs'} to ${filename}`,
    );
  }

  const dotClass = (level: 'danger' | 'warn' | 'normal') =>
    level === 'danger' ? 'dot dot-danger' : level === 'warn' ? 'dot dot-warn' : 'dot logs-dot-normal';

  return (
    <>
      <PageActions>
        <button type="button" class="btn btn-ghost" onClick={() => setSavedOpen(true)}>
          Saved searches
          <Show when={firingAlertCount() > 0}>
            <span class="dot dot-danger" title={`${firingAlertCount()} alerting now`} />
          </Show>
        </button>
        <button
          type="button"
          class="btn"
          disabled={!can('editor')}
          title={needs('editor')}
          onClick={() => openNewAlert()}
        >
          Make an alert
        </button>
      </PageActions>

      <div class="with-side" classList={{ 'is-open': detailOpen() && activeEntry() !== null }}>
        <section class="side-main logs-main" aria-label="Logs">
          <div class="logs-bar">
            <search>
              <form class="logs-bar-row" onSubmit={handleSearchSubmit} novalidate>
                <div
                  class="logs-search"
                  data-invalid={isPipeError(searchError()) ? 'true' : undefined}
                >
                  <Icon path={ICONS.find} size={14} class="logs-search-icon" />
                  <input
                    type="search"
                    class="logs-search-input"
                    aria-label="Search logs"
                    placeholder="Search for a word or a field, like action=deny"
                    autocomplete="off"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    enterkeyhint="search"
                    aria-invalid={isPipeError(searchError()) ? 'true' : undefined}
                    value={searchText()}
                    onInput={(e) => setSearchText(e.currentTarget.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'ArrowDown' && displayedEntries().length > 0) {
                        e.preventDefault();
                        focusRow(selectedIndex() >= 0 ? selectedIndex() : 0);
                      }
                    }}
                  />
                  <Show when={searchText().length > 0}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-icon logs-search-clear"
                      aria-label="Clear search"
                      onClick={() => {
                        setSearchText('');
                        if (!isLiveMode()) void runSearch(0);
                      }}
                    >
                      <Icon path={ICONS.close} size={12} />
                    </button>
                  </Show>
                </div>

                <select
                  class="select logs-time"
                  aria-label="Time range"
                  value={timeRange()}
                  onChange={(e) =>
                    handleTimeChange(e.currentTarget.value as TimeRangeId, e.currentTarget)
                  }
                >
                  <For each={LOG_TIMES}>
                    {(opt) => (
                      <option value={opt.id} selected={opt.id === timeRange()}>
                        {opt.title}
                      </option>
                    )}
                  </For>
                </select>

                <button
                  type="button"
                  class="btn logs-ctrl"
                  aria-expanded={moreOpen()}
                  aria-controls="logs-more-panel"
                  onClick={() => setMoreOpen((v) => !v)}
                >
                  More
                  <Show when={hasMoreActive()}>
                    <span class="logs-more-dot" aria-hidden="true" />
                  </Show>
                </button>

                <button
                  type="button"
                  class="btn logs-ctrl logs-live"
                  aria-pressed={isLiveMode() && live.isOn()}
                  onClick={toggleLiveButton}
                >
                  <span
                    class={`dot ${isLiveMode() && live.isOn() ? 'dot-ok' : 'dot-muted'}`}
                    aria-hidden="true"
                  />
                  Live
                </button>
              </form>
            </search>

            <Show when={timeRange() === 'custom'}>
              <form
                class="logs-custom-time"
                onSubmit={(e) => {
                  e.preventDefault();
                  void runSearch(0, 'custom');
                }}
              >
                <label>
                  <span>From</span>
                  <input
                    type="datetime-local"
                    class="input"
                    value={customFrom()}
                    onInput={(e) => setCustomFrom(e.currentTarget.value)}
                  />
                </label>
                <label>
                  <span>To</span>
                  <input
                    type="datetime-local"
                    class="input"
                    value={customTo()}
                    onInput={(e) => setCustomTo(e.currentTarget.value)}
                  />
                </label>
                <button type="submit" class="btn btn-xs" disabled={busy()}>
                  {busy() ? 'Searching…' : 'Search'}
                </button>
              </form>
            </Show>
          </div>

          <Show when={fullCopyOff()}>
            <p class="logs-notice" role="status">
              Full copy is off, so only live logs are shown.
              <button
                type="button"
                class="link-btn"
                onClick={() => go('settings', 'full-copy')}
              >
                Turn on full copy
              </button>
            </p>
          </Show>

          <Show when={searchError()}>
            {(msg) => (
              <p class="alert-inline logs-error" role="alert">
                {msg()}
              </p>
            )}
          </Show>

          <Show when={moreOpen()}>
            <MoreBar
              isLive={isLiveMode()}
              isLeader={isLeader()}
              workers={props.workers()}
              livePlace={live.filter.place}
              onLivePlace={(place) => live.setFilter('place', place)}
              signal={signal()}
              onSignal={(next) => {
                setSignal(next);
                if (!isLiveMode()) void runSearch(0);
              }}
              minSev={minSev()}
              onMinSev={(next) => {
                setMinSev(next);
                if (!isLiveMode()) void runSearch(0);
              }}
              service={service()}
              onService={setService}
              traceId={traceId()}
              onTraceId={setTraceId}
              groupBy={groupBy()}
              onGroupBy={(next) => {
                setGroupBy(next);
                if (!isLiveMode()) void runSearch(0);
              }}
              limit={limit()}
              onLimit={(next) => {
                setLimit(next);
                if (!isLiveMode()) void runSearch(0);
              }}
              source={source()}
              onPickSource={pickSource}
              sourceInvalid={sourceInvalid()}
              endpoint={endpoint()}
              onEndpoint={setEndpoint}
              region={region()}
              onRegion={setRegion}
              allowHttp={allowHttp()}
              onAllowHttp={setAllowHttp}
              distributed={distributed()}
              onDistributed={setDistributed}
              hasExport={hasExportable()}
              onExport={exportResults}
              canClearLive={live.events().length > 0}
              onClearLive={() => {
                live.clear();
                closeDetail();
                setSelectedKey(null);
              }}
              onReset={resetAllFilters}
              canSearch={!fullCopyOff()}
              busy={busy()}
              onSearch={() => {
                const nextRange: TimeRangeId = isLiveMode() ? '15m' : timeRange();
                if (isLiveMode()) setTimeRange(nextRange);
                live.stop();
                void runSearch(0, nextRange);
              }}
            />
          </Show>

          <div class="logs-content">
            <Show when={!hasTimeline()}>
              <SmallHistogram
                model={histogramModel()}
                summary={isLiveMode() ? liveSummary() : searchSummary()}
                summaryTitle={isLiveMode() ? undefined : searchSummaryTitle()}
                endLabel={isLiveMode() && live.isOn() ? 'Now' : undefined}
                includeDate={includeDateOnAxis()}
              />
            </Show>

            <Show when={hasStatsRows() && searchEntries().length > 0}>
              <div class="logs-view-bar">
                <div class="segmented" role="group" aria-label="Results view">
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={resultsTab() === 'stats'}
                    onClick={() => setResultsTab('stats')}
                  >
                    Statistics ({report()?.stats_rows.length ?? 0})
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={resultsTab() === 'logs'}
                    onClick={() => setResultsTab('logs')}
                  >
                    Logs ({searchEntries().length})
                  </button>
                </div>
                <span class="muted" title={searchSummaryTitle()}>
                  {searchSummary()}
                </span>
              </div>
            </Show>

            <Show when={showStatsSection() ? report() : null}>
              {(r) => (
                <StatsResults
                  report={r()}
                  groupBy={groupBy()}
                  showTable={resultsTab() === 'stats' || searchEntries().length === 0}
                />
              )}
            </Show>

            <Show when={!hideList()}>
              <Show
                when={displayedEntries().length > 0}
                fallback={
                  <Empty
                    title={
                      isLiveMode()
                        ? live.isOn()
                          ? 'Waiting for logs'
                          : 'Live logs are paused'
                        : busy()
                          ? 'Searching your full copy'
                          : 'No logs found'
                    }
                    text={
                      isLiveMode()
                        ? live.isOn()
                          ? 'Logs appear here as they arrive. Personal data is hidden as your rules say.'
                          : 'Press Live to watch logs as they arrive.'
                        : report()
                          ? (report()!.notes?.[0] ??
                            `Read ${fmtNumber(report()!.rows_scanned)} logs in ${fmtNumber(report()!.files_scanned)} files.`)
                          : 'Press Enter to search your full copy.'
                    }
                  />
                }
              >
                <div
                  ref={listRef}
                  class="logs-list"
                  role="listbox"
                  aria-label={isLiveMode() ? 'Live logs' : 'Search results'}
                  onKeyDown={onListKeyDown}
                >
                  <For each={displayedEntries()}>
                    {(entry, idx) => {
                      const sev = severityInfo(entry);
                      const isSel = () =>
                        selectedKey() === entry.key || (selectedIndex() < 0 && idx() === 0);
                      const isHighlighted = () => selectedKey() === entry.key;
                      return (
                        <button
                          type="button"
                          role="option"
                          class="logs-row"
                          aria-selected={isHighlighted()}
                          tabindex={isSel() ? 0 : -1}
                          onClick={() => openEntry(entry)}
                        >
                          <span
                            class="logs-row-time"
                            title={fmtDateTimeNs(entry.timestampNs)}
                          >
                            {fmtTimestampNs(entry.timestampNs)}
                          </span>
                          <span class="logs-row-svc" title={entry.service || 'No service'}>
                            <span class={dotClass(sev.level)} aria-hidden="true" />
                            <span class="sr-only">{sev.label}</span>
                            <span class="logs-row-svc-name">{entry.service || '—'}</span>
                          </span>
                          <span class="logs-row-text">{linePreview(entry)}</span>
                        </button>
                      );
                    }}
                  </For>
                </div>

                <Show when={!isLiveMode() && (offset() > 0 || report()?.truncated) ? report() : null}>
                  {(r) => (
                    <div class="logs-pager">
                      <span class="num">
                        Showing {offset() + 1} to {offset() + r().hits.length} of{' '}
                        {fmtNumber(r().rows_matched)}
                      </span>
                      <div class="row-nowrap">
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={busy() || offset() === 0}
                          onClick={() => void runSearch(Math.max(0, offset() - limit()))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={busy() || !r().truncated}
                          onClick={() => void runSearch(offset() + limit())}
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  )}
                </Show>
              </Show>
            </Show>
          </div>
        </section>

        <Show when={detailOpen() ? activeEntry() : null}>
          {(entry) => (
            <LogDetail
              entry={entry()}
              onClose={closeDetail}
              onSimilar={showLogsLike}
              onUse={(ev) => props.onUse(toCapturedEvent(ev))}
              onAddField={addFieldFromDetail}
            />
          )}
        </Show>
      </div>

      <SavedDialog
        open={savedOpen()}
        onClose={() => setSavedOpen(false)}
        currentQuery={searchText()}
        currentSource={source()}
        currentSignal={signal()}
        currentDistributed={distributed()}
        savedQueries={savedQueries()}
        onSavedQueriesChange={setSavedQueries}
        onApplySaved={applySavedQuery}
        onApplyPreset={applyPreset}
        alerts={alerts()}
        alertsLoading={alertsLoading()}
        alertsError={alertsError()}
        onAlertsChange={setAlerts}
        onRefreshAlerts={refreshAlerts}
        onMakeAlert={(prefill) => openNewAlert(prefill)}
        onEditAlert={openEditAlert}
        onNotify={props.onNotify}
      />

      <AlertDialog
        open={alertOpen()}
        isLeader={isLeader()}
        editing={editingAlert()}
        prefill={alertPrefill()}
        onClose={() => setAlertOpen(false)}
        onSaved={(res) => {
          if (Array.isArray(res.alerts)) {
            setAlerts(res.alerts);
          } else if (res.alert) {
            const saved = res.alert;
            setAlerts((prev) => [saved, ...prev.filter((item) => item.id !== saved.id)]);
          }
        }}
        onNotify={props.onNotify}
      />
    </>
  );
}
