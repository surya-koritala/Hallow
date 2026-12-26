import { For, Show, createMemo, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  fmtDateTimeMs,
  fmtDateTimeNs,
  fmtNumber,
  fmtTimestampNs,
  severityLabel,
  type ColdAlertEvaluation,
  type ColdAlertRule,
  type SavedLakeQuery,
  type SearchHit,
  type SearchReport,
  type SearchTimechartBucket,
} from '../api';
import { CopyButton, JsonCodeView, StructuredTailSummary } from '../components/CodeView';

const CONDITION_OP_SYMBOLS: Record<ColdAlertRule['condition_op'], string> = {
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  eq: '=',
};

function alertStatusMeta(status: ColdAlertRule['last_status']): {
  cls: string;
  label: string;
  glyph: string;
} {
  switch (status) {
    case 'firing':
      return { cls: 'tag tag-danger', label: 'FIRING', glyph: '●' };
    case 'ok':
      return { cls: 'tag tag-ok', label: 'OK', glyph: '●' };
    case 'error':
      return { cls: 'tag tag-warn', label: 'ERROR', glyph: '▲' };
    default:
      return { cls: 'tag', label: 'PENDING', glyph: '○' };
  }
}

function shortUrlPreview(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '—';
  try {
    const parsed = new URL(trimmed);
    const path = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    return `${parsed.host}${path}`;
  } catch {
    return trimmed;
  }
}

function fmtTimeMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return 'Never';
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return 'Never';
  const pad2 = (v: number) => String(v).padStart(2, '0');
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}Z`;
}

const SAVED_QUERIES_STORAGE_KEY = 'hallow_saved_queries_v1';

function readLocalSavedQueries(): SavedLakeQuery[] {
  try {
    const raw = localStorage.getItem(SAVED_QUERIES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is SavedLakeQuery =>
        Boolean(item) &&
        typeof item === 'object' &&
        typeof (item as SavedLakeQuery).id === 'string' &&
        typeof (item as SavedLakeQuery).name === 'string',
    );
  } catch {
    return [];
  }
}

function writeLocalSavedQueries(queries: SavedLakeQuery[]): void {
  try {
    localStorage.setItem(SAVED_QUERIES_STORAGE_KEY, JSON.stringify(queries));
  } catch {
    // Ignore restricted storage contexts
  }
}

function escapeCsvCell(raw: unknown): string {
  if (raw === null || raw === undefined) return '';
  const str = String(raw);
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

function toRfc4180Csv(
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): string {
  const lines: string[] = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

function safeIsoFilenameTimestamp(): string {
  return `${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}Z`;
}

export interface SearchViewProps {
  mode?: () => 'leader' | 'standalone';
  onNotify: (msg: string, isError?: boolean) => void;
}

interface QueryPreset {
  id: string;
  label: string;
  signal: 'logs' | 'traces' | 'metrics' | 'all';
  query: string;
}

const PIPE_PRESETS: readonly QueryPreset[] = [
  {
    id: 'stats_p95',
    label: 'Stats + p95 by Service',
    signal: 'traces',
    query:
      'signal=traces | stats count(), avg(duration_ms), p95(duration_ms) by service | sort -count | limit 20',
  },
  {
    id: 'timechart_1m',
    label: 'Timechart 1m',
    signal: 'logs',
    query: '| timechart span=1m count() by service',
  },
  {
    id: 'error_spike',
    label: 'Error Spike',
    signal: 'logs',
    query:
      'severity>=ERROR | timechart span=1m count() by service | stats count() by service | sort -count | limit 20',
  },
  {
    id: 'metrics_avg',
    label: 'Metrics Avg',
    signal: 'metrics',
    query:
      'signal=metrics | stats count(), avg(metric_value), max(metric_value) by metric | sort -avg_metric_value | limit 20',
  },
];

const SERIES_COLORS = [
  'var(--series-0)',
  'var(--series-1)',
  'var(--series-2)',
  'var(--series-3)',
  'var(--series-4)',
  'var(--series-5)',
  'var(--series-6)',
  'var(--series-7)',
] as const;

function fmtStatValue(v: number): string {
  if (!Number.isFinite(v)) return '—';
  if (Math.abs(v - Math.round(v)) < 1e-6) {
    return Math.round(v).toLocaleString();
  }
  if (Math.abs(v) >= 1000) {
    return v.toLocaleString(undefined, { maximumFractionDigits: 1 });
  }
  return v.toLocaleString(undefined, { minimumFractionDigits: 0, maximumFractionDigits: 2 });
}

function fmtAxisTimeNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '';
  const pad2 = (v: number) => String(v).padStart(2, '0');
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
}

export default function SearchView(props: SearchViewProps) {
  const [activeTab, setActiveTab] = createSignal<'explorer' | 'alerts'>('explorer');
  let explorerTabBtn: HTMLButtonElement | undefined;
  let alertsTabBtn: HTMLButtonElement | undefined;

  const [source, setSource] = createSignal('file:///tmp/hallow-cold');
  const [pipeQuery, setPipeQuery] = createSignal('');
  const [distributed, setDistributed] = createSignal(false);
  const [endpoint, setEndpoint] = createSignal('');
  const [region, setRegion] = createSignal('');
  const [allowHttp, setAllowHttp] = createSignal(false);
  const [signal, setSignal] = createSignal<'logs' | 'traces' | 'metrics' | 'all'>('logs');
  const [service, setService] = createSignal('');
  const [traceId, setTraceId] = createSignal('');
  const [minSev, setMinSev] = createSignal(0);
  const [bodyRegex, setBodyRegex] = createSignal('');
  const [groupBy, setGroupBy] = createSignal('');
  const [limit, setLimit] = createSignal(100);
  const [offset, setOffset] = createSignal(0);

  const [chartMode, setChartMode] = createSignal<'stacked' | 'grouped'>('stacked');
  const [hoveredBucket, setHoveredBucket] = createSignal<SearchTimechartBucket | null>(null);

  const [busy, setBusy] = createSignal(false);
  const [sourceInvalid, setSourceInvalid] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [report, setReport] = createSignal<SearchReport | null>(null);
  const [selectedHit, setSelectedHit] = createSignal<SearchHit | null>(null);
  const [resultsTab, setResultsTab] = createSignal<'hits' | 'stats'>('hits');

  // Saved Lake Queries state
  const [savedQueries, setSavedQueries] = createSignal<SavedLakeQuery[]>([]);
  const [savePopoverOpen, setSavePopoverOpen] = createSignal(false);
  const [saveQueryName, setSaveQueryName] = createSignal('');
  const [saveNameError, setSaveNameError] = createSignal<string | null>(null);
  const [savingQuery, setSavingQuery] = createSignal(false);
  let saveNameInputRef: HTMLInputElement | undefined;
  let saveTriggerBtnRef: HTMLButtonElement | undefined;

  // Scheduled Cold-Lake Alerts state
  const [alertRules, setAlertRules] = createSignal<ColdAlertRule[]>([]);
  const [alertsLoading, setAlertsLoading] = createSignal(false);
  const [alertsLoadError, setAlertsLoadError] = createSignal<string | null>(null);
  const [alertFormOpen, setAlertFormOpen] = createSignal(false);
  const [editingAlertId, setEditingAlertId] = createSignal<string | null>(null);
  const [editingHasToken, setEditingHasToken] = createSignal(false);
  const [alertSaving, setAlertSaving] = createSignal(false);
  const [alertFormError, setAlertFormError] = createSignal<string | null>(null);
  const [alertFieldErrors, setAlertFieldErrors] = createSignal<Record<string, string>>({});
  const [evaluatingId, setEvaluatingId] = createSignal<string | null>(null);
  const [deletingAlertId, setDeletingAlertId] = createSignal<string | null>(null);
  const [lastEvaluation, setLastEvaluation] = createSignal<ColdAlertEvaluation | null>(null);
  const [showAlertToken, setShowAlertToken] = createSignal(false);

  const [alertName, setAlertName] = createSignal('');
  const [alertEnabled, setAlertEnabled] = createSignal(true);
  const [alertSignal, setAlertSignal] = createSignal<'logs' | 'traces' | 'metrics'>('logs');
  const [alertSource, setAlertSource] = createSignal('file:///tmp/hallow-cold');
  const [alertQuery, setAlertQuery] = createSignal('');
  const [alertDistributed, setAlertDistributed] = createSignal(false);
  const [alertMetricField, setAlertMetricField] = createSignal('rows_matched');
  const [alertConditionOp, setAlertConditionOp] =
    createSignal<ColdAlertRule['condition_op']>('gt');
  const [alertThreshold, setAlertThreshold] = createSignal('0');
  const [alertIntervalSecs, setAlertIntervalSecs] = createSignal('60');
  const [alertLookbackSecs, setAlertLookbackSecs] = createSignal('300');
  const [alertCooldownSecs, setAlertCooldownSecs] = createSignal('300');
  const [alertNotifyKind, setAlertNotifyKind] =
    createSignal<ColdAlertRule['notify_kind']>('webhook');
  const [alertNotifyUrl, setAlertNotifyUrl] = createSignal('');
  const [alertNotifyToken, setAlertNotifyToken] = createSignal('');

  let alertNameInputRef: HTMLInputElement | undefined;
  let alertSourceInputRef: HTMLInputElement | undefined;
  let alertMetricInputRef: HTMLInputElement | undefined;
  let alertThresholdInputRef: HTMLInputElement | undefined;
  let alertIntervalInputRef: HTMLInputElement | undefined;
  let alertLookbackInputRef: HTMLInputElement | undefined;
  let alertCooldownInputRef: HTMLInputElement | undefined;
  let alertNotifyUrlInputRef: HTMLInputElement | undefined;
  let alertFormSectionRef: HTMLDivElement | undefined;

  const firingAlertCount = createMemo(
    () => alertRules().filter((r) => r.last_status === 'firing').length,
  );

  async function refreshAlerts(silent = false) {
    setAlertsLoading(true);
    if (!silent) setAlertsLoadError(null);
    try {
      const res = await apiFetch<{ alerts: ColdAlertRule[] }>('/api/v1/search/alerts');
      setAlertRules(res.alerts ?? []);
      setAlertsLoadError(null);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!silent) {
        setAlertsLoadError(msg);
        props.onNotify(msg, true);
      }
    } finally {
      setAlertsLoading(false);
    }
  }

  onMount(() => {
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

  function onSearchTabKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next: 'explorer' | 'alerts' =
        e.key === 'Home'
          ? 'explorer'
          : e.key === 'End'
            ? 'alerts'
            : activeTab() === 'explorer'
              ? 'alerts'
              : 'explorer';
      setActiveTab(next);
      const target = next === 'explorer' ? explorerTabBtn : alertsTabBtn;
      target?.focus();
      target?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      if (next === 'alerts') {
        void refreshAlerts(true);
      }
    }
  }

  function clearAlertFieldError(field: string) {
    setAlertFieldErrors((prev) => {
      if (!(field in prev)) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });
  }

  function resetAlertForm(prefill?: {
    source?: string;
    signal?: 'logs' | 'traces' | 'metrics';
    query?: string;
    distributed?: boolean;
  }) {
    setEditingAlertId(null);
    setEditingHasToken(false);
    setAlertFormError(null);
    setAlertFieldErrors({});
    setShowAlertToken(false);
    setAlertName('');
    setAlertEnabled(true);
    setAlertSignal(prefill?.signal ?? 'logs');
    setAlertSource(prefill?.source ?? (source().trim() || 'file:///tmp/hallow-cold'));
    setAlertQuery(prefill?.query ?? '');
    setAlertDistributed(prefill?.distributed ?? false);
    setAlertMetricField('rows_matched');
    setAlertConditionOp('gt');
    setAlertThreshold('0');
    setAlertIntervalSecs('60');
    setAlertLookbackSecs('300');
    setAlertCooldownSecs('300');
    setAlertNotifyKind('webhook');
    setAlertNotifyUrl('');
    setAlertNotifyToken('');
  }

  function openCreateAlertFromExplorer() {
    const curSig = signal();
    const normalizedSignal: 'logs' | 'traces' | 'metrics' =
      curSig === 'traces' || curSig === 'metrics' ? curSig : 'logs';
    resetAlertForm({
      source: source().trim() || 'file:///tmp/hallow-cold',
      signal: normalizedSignal,
      query: pipeQuery().trim(),
      distributed: distributed(),
    });
    setAlertFormOpen(true);
    setActiveTab('alerts');
    void refreshAlerts(true);
    queueMicrotask(() => {
      alertNameInputRef?.focus();
      alertFormSectionRef?.scrollIntoView({ block: 'nearest' });
    });
  }

  function toggleNewAlertForm() {
    if (alertFormOpen() && editingAlertId() === null) {
      setAlertFormOpen(false);
      setAlertFormError(null);
      setAlertFieldErrors({});
      return;
    }
    resetAlertForm();
    setAlertFormOpen(true);
    queueMicrotask(() => {
      alertNameInputRef?.focus();
      alertFormSectionRef?.scrollIntoView({ block: 'nearest' });
    });
  }

  function openEditAlertForm(rule: ColdAlertRule) {
    setEditingAlertId(rule.id);
    setEditingHasToken(Boolean(rule.has_token));
    setAlertFormError(null);
    setAlertFieldErrors({});
    setShowAlertToken(false);
    setAlertName(rule.name);
    setAlertEnabled(rule.enabled);
    setAlertSignal(rule.signal);
    setAlertSource(rule.source);
    setAlertQuery(rule.query);
    setAlertDistributed(Boolean(rule.distributed));
    setAlertMetricField(rule.metric_field || 'rows_matched');
    setAlertConditionOp(rule.condition_op);
    setAlertThreshold(String(rule.threshold));
    setAlertIntervalSecs(String(rule.interval_secs));
    setAlertLookbackSecs(String(rule.lookback_secs));
    setAlertCooldownSecs(String(rule.cooldown_secs));
    setAlertNotifyKind(rule.notify_kind);
    setAlertNotifyUrl(rule.notify_url);
    setAlertNotifyToken('');
    setAlertFormOpen(true);
    queueMicrotask(() => {
      alertFormSectionRef?.scrollIntoView({ block: 'nearest' });
      alertNameInputRef?.focus();
    });
  }

  function closeAlertForm() {
    setAlertFormOpen(false);
    setEditingAlertId(null);
    setEditingHasToken(false);
    setAlertFormError(null);
    setAlertFieldErrors({});
    setAlertNotifyToken('');
    setShowAlertToken(false);
  }

  function validateAlertForm(): {
    valid: boolean;
    errors: Record<string, string>;
    firstRef?: HTMLInputElement;
  } {
    const errs: Record<string, string> = {};
    let firstRef: HTMLInputElement | undefined;
    const record = (key: string, msg: string, ref?: HTMLInputElement) => {
      errs[key] = msg;
      if (!firstRef && ref) firstRef = ref;
    };

    if (!alertName().trim()) {
      record('name', 'Enter a descriptive alert rule name.', alertNameInputRef);
    }
    if (!alertSource().trim()) {
      record(
        'source',
        'Source URI is required (file://, s3://, gs://, or az://).',
        alertSourceInputRef,
      );
    }
    if (!alertMetricField().trim()) {
      record(
        'metric_field',
        'Specify a metric field (e.g. rows_matched, count, or an aggregate name).',
        alertMetricInputRef,
      );
    }

    const threshRaw = alertThreshold().trim();
    if (!threshRaw || !Number.isFinite(Number(threshRaw))) {
      record('threshold', 'Enter a valid numeric threshold.', alertThresholdInputRef);
    }

    const intervalVal = Number(alertIntervalSecs().trim());
    if (!alertIntervalSecs().trim() || !Number.isFinite(intervalVal) || intervalVal < 1) {
      record('interval_secs', 'Interval must be at least 1 second.', alertIntervalInputRef);
    }

    const lookbackVal = Number(alertLookbackSecs().trim());
    if (!alertLookbackSecs().trim() || !Number.isFinite(lookbackVal) || lookbackVal < 1) {
      record('lookback_secs', 'Lookback must be at least 1 second.', alertLookbackInputRef);
    }

    const cooldownVal = Number(alertCooldownSecs().trim());
    if (!alertCooldownSecs().trim() || !Number.isFinite(cooldownVal) || cooldownVal < 0) {
      record('cooldown_secs', 'Cooldown must be 0 or greater.', alertCooldownInputRef);
    }

    const urlRaw = alertNotifyUrl().trim();
    if (urlRaw) {
      try {
        const parsed = new URL(urlRaw);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          record('notify_url', 'Target URL must use http:// or https://.', alertNotifyUrlInputRef);
        }
      } catch {
        record('notify_url', 'Enter a valid HTTP(S) target URL.', alertNotifyUrlInputRef);
      }
    }

    return { valid: Object.keys(errs).length === 0, errors: errs, firstRef };
  }

  async function submitAlertRule(e: SubmitEvent) {
    e.preventDefault();
    const check = validateAlertForm();
    if (!check.valid) {
      setAlertFieldErrors(check.errors);
      setAlertFormError('Fix the highlighted fields before saving this alert rule.');
      check.firstRef?.focus();
      return;
    }

    setAlertFieldErrors({});
    setAlertFormError(null);
    setAlertSaving(true);

    const editId = editingAlertId();
    const trimmedToken = alertNotifyToken().trim();
    const payload: Record<string, unknown> = {
      ...(editId ? { id: editId } : {}),
      name: alertName().trim(),
      enabled: alertEnabled(),
      source: alertSource().trim(),
      signal: alertSignal(),
      query: alertQuery().trim(),
      distributed: alertDistributed(),
      interval_secs: Math.round(Number(alertIntervalSecs().trim())),
      lookback_secs: Math.round(Number(alertLookbackSecs().trim())),
      metric_field: alertMetricField().trim(),
      condition_op: alertConditionOp(),
      threshold: Number(alertThreshold().trim()),
      cooldown_secs: Math.round(Number(alertCooldownSecs().trim())),
      notify_kind: alertNotifyKind(),
      notify_url: alertNotifyUrl().trim(),
      ...(trimmedToken ? { notify_token: trimmedToken } : {}),
    };

    try {
      const res = await apiFetch<{ alert: ColdAlertRule; alerts: ColdAlertRule[] }>(
        '/api/v1/search/alerts',
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
      );
      if (Array.isArray(res.alerts)) {
        setAlertRules(res.alerts);
      } else if (res.alert) {
        setAlertRules((prev) => {
          const rest = prev.filter((item) => item.id !== res.alert.id);
          return [res.alert, ...rest];
        });
      }
      const savedName = res.alert?.name ?? alertName().trim();
      closeAlertForm();
      props.onNotify(
        editId ? `Updated alert rule "${savedName}"` : `Created alert rule "${savedName}"`,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setAlertFormError(msg);
      props.onNotify(msg, true);
    } finally {
      setAlertSaving(false);
    }
  }

  async function evaluateAlertNow(rule: ColdAlertRule) {
    setEvaluatingId(rule.id);
    try {
      const res = await apiFetch<{
        evaluation: ColdAlertEvaluation;
        alerts: ColdAlertRule[];
      }>(`/api/v1/search/alerts/evaluate?id=${encodeURIComponent(rule.id)}`, {
        method: 'POST',
      });
      if (Array.isArray(res.alerts)) {
        setAlertRules(res.alerts);
      }
      const ev = res.evaluation;
      setLastEvaluation(ev);

      if (ev.status === 'error') {
        props.onNotify(
          `Alert "${ev.rule_name}" ERROR: ${ev.error || 'evaluation failed'}`,
          true,
        );
      } else if (ev.status === 'firing') {
        const notifyNote = ev.notified
          ? 'notification dispatched'
          : ev.cooldown_suppressed
            ? 'cooldown suppressed (no notification)'
            : 'no notification dispatched';
        props.onNotify(
          `Alert "${ev.rule_name}" FIRING — observed ${fmtStatValue(ev.observed_value)} (threshold ${fmtStatValue(ev.threshold)}, ${fmtNumber(ev.rows_matched)} matched) · ${notifyNote}`,
          true,
        );
      } else {
        const notifyNote = ev.notified ? 'notification dispatched' : 'no notification sent';
        props.onNotify(
          `Alert "${ev.rule_name}" OK — observed ${fmtStatValue(ev.observed_value)} (threshold ${fmtStatValue(ev.threshold)}, ${fmtNumber(ev.rows_matched)} matched) · ${notifyNote}`,
          false,
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      props.onNotify(msg, true);
    } finally {
      setEvaluatingId(null);
    }
  }

  async function deleteAlertRule(rule: ColdAlertRule) {
    setDeletingAlertId(rule.id);
    try {
      const res = await apiFetch<{ alerts: ColdAlertRule[] }>(
        `/api/v1/search/alerts?id=${encodeURIComponent(rule.id)}`,
        { method: 'DELETE' },
      );
      setAlertRules(res.alerts ?? alertRules().filter((item) => item.id !== rule.id));
      if (editingAlertId() === rule.id) {
        closeAlertForm();
      }
      if (lastEvaluation()?.rule_id === rule.id) {
        setLastEvaluation(null);
      }
      props.onNotify(`Deleted alert rule "${rule.name}"`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      props.onNotify(msg, true);
    } finally {
      setDeletingAlertId(null);
    }
  }

  function openSavePopover() {
    setSaveNameError(null);
    if (!saveQueryName().trim()) {
      const q = pipeQuery().trim();
      const suggested = q
        ? q.slice(0, 32).replace(/\s+/g, ' ')
        : `${signal()} · ${service().trim() || 'all'}`;
      setSaveQueryName(suggested);
    }
    setSavePopoverOpen(true);
    queueMicrotask(() => {
      saveNameInputRef?.focus();
      saveNameInputRef?.select();
    });
  }

  function closeSavePopover(restoreFocus = false) {
    setSavePopoverOpen(false);
    setSaveNameError(null);
    if (restoreFocus) {
      saveTriggerBtnRef?.focus();
    }
  }

  async function saveCurrentQuery() {
    const trimmedName = saveQueryName().trim();
    if (!trimmedName) {
      setSaveNameError('Enter a name for this saved query.');
      saveNameInputRef?.focus();
      return;
    }
    setSaveNameError(null);
    setSavingQuery(true);

    const normalizedSignal: 'logs' | 'traces' | 'metrics' =
      signal() === 'traces' || signal() === 'metrics'
        ? (signal() as 'traces' | 'metrics')
        : 'logs';
    const payload = {
      name: trimmedName,
      query: pipeQuery().trim(),
      source: source().trim(),
      signal: normalizedSignal,
      distributed: distributed(),
    };

    try {
      const res = await apiFetch<{ queries: SavedLakeQuery[]; saved: SavedLakeQuery }>(
        '/api/v1/search/saved',
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
      );
      const next = res.queries ?? [res.saved, ...savedQueries()];
      setSavedQueries(next);
      setSaveQueryName('');
      closeSavePopover(true);
      props.onNotify(`Saved query "${trimmedName}"`);
    } catch {
      const now = Date.now();
      const slug = trimmedName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
      const localSaved: SavedLakeQuery = {
        id: `${slug || 'query'}-${now}`,
        name: trimmedName,
        query: payload.query,
        source: payload.source,
        signal: payload.signal,
        distributed: payload.distributed,
        created_at_ms: now,
      };
      const existing = savedQueries().filter(
        (item) => item.name.toLowerCase() !== trimmedName.toLowerCase(),
      );
      const next = [localSaved, ...existing];
      setSavedQueries(next);
      writeLocalSavedQueries(next);
      setSaveQueryName('');
      closeSavePopover(true);
      props.onNotify(`Saved query "${trimmedName}" locally`);
    } finally {
      setSavingQuery(false);
    }
  }

  function applySavedQuery(saved: SavedLakeQuery) {
    setPipeQuery(saved.query);
    if (saved.source.trim()) {
      setSource(saved.source);
    }
    setSignal(saved.signal);
    setDistributed(Boolean(saved.distributed));
    setError(null);
    void runSearch(0);
  }

  async function deleteSavedQuery(saved: SavedLakeQuery) {
    try {
      const res = await apiFetch<{ queries: SavedLakeQuery[] }>(
        `/api/v1/search/saved?id=${encodeURIComponent(saved.id)}`,
        { method: 'DELETE' },
      );
      const next = res.queries ?? savedQueries().filter((item) => item.id !== saved.id);
      setSavedQueries(next);
      props.onNotify(`Deleted saved query "${saved.name}"`);
    } catch {
      const next = savedQueries().filter((item) => item.id !== saved.id);
      setSavedQueries(next);
      writeLocalSavedQueries(next);
      props.onNotify(`Deleted saved query "${saved.name}"`);
    }
  }

  async function runSearch(nextOffset: number) {
    if (!source().trim()) {
      setSourceInvalid(true);
      setError('Archive URI is required (file://, s3://, gs://, or az://).');
      return;
    }
    setSourceInvalid(false);
    setBusy(true);
    setError(null);
    setOffset(nextOffset);
    setHoveredBucket(null);
    try {
      const res = await apiFetch<SearchReport>('/api/v1/search', {
        method: 'POST',
        body: JSON.stringify({
          source: source().trim(),
          endpoint: endpoint().trim(),
          region: region().trim(),
          allow_http: allowHttp(),
          signal: signal(),
          service: service().trim(),
          trace_id_hex: traceId().trim(),
          min_severity: minSev(),
          body_regex: bodyRegex(),
          group_by: groupBy(),
          query: pipeQuery().trim(),
          distributed: distributed(),
          limit: limit(),
          offset: nextOffset,
          top_k: 20,
        }),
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
      setSelectedHit(normalized.hits[0] ?? null);
      if (normalized.stats_rows.length > 0) {
        setResultsTab('stats');
      } else {
        setResultsTab('hits');
      }
      const distNote = res.distributed
        ? ` across ${res.workers_queried} worker${res.workers_queried === 1 ? '' : 's'}`
        : '';
      props.onNotify(
        `Matched ${fmtNumber(res.rows_matched)} rows (${fmtNumber(res.files_scanned)} files${distNote}) in ${res.elapsed_ms} ms`,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      props.onNotify(msg, true);
    } finally {
      setBusy(false);
    }
  }

  function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    void runSearch(0);
  }

  function applyPreset(preset: QueryPreset) {
    setSignal(preset.signal);
    setPipeQuery(preset.query);
    setError(null);
    void runSearch(0);
  }

  const maxBucketCount = createMemo(() => {
    const b = report()?.buckets ?? [];
    return b.reduce((m, item) => Math.max(m, item.count), 1);
  });

  // Dynamic columns for Stats Aggregation Table
  const statsColumns = createMemo(() => {
    const rows = report()?.stats_rows ?? [];
    const groupCols: string[] = [];
    const valueCols: string[] = [];
    const seenGroup = new Set<string>();
    const seenVal = new Set<string>();
    for (const row of rows) {
      for (const k of Object.keys(row.group_keys ?? {})) {
        if (!seenGroup.has(k)) {
          seenGroup.add(k);
          groupCols.push(k);
        }
      }
      for (const k of Object.keys(row.values ?? {})) {
        if (!seenVal.has(k)) {
          seenVal.add(k);
          valueCols.push(k);
        }
      }
    }
    const showStandaloneCount = !seenVal.has('count');
    return { groupCols, valueCols, showStandaloneCount };
  });

  const hasExportableResults = createMemo(() => {
    const r = report();
    if (!r) return false;
    return r.hits.length > 0 || r.stats_rows.length > 0;
  });

  const exportingStats = createMemo(() => {
    const r = report();
    if (!r || r.stats_rows.length === 0) return false;
    return resultsTab() === 'stats' || r.hits.length === 0;
  });

  function triggerBlobDownload(filename: string, content: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  function exportResults(format: 'csv' | 'json') {
    const r = report();
    if (!r || (r.hits.length === 0 && r.stats_rows.length === 0)) return;

    const sig = signal();
    const filename = `hallow-search-${sig}-${safeIsoFilenameTimestamp()}.${format}`;

    if (exportingStats()) {
      const cols = statsColumns();
      const headers = [
        ...cols.groupCols,
        ...(cols.showStandaloneCount ? ['count'] : []),
        ...cols.valueCols,
      ];

      if (format === 'csv') {
        const rows = r.stats_rows.map((row) => [
          ...cols.groupCols.map((k) => row.group_keys?.[k] ?? ''),
          ...(cols.showStandaloneCount ? [row.count] : []),
          ...cols.valueCols.map((k) => (k in (row.values ?? {}) ? row.values[k] : '')),
        ]);
        triggerBlobDownload(filename, toRfc4180Csv(headers, rows), 'text/csv;charset=utf-8');
      } else {
        const objects = r.stats_rows.map((row) => {
          const obj: Record<string, string | number | null> = {};
          for (const k of cols.groupCols) {
            obj[k] = row.group_keys?.[k] ?? '';
          }
          if (cols.showStandaloneCount) {
            obj.count = row.count;
          }
          for (const k of cols.valueCols) {
            obj[k] = k in (row.values ?? {}) ? row.values[k] : null;
          }
          return obj;
        });
        triggerBlobDownload(
          filename,
          `${JSON.stringify(objects, null, 2)}\n`,
          'application/json;charset=utf-8',
        );
      }

      props.onNotify(
        `Exported ${r.stats_rows.length} stats ${r.stats_rows.length === 1 ? 'row' : 'rows'} to ${filename}`,
      );
      return;
    }

    const hitHeaders = [
      'timestamp_ns',
      'timestamp_utc',
      'service',
      'severity',
      'body',
      'trace_id',
      'span_name',
      'duration_ms',
      'metric_name',
      'metric_value',
      'file',
    ] as const;

    const mapHit = (hit: SearchHit) => {
      const tsUtc =
        Number.isFinite(hit.timestamp_ns) && hit.timestamp_ns > 0
          ? new Date(Math.floor(hit.timestamp_ns / 1_000_000)).toISOString()
          : '';
      const sev =
        hit.signal === 'logs'
          ? hit.severity_text || severityLabel(hit.severity_number).label
          : hit.severity_text || (hit.signal === 'traces' ? (hit.status_code === 2 ? 'ERR' : 'OK') : '');
      const durationMs =
        hit.duration_ns > 0 ? Number((hit.duration_ns / 1_000_000).toFixed(3)) : null;
      return {
        timestamp_ns: hit.timestamp_ns,
        timestamp_utc: tsUtc,
        service: hit.service_name ?? '',
        severity: sev,
        body: hit.body ?? '',
        trace_id: hit.trace_id ?? '',
        span_name: hit.span_name ?? '',
        duration_ms: durationMs,
        metric_name: hit.metric_name ?? '',
        metric_value: hit.metric_value ?? null,
        file: hit.source_file ?? '',
      };
    };

    const mapped = r.hits.map(mapHit);
    if (format === 'csv') {
      const rows = mapped.map((m) => [
        m.timestamp_ns,
        m.timestamp_utc,
        m.service,
        m.severity,
        m.body,
        m.trace_id,
        m.span_name,
        m.duration_ms ?? '',
        m.metric_name,
        m.metric_value ?? '',
        m.file,
      ]);
      triggerBlobDownload(filename, toRfc4180Csv(hitHeaders, rows), 'text/csv;charset=utf-8');
    } else {
      triggerBlobDownload(
        filename,
        `${JSON.stringify(mapped, null, 2)}\n`,
        'application/json;charset=utf-8',
      );
    }

    props.onNotify(
      `Exported ${r.hits.length} ${r.hits.length === 1 ? 'hit' : 'hits'} to ${filename}`,
    );
  }

  // Interactive SVG Timechart geometry
  const timechartModel = createMemo(() => {
    const raw = report()?.timeline ?? [];
    if (raw.length === 0) return null;

    const tsSet = new Set<number>();
    const seriesSet = new Set<string>();
    const cellMap = new Map<string, SearchTimechartBucket>();

    for (const item of raw) {
      tsSet.add(item.bucket_start_ns);
      seriesSet.add(item.series || 'all');
      const key = `${item.bucket_start_ns}\0${item.series || 'all'}`;
      cellMap.set(key, item);
    }

    const timestamps = Array.from(tsSet).sort((a, b) => a - b);
    const series = Array.from(seriesSet).sort();
    const seriesColor = (name: string) => {
      const idx = series.indexOf(name);
      return SERIES_COLORS[(idx >= 0 ? idx : 0) % SERIES_COLORS.length];
    };

    const mode = chartMode();
    let maxVal = 0;
    for (const ts of timestamps) {
      if (mode === 'stacked') {
        let stackTotal = 0;
        for (const s of series) {
          const b = cellMap.get(`${ts}\0${s}`);
          if (b) stackTotal += Math.max(0, b.value);
        }
        if (stackTotal > maxVal) maxVal = stackTotal;
      } else {
        for (const s of series) {
          const b = cellMap.get(`${ts}\0${s}`);
          if (b && Math.max(0, b.value) > maxVal) maxVal = Math.max(0, b.value);
        }
      }
    }

    const niceMax = maxVal <= 0 ? 1 : maxVal <= 5 ? Math.ceil(maxVal) : Math.ceil(maxVal * 1.1);
    const x0 = 48;
    const x1 = 908;
    const y0 = 12;
    const y1 = 166;
    const plotW = x1 - x0;
    const plotH = y1 - y0;
    const slotW = plotW / Math.max(1, timestamps.length);
    const groupPad = Math.min(10, slotW * 0.16);
    const availW = Math.max(4, slotW - groupPad * 2);

    interface BarRect {
      x: number;
      y: number;
      w: number;
      h: number;
      fill: string;
      bucket: SearchTimechartBucket;
    }

    const bars: BarRect[] = [];
    timestamps.forEach((ts, ti) => {
      const slotX = x0 + ti * slotW + groupPad;
      if (mode === 'stacked') {
        const barW = Math.min(48, availW);
        const bx = slotX + (availW - barW) / 2;
        let cumH = 0;
        for (const s of series) {
          const b = cellMap.get(`${ts}\0${s}`);
          if (!b) continue;
          const v = Math.max(0, b.value);
          const bh = v > 0 ? Math.max(2, (v / niceMax) * plotH) : 0;
          if (bh <= 0) continue;
          const by = Math.max(y0, y1 - cumH - bh);
          bars.push({
            x: bx,
            y: by,
            w: barW,
            h: Math.min(bh, y1 - by),
            fill: seriesColor(s),
            bucket: b,
          });
          cumH += bh;
        }
      } else {
        const subGap = series.length > 1 ? 2 : 0;
        const subW = Math.min(
          36,
          Math.max(3, (availW - subGap * (series.length - 1)) / Math.max(1, series.length)),
        );
        const totalGroupW = subW * series.length + subGap * (series.length - 1);
        const startX = slotX + (availW - totalGroupW) / 2;
        series.forEach((s, si) => {
          const b = cellMap.get(`${ts}\0${s}`);
          if (!b) return;
          const v = Math.max(0, b.value);
          const bh = v > 0 ? Math.max(2, (v / niceMax) * plotH) : 0;
          if (bh <= 0) return;
          bars.push({
            x: startX + si * (subW + subGap),
            y: y1 - bh,
            w: subW,
            h: bh,
            fill: seriesColor(s),
            bucket: b,
          });
        });
      }
    });

    // Select up to 5 evenly-spaced X-axis labels
    const tickIndices: number[] = [];
    if (timestamps.length <= 5) {
      for (let i = 0; i < timestamps.length; i += 1) tickIndices.push(i);
    } else {
      const steps = 4;
      for (let k = 0; k <= steps; k += 1) {
        tickIndices.push(Math.round((k / steps) * (timestamps.length - 1)));
      }
    }
    const xTicks = tickIndices.map((idx) => ({
      x: x0 + idx * slotW + slotW / 2,
      label: fmtAxisTimeNs(timestamps[idx]),
    }));

    return {
      x0,
      x1,
      y0,
      y1,
      yMid: (y0 + y1) / 2,
      niceMax,
      midVal: niceMax / 2,
      timestamps,
      series,
      seriesColor,
      bars,
      xTicks,
    };
  });

  const queryErrorHint = () => {
    const err = error();
    if (!err) return false;
    return (
      err.toLowerCase().includes('pipe') ||
      err.toLowerCase().includes('stats') ||
      err.toLowerCase().includes('timechart') ||
      err.toLowerCase().includes('sort') ||
      err.toLowerCase().includes('predicate') ||
      err.toLowerCase().includes('limit')
    );
  };

  return (
    <div class="stack">
      {/* Accessible Sub-Tab Switcher: Query Explorer | Scheduled Alerts */}
      <div
        class="nav-tabs"
        role="tablist"
        aria-label="Cold Lake Search views"
        onKeyDown={onSearchTabKeyDown}
      >
        <button
          ref={explorerTabBtn}
          id="ls-tab-explorer"
          type="button"
          role="tab"
          class="nav-tab"
          aria-selected={activeTab() === 'explorer'}
          aria-controls="ls-panel-explorer"
          tabindex={activeTab() === 'explorer' ? 0 : -1}
          onClick={(e) => {
            setActiveTab('explorer');
            e.currentTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' });
          }}
        >
          <span>Query Explorer</span>
        </button>
        <button
          ref={alertsTabBtn}
          id="ls-tab-alerts"
          type="button"
          role="tab"
          class="nav-tab"
          aria-selected={activeTab() === 'alerts'}
          aria-controls="ls-panel-alerts"
          tabindex={activeTab() === 'alerts' ? 0 : -1}
          onClick={(e) => {
            setActiveTab('alerts');
            e.currentTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' });
            void refreshAlerts(true);
          }}
        >
          <span>Scheduled Alerts</span>
          <span class="nav-tab-badge">{alertRules().length}</span>
          <Show when={firingAlertCount() > 0}>
            <span class="nav-tab-badge nav-tab-badge-danger">
              {firingAlertCount()} firing
            </span>
          </Show>
        </button>
      </div>

      {/* Tab Panel 1: Query Explorer */}
      <Show when={activeTab() === 'explorer'}>
        <section
          id="ls-panel-explorer"
          role="tabpanel"
          aria-labelledby="ls-tab-explorer"
          class="stack"
        >
          <div class="panel">
            <div class="panel-head">
              <div>
                <h2 id="lake-search-heading" class="panel-title">
                  Cold Lake Search-in-Place
                </h2>
                <p class="muted" style="margin-block-start: 2px">
                  Query Zstd Parquet &amp; NDJSON archives with Pipe Query Language, streaming aggregations, interactive timecharts, and distributed fleet fan-out.
                </p>
              </div>
              <Show when={report()}>
                {(r) => (
                  <div class="cluster" role="status" aria-live="polite">
                    <Show
                      when={r().distributed}
                      fallback={<span class="tag">Local</span>}
                    >
                      <span class="tag tag-info">
                        Distributed · {r().workers_queried}{' '}
                        {r().workers_queried === 1 ? 'worker' : 'workers'}
                      </span>
                    </Show>
                    <span class="tag tag-info">{fmtNumber(r().rows_matched)} matched</span>
                    <span class="tag">{fmtNumber(r().files_scanned)} files</span>
                    <Show when={r().files_pruned > 0}>
                      <span class="tag tag-ok">{fmtNumber(r().files_pruned)} pruned</span>
                    </Show>
                    <span class="tag">{r().elapsed_ms} ms</span>
                  </div>
                )}
              </Show>
            </div>

            <div class="panel-body">
              <search>
                <form
                  action="/api/v1/search"
                  method="post"
                  aria-labelledby="lake-search-heading"
                  class="stack"
                  style="gap: 12px"
                  onSubmit={handleSubmit}
                  novalidate
                >
                  {/* Prominent Monospace Pipe Query Bar + Preset Chips */}
                  <div class="field">
                    <div class="between">
                      <label for="ls-pipe-query">Pipe Query Language</label>
                      <span class="muted">
                        Supports <code>service=…</code>, <code>severity&gt;=…</code>, <code>| stats</code>, <code>| timechart</code>, <code>| sort</code>, <code>| limit</code>
                      </span>
                    </div>
                    <div class="pipe-bar" data-invalid={queryErrorHint() ? 'true' : undefined}>
                      <span class="pipe-prompt" aria-hidden="true">
                        |&gt;
                      </span>
                      <input
                        id="ls-pipe-query"
                        name="query"
                        type="search"
                        class="pipe-input"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        enterkeyhint="search"
                        aria-invalid={queryErrorHint() ? 'true' : undefined}
                        aria-describedby={error() ? 'ls-error-msg' : undefined}
                        placeholder="service=checkout* | stats count(), avg(duration_ms), p95(duration_ms) by service | timechart span=1m count() by service | sort -count | limit 20"
                        value={pipeQuery()}
                        onInput={(e) => setPipeQuery(e.currentTarget.value)}
                      />
                      <div class="pipe-bar-actions">
                        <button
                          ref={saveTriggerBtnRef}
                          type="button"
                          class="btn btn-xs pipe-bar-save-btn"
                          aria-expanded={savePopoverOpen()}
                          aria-controls="ls-save-popover"
                          onClick={() =>
                            savePopoverOpen() ? closeSavePopover(false) : openSavePopover()
                          }
                        >
                          Save Query
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs pipe-bar-save-btn"
                          onClick={openCreateAlertFromExplorer}
                        >
                          Create Alert
                        </button>
                      </div>
                    </div>

                    <Show when={savePopoverOpen()}>
                      <div
                        id="ls-save-popover"
                        class="save-query-popover"
                        role="region"
                        aria-label="Save current query"
                      >
                        <label for="ls-save-name" class="sr-only">
                          Saved query name
                        </label>
                        <input
                          ref={saveNameInputRef}
                          id="ls-save-name"
                          type="text"
                          class="input save-query-input"
                          maxlength="120"
                          placeholder="Query name (e.g. Checkout 5xx Spike)"
                          aria-invalid={saveNameError() ? 'true' : undefined}
                          value={saveQueryName()}
                          onInput={(e) => {
                            setSaveQueryName(e.currentTarget.value);
                            if (saveNameError()) setSaveNameError(null);
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' && !e.isComposing) {
                          e.preventDefault();
                          void saveCurrentQuery();
                        } else if (e.key === 'Escape') {
                          e.preventDefault();
                          closeSavePopover(true);
                        }
                      }}
                    />
                    <button
                      type="button"
                      class="btn btn-primary btn-xs"
                      disabled={savingQuery()}
                      onClick={() => void saveCurrentQuery()}
                    >
                      {savingQuery() ? 'Saving…' : 'Save'}
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => closeSavePopover(true)}
                    >
                      Cancel
                    </button>
                    <Show when={saveNameError()}>
                      {(msg) => (
                        <span class="field-error" style="flex-basis: 100%">
                          {msg()}
                        </span>
                      )}
                    </Show>
                  </div>
                </Show>

                <div class="preset-chips" aria-label="Starter pipe query presets">
                  <span class="muted" style="font-size: 11px">
                    Presets:
                  </span>
                  <For each={PIPE_PRESETS}>
                    {(preset) => (
                      <button
                        type="button"
                        class="preset-chip"
                        disabled={busy()}
                        onClick={() => applyPreset(preset)}
                      >
                        {preset.label}
                      </button>
                    )}
                  </For>
                  <Show when={pipeQuery().trim()}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => setPipeQuery('')}
                    >
                      Clear Query
                    </button>
                  </Show>
                </div>

                <Show when={savedQueries().length > 0}>
                  <div class="saved-strip" aria-label="Saved lake queries">
                    <span class="muted" style="font-size: 11px">
                      Saved Queries:
                    </span>
                    <For each={savedQueries()}>
                      {(q) => (
                        <div class="saved-chip">
                          <button
                            type="button"
                            class="saved-chip-load"
                            disabled={busy()}
                            title={`${q.query || '(filter query)'} · ${q.source}`}
                            onClick={() => applySavedQuery(q)}
                          >
                            <span class="saved-chip-name">{q.name}</span>
                            <span class="saved-chip-sig">{q.signal}</span>
                          </button>
                          <button
                            type="button"
                            class="saved-chip-del"
                            aria-label={`Delete saved query ${q.name}`}
                            onClick={() => void deleteSavedQuery(q)}
                          >
                            ×
                          </button>
                        </div>
                      )}
                    </For>
                  </div>
                </Show>
              </div>

              <div class="two-col">
                <div class="field">
                  <label for="ls-source">
                    Cold Lake URI <span aria-hidden="true">*</span>
                  </label>
                  <input
                    id="ls-source"
                    name="source"
                    type="search"
                    class="input mono"
                    required
                    aria-invalid={sourceInvalid() ? 'true' : undefined}
                    aria-describedby={error() ? 'ls-error-msg' : undefined}
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    enterkeyhint="search"
                    placeholder="s3://bucket/hallow or file:///tmp/hallow-cold"
                    value={source()}
                    onInput={(e) => {
                      setSource(e.currentTarget.value);
                      if (sourceInvalid()) setSourceInvalid(false);
                    }}
                  />
                </div>
                <div class="field">
                  <label for="ls-regex">Body / Span Regex (linear-time)</label>
                  <input
                    id="ls-regex"
                    name="body_regex"
                    type="search"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    enterkeyhint="search"
                    placeholder="timeout|status=50[0-9]"
                    value={bodyRegex()}
                    onInput={(e) => setBodyRegex(e.currentTarget.value)}
                  />
                </div>
              </div>

              <div
                style="display: grid; grid-template-columns: repeat(auto-fit, minmax(152px, 1fr)); gap: 10px"
              >
                <div class="field">
                  <label for="ls-signal">Signal</label>
                  <select
                    id="ls-signal"
                    name="signal"
                    class="select"
                    value={signal()}
                    onChange={(e) =>
                      setSignal(e.currentTarget.value as 'logs' | 'traces' | 'metrics' | 'all')
                    }
                  >
                    <option value="logs">Logs</option>
                    <option value="traces">Traces</option>
                    <option value="metrics">Metrics</option>
                    <option value="all">All Signals</option>
                  </select>
                </div>
                <div class="field">
                  <label for="ls-service">Service Filter</label>
                  <input
                    id="ls-service"
                    name="service"
                    type="text"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="checkout*"
                    value={service()}
                    onInput={(e) => setService(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="ls-trace">Trace ID Prefix</label>
                  <input
                    id="ls-trace"
                    name="trace_id_hex"
                    type="text"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="4bf92f35..."
                    value={traceId()}
                    onInput={(e) => setTraceId(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="ls-sev">Min Severity (0–24)</label>
                  <select
                    id="ls-sev"
                    name="min_severity"
                    class="select"
                    value={String(minSev())}
                    onChange={(e) => setMinSev(Number(e.currentTarget.value) || 0)}
                  >
                    <option value="0">All (0+)</option>
                    <option value="9">INFO (9+)</option>
                    <option value="13">WARN (13+)</option>
                    <option value="17">ERROR (17+)</option>
                    <option value="21">FATAL (21+)</option>
                  </select>
                </div>
                <div class="field">
                  <label for="ls-group">Group By Bucket</label>
                  <select
                    id="ls-group"
                    name="group_by"
                    class="select"
                    value={groupBy()}
                    onChange={(e) => setGroupBy(e.currentTarget.value)}
                  >
                    <option value="">None (Hits Only)</option>
                    <option value="service">Service</option>
                    <option value="severity">Severity</option>
                    <option value="hour">UTC Hour</option>
                    <option value="metric">Metric Name</option>
                    <option value="span_name">Span Name</option>
                    <option value="status">Trace Status</option>
                  </select>
                </div>
                <div class="field">
                  <label for="ls-limit">Page Limit</label>
                  <select
                    id="ls-limit"
                    name="limit"
                    class="select"
                    value={String(limit())}
                    onChange={(e) => setLimit(Number(e.currentTarget.value) || 100)}
                  >
                    <option value="50">50 rows</option>
                    <option value="100">100 rows</option>
                    <option value="250">250 rows</option>
                    <option value="500">500 rows</option>
                  </select>
                </div>
              </div>

              <details>
                <summary class="muted" style="cursor: pointer; font-size: 12px">
                  Custom S3 / MinIO / RustFS Endpoint Options
                </summary>
                <div class="two-col" style="margin-block-start: 10px">
                  <div class="field">
                    <label for="ls-endpoint">Endpoint URL</label>
                    <input
                      id="ls-endpoint"
                      name="endpoint"
                      type="url"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="http://127.0.0.1:9000"
                      value={endpoint()}
                      onInput={(e) => setEndpoint(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="ls-region">Cloud Region</label>
                    <input
                      id="ls-region"
                      name="region"
                      type="text"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="us-east-1"
                      value={region()}
                      onInput={(e) => setRegion(e.currentTarget.value)}
                    />
                  </div>
                </div>
                <div class="cluster" style="margin-block-start: 8px">
                  <input
                    id="ls-allow-http"
                    name="allow_http"
                    type="checkbox"
                    checked={allowHttp()}
                    onChange={(e) => setAllowHttp(e.currentTarget.checked)}
                  />
                  <label for="ls-allow-http" style="font-size: 12px">
                    Allow plaintext HTTP endpoint (MinIO / RustFS / local emulator)
                  </label>
                </div>
              </details>

              <div class="between">
                <div class="cluster">
                  <button type="submit" class="btn btn-primary" disabled={busy()}>
                    {busy() ? 'Scanning Cold Lake…' : 'Search Cold Lake'}
                  </button>

                  <label
                    class="toggle-pill"
                    for="ls-distributed"
                    title="When running on Fleet Leader, partitions Parquet/NDJSON shards across all healthy workers and merges stats/timecharts"
                  >
                    <input
                      id="ls-distributed"
                      name="distributed"
                      type="checkbox"
                      checked={distributed()}
                      onChange={(e) => setDistributed(e.currentTarget.checked)}
                    />
                    <span>Distributed Fan-Out</span>
                    <Show when={props.mode?.() === 'standalone' && distributed()}>
                      <span class="tag">Leader only</span>
                    </Show>
                  </label>

                  <button
                    type="button"
                    class="btn"
                    disabled={busy()}
                    onClick={() => {
                      setPipeQuery('');
                      setDistributed(false);
                      setService('');
                      setTraceId('');
                      setMinSev(0);
                      setBodyRegex('');
                      setGroupBy('');
                      setOffset(0);
                      setSourceInvalid(false);
                      setError(null);
                    }}
                  >
                    Reset
                  </button>
                </div>

                <Show when={report()}>
                  {(r) => (
                    <div class="cluster">
                      <button
                        type="button"
                        class="btn btn-xs"
                        disabled={busy() || offset() === 0}
                        onClick={() => void runSearch(Math.max(0, offset() - limit()))}
                      >
                        ← Previous
                      </button>
                      <span class="muted num" style="font-size: 12px">
                        {r().hits.length > 0 ? offset() + 1 : 0}–{offset() + r().hits.length} /{' '}
                        {fmtNumber(r().rows_matched)}
                      </span>
                      <button
                        type="button"
                        class="btn btn-xs"
                        disabled={busy() || !r().truncated}
                        onClick={() => void runSearch(offset() + limit())}
                      >
                        Next →
                      </button>
                    </div>
                  )}
                </Show>
              </div>
            </form>
          </search>

          <div aria-live="polite" aria-atomic="true">
            <Show when={error()}>
              {(msg) => (
                <div id="ls-error-msg" class="alert-inline">
                  {msg()}
                </div>
              )}
            </Show>
          </div>
        </div>
      </div>

      {/* Interactive Accessible SVG Timechart */}
      <Show when={timechartModel()}>
        {(tc) => (
          <section class="panel" aria-labelledby="timechart-heading">
            <div class="panel-head">
              <div class="row">
                <h3 id="timechart-heading" class="panel-title">
                  Timechart ({tc().timestamps.length}{' '}
                  {tc().timestamps.length === 1 ? 'bucket' : 'buckets'} · {tc().series.length}{' '}
                  {tc().series.length === 1 ? 'series' : 'series'})
                </h3>
                <div class="chart-legend">
                  <For each={tc().series.slice(0, 8)}>
                    {(s) => (
                      <span>
                        <span
                          class="legend-dot"
                          style={{ background: tc().seriesColor(s) }}
                        />
                        {s}
                      </span>
                    )}
                  </For>
                  <Show when={tc().series.length > 8}>
                    <span class="muted">+{tc().series.length - 8} more</span>
                  </Show>
                </div>
              </div>

              <div class="segmented" role="group" aria-label="Timechart layout">
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={chartMode() === 'stacked'}
                  onClick={() => setChartMode('stacked')}
                >
                  Stacked
                </button>
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={chartMode() === 'grouped'}
                  onClick={() => setChartMode('grouped')}
                >
                  Grouped
                </button>
              </div>
            </div>

            <div class="timechart-wrap" onMouseLeave={() => setHoveredBucket(null)}>
              <Show when={hoveredBucket()}>
                {(hb) => (
                  <div class="timechart-tooltip" role="status" aria-live="polite">
                    <span class="num muted">{fmtDateTimeNs(hb().bucket_start_ns)}</span>
                    <div class="row" style="gap: 6px">
                      <span
                        class="legend-dot"
                        style={{
                          background: tc().seriesColor(hb().series || 'all'),
                          'margin-inline-end': '0',
                        }}
                      />
                      <strong>{hb().series || 'all'}</strong>
                    </div>
                    <div class="row num" style="gap: 10px">
                      <span>value {fmtStatValue(hb().value)}</span>
                      <span class="muted">count {fmtNumber(hb().count)}</span>
                    </div>
                  </div>
                )}
              </Show>

              <svg
                class="timechart-svg"
                viewBox="0 0 920 196"
                role="img"
                aria-labelledby="timechart-svg-title timechart-svg-desc"
              >
                <title id="timechart-svg-title">
                  Cold Lake Timechart across {tc().timestamps.length} time buckets
                </title>
                <desc id="timechart-svg-desc">
                  Interactive vertical bar chart displaying {tc().series.join(', ')} from{' '}
                  {fmtDateTimeNs(tc().timestamps[0])} to{' '}
                  {fmtDateTimeNs(tc().timestamps[tc().timestamps.length - 1])}.
                </desc>

                {/* Horizontal Y-axis gridlines */}
                <line
                  x1={tc().x0}
                  y1={tc().y0}
                  x2={tc().x1}
                  y2={tc().y0}
                  stroke="var(--line)"
                  stroke-dasharray="2 3"
                />
                <line
                  x1={tc().x0}
                  y1={tc().yMid}
                  x2={tc().x1}
                  y2={tc().yMid}
                  stroke="var(--line)"
                  stroke-dasharray="2 3"
                />
                <line
                  x1={tc().x0}
                  y1={tc().y1}
                  x2={tc().x1}
                  y2={tc().y1}
                  stroke="var(--line-strong)"
                />

                {/* Y-axis ticks */}
                <text
                  x={tc().x0 - 8}
                  y={tc().y0 + 4}
                  text-anchor="end"
                  fill="var(--text-muted)"
                  font-size="10"
                  font-family="var(--font-mono)"
                >
                  {fmtStatValue(tc().niceMax)}
                </text>
                <text
                  x={tc().x0 - 8}
                  y={tc().yMid + 4}
                  text-anchor="end"
                  fill="var(--text-muted)"
                  font-size="10"
                  font-family="var(--font-mono)"
                >
                  {fmtStatValue(tc().midVal)}
                </text>
                <text
                  x={tc().x0 - 8}
                  y={tc().y1 + 3}
                  text-anchor="end"
                  fill="var(--text-muted)"
                  font-size="10"
                  font-family="var(--font-mono)"
                >
                  0
                </text>

                {/* X-axis UTC timestamp ticks */}
                <For each={tc().xTicks}>
                  {(tick) => (
                    <text
                      x={tick.x}
                      y={tc().y1 + 18}
                      text-anchor="middle"
                      fill="var(--text-muted)"
                      font-size="10"
                      font-family="var(--font-mono)"
                    >
                      {tick.label}
                    </text>
                  )}
                </For>

                {/* Interactive bars */}
                <For each={tc().bars}>
                  {(bar) => (
                    <rect
                      class="timechart-bar"
                      x={bar.x}
                      y={bar.y}
                      width={bar.w}
                      height={bar.h}
                      rx="2"
                      fill={bar.fill}
                      tabindex="0"
                      aria-label={`${fmtDateTimeNs(bar.bucket.bucket_start_ns)} ${bar.bucket.series || 'all'}: value ${fmtStatValue(bar.bucket.value)}, count ${bar.bucket.count}`}
                      onMouseEnter={() => setHoveredBucket(bar.bucket)}
                      onFocus={() => setHoveredBucket(bar.bucket)}
                      onBlur={() => setHoveredBucket(null)}
                    >
                      <title>
                        {`${fmtDateTimeNs(bar.bucket.bucket_start_ns)} · ${bar.bucket.series || 'all'} · value=${fmtStatValue(bar.bucket.value)} (count=${bar.bucket.count})`}
                      </title>
                    </rect>
                  )}
                </For>
              </svg>
            </div>
          </section>
        )}
      </Show>

      {/* Legacy group_by Bucket Breakdown */}
      <Show when={(report()?.buckets?.length ?? 0) > 0}>
        <section class="panel" aria-labelledby="buckets-heading">
          <div class="panel-head">
            <h3 id="buckets-heading" class="panel-title">
              Aggregation Breakdown (group_by = {groupBy() || 'bucket'})
            </h3>
            <span class="muted">{report()?.buckets.length} buckets</span>
          </div>
          <div class="panel-body" style="gap: 6px">
            <For each={report()?.buckets ?? []}>
              {(bucket) => {
                const pct = () => Math.max(2, Math.round((bucket.count / maxBucketCount()) * 100));
                return (
                  <div style="display: grid; grid-template-columns: minmax(90px, 220px) 1fr auto; gap: 10px; align-items: center; font-size: 12px">
                    <span class="mono" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                      {bucket.key}
                    </span>
                    <div style="height: 8px; border-radius: 999px; background: var(--bg-subtle); overflow: hidden">
                      <div
                        style={`height: 100%; width: ${pct()}%; background: var(--info); border-radius: 999px`}
                      />
                    </div>
                    <span class="num muted" style="text-align: end">
                      {fmtNumber(bucket.count)}
                    </span>
                  </div>
                );
              }}
            </For>
          </div>
        </section>
      </Show>

      {/* Search Results Panel (Stats / Hits + RFC 4180 CSV & JSON Export) */}
      <section class="panel" aria-labelledby="search-results-heading">
        <div class="panel-head">
          <div class="row" style="gap: 10px">
            <h3 id="search-results-heading" class="panel-title">
              Search Results
            </h3>
            <Show when={(report()?.stats_rows?.length ?? 0) > 0}>
              <div class="segmented" role="group" aria-label="Results view">
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={resultsTab() === 'stats'}
                  onClick={() => setResultsTab('stats')}
                >
                  Stats ({report()?.stats_rows.length ?? 0})
                </button>
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={resultsTab() === 'hits'}
                  onClick={() => setResultsTab('hits')}
                >
                  Hits ({report()?.hits.length ?? 0})
                </button>
              </div>
            </Show>
          </div>

          <div class="cluster" style="gap: 6px">
            <button
              type="button"
              class="btn btn-xs"
              disabled={!hasExportableResults()}
              onClick={() => exportResults('csv')}
            >
              Export CSV
            </button>
            <button
              type="button"
              class="btn btn-xs"
              disabled={!hasExportableResults()}
              onClick={() => exportResults('json')}
            >
              Export JSON
            </button>
          </div>
        </div>

        <Show
          when={(report()?.stats_rows?.length ?? 0) > 0 && resultsTab() === 'stats'}
          fallback={
            <div class="tail-split" style="border: 0; border-radius: 0">
              <div
                tabindex="0"
                role="region"
                aria-labelledby="lake-results-caption"
                class="table-region"
                style="max-block-size: min(560px, 68vh); border-inline-end: 1px solid var(--line)"
              >
                <Show
                  when={(report()?.hits?.length ?? 0) > 0}
                  fallback={
                    <div class="empty">
                      <Show
                        when={report()}
                        fallback={
                          <>
                            Enter a Cold Lake archive URI (e.g. <code>file:///tmp/hallow-cold</code> or{' '}
                            <code>s3://bucket/hallow</code>) and click <strong>Search Cold Lake</strong>.
                          </>
                        }
                      >
                        {(r) => (
                          <>
                            Scanned {fmtNumber(r().rows_scanned)} rows across{' '}
                            {fmtNumber(r().files_scanned)} files with{' '}
                            {r().stats_rows.length > 0 || r().timeline.length > 0
                              ? 'aggregated pipe results available in Stats / Timechart.'
                              : '0 matching rows.'}
                          </>
                        )}
                      </Show>
                    </div>
                  }
                >
                  <table>
                    <caption id="lake-results-caption" class="sr-only">
                      Cold Lake Search Results
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Timestamp (UTC)</th>
                        <th scope="col">Signal</th>
                        <th scope="col">Severity</th>
                        <th scope="col">Service</th>
                        <th scope="col">Summary</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={report()?.hits ?? []}>
                        {(hit) => {
                          const sev = severityLabel(hit.severity_number);
                          const isSel = () => selectedHit() === hit;
                          return (
                            <tr
                              style={
                                isSel()
                                  ? 'background: var(--bg-hover); cursor: pointer'
                                  : 'cursor: pointer'
                              }
                              onClick={() => setSelectedHit(hit)}
                            >
                              <th
                                scope="row"
                                class="num muted"
                                style="font-weight: 400"
                                title={fmtDateTimeNs(hit.timestamp_ns)}
                              >
                                {fmtTimestampNs(hit.timestamp_ns)}
                              </th>
                              <td>
                                <span class="tag">{hit.signal}</span>
                              </td>
                              <td>
                                <Show
                                  when={hit.signal === 'logs'}
                                  fallback={
                                    <span
                                      class={`tag ${hit.status_code === 2 ? 'tag-danger' : 'tag-ok'}`}
                                    >
                                      {hit.status_code === 2 ? 'ERR' : 'OK'}
                                    </span>
                                  }
                                >
                                  <span class={`tag tag-${sev.tone}`}>
                                    {hit.severity_text || sev.label}
                                  </span>
                                </Show>
                              </td>
                              <td class="num">{hit.service_name}</td>
                              <td style="max-inline-size: 420px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                                <Show
                                  when={hit.signal === 'logs'}
                                  fallback={
                                    <span class="num">
                                      {hit.signal === 'metrics'
                                        ? `${hit.metric_name ?? ''}=${hit.metric_value ?? ''}`
                                        : hit.span_name}
                                    </span>
                                  }
                                >
                                  <StructuredTailSummary body={hit.body} />
                                </Show>
                              </td>
                            </tr>
                          );
                        }}
                      </For>
                    </tbody>
                  </table>
                </Show>
              </div>

              <aside class="inspector-pane" aria-label="Selected cold lake record">
                <Show
                  when={selectedHit()}
                  fallback={
                    <div class="empty">
                      Select any search hit to inspect attributes, trace ID, and source Parquet file.
                    </div>
                  }
                >
                  {(hit) => (
                    <>
                      <div class="between">
                        <span class="panel-title">{hit().service_name}</span>
                        <CopyButton text={() => hit().body || hit().span_name} label="Copy body" />
                      </div>
                      <div class="kv-grid">
                        <span class="kv-k">timestamp</span>
                        <span class="kv-v">{fmtDateTimeNs(hit().timestamp_ns)}</span>
                        <span class="kv-k">signal</span>
                        <span class="kv-v">{hit().signal}</span>
                        <Show when={hit().trace_id}>
                          <span class="kv-k">trace_id</span>
                          <span class="kv-v">{hit().trace_id}</span>
                        </Show>
                        <Show when={hit().span_id}>
                          <span class="kv-k">span_id</span>
                          <span class="kv-v">{hit().span_id}</span>
                        </Show>
                        <Show when={hit().signal === 'traces'}>
                          <span class="kv-k">duration</span>
                          <span class="kv-v">{(hit().duration_ns / 1_000_000).toFixed(2)} ms</span>
                        </Show>
                        <Show when={hit().signal === 'metrics' && hit().metric_name}>
                          <span class="kv-k">metric</span>
                          <span class="kv-v">
                            {hit().metric_name} = {hit().metric_value ?? '—'}
                          </span>
                        </Show>
                        <span class="kv-k">source_file</span>
                        <span class="kv-v" style="word-break: break-all">
                          {hit().source_file}
                        </span>
                      </div>
                      <Show when={hit().body}>
                        <div>
                          <div class="muted" style="margin-block-end: 6px">
                            Record Body
                          </div>
                          <JsonCodeView code={hit().body} copyable />
                        </div>
                      </Show>
                      <Show when={hit().attributes_json && hit().attributes_json !== '{}'}>
                        <div>
                          <div class="muted" style="margin-block-end: 6px">
                            Attributes
                          </div>
                          <JsonCodeView code={hit().attributes_json} copyable />
                        </div>
                      </Show>
                    </>
                  )}
                </Show>
              </aside>
            </div>
          }
        >
          <div
            tabindex="0"
            role="region"
            aria-labelledby="stats-table-caption"
            class="table-region"
          >
            <table>
              <caption id="stats-table-caption" class="sr-only">
                Stats Aggregation ({report()?.stats_rows.length ?? 0} rows)
              </caption>
              <thead>
                <tr>
                  <Show
                    when={statsColumns().groupCols.length > 0}
                    fallback={<th scope="col">Scope</th>}
                  >
                    <For each={statsColumns().groupCols}>
                      {(col) => <th scope="col">{col}</th>}
                    </For>
                  </Show>
                  <Show when={statsColumns().showStandaloneCount}>
                    <th scope="col">count</th>
                  </Show>
                  <For each={statsColumns().valueCols}>
                    {(col) => <th scope="col">{col}</th>}
                  </For>
                </tr>
              </thead>
              <tbody>
                <For each={report()?.stats_rows ?? []}>
                  {(row) => (
                    <tr>
                      <Show
                        when={statsColumns().groupCols.length > 0}
                        fallback={
                          <th scope="row" class="num">
                            all
                          </th>
                        }
                      >
                        <For each={statsColumns().groupCols}>
                          {(col, idx) =>
                            idx() === 0 ? (
                              <th scope="row" class="num">
                                {row.group_keys?.[col] ?? '—'}
                              </th>
                            ) : (
                              <td class="num">{row.group_keys?.[col] ?? '—'}</td>
                            )
                          }
                        </For>
                      </Show>
                      <Show when={statsColumns().showStandaloneCount}>
                        <td class="num">{fmtNumber(row.count)}</td>
                      </Show>
                      <For each={statsColumns().valueCols}>
                        {(col) => (
                          <td class="num">
                            {col in (row.values ?? {})
                              ? fmtStatValue(row.values[col])
                              : '—'}
                          </td>
                        )}
                      </For>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </Show>
      </section>
        </section>
      </Show>

      {/* Tab Panel 2: Scheduled Cold-Lake Alerts */}
      <Show when={activeTab() === 'alerts'}>
        <section
          id="ls-panel-alerts"
          role="tabpanel"
          aria-labelledby="ls-tab-alerts"
          class="stack"
        >
          <div class="panel">
            {/* Top Toolbar */}
            <div class="panel-head">
              <div>
                <h2 id="scheduled-alerts-heading" class="panel-title">
                  Scheduled Cold-Lake Alerts
                </h2>
                <div class="cluster" style="margin-block-start: 3px" role="status" aria-live="polite">
                  <span class="muted num">
                    {alertRules().length}{' '}
                    {alertRules().length === 1 ? 'rule' : 'rules'} · {firingAlertCount()} firing
                  </span>
                  <Show when={firingAlertCount() > 0}>
                    <span class="tag tag-danger">● {firingAlertCount()} FIRING</span>
                  </Show>
                </div>
              </div>

              <div class="cluster">
                <button
                  type="button"
                  class="btn btn-primary btn-xs"
                  aria-expanded={alertFormOpen()}
                  aria-controls="alert-rule-form-panel"
                  onClick={toggleNewAlertForm}
                >
                  {alertFormOpen() && editingAlertId() === null
                    ? 'Close Form'
                    : '+ New Alert Rule'}
                </button>
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={alertsLoading()}
                  onClick={() => void refreshAlerts(false)}
                >
                  {alertsLoading() ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>
            </div>

            {/* Collapsible Create / Edit Alert Rule Form */}
            <Show when={alertFormOpen()}>
              <div
                ref={alertFormSectionRef}
                id="alert-rule-form-panel"
                class="panel-body alert-form-section"
              >
                <div class="between">
                  <div class="cluster">
                    <h3 id="alert-form-heading" class="panel-title">
                      {editingAlertId() ? 'Edit Alert Rule' : 'Create Alert Rule'}
                    </h3>
                    <Show when={editingAlertId()}>
                      {(id) => <span class="tag">{id()}</span>}
                    </Show>
                  </div>
                  <button type="button" class="btn btn-ghost btn-xs" onClick={closeAlertForm}>
                    Cancel
                  </button>
                </div>

                <form
                  action="/api/v1/search/alerts"
                  method="post"
                  aria-labelledby="alert-form-heading"
                  class="stack"
                  style="gap: 12px"
                  onSubmit={(e) => void submitAlertRule(e)}
                  novalidate
                >
                  <div class="alert-form-grid-3">
                    <div class="field">
                      <label for="ca-name">
                        Rule Name <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertNameInputRef}
                        id="ca-name"
                        name="name"
                        type="text"
                        class="input"
                        required
                        maxlength="120"
                        placeholder="Checkout 5xx Spike"
                        aria-invalid={alertFieldErrors().name ? 'true' : 'false'}
                        aria-describedby={alertFieldErrors().name ? 'ca-name-err' : undefined}
                        value={alertName()}
                        onInput={(e) => {
                          setAlertName(e.currentTarget.value);
                          clearAlertFieldError('name');
                        }}
                      />
                      <Show when={alertFieldErrors().name}>
                        {(msg) => (
                          <span id="ca-name-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>

                    <div class="field">
                      <label for="ca-signal">Signal</label>
                      <select
                        id="ca-signal"
                        name="signal"
                        class="select"
                        value={alertSignal()}
                        onChange={(e) =>
                          setAlertSignal(e.currentTarget.value as 'logs' | 'traces' | 'metrics')
                        }
                      >
                        <option value="logs">logs</option>
                        <option value="traces">traces</option>
                        <option value="metrics">metrics</option>
                      </select>
                    </div>

                    <div class="field">
                      <label for="ca-source">
                        Source URI <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertSourceInputRef}
                        id="ca-source"
                        name="source"
                        type="text"
                        class="input mono"
                        required
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder="file:///tmp/hallow-cold or s3://bucket/hallow"
                        aria-invalid={alertFieldErrors().source ? 'true' : 'false'}
                        aria-describedby={alertFieldErrors().source ? 'ca-source-err' : undefined}
                        value={alertSource()}
                        onInput={(e) => {
                          setAlertSource(e.currentTarget.value);
                          clearAlertFieldError('source');
                        }}
                      />
                      <Show when={alertFieldErrors().source}>
                        {(msg) => (
                          <span id="ca-source-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>
                  </div>

                  <div class="field">
                    <label for="ca-query">Pipe Query</label>
                    <textarea
                      id="ca-query"
                      name="query"
                      rows="2"
                      class="textarea mono alert-query-textarea"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="severity>=ERROR | stats count() by service | sort -count"
                      value={alertQuery()}
                      onInput={(e) => setAlertQuery(e.currentTarget.value)}
                    />
                  </div>

                  <div class="alert-check-row">
                    <label class="alert-check-label" for="ca-enabled">
                      <input
                        id="ca-enabled"
                        name="enabled"
                        type="checkbox"
                        checked={alertEnabled()}
                        onChange={(e) => setAlertEnabled(e.currentTarget.checked)}
                      />
                      <span>Enabled (evaluate on schedule)</span>
                    </label>

                    <label
                      class="alert-check-label"
                      for="ca-distributed"
                      title="Fan out Parquet/NDJSON scan across healthy fleet workers when running on Leader"
                    >
                      <input
                        id="ca-distributed"
                        name="distributed"
                        type="checkbox"
                        checked={alertDistributed()}
                        onChange={(e) => setAlertDistributed(e.currentTarget.checked)}
                      />
                      <span>Distributed fan-out</span>
                      <Show when={props.mode?.() === 'standalone' && alertDistributed()}>
                        <span class="tag">Leader only</span>
                      </Show>
                    </label>
                  </div>

                  <div class="alert-form-grid-3">
                    <div class="field">
                      <label for="ca-metric-field">
                        Metric Field <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertMetricInputRef}
                        id="ca-metric-field"
                        name="metric_field"
                        type="text"
                        list="ca-metric-field-list"
                        class="input mono"
                        required
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder="rows_matched, count, or aggregate name"
                        aria-invalid={alertFieldErrors().metric_field ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().metric_field
                            ? 'ca-metric-err ca-metric-hint'
                            : 'ca-metric-hint'
                        }
                        value={alertMetricField()}
                        onInput={(e) => {
                          setAlertMetricField(e.currentTarget.value);
                          clearAlertFieldError('metric_field');
                        }}
                      />
                      <datalist id="ca-metric-field-list">
                        <option value="rows_matched" />
                        <option value="count" />
                        <option value="avg_duration_ms" />
                        <option value="p95_duration_ms" />
                        <option value="max_metric_value" />
                        <option value="avg_metric_value" />
                      </datalist>
                      <span id="ca-metric-hint" class="muted" style="font-size: 11px">
                        Use <code>rows_matched</code>, <code>count</code>, or a <code>| stats</code> column name.
                      </span>
                      <Show when={alertFieldErrors().metric_field}>
                        {(msg) => (
                          <span id="ca-metric-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>

                    <div class="field">
                      <label for="ca-condition-op">Condition</label>
                      <select
                        id="ca-condition-op"
                        name="condition_op"
                        class="select"
                        value={alertConditionOp()}
                        onChange={(e) =>
                          setAlertConditionOp(
                            e.currentTarget.value as ColdAlertRule['condition_op'],
                          )
                        }
                      >
                        <option value="gt">&gt; (greater than)</option>
                        <option value="gte">&gt;= (greater or equal)</option>
                        <option value="lt">&lt; (less than)</option>
                        <option value="lte">&lt;= (less or equal)</option>
                        <option value="eq">= (equal to)</option>
                      </select>
                    </div>

                    <div class="field">
                      <label for="ca-threshold">
                        Threshold <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertThresholdInputRef}
                        id="ca-threshold"
                        name="threshold"
                        type="number"
                        step="any"
                        class="input mono"
                        required
                        aria-invalid={alertFieldErrors().threshold ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().threshold ? 'ca-threshold-err' : undefined
                        }
                        value={alertThreshold()}
                        onInput={(e) => {
                          setAlertThreshold(e.currentTarget.value);
                          clearAlertFieldError('threshold');
                        }}
                      />
                      <Show when={alertFieldErrors().threshold}>
                        {(msg) => (
                          <span id="ca-threshold-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>
                  </div>

                  <div class="alert-form-grid-3">
                    <div class="field">
                      <label for="ca-interval">
                        Interval (s) <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertIntervalInputRef}
                        id="ca-interval"
                        name="interval_secs"
                        type="number"
                        min="1"
                        step="1"
                        inputmode="numeric"
                        class="input mono"
                        required
                        aria-invalid={alertFieldErrors().interval_secs ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().interval_secs ? 'ca-interval-err' : undefined
                        }
                        value={alertIntervalSecs()}
                        onInput={(e) => {
                          setAlertIntervalSecs(e.currentTarget.value);
                          clearAlertFieldError('interval_secs');
                        }}
                      />
                      <Show when={alertFieldErrors().interval_secs}>
                        {(msg) => (
                          <span id="ca-interval-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>

                    <div class="field">
                      <label for="ca-lookback">
                        Lookback (s) <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertLookbackInputRef}
                        id="ca-lookback"
                        name="lookback_secs"
                        type="number"
                        min="1"
                        step="1"
                        inputmode="numeric"
                        class="input mono"
                        required
                        aria-invalid={alertFieldErrors().lookback_secs ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().lookback_secs ? 'ca-lookback-err' : undefined
                        }
                        value={alertLookbackSecs()}
                        onInput={(e) => {
                          setAlertLookbackSecs(e.currentTarget.value);
                          clearAlertFieldError('lookback_secs');
                        }}
                      />
                      <Show when={alertFieldErrors().lookback_secs}>
                        {(msg) => (
                          <span id="ca-lookback-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>

                    <div class="field">
                      <label for="ca-cooldown">
                        Cooldown (s) <span aria-hidden="true">*</span>
                      </label>
                      <input
                        ref={alertCooldownInputRef}
                        id="ca-cooldown"
                        name="cooldown_secs"
                        type="number"
                        min="0"
                        step="1"
                        inputmode="numeric"
                        class="input mono"
                        required
                        aria-invalid={alertFieldErrors().cooldown_secs ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().cooldown_secs ? 'ca-cooldown-err' : undefined
                        }
                        value={alertCooldownSecs()}
                        onInput={(e) => {
                          setAlertCooldownSecs(e.currentTarget.value);
                          clearAlertFieldError('cooldown_secs');
                        }}
                      />
                      <Show when={alertFieldErrors().cooldown_secs}>
                        {(msg) => (
                          <span id="ca-cooldown-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>
                  </div>

                  <div class="alert-form-grid-3">
                    <div class="field">
                      <label for="ca-notify-kind">Notification Channel</label>
                      <select
                        id="ca-notify-kind"
                        name="notify_kind"
                        class="select"
                        value={alertNotifyKind()}
                        onChange={(e) =>
                          setAlertNotifyKind(
                            e.currentTarget.value as ColdAlertRule['notify_kind'],
                          )
                        }
                      >
                        <option value="webhook">Webhook (HTTP POST)</option>
                        <option value="slack">Slack Incoming Webhook</option>
                        <option value="pagerduty">PagerDuty Events v2</option>
                      </select>
                    </div>

                    <div class="field">
                      <label for="ca-notify-url">Target URL</label>
                      <input
                        ref={alertNotifyUrlInputRef}
                        id="ca-notify-url"
                        name="notify_url"
                        type="url"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder={
                          alertNotifyKind() === 'slack'
                            ? 'https://hooks.slack.com/services/...'
                            : alertNotifyKind() === 'pagerduty'
                              ? 'https://events.pagerduty.com/v2/enqueue'
                              : 'https://alerts.example.com/hallow/webhook'
                        }
                        aria-invalid={alertFieldErrors().notify_url ? 'true' : 'false'}
                        aria-describedby={
                          alertFieldErrors().notify_url ? 'ca-notify-url-err' : undefined
                        }
                        value={alertNotifyUrl()}
                        onInput={(e) => {
                          setAlertNotifyUrl(e.currentTarget.value);
                          clearAlertFieldError('notify_url');
                        }}
                      />
                      <Show when={alertFieldErrors().notify_url}>
                        {(msg) => (
                          <span id="ca-notify-url-err" class="field-error">
                            {msg()}
                          </span>
                        )}
                      </Show>
                    </div>

                    <div class="field">
                      <label for="ca-notify-token">
                        {alertNotifyKind() === 'pagerduty'
                          ? 'PagerDuty Routing Key (optional)'
                          : 'Bearer Token / Routing Key (optional)'}
                      </label>
                      <div class="alert-token-row">
                        <input
                          id="ca-notify-token"
                          name="notify_token"
                          type={showAlertToken() ? 'text' : 'password'}
                          class="input mono"
                          autocomplete="new-password"
                          autocorrect="off"
                          autocapitalize="none"
                          spellcheck={false}
                          placeholder={
                            editingAlertId() && editingHasToken()
                              ? 'Leave blank to keep existing token'
                              : alertNotifyKind() === 'pagerduty'
                                ? 'PagerDuty routing key'
                                : 'Optional secret token'
                          }
                          aria-describedby="ca-token-hint"
                          value={alertNotifyToken()}
                          onInput={(e) => setAlertNotifyToken(e.currentTarget.value)}
                        />
                        <button
                          type="button"
                          class="btn btn-xs"
                          aria-pressed={showAlertToken()}
                          aria-label={showAlertToken() ? 'Hide secret token' : 'Show secret token'}
                          onClick={() => setShowAlertToken((v) => !v)}
                        >
                          {showAlertToken() ? 'Hide' : 'Show'}
                        </button>
                      </div>
                      <span id="ca-token-hint" class="muted" style="font-size: 11px">
                        <Show
                          when={editingAlertId() && editingHasToken()}
                          fallback="Stored write-only on the server and never returned in API responses."
                        >
                          Secret configured — leave blank to preserve existing token on save.
                        </Show>
                      </span>
                    </div>
                  </div>

                  <div aria-live="polite" aria-atomic="true">
                    <Show when={alertFormError()}>
                      {(msg) => (
                        <div id="ca-form-error" class="alert-inline">
                          {msg()}
                        </div>
                      )}
                    </Show>
                  </div>

                  <div class="cluster">
                    <button type="submit" class="btn btn-primary" disabled={alertSaving()}>
                      {alertSaving()
                        ? 'Saving…'
                        : editingAlertId()
                          ? 'Update Alert Rule'
                          : 'Save Alert Rule'}
                    </button>
                    <button type="button" class="btn" onClick={closeAlertForm}>
                      Cancel
                    </button>
                  </div>
                </form>
              </div>
            </Show>

            {/* Alerts Fetch Error Banner */}
            <div aria-live="polite" aria-atomic="true">
              <Show when={alertsLoadError()}>
                {(msg) => (
                  <div class="panel-body" style="padding-block: 10px; border-block-end: 1px solid var(--line)">
                    <div class="alert-inline">{msg()}</div>
                  </div>
                )}
              </Show>
            </div>

            {/* Latest On-Demand Evaluation Summary */}
            <Show when={lastEvaluation()}>
              {(ev) => (
                <div
                  class="alert-eval-banner"
                  data-status={ev().status}
                  role="status"
                  aria-live="polite"
                >
                  <div class="cluster" style="gap: 8px">
                    <span class={alertStatusMeta(ev().status).cls}>
                      <span aria-hidden="true">{alertStatusMeta(ev().status).glyph}</span>
                      {alertStatusMeta(ev().status).label}
                    </span>
                    <strong>{ev().rule_name}</strong>
                    <span class="num">
                      observed {fmtStatValue(ev().observed_value)} (threshold{' '}
                      {fmtStatValue(ev().threshold)}, {fmtNumber(ev().rows_matched)} matched)
                    </span>
                    <Show
                      when={ev().status === 'error'}
                      fallback={
                        <span class="num muted">
                          ·{' '}
                          {ev().notified
                            ? 'notification dispatched'
                            : ev().cooldown_suppressed
                              ? 'cooldown suppressed'
                              : 'no notification sent'}
                        </span>
                      }
                    >
                      <span class="num">· {ev().error}</span>
                    </Show>
                  </div>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    aria-label="Dismiss evaluation summary"
                    onClick={() => setLastEvaluation(null)}
                  >
                    ×
                  </button>
                </div>
              )}
            </Show>

            {/* Responsive Sticky-Header Alert Rules Table */}
            <div
              tabindex="0"
              role="region"
              aria-labelledby="cold-alerts-table-caption"
              class="table-region"
            >
              <Show
                when={alertRules().length > 0}
                fallback={
                  <div class="empty">
                    <div style="margin-block-end: 10px">
                      No scheduled cold-lake alert rules configured yet. Run queries continuously
                      against Parquet &amp; NDJSON archives and dispatch Webhook, Slack, or
                      PagerDuty alerts.
                    </div>
                    <button
                      type="button"
                      class="btn btn-primary btn-xs"
                      onClick={() => {
                        resetAlertForm();
                        setAlertFormOpen(true);
                        queueMicrotask(() => alertNameInputRef?.focus());
                      }}
                    >
                      + Create First Alert Rule
                    </button>
                  </div>
                }
              >
                <table class="alerts-table">
                  <caption id="cold-alerts-table-caption" class="sr-only">
                    Scheduled Cold-Lake Alert Rules ({alertRules().length})
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Status</th>
                      <th scope="col">Rule &amp; Query</th>
                      <th scope="col">Condition</th>
                      <th scope="col">Schedule</th>
                      <th scope="col">Destination</th>
                      <th scope="col">Last Run</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={alertRules()}>
                      {(rule) => {
                        const st = alertStatusMeta(rule.last_status);
                        const opSym = CONDITION_OP_SYMBOLS[rule.condition_op] ?? rule.condition_op;
                        const isEvaluating = () => evaluatingId() === rule.id;
                        const isDeleting = () => deletingAlertId() === rule.id;
                        return (
                          <tr>
                            <td data-label="Status">
                              <div class="cluster" style="gap: 4px">
                                <span class={st.cls}>
                                  <span aria-hidden="true">{st.glyph}</span>
                                  {st.label}
                                </span>
                                <Show when={!rule.enabled}>
                                  <span class="tag">PAUSED</span>
                                </Show>
                              </div>
                            </td>

                            <th scope="row">
                              <div class="stack" style="gap: 3px">
                                <div class="cluster" style="gap: 5px">
                                  <span class="alert-rule-title">{rule.name}</span>
                                  <span class="tag">{rule.signal}</span>
                                  <Show when={rule.distributed}>
                                    <span class="tag tag-info">distributed</span>
                                  </Show>
                                </div>
                                <div
                                  class="alert-rule-query"
                                  title={rule.query || '(all matching rows)'}
                                >
                                  {rule.query || '(all matching rows)'}
                                </div>
                                <div class="alert-rule-meta" title={rule.source}>
                                  {rule.source}
                                </div>
                                <Show when={rule.last_status === 'error' && rule.last_error}>
                                  <div class="alert-rule-error" title={rule.last_error}>
                                    {rule.last_error}
                                  </div>
                                </Show>
                              </div>
                            </th>

                            <td data-label="Condition">
                              <div class="stack" style="gap: 2px">
                                <span class="num alert-cell-compact">
                                  {rule.metric_field} {opSym} {fmtStatValue(rule.threshold)}
                                </span>
                                <span class="muted num alert-cell-compact">
                                  last:{' '}
                                  {rule.last_run_ms > 0 ? fmtStatValue(rule.last_value) : '—'}
                                </span>
                              </div>
                            </td>

                            <td data-label="Schedule">
                              <div class="stack" style="gap: 2px">
                                <span class="num alert-cell-compact alert-cell-wrap">
                                  every {rule.interval_secs}s · lookback {rule.lookback_secs}s
                                </span>
                                <span class="muted num alert-cell-compact">
                                  cooldown {rule.cooldown_secs}s
                                </span>
                              </div>
                            </td>

                            <td data-label="Destination">
                              <div class="stack" style="gap: 3px">
                                <div class="cluster" style="gap: 4px">
                                  <span class="tag">{rule.notify_kind}</span>
                                  <Show when={rule.has_token}>
                                    <span class="tag tag-ok">token</span>
                                  </Show>
                                </div>
                                <span class="alert-rule-meta" title={rule.notify_url || 'No URL'}>
                                  {shortUrlPreview(rule.notify_url)}
                                </span>
                              </div>
                            </td>

                            <td data-label="Last Run / Fires">
                              <div class="stack" style="gap: 2px">
                                <span
                                  class="num muted alert-cell-compact"
                                  title={
                                    rule.last_run_ms > 0
                                      ? fmtDateTimeMs(rule.last_run_ms)
                                      : 'Not yet evaluated'
                                  }
                                >
                                  {fmtTimeMs(rule.last_run_ms)}
                                </span>
                                <span
                                  class="num alert-cell-compact"
                                  title={
                                    rule.last_fired_ms > 0
                                      ? `Last fired ${fmtDateTimeMs(rule.last_fired_ms)}`
                                      : undefined
                                  }
                                >
                                  {fmtNumber(rule.fire_count)}{' '}
                                  {rule.fire_count === 1 ? 'fire' : 'fires'}
                                </span>
                              </div>
                            </td>

                            <td data-label="Actions">
                              <div class="row-nowrap">
                                <button
                                  type="button"
                                  class="btn btn-xs"
                                  disabled={isEvaluating() || isDeleting()}
                                  onClick={() => void evaluateAlertNow(rule)}
                                >
                                  {isEvaluating() ? 'Evaluating…' : 'Evaluate Now'}
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs"
                                  disabled={isDeleting()}
                                  onClick={() => openEditAlertForm(rule)}
                                >
                                  Edit
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs btn-danger"
                                  disabled={isDeleting() || isEvaluating()}
                                  onClick={() => void deleteAlertRule(rule)}
                                >
                                  {isDeleting() ? 'Deleting…' : 'Delete'}
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      }}
                    </For>
                  </tbody>
                </table>
              </Show>
            </div>
          </div>
        </section>
      </Show>
    </div>
  );
}
