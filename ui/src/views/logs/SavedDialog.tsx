import { For, Show, createEffect, createSignal, onMount } from 'solid-js';
import {
  ApiError,
  apiFetch,
  fmtDateTimeMs,
  fmtNumber,
  type ColdAlertEvaluation,
  type ColdAlertRule,
  type SavedLakeQuery,
} from '../../api';
import { closeOutside } from '../../components/dialogs';
import { Icon, ICONS } from '../../components/ui';
import {
  CONDITION_OP_SYMBOLS,
  PIPE_PRESETS,
  fmtStatValue,
  fmtTimeMs,
  shortUrlPreview,
  writeLocalSavedQueries,
  type QueryPreset,
} from '../../logs';
import { can, needs } from '../../session';
import type { SignalChoice } from './MoreBar';

function alertDotClass(status: ColdAlertRule['last_status']): string {
  if (status === 'firing') return 'dot dot-danger';
  if (status === 'ok') return 'dot dot-ok';
  if (status === 'error') return 'dot dot-warn';
  return 'dot dot-muted';
}

function alertStatusLabel(status: ColdAlertRule['last_status']): string {
  if (status === 'firing') return 'Alerting';
  if (status === 'ok') return 'OK';
  if (status === 'error') return 'Error';
  return 'Not run yet';
}

/** Dialog with saved searches, starter examples, saving the current search, and search alerts. */
export default function SavedDialog(props: {
  open: boolean;
  onClose: () => void;
  currentQuery: string;
  currentSource: string;
  currentSignal: SignalChoice;
  currentDistributed: boolean;
  savedQueries: SavedLakeQuery[];
  onSavedQueriesChange: (next: SavedLakeQuery[]) => void;
  onApplySaved: (saved: SavedLakeQuery) => void;
  onApplyPreset: (preset: QueryPreset) => void;
  alerts: ColdAlertRule[];
  alertsLoading: boolean;
  alertsError: string | null;
  onAlertsChange: (next: ColdAlertRule[]) => void;
  onRefreshAlerts: (silent?: boolean) => Promise<void>;
  onMakeAlert: (prefill?: {
    query: string;
    source: string;
    signal: 'logs' | 'traces' | 'metrics';
    distributed: boolean;
  }) => void;
  onEditAlert: (rule: ColdAlertRule) => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  let dialogRef: HTMLDialogElement | undefined;
  let nameInputRef: HTMLInputElement | undefined;

  const [saveName, setSaveName] = createSignal('');
  const [saveError, setSaveError] = createSignal('');
  const [saving, setSaving] = createSignal(false);
  const [evaluatingId, setEvaluatingId] = createSignal<string | null>(null);
  const [deletingAlertId, setDeletingAlertId] = createSignal<string | null>(null);
  const [lastEval, setLastEval] = createSignal<ColdAlertEvaluation | null>(null);

  onMount(() => {
    if (dialogRef) closeOutside(dialogRef);
  });

  createEffect(() => {
    if (props.open) {
      setSaveError('');
      const q = props.currentQuery.trim();
      setSaveName(q ? q.slice(0, 36).replace(/\s+/g, ' ') : '');
      if (dialogRef && !dialogRef.open) dialogRef.showModal();
      void props.onRefreshAlerts(true);
    } else if (dialogRef?.open) {
      dialogRef.close();
    }
  });

  async function saveCurrent(e: SubmitEvent) {
    e.preventDefault();
    const trimmedName = saveName().trim();
    if (!trimmedName) {
      setSaveError('Enter a name for this search.');
      nameInputRef?.focus();
      return;
    }
    setSaveError('');
    setSaving(true);

    const normalizedSignal: 'logs' | 'traces' | 'metrics' =
      props.currentSignal === 'traces' || props.currentSignal === 'metrics'
        ? props.currentSignal
        : 'logs';
    const payload = {
      name: trimmedName,
      query: props.currentQuery.trim(),
      source: props.currentSource.trim(),
      signal: normalizedSignal,
      distributed: props.currentDistributed,
    };

    try {
      const res = await apiFetch<{ queries: SavedLakeQuery[]; saved: SavedLakeQuery }>(
        '/api/v1/search/saved',
        { method: 'POST', body: JSON.stringify(payload) },
      );
      props.onSavedQueriesChange(res.queries ?? [res.saved, ...props.savedQueries]);
      setSaveName('');
      props.onNotify(`Saved search "${trimmedName}"`);
    } catch (err) {
      if (err instanceof ApiError) {
        setSaveError(err.message);
        return;
      }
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
      const existing = props.savedQueries.filter(
        (item) => item.name.toLowerCase() !== trimmedName.toLowerCase(),
      );
      const next = [localSaved, ...existing];
      props.onSavedQueriesChange(next);
      writeLocalSavedQueries(next);
      setSaveName('');
      props.onNotify(`Saved search "${trimmedName}" in this browser`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteSaved(saved: SavedLakeQuery) {
    try {
      const res = await apiFetch<{ queries: SavedLakeQuery[] }>(
        `/api/v1/search/saved?id=${encodeURIComponent(saved.id)}`,
        { method: 'DELETE' },
      );
      props.onSavedQueriesChange(
        res.queries ?? props.savedQueries.filter((item) => item.id !== saved.id),
      );
      props.onNotify(`Removed saved search "${saved.name}"`);
    } catch {
      const next = props.savedQueries.filter((item) => item.id !== saved.id);
      props.onSavedQueriesChange(next);
      writeLocalSavedQueries(next);
      props.onNotify(`Removed saved search "${saved.name}"`);
    }
  }

  async function runAlertNow(rule: ColdAlertRule) {
    setEvaluatingId(rule.id);
    try {
      const res = await apiFetch<{
        evaluation: ColdAlertEvaluation;
        alerts: ColdAlertRule[];
      }>(`/api/v1/search/alerts/evaluate?id=${encodeURIComponent(rule.id)}`, {
        method: 'POST',
      });
      if (Array.isArray(res.alerts)) props.onAlertsChange(res.alerts);
      const ev = res.evaluation;
      setLastEval(ev);
      if (ev.status === 'error') {
        props.onNotify(`Alert "${ev.rule_name}" failed: ${ev.error || 'check failed'}`, true);
      } else if (ev.status === 'firing') {
        const note = ev.notified
          ? 'message sent'
          : ev.cooldown_suppressed
            ? 'waiting for cooldown'
            : 'no message sent';
        props.onNotify(
          `Alert "${ev.rule_name}" is alerting: ${fmtStatValue(ev.observed_value)} (limit ${fmtStatValue(ev.threshold)}, ${fmtNumber(ev.rows_matched)} matched, ${note})`,
          true,
        );
      } else {
        props.onNotify(
          `Alert "${ev.rule_name}" is fine: ${fmtStatValue(ev.observed_value)} (limit ${fmtStatValue(ev.threshold)}, ${fmtNumber(ev.rows_matched)} matched)`,
          false,
        );
      }
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setEvaluatingId(null);
    }
  }

  async function deleteAlert(rule: ColdAlertRule) {
    setDeletingAlertId(rule.id);
    try {
      const res = await apiFetch<{ alerts: ColdAlertRule[] }>(
        `/api/v1/search/alerts?id=${encodeURIComponent(rule.id)}`,
        { method: 'DELETE' },
      );
      props.onAlertsChange(res.alerts ?? props.alerts.filter((item) => item.id !== rule.id));
      if (lastEval()?.rule_id === rule.id) setLastEval(null);
      props.onNotify(`Deleted alert "${rule.name}"`);
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setDeletingAlertId(null);
    }
  }

  return (
    <dialog
      ref={dialogRef}
      class="logs-dlg"
      aria-labelledby="dlg-saved-title"
      onClose={props.onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div class="dlg-head between">
        <h1 id="dlg-saved-title">Saved searches</h1>
        <button
          type="button"
          class="btn btn-ghost btn-xs btn-icon"
          aria-label="Close"
          onClick={() => dialogRef?.close()}
        >
          <Icon path={ICONS.close} size={14} />
        </button>
      </div>

      <div class="dlg-body logs-dlg-scroll">
        <form class="stack" style={{ gap: '6px' }} onSubmit={(e) => void saveCurrent(e)}>
          <label for="logs-save-name" class="setting-name">
            Save this search
          </label>
          <div class="logs-save-row">
            <input
              ref={nameInputRef}
              id="logs-save-name"
              type="text"
              class="input"
              maxlength="120"
              placeholder="Name, for example Checkout errors"
              aria-invalid={saveError() ? 'true' : undefined}
              value={saveName()}
              disabled={!can('editor')}
              title={needs('editor')}
              onInput={(e) => {
                setSaveName(e.currentTarget.value);
                if (saveError()) setSaveError('');
              }}
            />
            <button
              type="submit"
              class="btn btn-primary"
              disabled={!can('editor') || saving()}
              title={needs('editor')}
            >
              {saving() ? 'Saving…' : 'Save'}
            </button>
          </div>
          <Show when={saveError()}>
            {(msg) => (
              <span class="field-error" role="alert">
                {msg()}
              </span>
            )}
          </Show>
        </form>

        <div class="stack" style={{ gap: '8px' }}>
          <span class="group-title" style={{ 'margin-block': '0' }}>
            Saved
          </span>
          <div class="card">
            <Show
              when={props.savedQueries.length > 0}
              fallback={<p class="empty">No saved searches yet.</p>}
            >
              <For each={props.savedQueries}>
                {(q) => (
                  <div class="logs-saved-item">
                    <button
                      type="button"
                      class="logs-saved-open"
                      onClick={() => {
                        props.onApplySaved(q);
                        dialogRef?.close();
                      }}
                    >
                      <span class="logs-saved-name">
                        {q.name}
                        <span class="tag">{q.signal}</span>
                      </span>
                      <span class="logs-saved-query" title={q.query || '(all logs)'}>
                        {q.query || 'All matching logs'}
                      </span>
                    </button>
                    <div class="row-nowrap">
                      <button
                        type="button"
                        class="btn btn-xs"
                        disabled={!can('editor')}
                        title={needs('editor')}
                        onClick={() => {
                          dialogRef?.close();
                          props.onMakeAlert({
                            query: q.query,
                            source: q.source,
                            signal: q.signal,
                            distributed: Boolean(q.distributed),
                          });
                        }}
                      >
                        Make an alert
                      </button>
                      <button
                        type="button"
                        class="btn btn-xs btn-ghost"
                        aria-label={`Remove ${q.name}`}
                        disabled={!can('editor')}
                        title={needs('editor')}
                        onClick={() => void deleteSaved(q)}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                )}
              </For>
            </Show>
          </div>
        </div>

        <div class="stack" style={{ gap: '8px' }}>
          <span class="group-title" style={{ 'margin-block': '0' }}>
            Examples
          </span>
          <div class="logs-examples">
            <For each={PIPE_PRESETS}>
              {(preset) => (
                <button
                  type="button"
                  class="btn btn-xs"
                  onClick={() => {
                    props.onApplyPreset(preset);
                    dialogRef?.close();
                  }}
                >
                  {preset.label}
                </button>
              )}
            </For>
          </div>
        </div>

        <div class="stack" style={{ gap: '8px' }}>
          <div class="between">
            <span class="group-title" style={{ 'margin-block': '0' }}>
              Alerts on searches ({props.alerts.length})
            </span>
            <div class="row-nowrap">
              <button
                type="button"
                class="btn btn-xs"
                disabled={props.alertsLoading}
                onClick={() => void props.onRefreshAlerts(false)}
              >
                {props.alertsLoading ? 'Checking…' : 'Refresh'}
              </button>
              <button
                type="button"
                class="btn btn-xs"
                disabled={!can('editor')}
                title={needs('editor')}
                onClick={() => {
                  dialogRef?.close();
                  props.onMakeAlert();
                }}
              >
                Make an alert
              </button>
            </div>
          </div>

          <Show when={props.alertsError}>
            {(msg) => (
              <p class="alert-inline" role="alert">
                {msg()}
              </p>
            )}
          </Show>

          <Show when={lastEval()}>
            {(ev) => (
              <div
                class="alert-eval-banner"
                data-status={ev().status}
                role="status"
                aria-live="polite"
              >
                <div class="cluster" style={{ gap: '8px' }}>
                  <span class="row-nowrap">
                    <span class={alertDotClass(ev().status)} aria-hidden="true" />
                    <strong>{ev().rule_name}</strong>
                  </span>
                  <span class="num">
                    {alertStatusLabel(ev().status)}, value {fmtStatValue(ev().observed_value)} (limit{' '}
                    {fmtStatValue(ev().threshold)}, {fmtNumber(ev().rows_matched)} matched)
                  </span>
                  <Show
                    when={ev().status === 'error'}
                    fallback={
                      <span class="muted">
                        {ev().notified
                          ? 'Message sent'
                          : ev().cooldown_suppressed
                            ? 'Waiting for cooldown'
                            : 'No message sent'}
                      </span>
                    }
                  >
                    <span>{ev().error}</span>
                  </Show>
                </div>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-icon"
                  aria-label="Dismiss"
                  onClick={() => setLastEval(null)}
                >
                  <Icon path={ICONS.close} size={12} />
                </button>
              </div>
            )}
          </Show>

          <div class="card">
            <Show
              when={props.alerts.length > 0}
              fallback={
                <p class="empty">
                  No alerts yet. An alert runs a search on a schedule and messages Slack, PagerDuty
                  or a webhook when the result crosses a limit.
                </p>
              }
            >
              <For each={props.alerts}>
                {(rule) => {
                  const opSym = CONDITION_OP_SYMBOLS[rule.condition_op] ?? rule.condition_op;
                  const isRunning = () => evaluatingId() === rule.id;
                  const isDeleting = () => deletingAlertId() === rule.id;
                  return (
                    <div class="logs-alert-item">
                      <div class="logs-alert-top">
                        <div class="row" style={{ gap: '8px' }}>
                          <span class={alertDotClass(rule.last_status)} aria-hidden="true" />
                          <strong>{rule.name}</strong>
                          <span class="tag">{alertStatusLabel(rule.last_status)}</span>
                          <Show when={!rule.enabled}>
                            <span class="tag">Off</span>
                          </Show>
                          <span class="tag">{rule.signal}</span>
                          <Show when={rule.distributed}>
                            <span class="tag">Every machine</span>
                          </Show>
                        </div>

                        <div class="row-nowrap">
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('operator') || isRunning() || isDeleting()}
                            title={needs('operator')}
                            onClick={() => void runAlertNow(rule)}
                          >
                            {isRunning() ? 'Running…' : 'Run now'}
                          </button>
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('editor') || isDeleting()}
                            title={needs('editor')}
                            onClick={() => {
                              dialogRef?.close();
                              props.onEditAlert(rule);
                            }}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            class="btn btn-xs btn-danger"
                            disabled={!can('editor') || isDeleting() || isRunning()}
                            title={needs('editor')}
                            onClick={() => void deleteAlert(rule)}
                          >
                            {isDeleting() ? 'Deleting…' : 'Delete'}
                          </button>
                        </div>
                      </div>

                      <div class="logs-saved-query" title={rule.query || 'All matching logs'}>
                        {rule.query || 'All matching logs'}
                      </div>

                      <div class="logs-alert-meta">
                        <span>
                          {rule.metric_field} {opSym} {fmtStatValue(rule.threshold)}
                          {rule.last_run_ms > 0 ? `, last ${fmtStatValue(rule.last_value)}` : ''}
                        </span>
                        <span>
                          Every {rule.interval_secs}s, look back {rule.lookback_secs}s, wait{' '}
                          {rule.cooldown_secs}s
                        </span>
                        <span title={rule.notify_url || 'No address'}>
                          {rule.notify_kind}
                          {rule.notify_url ? `, ${shortUrlPreview(rule.notify_url)}` : ''}
                          {rule.has_token ? ', token saved' : ''}
                        </span>
                        <span
                          title={
                            rule.last_run_ms > 0 ? fmtDateTimeMs(rule.last_run_ms) : 'Not run yet'
                          }
                        >
                          Last run {fmtTimeMs(rule.last_run_ms)}, {fmtNumber(rule.fire_count)}{' '}
                          {rule.fire_count === 1 ? 'alert' : 'alerts'}
                        </span>
                      </div>

                      <Show when={rule.last_status === 'error' && rule.last_error}>
                        <div class="logs-alert-err">{rule.last_error}</div>
                      </Show>
                    </div>
                  );
                }}
              </For>
            </Show>
          </div>
        </div>
      </div>

      <div class="dlg-foot">
        <button type="button" class="btn" autofocus onClick={() => dialogRef?.close()}>
          Close
        </button>
      </div>
    </dialog>
  );
}
