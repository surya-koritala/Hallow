import { Show, createEffect, createSignal, onMount } from 'solid-js';
import { apiFetch, type ColdAlertRule } from '../../api';
import { archives } from '../../archives';
import ArchiveField from '../../components/ArchiveField';
import { closeOutside } from '../../components/dialogs';
import { Icon, ICONS } from '../../components/ui';
import { validateAlertInput } from '../../logs';

export interface AlertPrefill {
  query: string;
  source: string;
  signal: 'logs' | 'traces' | 'metrics';
  distributed: boolean;
}

/** Dialog to create or edit a scheduled alert on a full-copy search. */
export default function AlertDialog(props: {
  open: boolean;
  isLeader: boolean;
  editing: ColdAlertRule | null;
  prefill: AlertPrefill;
  onClose: () => void;
  onSaved: (res: { alerts?: ColdAlertRule[]; alert?: ColdAlertRule }) => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  let dialogRef: HTMLDialogElement | undefined;
  let nameInputRef: HTMLInputElement | undefined;
  let sourceInputRef: HTMLInputElement | undefined;
  let metricInputRef: HTMLInputElement | undefined;
  let thresholdInputRef: HTMLInputElement | undefined;
  let intervalInputRef: HTMLInputElement | undefined;
  let lookbackInputRef: HTMLInputElement | undefined;
  let cooldownInputRef: HTMLInputElement | undefined;
  let notifyUrlInputRef: HTMLInputElement | undefined;

  const [name, setName] = createSignal('');
  const [enabled, setEnabled] = createSignal(true);
  const [signal, setSignal] = createSignal<'logs' | 'traces' | 'metrics'>('logs');
  const [source, setSource] = createSignal('');
  const [query, setQuery] = createSignal('');
  const [distributed, setDistributed] = createSignal(false);
  const [metricField, setMetricField] = createSignal('rows_matched');
  const [conditionOp, setConditionOp] = createSignal<ColdAlertRule['condition_op']>('gt');
  const [threshold, setThreshold] = createSignal('0');
  const [intervalSecs, setIntervalSecs] = createSignal('60');
  const [lookbackSecs, setLookbackSecs] = createSignal('300');
  const [cooldownSecs, setCooldownSecs] = createSignal('300');
  const [notifyKind, setNotifyKind] = createSignal<ColdAlertRule['notify_kind']>('webhook');
  const [notifyUrl, setNotifyUrl] = createSignal('');
  const [notifyToken, setNotifyToken] = createSignal('');
  const [showToken, setShowToken] = createSignal(false);
  const [saving, setSaving] = createSignal(false);
  const [formError, setFormError] = createSignal<string | null>(null);
  const [fieldErrors, setFieldErrors] = createSignal<Record<string, string>>({});

  onMount(() => {
    if (dialogRef) closeOutside(dialogRef);
  });

  createEffect(() => {
    if (props.open) {
      const rule = props.editing;
      setFormError(null);
      setFieldErrors({});
      setShowToken(false);
      if (rule) {
        setName(rule.name);
        setEnabled(rule.enabled);
        setSignal(rule.signal);
        setSource(rule.source);
        setQuery(rule.query);
        setDistributed(Boolean(rule.distributed));
        setMetricField(rule.metric_field || 'rows_matched');
        setConditionOp(rule.condition_op);
        setThreshold(String(rule.threshold));
        setIntervalSecs(String(rule.interval_secs));
        setLookbackSecs(String(rule.lookback_secs));
        setCooldownSecs(String(rule.cooldown_secs));
        setNotifyKind(rule.notify_kind);
        setNotifyUrl(rule.notify_url);
        setNotifyToken('');
      } else {
        setName('');
        setEnabled(true);
        setSignal(props.prefill.signal);
        setSource(props.prefill.source || archives()[0]?.source || '');
        setQuery(props.prefill.query);
        setDistributed(props.prefill.distributed);
        setMetricField('rows_matched');
        setConditionOp('gt');
        setThreshold('0');
        setIntervalSecs('60');
        setLookbackSecs('300');
        setCooldownSecs('300');
        setNotifyKind('webhook');
        setNotifyUrl('');
        setNotifyToken('');
      }
      if (dialogRef && !dialogRef.open) dialogRef.showModal();
      queueMicrotask(() => nameInputRef?.focus());
    } else if (dialogRef?.open) {
      dialogRef.close();
    }
  });

  function clearError(field: string) {
    setFieldErrors((prev) => {
      if (!(field in prev)) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });
  }

  function focusFirstInvalid(errs: Record<string, string>) {
    const order: [string, HTMLInputElement | undefined][] = [
      ['name', nameInputRef],
      ['source', sourceInputRef],
      ['metric_field', metricInputRef],
      ['threshold', thresholdInputRef],
      ['interval_secs', intervalInputRef],
      ['lookback_secs', lookbackInputRef],
      ['cooldown_secs', cooldownInputRef],
      ['notify_url', notifyUrlInputRef],
    ];
    for (const [key, ref] of order) {
      if (errs[key] && ref) {
        ref.focus();
        return;
      }
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const errs = validateAlertInput({
      name: name(),
      source: source(),
      metricField: metricField(),
      threshold: threshold(),
      intervalSecs: intervalSecs(),
      lookbackSecs: lookbackSecs(),
      cooldownSecs: cooldownSecs(),
      notifyUrl: notifyUrl(),
    });
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      setFormError('Fix the marked fields, then save again.');
      focusFirstInvalid(errs);
      return;
    }

    setFieldErrors({});
    setFormError(null);
    setSaving(true);

    const editId = props.editing?.id ?? null;
    const trimmedToken = notifyToken().trim();
    const payload: Record<string, unknown> = {
      ...(editId ? { id: editId } : {}),
      name: name().trim(),
      enabled: enabled(),
      source: source().trim(),
      signal: signal(),
      query: query().trim(),
      distributed: distributed(),
      interval_secs: Math.round(Number(intervalSecs().trim())),
      lookback_secs: Math.round(Number(lookbackSecs().trim())),
      metric_field: metricField().trim(),
      condition_op: conditionOp(),
      threshold: Number(threshold().trim()),
      cooldown_secs: Math.round(Number(cooldownSecs().trim())),
      notify_kind: notifyKind(),
      notify_url: notifyUrl().trim(),
      ...(trimmedToken ? { notify_token: trimmedToken } : {}),
    };

    try {
      const res = await apiFetch<{ alert: ColdAlertRule; alerts: ColdAlertRule[] }>(
        '/api/v1/search/alerts',
        { method: 'POST', body: JSON.stringify(payload) },
      );
      props.onSaved(res);
      const savedName = res.alert?.name ?? name().trim();
      dialogRef?.close();
      props.onNotify(editId ? `Saved alert "${savedName}"` : `Created alert "${savedName}"`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setFormError(msg);
      props.onNotify(msg, true);
    } finally {
      setSaving(false);
    }
  }

  return (
    <dialog
      ref={dialogRef}
      class="logs-dlg"
      aria-labelledby="dlg-alert-title"
      onClose={props.onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <form onSubmit={(e) => void submit(e)} novalidate>
        <div class="dlg-head between">
          <h1 id="dlg-alert-title">{props.editing ? 'Edit alert' : 'Make an alert'}</h1>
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
          <div class="logs-alert-grid">
            <div class="field">
              <label for="la-name">Name</label>
              <input
                ref={nameInputRef}
                id="la-name"
                name="name"
                type="text"
                class="input"
                required
                maxlength="120"
                placeholder="Checkout errors"
                aria-invalid={fieldErrors().name ? 'true' : 'false'}
                aria-describedby={fieldErrors().name ? 'la-name-err' : undefined}
                value={name()}
                onInput={(e) => {
                  setName(e.currentTarget.value);
                  clearError('name');
                }}
              />
              <Show when={fieldErrors().name}>
                {(msg) => (
                  <span id="la-name-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>

            <div class="field">
              <label for="la-signal">Look in</label>
              <select
                id="la-signal"
                name="signal"
                class="select"
                value={signal()}
                onChange={(e) =>
                  setSignal(e.currentTarget.value as 'logs' | 'traces' | 'metrics')
                }
              >
                <option value="logs">Logs</option>
                <option value="traces">Traces</option>
                <option value="metrics">Metrics</option>
              </select>
            </div>

            <div>
              <ArchiveField
                id="la-source"
                value={source()}
                onPick={(next) => {
                  setSource(next);
                  clearError('source');
                }}
                invalid={Boolean(fieldErrors().source)}
                describedBy={fieldErrors().source ? 'la-source-err' : undefined}
                inputRef={(el) => (sourceInputRef = el)}
              />
              <Show when={fieldErrors().source}>
                {(msg) => (
                  <span id="la-source-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>
          </div>

          <div class="field">
            <label for="la-query">Search</label>
            <textarea
              id="la-query"
              name="query"
              rows="2"
              class="textarea mono alert-query-textarea"
              autocorrect="off"
              autocapitalize="none"
              spellcheck={false}
              placeholder="severity>=ERROR | stats count() by service | sort -count"
              value={query()}
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </div>

          <div class="alert-check-row">
            <label class="logs-check" for="la-enabled">
              <input
                id="la-enabled"
                name="enabled"
                type="checkbox"
                checked={enabled()}
                onChange={(e) => setEnabled(e.currentTarget.checked)}
              />
              <span>On</span>
            </label>

            <label
              class="logs-check"
              for="la-distributed"
              title="Splits the search over every healthy machine"
            >
              <input
                id="la-distributed"
                name="distributed"
                type="checkbox"
                checked={distributed()}
                onChange={(e) => setDistributed(e.currentTarget.checked)}
              />
              <span>Use every machine</span>
              <Show when={!props.isLeader && distributed()}>
                <span class="tag">Needs a fleet leader</span>
              </Show>
            </label>
          </div>

          <div class="logs-alert-grid">
            <div class="field">
              <label for="la-metric">Measure</label>
              <input
                ref={metricInputRef}
                id="la-metric"
                name="metric_field"
                type="text"
                list="la-metric-list"
                class="input mono"
                required
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder="rows_matched or count"
                aria-invalid={fieldErrors().metric_field ? 'true' : 'false'}
                aria-describedby={
                  fieldErrors().metric_field ? 'la-metric-err la-metric-hint' : 'la-metric-hint'
                }
                value={metricField()}
                onInput={(e) => {
                  setMetricField(e.currentTarget.value);
                  clearError('metric_field');
                }}
              />
              <datalist id="la-metric-list">
                <option value="rows_matched" />
                <option value="count" />
                <option value="avg_duration_ms" />
                <option value="p95_duration_ms" />
                <option value="max_metric_value" />
                <option value="avg_metric_value" />
              </datalist>
              <span id="la-metric-hint" class="logs-field-hint-sm">
                Use <code>rows_matched</code>, <code>count</code> or a column from <code>| stats</code>.
              </span>
              <Show when={fieldErrors().metric_field}>
                {(msg) => (
                  <span id="la-metric-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>

            <div class="field">
              <label for="la-op">Condition</label>
              <select
                id="la-op"
                name="condition_op"
                class="select"
                value={conditionOp()}
                onChange={(e) =>
                  setConditionOp(e.currentTarget.value as ColdAlertRule['condition_op'])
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
              <label for="la-threshold">Limit</label>
              <input
                ref={thresholdInputRef}
                id="la-threshold"
                name="threshold"
                type="number"
                step="any"
                class="input mono"
                required
                aria-invalid={fieldErrors().threshold ? 'true' : 'false'}
                aria-describedby={fieldErrors().threshold ? 'la-threshold-err' : undefined}
                value={threshold()}
                onInput={(e) => {
                  setThreshold(e.currentTarget.value);
                  clearError('threshold');
                }}
              />
              <Show when={fieldErrors().threshold}>
                {(msg) => (
                  <span id="la-threshold-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>
          </div>

          <div class="logs-alert-grid">
            <div class="field">
              <label for="la-interval">Check every (seconds)</label>
              <input
                ref={intervalInputRef}
                id="la-interval"
                name="interval_secs"
                type="number"
                min="1"
                step="1"
                inputmode="numeric"
                class="input mono"
                required
                aria-invalid={fieldErrors().interval_secs ? 'true' : 'false'}
                aria-describedby={fieldErrors().interval_secs ? 'la-interval-err' : undefined}
                value={intervalSecs()}
                onInput={(e) => {
                  setIntervalSecs(e.currentTarget.value);
                  clearError('interval_secs');
                }}
              />
              <Show when={fieldErrors().interval_secs}>
                {(msg) => (
                  <span id="la-interval-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>

            <div class="field">
              <label for="la-lookback">Look back (seconds)</label>
              <input
                ref={lookbackInputRef}
                id="la-lookback"
                name="lookback_secs"
                type="number"
                min="1"
                step="1"
                inputmode="numeric"
                class="input mono"
                required
                aria-invalid={fieldErrors().lookback_secs ? 'true' : 'false'}
                aria-describedby={fieldErrors().lookback_secs ? 'la-lookback-err' : undefined}
                value={lookbackSecs()}
                onInput={(e) => {
                  setLookbackSecs(e.currentTarget.value);
                  clearError('lookback_secs');
                }}
              />
              <Show when={fieldErrors().lookback_secs}>
                {(msg) => (
                  <span id="la-lookback-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>

            <div class="field">
              <label for="la-cooldown">Wait before next (seconds)</label>
              <input
                ref={cooldownInputRef}
                id="la-cooldown"
                name="cooldown_secs"
                type="number"
                min="0"
                step="1"
                inputmode="numeric"
                class="input mono"
                required
                aria-invalid={fieldErrors().cooldown_secs ? 'true' : 'false'}
                aria-describedby={fieldErrors().cooldown_secs ? 'la-cooldown-err' : undefined}
                value={cooldownSecs()}
                onInput={(e) => {
                  setCooldownSecs(e.currentTarget.value);
                  clearError('cooldown_secs');
                }}
              />
              <Show when={fieldErrors().cooldown_secs}>
                {(msg) => (
                  <span id="la-cooldown-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>
          </div>

          <div class="logs-alert-grid">
            <div class="field">
              <label for="la-notify-kind">Send to</label>
              <select
                id="la-notify-kind"
                name="notify_kind"
                class="select"
                value={notifyKind()}
                onChange={(e) =>
                  setNotifyKind(e.currentTarget.value as ColdAlertRule['notify_kind'])
                }
              >
                <option value="webhook">Webhook</option>
                <option value="slack">Slack</option>
                <option value="pagerduty">PagerDuty</option>
              </select>
            </div>

            <div class="field">
              <label for="la-notify-url">Address</label>
              <input
                ref={notifyUrlInputRef}
                id="la-notify-url"
                name="notify_url"
                type="url"
                class="input mono"
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder={
                  notifyKind() === 'slack'
                    ? 'https://hooks.slack.com/services/...'
                    : notifyKind() === 'pagerduty'
                      ? 'https://events.pagerduty.com/v2/enqueue'
                      : 'https://alerts.example.com/hallow/webhook'
                }
                aria-invalid={fieldErrors().notify_url ? 'true' : 'false'}
                aria-describedby={fieldErrors().notify_url ? 'la-notify-url-err' : undefined}
                value={notifyUrl()}
                onInput={(e) => {
                  setNotifyUrl(e.currentTarget.value);
                  clearError('notify_url');
                }}
              />
              <Show when={fieldErrors().notify_url}>
                {(msg) => (
                  <span id="la-notify-url-err" class="field-error">
                    {msg()}
                  </span>
                )}
              </Show>
            </div>

            <div class="field">
              <label for="la-notify-token">
                {notifyKind() === 'pagerduty'
                  ? 'PagerDuty routing key (optional)'
                  : 'Token (optional)'}
              </label>
              <div class="alert-token-row">
                <input
                  id="la-notify-token"
                  name="notify_token"
                  type={showToken() ? 'text' : 'password'}
                  class="input mono"
                  autocomplete="new-password"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={
                    props.editing?.has_token
                      ? 'Leave empty to keep the saved token'
                      : notifyKind() === 'pagerduty'
                        ? 'PagerDuty routing key'
                        : 'Token'
                  }
                  aria-describedby="la-token-hint"
                  value={notifyToken()}
                  onInput={(e) => setNotifyToken(e.currentTarget.value)}
                />
                <button
                  type="button"
                  class="btn btn-xs"
                  aria-pressed={showToken()}
                  aria-label={showToken() ? 'Hide secret token' : 'Show secret token'}
                  onClick={() => setShowToken((v) => !v)}
                >
                  {showToken() ? 'Hide' : 'Show'}
                </button>
              </div>
              <span id="la-token-hint" class="logs-field-hint-sm">
                <Show
                  when={props.editing?.has_token}
                  fallback="Stored write-only on the server and never sent back."
                >
                  A token is saved. Leave this empty to keep it.
                </Show>
              </span>
            </div>
          </div>

          <div aria-live="polite" aria-atomic="true">
            <Show when={formError()}>
              {(msg) => (
                <p class="alert-inline" role="alert">
                  {msg()}
                </p>
              )}
            </Show>
          </div>
        </div>

        <div class="dlg-foot">
          <button type="button" class="btn" onClick={() => dialogRef?.close()}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={saving()}>
            {saving() ? 'Saving…' : props.editing ? 'Save alert' : 'Make alert'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
