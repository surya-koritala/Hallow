import { For, Show, createMemo, createSignal } from 'solid-js';
import {
  fmtBytes,
  fmtNumber,
  fmtUsd,
  type PreviewEventDiff,
  type PreviewReport,
} from '../../api';
import { JsonCodeView } from '../../components/CodeView';
import { changedFields, diffKind, type DiffKind } from '../../rules';

type Filter = 'all' | DiffKind;

const fmtNs = (ns: number) =>
  ns >= 1_000 ? `${(ns / 1_000).toFixed(1)} µs` : `${ns} ns`;

export interface LogsPreviewProps {
  report: () => PreviewReport | null;
  loading: () => boolean;
  error: () => string | null;
  logsFrom: () => 'live' | 'samples' | 'own';
  eventsJson: () => string;
  costPerGb: () => number;
  dailyGb: () => number;
  onEventsJson: (text: string) => void;
  onTakeLive: () => void;
  onUseSamples: () => void;
  onCostPerGb: (n: number) => void;
  onDailyGb: (n: number) => void;
  onRunPreview: () => void;
}

/** Right-hand live preview of the open rules on recent or custom logs. */
export default function LogsPreview(props: LogsPreviewProps) {
  const [filter, setFilter] = createSignal<Filter>('all');
  const [openIndex, setOpenIndex] = createSignal<number | null>(null);
  const [editingOwn, setEditingOwn] = createSignal(false);
  const [showMore, setShowMore] = createSignal(false);

  const diffs = createMemo(() => props.report()?.diffs ?? []);

  const counts = createMemo(() => {
    let dropped = 0;
    let changed = 0;
    let same = 0;
    for (const d of diffs()) {
      const k = diffKind(d);
      if (k === 'dropped') dropped += 1;
      else if (k === 'changed') changed += 1;
      else same += 1;
    }
    return { all: diffs().length, dropped, changed, same };
  });

  /** How much less is sent because of the rules. What log types add to other logs does not count. */
  const lessPct = createMemo(() => {
    let [before, after] = [0, 0];
    for (const d of diffs()) {
      const kind = diffKind(d);
      const size = kind === 'dropped' ? 0 : d.after_bytes;
      before += kind === 'same' ? size : d.before_bytes;
      after += size;
    }
    return before > 0 ? (1 - after / before) * 100 : 0;
  });

  const filteredDiffs = createMemo<PreviewEventDiff[]>(() => {
    const f = filter();
    if (f === 'all') return diffs();
    return diffs().filter((d) => diffKind(d) === f);
  });

  const originText = () => {
    const n = props.report()?.events_in ?? 0;
    const from = props.logsFrom();
    if (n === 0) return '';
    if (from === 'live') return `${n} recent`;
    if (from === 'samples') return `${n} sample`;
    return `${n} own`;
  };

  function toggleRow(index: number) {
    setOpenIndex((prev) => (prev === index ? null : index));
  }

  return (
    <aside class="rules-pane rules-pane-side" aria-label="On your logs">
      <div class="rules-preview-head">
        <div class="rules-preview-title">
          <h2>On your logs</h2>
          <Show when={originText()}>
            {(t) => <span class="muted">{t()}</span>}
          </Show>
        </div>
        <div class="row-nowrap">
          <button
            type="button"
            class="btn btn-xs"
            disabled={props.loading()}
            onClick={() => props.onTakeLive()}
          >
            Take new logs
          </button>
          <button
            type="button"
            class="btn btn-xs"
            aria-expanded={editingOwn()}
            onClick={() => setEditingOwn((v) => !v)}
          >
            Own logs
          </button>
          <button
            type="button"
            class="btn btn-xs btn-ghost"
            aria-expanded={showMore()}
            onClick={() => setShowMore((v) => !v)}
          >
            More
          </button>
        </div>
      </div>

      <Show when={props.error()}>
        {(err) => (
          <p class="alert-inline" role="alert">
            {err()}
          </p>
        )}
      </Show>

      <Show when={showMore()}>
        <div class="rules-sub-box" role="region" aria-label="Cost and speed">
          <form
            class="rules-cost-row"
            onSubmit={(e) => {
              e.preventDefault();
              props.onRunPreview();
            }}
          >
            <div class="field">
              <label for="rules-cost-gb">Price per GB ($)</label>
              <input
                id="rules-cost-gb"
                class="input input-inline"
                type="number"
                step="0.25"
                min="0"
                inputmode="decimal"
                value={props.costPerGb()}
                onInput={(e) => props.onCostPerGb(Number(e.currentTarget.value) || 0)}
              />
            </div>
            <div class="field">
              <label for="rules-daily-gb">GB a day</label>
              <input
                id="rules-daily-gb"
                class="input input-inline"
                type="number"
                step="100"
                min="0"
                inputmode="decimal"
                value={props.dailyGb()}
                onInput={(e) => props.onDailyGb(Number(e.currentTarget.value) || 0)}
              />
            </div>
            <button type="submit" class="btn btn-xs" disabled={props.loading()}>
              {props.loading() ? 'Running…' : 'Update'}
            </button>
          </form>

          <Show when={props.report()}>
            {(r) => (
              <div class="rules-cost-nums">
                <span>
                  Estimated savings: <strong>{fmtUsd(r().estimated_annual_savings_usd)}</strong> a
                  year
                </span>
                <span>
                  {fmtBytes(r().bytes_in)} in, {fmtBytes(r().bytes_out)} out
                </span>
                <span>
                  {fmtNumber(r().estimated_single_core_eps)}/s on one core (
                  {fmtNs(r().avg_total_ns)} per log)
                </span>
                <Show when={r().pii_redactions_total > 0}>
                  <span>{r().pii_redactions_total} personal values hidden</span>
                </Show>
              </div>
            )}
          </Show>
        </div>
      </Show>

      <Show when={editingOwn()}>
        <div class="rules-sub-box" role="region" aria-label="Edit sample logs">
          <div class="between">
            <label for="rules-own-json" class="rules-pack-label">
              Logs as JSON
            </label>
            <div class="row-nowrap">
              <Show when={props.logsFrom() !== 'samples'}>
                <button
                  type="button"
                  class="btn btn-xs btn-ghost"
                  onClick={() => props.onUseSamples()}
                >
                  Use samples
                </button>
              </Show>
              <button
                type="button"
                class="btn btn-xs"
                disabled={props.loading()}
                onClick={() => props.onRunPreview()}
              >
                Run
              </button>
              <button
                type="button"
                class="btn btn-xs btn-ghost"
                onClick={() => setEditingOwn(false)}
              >
                Done
              </button>
            </div>
          </div>
          <textarea
            id="rules-own-json"
            class="textarea rules-own-text"
            spellcheck={false}
            value={props.eventsJson()}
            onInput={(e) => props.onEventsJson(e.currentTarget.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                props.onRunPreview();
              }
            }}
          />
        </div>
      </Show>

      <div class="rules-summary">
        <div class="rules-stats" role="status" aria-live="polite">
          <Show
            when={props.report()}
            fallback={
              <span class="muted">
                {props.loading() ? 'Checking your logs…' : 'No preview yet.'}
              </span>
            }
          >
            {(r) => (
              <>
                <Show
                  when={lessPct() >= 0}
                  fallback={
                    <span class="rules-stat-main">
                      {Math.abs(lessPct()).toFixed(1)}% larger
                    </span>
                  }
                >
                  <span
                    class="rules-stat-main"
                    classList={{ saved: lessPct() >= 0.5 }}
                  >
                    {lessPct() > 0 ? `${lessPct().toFixed(1)}% less sent` : 'Nothing less sent'}
                  </span>
                </Show>
                <span class="muted">
                  {r().events_dropped} of {r().events_in} dropped
                </span>
                <Show when={props.loading()}>
                  <span class="muted">Updating…</span>
                </Show>
              </>
            )}
          </Show>
        </div>

        <Show when={diffs().length > 0}>
          <div class="segmented" role="group" aria-label="Filter logs">
            <For
              each={
                [
                  ['all', 'All', () => counts().all],
                  ['dropped', 'Dropped', () => counts().dropped],
                  ['changed', 'Changed', () => counts().changed],
                  ['same', 'Same', () => counts().same],
                ] as const
              }
            >
              {([id, name, count]) => (
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={filter() === id}
                  onClick={() => setFilter(id)}
                >
                  {name} ({count()})
                </button>
              )}
            </For>
          </div>
        </Show>
      </div>

      <section class="card" aria-label="Logs">
        <Show
          when={filteredDiffs().length > 0}
          fallback={
            <div class="empty">
              {props.loading()
                ? 'Loading logs…'
                : diffs().length === 0
                  ? 'No logs yet. Press Take new logs or Own logs.'
                  : 'No logs match this filter.'}
            </div>
          }
        >
          <For each={filteredDiffs()}>
            {(d) => {
              const kind = () => diffKind(d);
              const isOpen = () => openIndex() === d.index;
              const fieldDiffs = () => (d.dropped ? [] : changedFields(d.before_fields, d.after_fields));
              const outputs = () => d.outputs.filter((o) => o !== 'null');
              const pctDelta = () =>
                d.before_bytes > 0
                  ? Math.round(((d.before_bytes - d.after_bytes) / d.before_bytes) * 100)
                  : 0;
              return (
                <div class="rules-log-row">
                  <button
                    type="button"
                    class="rules-log-trigger"
                    aria-expanded={isOpen()}
                    onClick={() => toggleRow(d.index)}
                  >
                    <span class="rules-log-svc" title={d.before_service}>
                      {d.before_service || 'unknown'}
                    </span>
                    <span class="rules-log-body">{d.before_body}</span>
                    <span
                      class="tag"
                      classList={{
                        'tag-warn': kind() === 'dropped',
                        'rules-tag-changed': kind() === 'changed',
                        'rules-tag-same': kind() === 'same',
                      }}
                    >
                      {kind() === 'dropped'
                        ? 'Dropped'
                        : kind() === 'changed'
                          ? 'Changed'
                          : 'Same'}
                    </span>
                  </button>

                  <Show when={isOpen()}>
                    <div class="rules-log-detail">
                      <div class="rules-log-meta">
                        <span>
                          {d.dropped
                            ? 'Not sent'
                            : pctDelta() === 0
                              ? 'Same size'
                              : `${Math.abs(pctDelta())}% ${pctDelta() > 0 ? 'smaller' : 'larger'}`}
                          {d.pii_redactions > 0
                            ? `, ${d.pii_redactions} personal ${d.pii_redactions === 1 ? 'value' : 'values'} hidden`
                            : ''}
                          {outputs().length > 0 ? `, to ${outputs().join(', ')}` : ''}
                        </span>
                        <span>{fmtNs(d.total_ns)}</span>
                      </div>

                      <div class="rules-diff-block">
                        <span class="rules-diff-label">Before</span>
                        <JsonCodeView code={d.before_body} />
                      </div>

                      <div class="rules-diff-block">
                        <span class="rules-diff-label">After</span>
                        <Show
                          when={!d.dropped}
                          fallback={<div class="dropped-box">Dropped, not sent</div>}
                        >
                          <JsonCodeView code={d.after_body} />
                        </Show>
                      </div>

                      <Show when={fieldDiffs().length > 0}>
                        <div class="rules-diff-block">
                          <span class="rules-diff-label">Fields changed</span>
                          <div class="rules-field-changes">
                            <For each={fieldDiffs()}>
                              {(fc) => (
                                <>
                                  <span class="muted">{fc.key}</span>
                                  <span class="rules-field-val">
                                    <Show when={fc.before !== undefined}>
                                      <span class="rules-field-del">{fc.before}</span>
                                    </Show>
                                    <Show when={fc.before !== undefined && fc.after !== undefined}>
                                      {' → '}
                                    </Show>
                                    <Show when={fc.after !== undefined}>
                                      <span>{fc.after}</span>
                                    </Show>
                                  </span>
                                </>
                              )}
                            </For>
                          </div>
                        </div>
                      </Show>
                    </div>
                  </Show>
                </div>
              );
            }}
          </For>
        </Show>
      </section>
    </aside>
  );
}
