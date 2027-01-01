import { For, Show, createMemo, createSignal } from 'solid-js';
import {
  fmtDateTimeNs,
  fmtNumber,
  type SearchReport,
  type SearchTimechartBucket,
} from '../../api';
import {
  buildTimechartModel,
  fmtClockNs,
  fmtStatValue,
  getStatsColumns,
  type HistogramModel,
} from '../../logs';

const HIST_W = 720;
const HIST_H = 54;
const HIST_BASE = 52;

/** Small bar chart over time: errors in red at the bottom, the rest in grey. */
export function SmallHistogram(props: {
  model: HistogramModel;
  summary: string;
  summaryTitle?: string;
  endLabel?: string;
  includeDate?: boolean;
}) {
  const slotW = () => HIST_W / Math.max(1, props.model.bars.length);
  const barW = () => Math.max(2, slotW() - 2.4);
  const maxTotal = () => Math.max(1, props.model.maxTotal);
  const startLabel = () => fmtClockNs(props.model.startNs, props.includeDate);
  const rightLabel = () => props.endLabel ?? fmtClockNs(props.model.endNs, props.includeDate);

  return (
    <div class="logs-hist">
      <svg
        class="logs-hist-svg"
        viewBox={`0 0 ${HIST_W} ${HIST_H}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Logs over time, ${props.summary}`}
      >
        <line x1="0" y1={HIST_BASE} x2={HIST_W} y2={HIST_BASE} stroke="var(--line)" />
        <For each={props.model.bars}>
          {(bar, idx) => {
            const x = () => idx() * slotW();
            const totalH = () => (bar.total > 0 ? Math.max(2, (bar.total / maxTotal()) * 50) : 0);
            const errH = () =>
              bar.errors > 0 && bar.total > 0
                ? Math.max(2, (bar.errors / bar.total) * totalH())
                : 0;
            const greyH = () => Math.max(0, totalH() - errH());
            const tip = () =>
              `${fmtClockNs(bar.startNs, props.includeDate)}, ${fmtNumber(bar.total)} logs${bar.errors > 0 ? `, ${fmtNumber(bar.errors)} errors` : ''}`;
            return (
              <Show when={bar.total > 0}>
                <g>
                  <title>{tip()}</title>
                  <Show when={greyH() > 0}>
                    <rect
                      class="logs-hist-bar"
                      x={x()}
                      y={HIST_BASE - totalH()}
                      width={barW()}
                      height={greyH()}
                      rx="1.5"
                    />
                  </Show>
                  <Show when={errH() > 0}>
                    <rect
                      class="logs-hist-err"
                      x={x()}
                      y={HIST_BASE - errH()}
                      width={barW()}
                      height={errH()}
                      rx={greyH() === 0 ? '1.5' : undefined}
                    />
                  </Show>
                </g>
              </Show>
            );
          }}
        </For>
      </svg>
      <div class="logs-hist-meta">
        <span>{startLabel()}</span>
        <span class="logs-hist-summary" title={props.summaryTitle}>
          {props.summary}
        </span>
        <span>{rightLabel()}</span>
      </div>
    </div>
  );
}

/** Statistics results from pipe queries (`| timechart`, `| stats`) and `count by`. */
export function StatsResults(props: {
  report: SearchReport;
  groupBy: string;
  showTable: boolean;
}) {
  const [chartMode, setChartMode] = createSignal<'stacked' | 'grouped'>('stacked');
  const [hoveredBucket, setHoveredBucket] = createSignal<SearchTimechartBucket | null>(null);

  const timechart = createMemo(() =>
    buildTimechartModel(props.report.timeline ?? [], chartMode()),
  );
  const columns = createMemo(() => getStatsColumns(props.report.stats_rows ?? []));
  const maxBucket = createMemo(() =>
    (props.report.buckets ?? []).reduce((m, b) => Math.max(m, b.count), 1),
  );

  return (
    <div class="logs-stats-wrap">
      <Show when={timechart()}>
        {(tc) => (
          <section class="card" aria-labelledby="logs-timechart-title">
            <div class="card-head">
              <div class="row">
                <h3 id="logs-timechart-title">Over time</h3>
                <div class="chart-legend">
                  <For each={tc().series.slice(0, 8)}>
                    {(s) => (
                      <span>
                        <span class="legend-dot" style={{ background: tc().seriesColor(s) }} />
                        {s}
                      </span>
                    )}
                  </For>
                  <Show when={tc().series.length > 8}>
                    <span class="muted">+{tc().series.length - 8} more</span>
                  </Show>
                </div>
              </div>
              <div class="segmented" role="group" aria-label="Chart layout">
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

            <div
              class="card-body timechart-wrap"
              onMouseLeave={() => setHoveredBucket(null)}
            >
              <Show when={hoveredBucket()}>
                {(hb) => (
                  <div class="timechart-tooltip" role="status" aria-live="polite">
                    <span class="num muted">{fmtDateTimeNs(hb().bucket_start_ns)}</span>
                    <div class="row" style={{ gap: '6px' }}>
                      <span
                        class="legend-dot"
                        style={{
                          background: tc().seriesColor(hb().series || 'all'),
                          'margin-inline-end': '0',
                        }}
                      />
                      <strong>{hb().series || 'all'}</strong>
                    </div>
                    <div class="row num" style={{ gap: '10px' }}>
                      <span>Value {fmtStatValue(hb().value)}</span>
                      <span class="muted">Count {fmtNumber(hb().count)}</span>
                    </div>
                  </div>
                )}
              </Show>

              <svg
                class="timechart-svg"
                viewBox="0 0 920 196"
                role="img"
                aria-labelledby="logs-tc-svg-title logs-tc-svg-desc"
              >
                <title id="logs-tc-svg-title">
                  Logs over time, in {tc().timestamps.length} intervals
                </title>
                <desc id="logs-tc-svg-desc">
                  Bar chart showing {tc().series.join(', ')} from{' '}
                  {fmtDateTimeNs(tc().timestamps[0])} to{' '}
                  {fmtDateTimeNs(tc().timestamps[tc().timestamps.length - 1])}.
                </desc>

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

                <text
                  x={tc().x0 - 8}
                  y={tc().y0 + 4}
                  text-anchor="end"
                  fill="var(--text-muted)"
                  font-size="10"
                  font-family="var(--font-mono)"
                >
                  {fmtStatValue(tc().yMax)}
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

                <For each={tc().bars}>
                  {(bar) => (
                    <rect
                      class="timechart-bar"
                      x={bar.x}
                      y={bar.y}
                      width={bar.w}
                      height={bar.h}
                      rx="1.5"
                      fill={bar.fill}
                      tabindex="0"
                      aria-label={`${fmtDateTimeNs(bar.bucket.bucket_start_ns)}, ${bar.bucket.series || 'all'}: value ${fmtStatValue(bar.bucket.value)}, count ${bar.bucket.count}`}
                      onMouseEnter={() => setHoveredBucket(bar.bucket)}
                      onFocus={() => setHoveredBucket(bar.bucket)}
                      onBlur={() => setHoveredBucket(null)}
                    >
                      <title>
                        {`${fmtDateTimeNs(bar.bucket.bucket_start_ns)}, ${bar.bucket.series || 'all'}, value ${fmtStatValue(bar.bucket.value)}, count ${bar.bucket.count}`}
                      </title>
                    </rect>
                  )}
                </For>
              </svg>
            </div>
          </section>
        )}
      </Show>

      <Show when={(props.report.buckets?.length ?? 0) > 0}>
        <section class="card" aria-labelledby="logs-buckets-title">
          <div class="card-head">
            <h3 id="logs-buckets-title">
              Count by {props.groupBy || 'group'}
            </h3>
            <span class="muted">{props.report.buckets.length} groups</span>
          </div>
          <div class="logs-buckets">
            <For each={props.report.buckets}>
              {(bucket) => {
                const pct = () => Math.max(2, Math.round((bucket.count / maxBucket()) * 100));
                return (
                  <div class="logs-bucket-row">
                    <span class="logs-bucket-key" title={bucket.key}>
                      {bucket.key}
                    </span>
                    <div class="logs-bucket-track">
                      <div class="logs-bucket-fill" style={{ 'inline-size': `${pct()}%` }} />
                    </div>
                    <span class="cell-num muted">{fmtNumber(bucket.count)}</span>
                  </div>
                );
              }}
            </For>
          </div>
        </section>
      </Show>

      <Show when={props.showTable && (props.report.stats_rows?.length ?? 0) > 0}>
        <section class="card" aria-labelledby="logs-stats-table-title">
          <div class="card-head">
            <h3 id="logs-stats-table-title">Statistics</h3>
            <span class="muted">{props.report.stats_rows.length} rows</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <Show
                    when={columns().groupCols.length > 0}
                    fallback={<th scope="col">Scope</th>}
                  >
                    <For each={columns().groupCols}>
                      {(col) => <th scope="col">{col}</th>}
                    </For>
                  </Show>
                  <Show when={columns().showStandaloneCount}>
                    <th scope="col" class="cell-num">
                      Count
                    </th>
                  </Show>
                  <For each={columns().valueCols}>
                    {(col) => (
                      <th scope="col" class="cell-num">
                        {col}
                      </th>
                    )}
                  </For>
                </tr>
              </thead>
              <tbody>
                <For each={props.report.stats_rows}>
                  {(row) => (
                    <tr>
                      <Show
                        when={columns().groupCols.length > 0}
                        fallback={<th scope="row">All</th>}
                      >
                        <For each={columns().groupCols}>
                          {(col, idx) =>
                            idx() === 0 ? (
                              <th scope="row">{row.group_keys?.[col] ?? '—'}</th>
                            ) : (
                              <td>{row.group_keys?.[col] ?? '—'}</td>
                            )
                          }
                        </For>
                      </Show>
                      <Show when={columns().showStandaloneCount}>
                        <td class="cell-num">{fmtNumber(row.count)}</td>
                      </Show>
                      <For each={columns().valueCols}>
                        {(col) => (
                          <td class="cell-num">
                            {col in (row.values ?? {}) ? fmtStatValue(row.values[col]) : '—'}
                          </td>
                        )}
                      </For>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>
      </Show>
    </div>
  );
}
