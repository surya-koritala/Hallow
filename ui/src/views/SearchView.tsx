import { For, Show, createSignal } from 'solid-js';
import {
  apiFetch,
  fmtDateTimeNs,
  fmtNumber,
  severityLabel,
  type SearchHit,
  type SearchReport,
} from '../api';
import { CopyButton, JsonCodeView, StructuredTailSummary } from '../components/CodeView';

export interface SearchViewProps {
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function SearchView(props: SearchViewProps) {
  const [source, setSource] = createSignal('file:///tmp/hallow-cold');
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

  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [report, setReport] = createSignal<SearchReport | null>(null);
  const [selectedHit, setSelectedHit] = createSignal<SearchHit | null>(null);

  async function runSearch(nextOffset: number) {
    if (!source().trim()) {
      setError('Archive URI is required (file://, s3://, gs://, or az://).');
      return;
    }
    setBusy(true);
    setError(null);
    setOffset(nextOffset);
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
          limit: limit(),
          offset: nextOffset,
          top_k: 20,
        }),
      });
      setReport(res);
      setSelectedHit(res.hits[0] ?? null);
      props.onNotify(
        `Matched ${fmtNumber(res.rows_matched)} rows across ${fmtNumber(res.files_scanned)} files in ${res.elapsed_ms} ms`,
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

  const maxBucketCount = () => {
    const b = report()?.buckets ?? [];
    return b.reduce((m, item) => Math.max(m, item.count), 1);
  };

  return (
    <section class="stack" aria-labelledby="lake-search-heading">
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 id="lake-search-heading" class="panel-title">
              Cold Lake Search-in-Place
            </h2>
            <p class="muted" style="margin-block-start: 2px">
              Query Zstd Parquet &amp; NDJSON archives directly on S3, GCS, Azure, or local disk with Hive partition pruning and streaming aggregations.
            </p>
          </div>
          <Show when={report()}>
            {(r) => (
              <div class="cluster" role="status" aria-live="polite">
                <span class="tag tag-info">{fmtNumber(r().rows_matched)} matched</span>
                <span class="tag tag-muted">{fmtNumber(r().files_scanned)} files</span>
                <Show when={r().files_pruned > 0}>
                  <span class="tag tag-ok">{fmtNumber(r().files_pruned)} pruned</span>
                </Show>
                <span class="tag tag-muted">{r().elapsed_ms} ms</span>
              </div>
            )}
          </Show>
        </div>

        <search>
          <form
            action="/api/v1/search"
            method="post"
            aria-labelledby="lake-search-heading"
            class="stack"
            style="gap: 12px"
            onSubmit={handleSubmit}
          >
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
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  enterkeyhint="search"
                  placeholder="s3://bucket/hallow or file:///tmp/hallow-cold"
                  value={source()}
                  onInput={(e) => setSource(e.currentTarget.value)}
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

            <div class="grid-4" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px">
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
                <label for="ls-group">Group By Aggregation</label>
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
                <button
                  type="button"
                  class="btn"
                  disabled={busy()}
                  onClick={() => {
                    setService('');
                    setTraceId('');
                    setMinSev(0);
                    setBodyRegex('');
                    setGroupBy('');
                    setOffset(0);
                    setError(null);
                  }}
                >
                  Reset Filters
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
                    <span class="muted mono" style="font-size: 12px">
                      {offset() + 1}–{offset() + r().hits.length} / {fmtNumber(r().rows_matched)}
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

        <Show when={error()}>
          {(msg) => (
            <div role="alert" class="tag tag-danger" style="margin-block-start: 10px; padding: 8px 12px; display: block">
              {msg()}
            </div>
          )}
        </Show>
      </div>

      <Show when={(report()?.buckets.length ?? 0) > 0}>
        <div class="panel">
          <div class="panel-head">
            <h3 class="panel-title">Aggregation Breakdown (group_by = {groupBy()})</h3>
            <span class="muted">{report()?.buckets.length} buckets</span>
          </div>
          <div class="stack" style="gap: 6px">
            <For each={report()?.buckets ?? []}>
              {(bucket) => {
                const pct = () => Math.max(2, Math.round((bucket.count / maxBucketCount()) * 100));
                return (
                  <div style="display: grid; grid-template-columns: minmax(140px, 240px) 1fr 90px; gap: 10px; align-items: center; font-size: 12px">
                    <span class="mono" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                      {bucket.key}
                    </span>
                    <div style="height: 8px; border-radius: 999px; background: var(--surface-2); overflow: hidden">
                      <div style={`height: 100%; width: ${pct()}%; background: var(--accent); border-radius: 999px`} />
                    </div>
                    <span class="mono muted" style="text-align: end">
                      {fmtNumber(bucket.count)}
                    </span>
                  </div>
                );
              }}
            </For>
          </div>
        </div>
      </Show>

      <div class="tail-split">
        <div
          tabindex="0"
          role="region"
          aria-labelledby="lake-results-caption"
          class="panel"
          style="overflow: auto; max-block-size: min(560px, 68vh); padding: 0"
        >
          <Show
            when={(report()?.hits.length ?? 0) > 0}
            fallback={
              <div class="empty">
                <Show
                  when={report()}
                  fallback={
                    <>Enter a Cold Lake archive URI (e.g. <code>file:///tmp/hallow-cold</code> or <code>s3://bucket/hallow</code>) and click <strong>Search Cold Lake</strong>.</>
                  }
                >
                  {(r) => (
                    <>Scanned {fmtNumber(r().rows_scanned)} rows across {fmtNumber(r().files_scanned)} files with 0 matches.</>
                  )}
                </Show>
              </div>
            }
          >
            <table class="tbl" style="width: 100%; border-collapse: separate; border-spacing: 0">
              <caption id="lake-results-caption" class="sr-only">
                Cold Lake Search Results
              </caption>
              <thead style="position: sticky; inset-block-start: 0; z-index: 1; background: var(--surface-1)">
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
                        style={isSel() ? 'background: var(--surface-2); cursor: pointer' : 'cursor: pointer'}
                        onClick={() => setSelectedHit(hit)}
                      >
                        <th scope="row" class="mono muted" style="white-space: nowrap; font-weight: 400">
                          {fmtDateTimeNs(hit.timestamp_ns)}
                        </th>
                        <td>
                          <span class="tag tag-muted">{hit.signal}</span>
                        </td>
                        <td>
                          <Show
                            when={hit.signal === 'logs'}
                            fallback={
                              <span class={`tag ${hit.status_code === 2 ? 'tag-danger' : 'tag-ok'}`}>
                                {hit.status_code === 2 ? 'ERR' : 'OK'}
                              </span>
                            }
                          >
                            <span class={`tag tag-${sev.tone}`}>{hit.severity_text || sev.label}</span>
                          </Show>
                        </td>
                        <td class="mono" style="white-space: nowrap">
                          {hit.service_name}
                        </td>
                        <td style="max-inline-size: 420px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                          <Show
                            when={hit.signal === 'logs'}
                            fallback={
                              <span class="mono">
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
            fallback={<div class="empty">Select any search hit to inspect attributes, trace ID, and source Parquet file.</div>}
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
                    <span class="kv-v mono">{hit().trace_id}</span>
                  </Show>
                  <Show when={hit().span_id}>
                    <span class="kv-k">span_id</span>
                    <span class="kv-v mono">{hit().span_id}</span>
                  </Show>
                  <Show when={hit().signal === 'traces'}>
                    <span class="kv-k">duration</span>
                    <span class="kv-v mono">{(hit().duration_ns / 1_000_000).toFixed(2)} ms</span>
                  </Show>
                  <span class="kv-k">source_file</span>
                  <span class="kv-v mono" style="word-break: break-all">{hit().source_file}</span>
                </div>
                <Show when={hit().body}>
                  <div>
                    <div class="muted" style="margin-block-end: 6px">Record Body</div>
                    <JsonCodeView code={hit().body} copyable />
                  </div>
                </Show>
                <Show when={hit().attributes_json && hit().attributes_json !== '{}'}>
                  <div>
                    <div class="muted" style="margin-block-end: 6px">Attributes</div>
                    <JsonCodeView code={hit().attributes_json} copyable />
                  </div>
                </Show>
              </>
            )}
          </Show>
        </aside>
      </div>
    </section>
  );
}
