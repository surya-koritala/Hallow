import { Show } from 'solid-js';
import type { WorkerRow } from '../../api';
import { findArchive } from '../../archives';
import ArchiveField from '../../components/ArchiveField';
import PlaceSelect from '../../components/PlaceSelect';
import { can } from '../../session';

export type SignalChoice = 'logs' | 'traces' | 'metrics' | 'all';

/** Extra search options, export, folder and machine selection behind "More". */
export default function MoreBar(props: {
  isLive: boolean;
  isLeader: boolean;
  workers: WorkerRow[];
  livePlace: string;
  onLivePlace: (place: string) => void;
  signal: SignalChoice;
  onSignal: (signal: SignalChoice) => void;
  minSev: number;
  onMinSev: (sev: number) => void;
  service: string;
  onService: (service: string) => void;
  traceId: string;
  onTraceId: (traceId: string) => void;
  groupBy: string;
  onGroupBy: (groupBy: string) => void;
  limit: number;
  onLimit: (limit: number) => void;
  source: string;
  onPickSource: (source: string) => void;
  sourceInvalid: boolean;
  endpoint: string;
  onEndpoint: (endpoint: string) => void;
  region: string;
  onRegion: (region: string) => void;
  allowHttp: boolean;
  onAllowHttp: (allow: boolean) => void;
  distributed: boolean;
  onDistributed: (distributed: boolean) => void;
  hasExport: boolean;
  onExport: (format: 'csv' | 'json') => void;
  canClearLive: boolean;
  onClearLive: () => void;
  onReset: () => void;
  canSearch: boolean;
  busy: boolean;
  onSearch: () => void;
}) {
  return (
    <div id="logs-more-panel" class="logs-more" role="region" aria-label="More options">
      <div class="logs-more-grid">
        <div class="field">
          <label for="logs-more-signal">Look in</label>
          <select
            id="logs-more-signal"
            class="select"
            value={props.signal}
            onChange={(e) => props.onSignal(e.currentTarget.value as SignalChoice)}
          >
            <option value="logs">Logs</option>
            <option value="traces">Traces</option>
            <option value="metrics">Metrics</option>
            <option value="all">Everything</option>
          </select>
        </div>

        <div class="field">
          <label for="logs-more-sev">Severity</label>
          <select
            id="logs-more-sev"
            class="select"
            value={String(props.minSev)}
            onChange={(e) => props.onMinSev(Number(e.currentTarget.value) || 0)}
          >
            <option value="0">Any</option>
            <option value="9">Info and above</option>
            <option value="13">Warnings and errors</option>
            <option value="17">Errors only</option>
            <option value="21">Fatal only</option>
          </select>
        </div>

        <div class="field">
          <label for="logs-more-svc">Service</label>
          <input
            id="logs-more-svc"
            type="text"
            class="input mono"
            autocorrect="off"
            autocapitalize="none"
            spellcheck={false}
            placeholder="checkout*"
            value={props.service}
            onInput={(e) => props.onService(e.currentTarget.value)}
          />
        </div>

        <Show when={props.isLeader}>
          <div class="field">
            <label for="logs-more-place">Live machines</label>
            <PlaceSelect
              id="logs-more-place"
              value={props.livePlace}
              workers={props.workers}
              onPick={props.onLivePlace}
            />
          </div>
        </Show>

        <div class="field">
          <label for="logs-more-trace">Trace ID starts with</label>
          <input
            id="logs-more-trace"
            type="text"
            class="input mono"
            autocorrect="off"
            autocapitalize="none"
            spellcheck={false}
            placeholder="4bf92f35..."
            value={props.traceId}
            onInput={(e) => props.onTraceId(e.currentTarget.value)}
          />
        </div>

        <div class="field">
          <label for="logs-more-group">Count by</label>
          <select
            id="logs-more-group"
            class="select"
            value={props.groupBy}
            onChange={(e) => props.onGroupBy(e.currentTarget.value)}
          >
            <option value="">Nothing</option>
            <option value="service">Service</option>
            <option value="severity">Severity</option>
            <option value="hour">Hour (UTC)</option>
            <option value="metric">Metric</option>
            <option value="span_name">Span</option>
            <option value="status">Trace status</option>
          </select>
        </div>

        <div class="field">
          <label for="logs-more-limit">Rows per page</label>
          <select
            id="logs-more-limit"
            class="select"
            value={String(props.limit)}
            onChange={(e) => props.onLimit(Number(e.currentTarget.value) || 100)}
          >
            <option value="50">50 rows</option>
            <option value="100">100 rows</option>
            <option value="250">250 rows</option>
            <option value="500">500 rows</option>
          </select>
        </div>
      </div>

      <ArchiveField
        id="logs-more-source"
        value={props.source}
        onPick={props.onPickSource}
        invalid={props.sourceInvalid}
      />

      <Show when={can('admin') && !findArchive(props.source)}>
        <details class="logs-more-storage">
          <summary class="muted">Storage options for S3, MinIO or RustFS</summary>
          <div class="two-col" style={{ 'margin-block-start': '10px', gap: '12px' }}>
            <div class="field">
              <label for="logs-more-ep">Address</label>
              <input
                id="logs-more-ep"
                type="url"
                class="input mono"
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder="http://127.0.0.1:9000"
                value={props.endpoint}
                onInput={(e) => props.onEndpoint(e.currentTarget.value)}
              />
            </div>
            <div class="field">
              <label for="logs-more-region">Region</label>
              <input
                id="logs-more-region"
                type="text"
                class="input mono"
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder="us-east-1"
                value={props.region}
                onInput={(e) => props.onRegion(e.currentTarget.value)}
              />
            </div>
          </div>
          <label class="logs-check" for="logs-more-http" style={{ 'margin-block-start': '8px' }}>
            <input
              id="logs-more-http"
              type="checkbox"
              checked={props.allowHttp}
              onChange={(e) => props.onAllowHttp(e.currentTarget.checked)}
            />
            <span>Allow a plain HTTP address (local storage only)</span>
          </label>
        </details>
      </Show>

      <div class="logs-more-foot">
        <label
          class="logs-check"
          for="logs-more-dist"
          title="Splits the full copy search across every healthy machine"
        >
          <input
            id="logs-more-dist"
            type="checkbox"
            checked={props.distributed}
            onChange={(e) => props.onDistributed(e.currentTarget.checked)}
          />
          <span>Use every machine</span>
          <Show when={!props.isLeader && props.distributed}>
            <span class="tag">Needs a fleet leader</span>
          </Show>
        </label>

        <div class="row" style={{ gap: '6px' }}>
          <button
            type="button"
            class="btn btn-xs"
            disabled={!props.hasExport}
            onClick={() => props.onExport('csv')}
          >
            Export CSV
          </button>
          <button
            type="button"
            class="btn btn-xs"
            disabled={!props.hasExport}
            onClick={() => props.onExport('json')}
          >
            Export JSON
          </button>
          <Show when={props.isLive && props.canClearLive}>
            <button type="button" class="btn btn-xs" onClick={props.onClearLive}>
              Clear live
            </button>
          </Show>
          <button type="button" class="btn btn-xs btn-ghost" onClick={props.onReset}>
            Reset
          </button>
          <Show when={props.canSearch}>
            <button
              type="button"
              class="btn btn-xs"
              disabled={props.busy}
              onClick={props.onSearch}
            >
              {props.busy ? 'Searching…' : 'Search full copy'}
            </button>
          </Show>
        </div>
      </div>
    </div>
  );
}
