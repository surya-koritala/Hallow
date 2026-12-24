import { For, Show, createSignal, createEffect } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  fmtUsd,
  type PreviewInputEvent,
  type PreviewReport,
} from '../api';

const PRESET_PII_AND_DROP = `[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_ssn = true
detect_credit_card = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-healthchecks"
filter = 'body contains "/healthz" || body contains "healthcheck"'
pipeline = "drop_noise"
output = "null"

[[pipelines.routes]]
name = "parse-and-redact"
filter = 'true'
pipeline = "clean_siem"
output = "siem"

[[pipelines.pipelines]]
name = "drop_noise"
steps = [
  { type = "filter", expr = "false", drop_on_false = true }
]

[[pipelines.pipelines]]
name = "clean_siem"
steps = [
  { type = "parse_json" },
  { type = "drop_fields", fields = ["debug_blob", "raw_headers"] },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
`;

const PRESET_OCSF = `[pipelines]
enabled = true

[[pipelines.routes]]
name = "ocsf-security"
filter = 'true'
pipeline = "to_ocsf"
output = "secops"

[[pipelines.pipelines]]
name = "to_ocsf"
steps = [
  { type = "parse_json" },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "serialize_json" }
]
`;

const DEFAULT_SAMPLE_EVENTS: PreviewInputEvent[] = [
  {
    service: 'edge-gateway',
    severity: 9,
    body: 'GET /healthz 200 OK latency_ms=1',
  },
  {
    service: 'checkout-api',
    severity: 17,
    body: JSON.stringify({
      event: 'payment_failed',
      user: 'alice@example.com',
      order_id: 'ord_91827',
      debug_blob: 'verbose-stack-context-padding-'.repeat(6),
    }),
  },
  {
    service: 'auth-service',
    severity: 13,
    body: JSON.stringify({
      event: 'mfa_retry',
      user: 'bob@example.com',
      src_ip: '198.51.100.14',
      raw_headers: 'x-internal-trace-dump-'.repeat(5),
    }),
  },
];

interface PreviewViewProps {
  seededEvents: () => PreviewInputEvent[];
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function PreviewView(props: PreviewViewProps) {
  const [configToml, setConfigToml] = createSignal(PRESET_PII_AND_DROP);
  const [eventsJson, setEventsJson] = createSignal(
    JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2),
  );
  const [costPerGb, setCostPerGb] = createSignal(2.5);
  const [dailyGb, setDailyGb] = createSignal(1000);
  const [iterations, setIterations] = createSignal(25);
  const [loading, setLoading] = createSignal(false);
  const [report, setReport] = createSignal<PreviewReport | null>(null);
  const [error, setError] = createSignal<string | null>(null);

  createEffect(() => {
    const incoming = props.seededEvents();
    if (incoming.length > 0) {
      setEventsJson(JSON.stringify(incoming, null, 2));
    }
  });

  async function runPreview() {
    setLoading(true);
    setError(null);
    try {
      const parsed = JSON.parse(eventsJson());
      if (!Array.isArray(parsed)) {
        throw new Error('Sample events must be a JSON array');
      }
      const res = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: configToml(),
          events: parsed,
          use_captured: parsed.length === 0,
          cost_per_gb_usd: costPerGb(),
          daily_gb: dailyGb(),
          iterations: iterations(),
        }),
      });
      setReport(res);
      props.onNotify(
        `Previewed ${res.events_in} events: ${res.bytes_saved_pct.toFixed(1)}% byte reduction (${fmtUsd(res.estimated_annual_savings_usd)}/yr est.)`,
      );
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      props.onNotify(msg, true);
    } finally {
      setLoading(false);
    }
  }

  const maxStageNs = () => {
    const r = report();
    if (!r) return 1;
    return Math.max(1, r.avg_tape_load_ns, r.avg_pipeline_ns, r.avg_pii_ns);
  };

  return (
    <>
      <div class="page-header">
        <div>
          <h1 id="main-heading" class="page-title" tabindex="-1">
            Pipeline Preview &amp; Profiler
          </h1>
          <p class="page-subtitle">
            Test candidate TOML rules on real telemetry with side-by-side diffs, nanosecond stage timing, and annual bill savings.
          </p>
        </div>
        <div class="row-inline">
          <button
            type="button"
            class="btn btn-sm"
            onClick={() => setConfigToml(PRESET_PII_AND_DROP)}
          >
            Preset: PII + Drop Noise
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onClick={() => setConfigToml(PRESET_OCSF)}
          >
            Preset: OCSF Normalize
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={loading()}
            onClick={() => void runPreview()}
          >
            {loading() ? 'Profiling…' : 'Run Live Preview'}
          </button>
        </div>
      </div>

      <Show when={error()}>
        {(err) => (
          <div class="status-banner status-error" role="alert">
            {err()}
          </div>
        )}
      </Show>

      <div class="split-grid">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">Candidate Policy TOML</h2>
            <span class="badge badge-info">Zero-alloc bytecode VM</span>
          </div>
          <div class="field">
            <label for="preview-toml">Pipeline &amp; PII Rules (`[pipelines]`, `[pii]`)</label>
            <textarea
              id="preview-toml"
              class="textarea code-input"
              rows={15}
              value={configToml()}
              onInput={(e) => setConfigToml(e.currentTarget.value)}
            />
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">Sample Telemetry &amp; Economics</h2>
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => setEventsJson(JSON.stringify(DEFAULT_SAMPLE_EVENTS, null, 2))}
            >
              Reset Samples
            </button>
          </div>
          <div class="toolbar">
            <div class="field">
              <label for="cost-per-gb">Ingest Cost ($/GB)</label>
              <input
                id="cost-per-gb"
                class="input"
                type="number"
                step="0.25"
                min="0"
                value={costPerGb()}
                onInput={(e) => setCostPerGb(Number(e.currentTarget.value) || 0)}
              />
            </div>
            <div class="field">
              <label for="daily-gb">Fleet Volume (GB/day)</label>
              <input
                id="daily-gb"
                class="input"
                type="number"
                step="100"
                min="0"
                value={dailyGb()}
                onInput={(e) => setDailyGb(Number(e.currentTarget.value) || 0)}
              />
            </div>
            <div class="field">
              <label for="profile-iters">Profiler Iterations</label>
              <input
                id="profile-iters"
                class="input"
                type="number"
                min="1"
                max="500"
                value={iterations()}
                onInput={(e) => setIterations(Number(e.currentTarget.value) || 1)}
              />
            </div>
          </div>
          <div class="field">
            <label for="preview-events">Events JSON Array</label>
            <textarea
              id="preview-events"
              class="textarea code-input"
              rows={11}
              value={eventsJson()}
              onInput={(e) => setEventsJson(e.currentTarget.value)}
            />
          </div>
        </section>
      </div>

      <Show when={report()}>
        {(r) => (
          <>
            <div class="kpi-grid">
              <div class="card">
                <span class="kpi-label">Est. Annual Savings</span>
                <span class="kpi-value" style="color: var(--ok)">
                  {fmtUsd(r().estimated_annual_savings_usd)}/yr
                </span>
                <span class="kpi-meta">
                  At ${r().cost_per_gb_usd.toFixed(2)}/GB · {r().daily_gb.toLocaleString()} GB/day
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">Payload Reduction</span>
                <span class="kpi-value">{r().bytes_saved_pct.toFixed(1)}%</span>
                <span class="kpi-meta">
                  {fmtBytes(r().bytes_in)} → {fmtBytes(r().bytes_out)}
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">Events Dropped</span>
                <span class="kpi-value">
                  {r().events_dropped} / {r().events_in}
                </span>
                <span class="kpi-meta">
                  {r().drop_pct.toFixed(1)}% dropped · {r().pii_redactions_total} PII redacted
                </span>
              </div>
              <div class="card">
                <span class="kpi-label">Single-Core Speed</span>
                <span class="kpi-value">
                  {fmtNumber(r().estimated_single_core_eps)}/s
                </span>
                <span class="kpi-meta">Avg {r().avg_total_ns.toLocaleString()} ns / event</span>
              </div>
            </div>

            <section class="card">
              <div class="card-header">
                <h2 class="card-title">Nanosecond Stage Profiler</h2>
                <span class="muted">Averaged across {iterations()} executions per event</span>
              </div>
              <div class="bar-row">
                <span>Tape Load</span>
                <div class="bar-track">
                  <div
                    class="bar-fill"
                    style={{
                      'inline-size': `${Math.max(4, (r().avg_tape_load_ns / maxStageNs()) * 100)}%`,
                    }}
                  />
                </div>
                <span class="num-cell">{r().avg_tape_load_ns.toLocaleString()} ns</span>
              </div>
              <div class="bar-row">
                <span>Pipeline VM</span>
                <div class="bar-track">
                  <div
                    class="bar-fill"
                    style={{
                      'inline-size': `${Math.max(4, (r().avg_pipeline_ns / maxStageNs()) * 100)}%`,
                    }}
                  />
                </div>
                <span class="num-cell">{r().avg_pipeline_ns.toLocaleString()} ns</span>
              </div>
              <div class="bar-row">
                <span>PII Firewall</span>
                <div class="bar-track">
                  <div
                    class="bar-fill"
                    style={{
                      'inline-size': `${Math.max(4, (r().avg_pii_ns / maxStageNs()) * 100)}%`,
                    }}
                  />
                </div>
                <span class="num-cell">{r().avg_pii_ns.toLocaleString()} ns</span>
              </div>
            </section>

            <section class="card">
              <div class="card-header">
                <h2 class="card-title">Before / After Event Diffs</h2>
                <span class="muted">{r().diffs.length} events evaluated</span>
              </div>
              <For each={r().diffs}>
                {(d) => (
                  <article class="diff-card">
                    <div class="card-header">
                      <div class="row-inline">
                        <strong>Event #{d.index + 1}</strong>
                        <span class="badge badge-muted">{d.before_service}</span>
                        <Show
                          when={d.dropped}
                          fallback={
                            <span class="badge badge-ok">
                              KEPT ({fmtBytes(d.before_bytes)} → {fmtBytes(d.after_bytes)})
                            </span>
                          }
                        >
                          <span class="badge badge-warn">DROPPED (100% cut)</span>
                        </Show>
                        <Show when={d.pii_redactions > 0}>
                          <span class="badge badge-info">
                            {d.pii_redactions} PII redacted
                          </span>
                        </Show>
                      </div>
                      <span class="muted num-cell">{d.total_ns.toLocaleString()} ns</span>
                    </div>
                    <div class="diff-cols">
                      <div>
                        <p class="muted">Before</p>
                        <pre class="code-block">{d.before_body}</pre>
                      </div>
                      <div>
                        <p class="muted">
                          After {d.outputs.length > 0 ? `→ [${d.outputs.join(', ')}]` : ''}
                        </p>
                        <pre class="code-block">
                          {d.dropped ? '(dropped before hot destination)' : d.after_body}
                        </pre>
                      </div>
                    </div>
                  </article>
                )}
              </For>
            </section>
          </>
        )}
      </Show>
    </>
  );
}
