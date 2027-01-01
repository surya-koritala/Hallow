import { For, Show, createMemo, createResource, createSignal } from 'solid-js';
import { apiFetch, fmtDateTimeMs, fmtSpanMs, type AlertEvent } from '../api';
import { MUTES, whatWas } from '../alerts';
import AlertLine from '../components/AlertLine';
import { PageActions } from '../components/ui';
import { go } from '../nav';
import { can, needs } from '../session';
import '../styles/machines.css';

/** What is wrong now, and what was wrong in the last 30 days. */
export default function AlertsView(props: {
  onLeader: boolean;
  /** Problems that are not fixed yet */
  open: AlertEvent[];
  onChanged: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  // Read again when a problem comes or goes
  const now = createMemo(() => props.onLeader && `${props.open.map((a) => a.id).join(' ')} `);
  const [past] = createResource(
    now,
    async () => (await apiFetch<{ past: AlertEvent[] }>('/api/v1/alerts?past=1')).past,
  );
  const [busy, setBusy] = createSignal('');

  async function mute(a: AlertEvent, minutes: number) {
    setBusy(a.id);
    try {
      await apiFetch('/api/v1/alerts/mute', {
        method: 'POST',
        body: JSON.stringify({ id: a.id, minutes }),
      });
      props.onChanged();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy('');
    }
  }

  return (
    <>
      <PageActions>
        <Show when={props.onLeader}>
          <button type="button" class="btn" onClick={() => go('settings', 'channels')}>
            Who hears about it
          </button>
        </Show>
      </PageActions>

      <Show
        when={props.onLeader}
        fallback={
          <div class="card">
            <div class="setting">
              <div>
                <span class="setting-name">Alerts need a leader</span>
                <p class="setting-text">
                  Alerts are found when machines are managed by <code>hallow leader</code>.
                </p>
              </div>
            </div>
          </div>
        }
      >
        <section class="card alerts-open" aria-label="Open problems">
          <Show
            when={props.open.length > 0}
            fallback={
              <div class="setting">
                <div>
                  <span class="row-nowrap">
                    <span class="dot dot-ok" />
                    <span class="setting-name">Nothing is wrong right now.</span>
                  </span>
                </div>
              </div>
            }
          >
            <ul class="alert-list">
              <For each={props.open}>
                {(a) => (
                  <AlertLine alert={a}>
                    <Show
                      when={a.muted_until_ms}
                      fallback={
                        <select
                          class="select"
                          aria-label={`Mute: ${a.title}`}
                          disabled={!can('operator') || busy() === a.id}
                          title={needs('operator')}
                          onChange={(e) => {
                            const mins = Number(e.currentTarget.value);
                            e.currentTarget.value = '';
                            if (mins > 0) void mute(a, mins);
                          }}
                        >
                          <option value="">Mute</option>
                          <For each={MUTES}>
                            {(m) => <option value={m.minutes}>{m.title}</option>}
                          </For>
                        </select>
                      }
                    >
                      {(until) => (
                        <>
                          <span class="muted">
                            Muted by {a.muted_by} for {fmtSpanMs(until() - Date.now()) || '1 minute'}
                          </span>
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('operator') || busy() === a.id}
                            title={needs('operator')}
                            onClick={() => void mute(a, 0)}
                          >
                            Unmute
                          </button>
                        </>
                      )}
                    </Show>
                  </AlertLine>
                )}
              </For>
            </ul>
          </Show>
        </section>

        <h3 class="group-title">Last 30 days</h3>
        <section class="card" aria-label="Last 30 days">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">What was wrong</th>
                  <th scope="col">Group</th>
                  <th scope="col" class="cell-num">
                    Started (UTC)
                  </th>
                  <th scope="col" class="cell-num">
                    Lasted
                  </th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={past.latest ?? []}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        No problems in the last 30 days.
                      </td>
                    </tr>
                  }
                >
                  {(a) => (
                    <tr>
                      <th scope="row">
                        <div class="cell-long">
                          <div>{whatWas(a)}</div>
                          <Show when={a.detail}>
                            <div class="alerts-past-detail">{a.detail}</div>
                          </Show>
                        </div>
                      </th>
                      <td>{a.group}</td>
                      <td class="cell-num muted">
                        {fmtDateTimeMs(a.since_ms).replace('Z', '')}
                      </td>
                      <td class="cell-num">
                        {fmtSpanMs(a.ended_ms - a.since_ms) || 'Less than a minute'}
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>
      </Show>
    </>
  );
}
