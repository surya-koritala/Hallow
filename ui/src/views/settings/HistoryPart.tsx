import { For, Show, createResource, createSignal } from 'solid-js';
import {
  apiFetch,
  fmtDateTimeNs,
  type AuditQueryResponse,
  type AuditVerifyReport,
  type Role,
} from '../../api';
import { PartHead } from '../../components/ui';
import { roleTitle } from '../../session';

/** What the change log calls an action. */
const ACTIONS: Record<string, string> = {
  'auth.sign_in': 'Signed in',
  'auth.sign_out': 'Signed out',
  'auth.sign_out_all': 'Signed out everywhere',
  'auth.password': 'Changed their password',
  'user.add': 'Added a person',
  'user.change': 'Changed a person',
  'user.link': 'Made a sign-in link',
  'user.remove': 'Removed a person',
  'passkey.add': 'Added a passkey',
  'passkey.remove': 'Removed a passkey',
  'key.add': 'Added a key',
  'key.remove': 'Removed a key',
  'machines.access': 'Changed who may connect',
  'group.create': 'Made a group',
  'bundle.upload': 'Saved a version',
  'bundle.deploy': 'Sent a version',
  'bundle.rollback': 'Went back a version',
  'gitops.pull': 'Pulled from Git',
  'gitops.push': 'Pushed to Git',
  'connection.test': 'Tested a connection',
  'collector.test': 'Tested a source',
  'pipeline.preview': 'Tried rules',
  'pipeline.test': 'Tested rules',
  'logs.watch': 'Watched live logs',
  'dlq.replay': 'Sent saved logs again',
  'cold.replay': 'Sent archived logs again',
  'cold.search': 'Searched',
  'cold.search.save': 'Saved a search',
  'cold.search.delete': 'Removed a search',
  'cold.alerts.save': 'Saved an alert',
  'cold.alerts.delete': 'Removed an alert',
  'cold.alerts.evaluate': 'Checked an alert',
  'agents.prices': 'Changed the prices of models',
  'savings.price': 'Changed the price of a destination',
  'alerts.evaluate': 'Checked the alerts',
  'alerts.mute': 'Muted a problem',
  'alerts.channel.save': 'Saved an alert channel',
  'alerts.channel.remove': 'Removed an alert channel',
  'alerts.channel.test': 'Tested an alert channel',
  'machine.remove': 'Removed a machine',
  'upgrade.start': 'Upgraded machines',
  'upgrade.stop': 'Stopped an upgrade',
  refused: 'Tried something not allowed',
};

/** Who changed what, and proof that nobody changed this list */
export default function HistoryPart(props: { onNotify: (text: string, isError?: boolean) => void }) {
  const [who, setWho] = createSignal('');
  const [what, setWhat] = createSignal('');
  const [log, { refetch }] = createResource(
    () => ({ who: who(), what: what() }),
    async (asked) => {
      const query = new URLSearchParams({ limit: '100' });
      if (asked.who) query.set('actor', asked.who);
      if (asked.what) query.set('action', asked.what);
      try {
        return await apiFetch<AuditQueryResponse>(`/api/v1/audit?${query.toString()}`);
      } catch (err) {
        props.onNotify(err instanceof Error ? err.message : String(err), true);
        return undefined;
      }
    },
  );
  const [proof, { refetch: checkAgain }] = createResource(() =>
    apiFetch<AuditVerifyReport>('/api/v1/audit/verify').catch(() => undefined),
  );
  const entries = () => [...(log.latest?.entries ?? [])].reverse();

  return (
    <div class="part is-wide">
      <PartHead title="History" text="Everything that people, keys and Hallow itself changed." />
      <div class="filter-bar">
        <input
          type="search"
          class="input"
          style={{ 'inline-size': '220px' }}
          aria-label="Person or key"
          placeholder="Person or key"
          value={who()}
          onChange={(e) => setWho(e.currentTarget.value.trim())}
        />
        <select
          class="select"
          aria-label="Action"
          value={what()}
          onChange={(e) => setWhat(e.currentTarget.value)}
        >
          <option value="">All actions</option>
          <For each={Object.entries(ACTIONS)}>
            {([id, title]) => <option value={id}>{title}</option>}
          </For>
        </select>
        <button
          type="button"
          class="btn"
          onClick={() => {
            void refetch();
            void checkAgain();
          }}
        >
          Check again
        </button>
        <Show when={proof.latest}>
          {(p) => (
            <span class="row-nowrap" classList={{ bad: !p().valid }} title={p().head_hash}>
              <span class={`dot ${p().valid ? 'dot-ok' : 'dot-danger'}`} />
              {p().valid
                ? `${p().entries_checked} ${p().entries_checked === 1 ? 'entry' : 'entries'}, none changed afterwards`
                : `Entry ${p().broken_at_seq ?? '?'} was changed after it was written`}
            </span>
          )}
        </Show>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Time (UTC)</th>
                <th scope="col">Who</th>
                <th scope="col">What</th>
                <th scope="col">On</th>
                <th scope="col">Details</th>
              </tr>
            </thead>
            <tbody>
              <For
                each={entries()}
                fallback={
                  <tr>
                    <td colspan="5" class="empty">
                      {log.loading ? 'One moment…' : 'Nothing was changed yet.'}
                    </td>
                  </tr>
                }
              >
                {(e) => (
                  <tr title={`Entry ${e.seq}, ${e.entry_hash}`}>
                    <td class="num muted">{fmtDateTimeNs(e.timestamp_ns).replace('Z', '')}</td>
                    <td class="num">
                      {e.actor}{' '}
                      <Show when={!(e.action === 'auth.sign_in' && e.outcome === 'denied')}>
                        <span class="muted">{roleTitle(e.role as Role)}</span>
                      </Show>
                    </td>
                    <td>
                      <span class="row-nowrap">
                        {ACTIONS[e.action] ?? e.action}
                        <Show when={e.outcome === 'denied'}>
                          <span class="tag tag-warn">Refused</span>
                        </Show>
                      </span>
                    </td>
                    <td class="num">{e.resource}</td>
                    <td class="mono-trunc" title={e.details}>
                      {e.details}
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
