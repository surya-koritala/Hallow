import { For, Show, createMemo } from 'solid-js';
import { fmtNumber, type ArchiveUse } from '../../api';
import { ConnectorIcon, getConnectorInfo, iconOf } from '../../components/ConnectorIcon';
import { healthText, type Connection } from '../../connections';
import { rateCell, type ActiveSource, type FullCopyInfo } from '../../sources';

interface Props {
  sources: ActiveSource[];
  connections: Connection[];
  gets: Record<string, string>;
  rates: Record<string, number | null>;
  fullCopy: FullCopyInfo;
  archives: ArchiveUse[];
  inRate: number | null;
  eventsReceived: number;
  multiGroup: boolean;
  filter: string;
  selectedSourceKey: string;
  selectedConnectionId: string;
  onSelectSource: (source: ActiveSource) => void;
  onSelectConnection: (conn: Connection) => void;
  onOpenFullCopy: () => void;
}

function destDot(c: Connection): { cls: string; label: string } {
  if (c.machines.length === 0) return { cls: 'dot-muted', label: 'Stopped' };
  if (c.failing > 0) return { cls: 'dot-danger', label: healthText(c) };
  if (c.waiting > 0 || c.lost > 0) {
    const parts = [
      c.waiting > 0 ? `${fmtNumber(c.waiting)} saved` : '',
      c.lost > 0 ? `${fmtNumber(c.lost)} lost` : '',
    ].filter(Boolean);
    return { cls: 'dot-warn', label: parts.join(', ') };
  }
  return { cls: 'dot-ok', label: 'Working' };
}

/** The two short tables on Connections: "Logs come from" and "They go to". */
export default function Tables(props: Props) {
  const q = () => props.filter.trim().toLowerCase();

  const filteredSources = createMemo(() => {
    const term = q();
    if (!term) return props.sources;
    return props.sources.filter((s) =>
      `${s.name} ${s.address} ${s.connectorId} ${s.group}`.toLowerCase().includes(term),
    );
  });

  const filteredDestinations = createMemo(() => {
    const term = q();
    if (!term) return props.connections;
    return props.connections.filter((c) => {
      const info = getConnectorInfo(c.kind, c.endpoint);
      const what = props.gets[c.id] || 'Everything';
      return `${c.name} ${info.name} ${c.kind} ${c.endpoint} ${c.group} ${what}`
        .toLowerCase()
        .includes(term);
    });
  });

  const machines = () => props.archives.reduce((sum, a) => sum + a.machines, 0);
  const keepAll = () => props.archives.reduce((sum, a) => sum + a.keep_all, 0);
  const fullCopyOn = () => props.fullCopy.enabled || keepAll() > 0;

  const showFullCopy = createMemo(() => {
    const term = q();
    if (!term) return true;
    return `full copy archive storage everything ${props.fullCopy.destination}`
      .toLowerCase()
      .includes(term);
  });

  const fullCopyDot = () => {
    if (!fullCopyOn()) return { cls: 'dot-muted', label: 'Off' };
    if (machines() > 0 && keepAll() < machines()) {
      return {
        cls: 'dot-warn',
        label: `On ${keepAll()} of ${machines()} machines`,
      };
    }
    return { cls: 'dot-ok', label: 'Working' };
  };

  const fullCopyRate = () =>
    fullCopyOn()
      ? rateCell(props.inRate, props.eventsReceived, false)
      : { text: '–', title: 'Off' };

  return (
    <>
      <section class="conn-section" aria-labelledby="conn-sources-head">
        <h2 id="conn-sources-head" class="conn-heading">
          Logs come from
        </h2>
        <div class="card">
          <div class="table-wrap">
            <table class="conn-table">
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Address</th>
                  <th scope="col" class="cell-num">
                    Logs a second
                  </th>
                  <th scope="col" class="cell-num conn-dot-col">
                    <span class="sr-only">Status</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={filteredSources()}
                  fallback={
                    <tr>
                      <td colspan="4" class="muted">
                        {q()
                          ? `No source matches "${props.filter.trim()}".`
                          : props.multiGroup || props.archives.some((a) => a.name)
                            ? 'None are set here. Machines can have some in their own files.'
                            : 'None are switched on yet.'}
                      </td>
                    </tr>
                  }
                >
                  {(s) => (
                    <tr
                      class="is-link"
                      aria-selected={props.selectedSourceKey === s.key}
                      onClick={() => props.onSelectSource(s)}
                    >
                      <th scope="row">
                        <button type="button" class="conn-row-btn">
                          <ConnectorIcon kind={s.connectorId} size={20} />
                          <span class="conn-row-name">{s.name}</span>
                          <Show when={props.multiGroup && s.group}>
                            <span class="conn-group-note">{s.group}</span>
                          </Show>
                        </button>
                      </th>
                      <td class="muted conn-addr" title={s.address}>
                        {s.address || '–'}
                      </td>
                      <td class="cell-num muted">–</td>
                      <td class="cell-num">
                        <span class="dot dot-ok" title="On" aria-label="On" />
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section class="conn-section" aria-labelledby="conn-dests-head">
        <h2 id="conn-dests-head" class="conn-heading">
          They go to
        </h2>
        <div class="card">
          <div class="table-wrap">
            <table class="conn-table">
              <thead>
                <tr>
                  <th scope="col">Tool</th>
                  <th scope="col">It gets</th>
                  <th scope="col" class="cell-num">
                    Logs a second
                  </th>
                  <th scope="col" class="cell-num conn-dot-col">
                    <span class="sr-only">Status</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <Show
                  when={filteredDestinations().length > 0 || showFullCopy()}
                  fallback={
                    <tr>
                      <td colspan="4" class="muted">
                        No tool matches "{props.filter.trim()}".
                      </td>
                    </tr>
                  }
                >
                  <For each={filteredDestinations()}>
                    {(c) => {
                      const stopped = () => c.machines.length === 0;
                      const dot = () => destDot(c);
                      const rate = () => rateCell(props.rates[c.id], c.events, stopped());
                      return (
                        <tr
                          class="is-link"
                          aria-selected={props.selectedConnectionId === c.id}
                          onClick={() => props.onSelectConnection(c)}
                        >
                          <th scope="row">
                            <button type="button" class="conn-row-btn">
                              <ConnectorIcon kind={iconOf(c.kind, c.endpoint)} size={20} />
                              <span class="conn-row-name">{c.name}</span>
                              <Show when={props.multiGroup && c.group}>
                                <span class="conn-group-note">{c.group}</span>
                              </Show>
                            </button>
                          </th>
                          <td class="muted">
                            {stopped() ? 'Stopped' : props.gets[c.id] || 'Everything'}
                          </td>
                          <td class="cell-num" title={rate().title}>
                            {rate().text}
                          </td>
                          <td class="cell-num">
                            <span
                              class={`dot ${dot().cls}`}
                              title={dot().label}
                              aria-label={dot().label}
                            />
                          </td>
                        </tr>
                      );
                    }}
                  </For>

                  <Show when={showFullCopy()}>
                    <tr class="is-link" onClick={() => props.onOpenFullCopy()}>
                      <th scope="row">
                        <button type="button" class="conn-row-btn">
                          <ConnectorIcon kind={props.fullCopy.icon} size={20} />
                          <span class="conn-row-name">Full copy</span>
                        </button>
                      </th>
                      <td class="muted">{fullCopyOn() ? 'Everything' : 'Off'}</td>
                      <td class="cell-num" title={fullCopyRate().title}>
                        {fullCopyRate().text}
                      </td>
                      <td class="cell-num">
                        <span
                          class={`dot ${fullCopyDot().cls}`}
                          title={fullCopyDot().label}
                          aria-label={fullCopyDot().label}
                        />
                      </td>
                    </tr>
                  </Show>
                </Show>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </>
  );
}
