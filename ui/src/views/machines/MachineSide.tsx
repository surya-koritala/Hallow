import { For, Show } from 'solid-js';
import {
  fmtAgeMs,
  fmtBytes,
  fmtDateTimeNs,
  fmtNumber,
  type OpAmpAgentRow,
  type WorkerRow,
} from '../../api';
import { CopyButton } from '../../components/CodeView';
import { Setting, Side } from '../../components/ui';
import {
  collectorState,
  decodeOpAmpCapabilities,
  machineState,
  remoteConfigState,
  settingsVersionText,
} from '../../machines';
import { can, needs } from '../../session';

/** Details and actions for one Hallow machine in the side panel. */
export function MachineSide(props: {
  worker: WorkerRow;
  onShowLogs: (workerId: string) => void;
  onRemove: (worker: WorkerRow) => void;
  onClose: () => void;
}) {
  const w = () => props.worker;
  const state = () => machineState(w());
  const deliveryNote = () => {
    const parts: string[] = [];
    if (w().dest_failures > 0) parts.push(`${fmtNumber(w().dest_failures)} failed`);
    if (w().dest_dlq_written > 0) parts.push(`${fmtNumber(w().dest_dlq_written)} saved logs`);
    return parts.join(', ');
  };

  return (
    <Side
      title={w().worker_id}
      note={<span class={`dot ${state().dot}`} title={state().text} />}
      actions={
        <button
          type="button"
          class="btn btn-xs"
          onClick={() => props.onShowLogs(w().worker_id)}
        >
          Show its logs
        </button>
      }
      foot={
        w().status !== 'healthy' ? (
          <button
            type="button"
            class="btn btn-ghost btn-danger"
            disabled={!can('editor')}
            title={needs('editor')}
            onClick={() => props.onRemove(w())}
          >
            Remove
          </button>
        ) : undefined
      }
      onClose={props.onClose}
    >
      <Show when={w().last_reload_error}>
        <p class="alert-inline" role="alert">
          {w().last_reload_error}
        </p>
      </Show>
      <Show when={w().upgrade.state === 'failed' && w().upgrade.why}>
        <p class="alert-inline" role="alert">
          Update failed: {w().upgrade.why}
        </p>
      </Show>
      <Show when={w().upgrade.state === 'blocked' && w().upgrade.why}>
        <p class="note-warn">Cannot update from here: {w().upgrade.why}</p>
      </Show>

      <div class="card">
        <Setting title="State">
          <span class="row-nowrap">
            <span class={`dot ${state().dot}`} />
            <span>{state().text}</span>
          </span>
        </Setting>
        <Setting title="Group">
          <span>{w().group}</span>
        </Setting>
        <Setting title="Hallow version">
          <span class="num">{w().hallow_version}</span>
        </Setting>
        <Setting title="Settings">
          <span class="row-nowrap">
            <span>{settingsVersionText(w())}</span>
            <Show when={w().canary_assigned}>
              <span class="tag">Trial</span>
            </Show>
          </span>
        </Setting>
        <Setting title="Last seen">
          <span class="num muted">{fmtAgeMs(w().last_seen_age_ms)} ago</span>
        </Setting>
      </div>

      <div class="card">
        <Setting title="Logs received">
          <span class="num">{fmtNumber(w().logs_ingested)}</span>
        </Setting>
        <Show when={w().spans_ingested > 0}>
          <Setting title="Spans received">
            <span class="num">{fmtNumber(w().spans_ingested)}</span>
          </Setting>
        </Show>
        <Setting
          title="Sent to destinations"
          text={
            deliveryNote() ? (
              <span classList={{ bad: w().dest_failures > 0 }}>{deliveryNote()}</span>
            ) : undefined
          }
        >
          <span class="num">{fmtNumber(w().dest_events_sent)}</span>
        </Setting>
        <Setting title="Personal values hidden">
          <span class="num">{fmtNumber(w().pii_redactions)}</span>
        </Setting>
        <Setting title="Cores">
          <span class="num">{w().cpu_shards}</span>
        </Setting>
        <Setting
          title="Address"
          tall={Boolean(w().admin_url)}
          text={
            <Show when={w().admin_url} fallback="Not reported">
              <span class="machine-addr">{w().admin_url}</span>
            </Show>
          }
        >
          <Show when={w().admin_url}>
            <CopyButton text={() => w().admin_url} label="Copy address" />
          </Show>
        </Setting>
      </div>
    </Side>
  );
}

/** Details for one OpenTelemetry collector in the side panel. */
export function CollectorSide(props: { agent: OpAmpAgentRow; onClose: () => void }) {
  const a = () => props.agent;
  const state = () => collectorState(a());
  const rc = () => remoteConfigState(a().remote_config_status);
  const caps = () => decodeOpAmpCapabilities(a().capabilities);
  const osArch = () => [a().os_type, a().host_arch].filter(Boolean).join('/');
  const attrs = () => Object.entries(a().attributes ?? {});

  return (
    <Side
      title={a().service_name || 'otel-collector'}
      note={<span class={`dot ${state().dot}`} title={state().text} />}
      onClose={props.onClose}
    >
      <Show when={a().last_error}>
        <p class="alert-inline" role="alert">
          {a().last_error}
        </p>
      </Show>
      <Show when={a().remote_config_error}>
        <p class="alert-inline" role="alert">
          Settings error: {a().remote_config_error}
        </p>
      </Show>

      <div class="card">
        <Setting title="State">
          <span class="row-nowrap">
            <span class={`dot ${state().dot}`} />
            <span>{state().text}</span>
          </span>
        </Setting>
        <Show when={a().service_version}>
          <Setting title="Version">
            <span class="num">{a().service_version}</span>
          </Setting>
        </Show>
        <Show when={a().host_name || osArch()}>
          <Setting title="Host">
            <span class="num">{[a().host_name, osArch()].filter(Boolean).join(', ')}</span>
          </Setting>
        </Show>
        <Setting title="Remote settings">
          <span class={rc().cls}>{rc().label}</span>
        </Setting>
        <Show when={a().last_remote_config_hash}>
          <Setting title="Settings hash" tall text={<span class="machine-addr">{a().last_remote_config_hash}</span>} />
        </Show>
        <Show when={a().effective_config_bytes > 0}>
          <Setting title="Running settings size">
            <span class="num">{fmtBytes(a().effective_config_bytes)}</span>
          </Setting>
        </Show>
        <Setting title="Last seen" text={`Sequence ${a().sequence_num}, ${fmtDateTimeNs(a().last_seen_ns)}`}>
          <span class="num muted">{fmtAgeMs(a().last_seen_age_ms)} ago</span>
        </Setting>
      </div>

      <div class="card">
        <Setting title="Instance ID" tall text={<span class="machine-addr">{a().instance_uid}</span>}>
          <CopyButton text={() => a().instance_uid} label="Copy instance ID" />
        </Setting>
        <Setting title="Can do" tall>
          <div class="side-tags" title={`Bitmask 0x${a().capabilities.toString(16)}`}>
            <Show
              when={caps().length > 0}
              fallback={<span class="num muted">0x{a().capabilities.toString(16)}</span>}
            >
              <For each={caps()}>{(cap) => <span class="tag">{cap}</span>}</For>
            </Show>
          </div>
        </Setting>
      </div>

      <Show when={attrs().length > 0}>
        <div class="card">
          <For each={attrs()}>
            {([k, v]) => (
              <Setting title={k}>
                <span class="machine-addr">{v}</span>
              </Setting>
            )}
          </For>
        </div>
      </Show>
    </Side>
  );
}
