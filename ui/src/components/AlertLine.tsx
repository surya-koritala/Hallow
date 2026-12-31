import { Show, type JSX } from 'solid-js';
import { fmtAgoNs, fmtDateTimeMs, type AlertEvent } from '../api';

/** One problem that is not fixed yet. */
export default function AlertLine(props: { alert: AlertEvent; children?: JSX.Element }) {
  const a = () => props.alert;
  const dot = () =>
    a().muted_until_ms ? 'dot-muted' : a().severity === 'critical' ? 'dot-danger' : 'dot-warn';
  return (
    <li class="alert-line">
      <span class={`dot ${dot()}`} />
      <div class="alert-text">
        <span class="alert-title-text">{a().title}</span>
        <div class="alert-meta">
          <Show when={a().detail}>
            <span>{a().detail}</span>
          </Show>
          <span title={fmtDateTimeMs(a().since_ms)}>
            Started {fmtAgoNs(a().since_ms * 1e6).toLowerCase()}
          </span>
        </div>
      </div>
      <Show when={props.children}>
        <div class="row-nowrap">{props.children}</div>
      </Show>
    </li>
  );
}
