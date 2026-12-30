import { Show, type JSX } from 'solid-js';
import { fmtAgoNs, fmtDateTimeMs, type AlertEvent } from '../api';

/** One problem that is not fixed yet. */
export default function AlertLine(props: { alert: AlertEvent; children?: JSX.Element }) {
  const a = () => props.alert;
  return (
    <li class="alert-line">
      <span
        class={`dot ${a().muted_until_ms ? 'dot-muted' : a().severity === 'critical' ? 'dot-danger' : 'dot-warn'}`}
      />
      <div class="alert-text">
        <strong>{a().title}</strong>
        <span class="muted">{a().detail}</span>
        <span class="muted" title={fmtDateTimeMs(a().since_ms)}>
          Started {fmtAgoNs(a().since_ms * 1e6).toLowerCase()}
        </span>
      </div>
      <Show when={props.children}>
        <div class="row-nowrap">{props.children}</div>
      </Show>
    </li>
  );
}
