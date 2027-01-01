import { Show, createResource } from 'solid-js';
import { apiFetch, type HistoryChart } from '../../api';

const [W, H] = [110, 22];
/** Fewer points than this make no line. */
const FEW = 6;

/** What a destination got in the last 24 hours, as a thin line */
export default function Spark(props: { destination: string }) {
  const [chart] = createResource(
    () => props.destination,
    (name) =>
      apiFetch<HistoryChart>(`/api/v1/history?${new URLSearchParams({ range: '24h', destination: name })}`).catch(
        () => undefined,
      ),
  );
  const path = () => {
    const sent = (chart()?.sent ?? []).slice(0, -1);
    if (sent.filter((n) => n !== null).length < FEW) return '';
    const most = Math.max(1, ...sent.map((n) => n ?? 0));
    let [out, isOpen] = ['', false];
    sent.forEach((n, i) => {
      if (n === null) {
        isOpen = false;
        return;
      }
      const x = (i / Math.max(1, sent.length - 1)) * W;
      const y = H - 1 - (n / most) * (H - 2);
      out += `${isOpen ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`;
      isOpen = true;
    });
    return out;
  };
  return (
    <Show when={path()} fallback={<span class="muted">–</span>}>
      <svg class="spark" width={W} height={H} viewBox={`0 0 ${W} ${H}`} aria-hidden="true">
        <path d={path()} />
      </svg>
    </Show>
  );
}
