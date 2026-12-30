import { For, Show, createMemo } from 'solid-js';
import type { WorkerRow } from '../api';

/** Asks for a place: `group=NAME`, `worker=NAME`, `destination=NAME`, or empty for everything. */
export function askFor(query: URLSearchParams, place: string): void {
  const [kind, ...name] = place.split('=');
  if (name.length > 0) query.set(kind, name.join('='));
}

/** All machines, those of one group, or one machine. */
export default function PlaceSelect(props: {
  id: string;
  value: string;
  workers: WorkerRow[];
  /** Also machines that do not report now */
  silentToo?: boolean;
  /** Destinations to pick from as well */
  destinations?: string[];
  onPick: (place: string) => void;
}) {
  const groups = createMemo(() => {
    const all = new Map<string, string[]>();
    for (const w of props.workers) {
      if (!props.silentToo && w.status !== 'healthy') continue;
      all.set(w.group, [...(all.get(w.group) ?? []), w.worker_id]);
    }
    return [...all]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, ids]) => ({
        name,
        places: [
          { value: `group=${name}`, label: `All of ${name}` },
          ...ids.sort().map((id) => ({ value: `worker=${id}`, label: id })),
        ],
      }));
  });
  const option = (value: string, label: string) => (
    <option value={value} selected={props.value === value}>
      {label}
    </option>
  );
  return (
    <select
      id={props.id}
      class="select"
      onChange={(e) => props.onPick(e.currentTarget.value)}
    >
      {option('', 'All machines')}
      <For each={groups()}>
        {(group) => (
          <optgroup label={group.name}>
            <For each={group.places}>{(place) => option(place.value, place.label)}</For>
          </optgroup>
        )}
      </For>
      <Show when={props.destinations?.length}>
        <optgroup label="Destinations">
          <For each={props.destinations}>{(name) => option(`destination=${name}`, name)}</For>
        </optgroup>
      </Show>
    </select>
  );
}
