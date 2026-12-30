import { createSignal } from 'solid-js';
import { createStore } from 'solid-js/store';
import { ApiError, openStream, type CapturedEvent } from './api';
import { askFor } from './components/PlaceSelect';

const MAX_SHOWN = 500;
const SHOW_EVERY_MS = 200;
const TRY_AGAIN_MS = 2000;

export interface LiveFilter {
  /** The machines, as `PlaceSelect` says it. */
  place: string;
  signal: string;
  service: string;
  severity: number;
  text: string;
}

/** How much a machine got in the last second, and whether more of it matched than it sent here. */
interface Rate {
  came_in: number;
  more: boolean;
}

export function queryOf(filter: LiveFilter): string {
  const query = new URLSearchParams();
  askFor(query, filter.place);
  if (filter.signal) query.set('signal', filter.signal);
  if (filter.service.trim()) query.set('service', filter.service.trim());
  if (filter.severity > 0) query.set('min_severity', String(filter.severity));
  if (filter.text.trim()) query.set('regex', filter.text.trim());
  return query.toString();
}

export type LiveLogs = ReturnType<typeof createLiveLogs>;

/** The live logs that someone watches. The list stays while other pages are open. */
export function createLiveLogs() {
  const [filter, setFilter] = createStore<LiveFilter>({
    place: '',
    signal: '',
    service: '',
    severity: 0,
    text: '',
  });
  const [isOn, setIsOn] = createSignal(false);
  const [events, setEvents] = createSignal<CapturedEvent[]>([]);
  const [selected, setSelected] = createSignal<CapturedEvent | null>(null);
  const [machines, setMachines] = createSignal({ running: 0, watched: 0 });
  const [rates, setRates] = createSignal<Record<string, Rate>>({});
  const [silent, setSilent] = createSignal<string[]>([]);
  /** Why there is nothing to see. */
  const [problem, setProblem] = createSignal('');
  let current: AbortController | null = null;

  function take(name: string, data: string, fresh: CapturedEvent[]) {
    const seen = JSON.parse(data);
    const worker: string = seen.worker ?? '';
    if (name === 'telemetry') {
      fresh.push(seen);
    } else if (name === 'rate') {
      setRates((all) => ({ ...all, [worker]: seen }));
      if (silent().includes(worker)) setSilent((all) => all.filter((id) => id !== worker));
    } else if (name === 'silent') {
      setRates(({ [worker]: _, ...others }) => others);
      setSilent((all) => [...all.filter((id) => id !== worker), worker].sort());
    } else if (name === 'machines') {
      setMachines(seen);
    }
  }

  async function follow(signal: AbortSignal) {
    const fresh: CapturedEvent[] = [];
    const show = window.setInterval(() => {
      if (fresh.length === 0) return;
      const newest = fresh.splice(0).reverse();
      setEvents((shown) => [...newest, ...shown].slice(0, MAX_SHOWN));
    }, SHOW_EVERY_MS);
    signal.addEventListener('abort', () => window.clearInterval(show));
    while (!signal.aborted) {
      setRates({});
      setSilent([]);
      setMachines({ running: 0, watched: 0 });
      try {
        const path = `/api/v1/capture/stream?${queryOf(filter)}`;
        await openStream(path, signal, (data, name) => {
          setProblem('');
          take(name, data, fresh);
        });
        if (!signal.aborted) setProblem('The connection was lost. Trying again.');
      } catch (err) {
        if (signal.aborted) return;
        // Trying again does not help when the answer is no.
        if (err instanceof ApiError && err.status < 500) {
          setProblem(err.message);
          return;
        }
        setProblem('There is no connection. Trying again.');
      }
      await new Promise((done) => setTimeout(done, TRY_AGAIN_MS));
    }
  }

  function stop() {
    current?.abort();
    current = null;
    setIsOn(false);
    setProblem('');
  }

  function start() {
    stop();
    current = new AbortController();
    setIsOn(true);
    void follow(current.signal);
  }

  function clear() {
    setEvents([]);
    setSelected(null);
  }

  return {
    filter,
    setFilter,
    isOn,
    events,
    selected,
    setSelected,
    machines,
    rates,
    silent,
    problem,
    start,
    stop,
    clear,
  };
}
