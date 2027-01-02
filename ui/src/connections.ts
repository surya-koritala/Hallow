import type { DestinationRow, StoppedDestination } from './api';
import type { Change, Settings } from './changes';
import {
  isTable,
  readToml,
  tablesIn,
  writeToml,
  type TomlTable,
  type TomlValue,
} from './toml.ts';

/** One place that logs go to, from all machines of a group that use it. */
export interface Connection {
  id: string;
  group: string;
  name: string;
  kind: string;
  endpoint: string;
  /** What each machine sent. Empty when it is stopped. */
  machines: DestinationRow[];
  events: number;
  bytes: number;
  /** On how many machines nothing gets through. */
  failing: number;
  /** What it said the last time something went wrong. */
  problem: string;
  /** Logs that are gone. */
  lost: number;
  /** Logs that could not be sent and wait to be sent again. */
  waiting: number;
  /** Logs that only went to the archive, because they are like others before them. */
  heldBack: number;
}

const NOTHING = {
  machines: [],
  events: 0,
  bytes: 0,
  failing: 0,
  problem: '',
  lost: 0,
  waiting: 0,
  heldBack: 0,
};

export function connectionsOf(
  rows: DestinationRow[],
  stopped: StoppedDestination[],
): Connection[] {
  const all = new Map<string, Connection>();
  for (const row of rows) {
    const { name, kind, group = '', endpoint = '' } = row;
    const id = JSON.stringify([group, name, kind, endpoint]);
    let c = all.get(id);
    if (!c) {
      c = { id, group, name, kind, endpoint, ...NOTHING, machines: [] };
      all.set(id, c);
    }
    c.machines.push(row);
    c.events += row.events_sent;
    c.bytes += row.bytes_sent;
    c.lost += row.lost;
    if (row.failing_ms > 0) c.failing += 1;
    if (row.problem && (row.failing_ms > 0 || !c.problem)) c.problem = row.problem;
    c.waiting += Math.max(0, row.dlq_written - row.dlq_replayed);
    c.heldBack += row.held_back;
  }
  const running = [...all.values()];
  const off = stopped
    .filter((s) => !running.some((c) => c.group === s.group && c.name === s.name))
    .map((s) => ({ id: `${s.group}/${s.name}`, ...s, ...NOTHING }));
  return [...running, ...off].sort(
    (a, b) => a.name.localeCompare(b.name) || a.group.localeCompare(b.group),
  );
}

/** Whether logs get through to it. */
export function healthText({ failing, machines }: Connection): string {
  if (failing === 0) return 'Working';
  const some = failing < machines.length ? ` from ${failing} of ${machines.length} machines` : '';
  return `Nothing gets through${some}`;
}

const listIn = (settings: TomlTable, key = 'destinations'): TomlTable[] =>
  isTable(settings.destinations) ? tablesIn(settings.destinations[key]) : [];

/** What the settings say about a destination. Nothing when only the machines' own files have it. */
export const entryIn = (from: Settings, name: string): TomlTable | undefined =>
  listIn(readToml(from.config_toml)).find((d) => d.name === name);

/** Settings with another entry for a destination. `null` takes it out. */
export function withEntry(from: Settings, name: string, entry: TomlTable | null): Change {
  const settings = readToml(from.config_toml);
  const list = listIn(settings).flatMap((d) => (d.name !== name ? [d] : entry ? [entry] : []));
  const { destinations: _, ...rest } = isTable(settings.destinations) ? settings.destinations : {};
  if (entry && !entryIn(from, name)) {
    list.push(entry);
    if (entry.enabled !== false) rest.enabled = true;
  }
  if (list.length > 0) {
    settings.destinations = { ...rest, destinations: list };
  } else if (Object.keys(rest).some((key) => key !== 'enabled')) {
    settings.destinations = rest;
  } else {
    delete settings.destinations;
  }
  return { mode: 'replace', config_toml: writeToml(from.config_toml, settings) };
}

/** Stop sending to a destination, or start again. */
export function switched(now: Settings, name: string, kind: string, on: boolean): Change {
  const entry = entryIn(now, name);
  if (!on) return withEntry(now, name, { ...(entry ?? { name, kind }), enabled: false });
  if (!entry) return withEntry(now, name, null);
  const { enabled: _, ...rest } = entry;
  // An entry with only a name switches off what the machines have in their own files.
  const isMark = Object.keys(rest).every((key) => key === 'name' || key === 'kind');
  return withEntry(now, name, isMark ? null : rest);
}

/** The values of `entry`, with what someone changed in a form from `before` to `after`. */
export function edited(entry: TomlTable, before: TomlTable, after: TomlTable): TomlTable {
  const out = { ...entry };
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (JSON.stringify(before[key]) === JSON.stringify(after[key])) continue;
    const [was, now, next] = [before[key], out[key], after[key]];
    if (isTable(now) && [was, next].every((v) => v === undefined || isTable(v))) {
      // What the form does not show in a table stays.
      const inner = edited(now, isTable(was) ? was : {}, isTable(next) ? next : {});
      if (Object.keys(inner).length > 0) out[key] = inner;
      else delete out[key];
    } else if (next === undefined) delete out[key];
    else out[key] = next;
    if (key === 'token_env') delete out.token;
    if (key === 'password_env') delete out.password;
  }
  // The form does not show an old key in `index`, which would count and not the new one.
  // (with a sign-in of its own, such as a bearer token, the token is for a proxy)
  const isNew = !entry.token && !entry.token_env && (out.token || out.token_env);
  const isKey = ['', 'auto', 'none', 'api_key'].includes(String(out.auth_mode ?? ''));
  if (entry.kind === 'pagerduty' && isNew && isKey) delete out.index;
  return out;
}

/** Which logs a connection gets. */
export interface Which {
  /** `kept` stands for routes that the form cannot show, and leaves them alone. */
  only: 'all' | 'errors' | 'services' | 'output' | 'kept';
  /** Services with commas between them, or the output of a rule. */
  names: string;
  /** Logs like others before them stay in the archive. */
  onlyNew: boolean;
}

const ALL: Which = { only: 'all', names: '', onlyNew: false };
export const KEPT: Which = { only: 'kept', names: '', onlyNew: false };

const ERRORS = 'severity >= 17';
const AS_IT_IS = 'as_it_is';
const isAll = (pattern: TomlValue | undefined) => ['', '*', undefined].includes(pattern as string);
const targets = (route: TomlTable) => (Array.isArray(route.targets) ? route.targets : []);
const leadsTo = (route: TomlTable, name: string) =>
  targets(route).includes(name) && (isAll(route.match_signal) || route.match_signal === 'logs');
const toEach = (route: TomlTable) =>
  targets(route).length === 1 || ['', 'fanout', undefined].includes(route.pool_mode as string);
const rulesIn = (settings: TomlTable, key = 'routes') =>
  isTable(settings.pipelines) ? tablesIn(settings.pipelines[key]) : [];

/** The outputs that the rules have. */
export const outputsIn = (from: Settings): string[] => [
  ...new Set(
    rulesIn(readToml(from.config_toml)).flatMap(({ output }) =>
      typeof output === 'string' && !['', 'null', 'default', 'next_rule'].includes(output) ? [output] : [],
    ),
  ),
];

/** What the settings say about the logs that a destination gets. */
export function whichLogs(from: Settings, name: string): Which {
  const settings = readToml(from.config_toml);
  const routes = listIn(settings, 'routes');
  if (routes.length === 0) return ALL;
  const mine = routes.filter((r) => leadsTo(r, name));
  const before = routes.slice(0, routes.indexOf(mine[0]));
  if (mine.length === 0 || !mine.every(toEach) || before.some((r) => r.final_route)) return KEPT;
  const onlyNew = mine[0].only_new === true;
  if (mine.some((r) => (r.only_new === true) !== onlyNew)) return KEPT;
  if (mine.some((r) => isAll(r.match_service) && isAll(r.match_output))) {
    return { ...ALL, onlyNew };
  }
  if (mine.every((r) => isAll(r.match_output))) {
    return { only: 'services', names: mine.map((r) => r.match_service).join(', '), onlyNew };
  }
  if (mine.length > 1 || !isAll(mine[0].match_service)) return KEPT;
  const names = String(mine[0].match_output);
  const rules = rulesIn(settings).filter((r) => r.output === names);
  const only = rules.length === 1 && rules[0].filter === ERRORS ? 'errors' : 'output';
  return { only, names, onlyNew };
}

/** The same in a few words. Nothing when it gets all logs. */
export function whichText({ only, names, onlyNew }: Which): string {
  const what = {
    all: '',
    errors: 'Only errors',
    services: `Only ${names}`,
    output: `Only ${names}`,
    kept: 'Own routes',
  }[only];
  return [what, onlyNew && (what ? 'only what is new' : 'Only what is new')].filter(Boolean).join(', ');
}

/** What happens to logs while a destination is down or too slow. */
export type Waiting = 'disk' | 'always' | 'slow' | 'drop';

export function waitingIn(entry: TomlTable): Waiting {
  const mode = String(entry.wal_mode ?? 'off').toLowerCase();
  if (mode === 'always') return 'always';
  if (mode === 'backpressure' || mode === 'on_backpressure') return 'disk';
  return entry.on_backpressure === 'drop' ? 'drop' : 'slow';
}

/** The settings for it. */
export function waitingLines(waiting: Waiting, space: string): string[] {
  if (waiting === 'slow') return [];
  if (waiting === 'drop') return ['on_backpressure = "drop"'];
  const mode = waiting === 'always' ? 'always' : 'on_backpressure';
  return [`wal_mode = "${mode}"`, `wal_max_bytes = "${space}"`];
}

/** Add a rule that names all errors, and say which name they have. */
function nameErrors(settings: TomlTable): string {
  const rules = isTable(settings.pipelines) ? settings.pipelines : {};
  const list = rulesIn(settings);
  const on = rules.enabled === true;
  if (!on && list.length > 0) {
    throw new Error('The rules in these settings are switched off. Switch them on under Rules first.');
  }
  const known = list.find((r) => r.filter === ERRORS && !['', 'null'].includes(String(r.output)));
  if (known) return String(known.output);
  const output = list.some((r) => r.output === 'errors') ? 'all_errors' : 'errors';
  const steps = rulesIn(settings, 'pipelines');
  settings.pipelines = {
    ...rules,
    enabled: true,
    // First, so that no other rule takes them before
    routes: [
      { name: output, filter: ERRORS, pipeline: AS_IT_IS, output, final_route: false },
      ...list,
    ],
    pipelines: steps.some((p) => p.name === AS_IT_IS) ? steps : [...steps, { name: AS_IT_IS }],
  };
  return output;
}

/** Take out what `nameErrors` added, when nothing asks for it any more. */
function forgetErrors(settings: TomlTable, output: string) {
  if (!isTable(settings.pipelines)) return;
  if (listIn(settings, 'routes').some((r) => r.match_output === output)) return;
  const routes = rulesIn(settings).filter(
    (r) => r.output !== output || r.filter !== ERRORS || r.pipeline !== AS_IT_IS,
  );
  const pipelines = rulesIn(settings, 'pipelines').filter(
    (p) => p.name !== AS_IT_IS || routes.some((r) => r.pipeline === AS_IT_IS),
  );
  if (routes.length + pipelines.length === 0) delete settings.pipelines;
  else settings.pipelines = { ...settings.pipelines, routes, pipelines };
}

const isForAll = (r: TomlTable) =>
  isAll(r.match_signal) &&
  isAll(r.match_service) &&
  isAll(r.match_output) &&
  toEach(r) &&
  r.only_new !== true;

/** The routes of `settings`, after `name` gets the logs of `which`. */
function routesFor(settings: TomlTable, name: string, which: Which): TomlTable[] {
  const others = listIn(settings).flatMap((d) => (d.name === name ? [] : [d.name]));
  let routes = listIn(settings, 'routes');
  const mine = routes.filter((r) => leadsTo(r, name));
  const signal = mine.length > 0 && mine.every((r) => r.match_signal === 'logs');
  // Without routes everything goes everywhere. With one, the others need one too.
  if (routes.length === 0 && others.length > 0) routes = [{ name: 'everything', targets: others }];
  routes = routes.flatMap((r) => {
    const rest = targets(r).filter((t) => t !== name);
    if (!leadsTo(r, name)) return [r];
    return rest.length > 0 ? [{ ...r, targets: rest }] : [];
  });

  let matches: TomlTable[] = [{}];
  if (which.only === 'errors') matches = [{ match_output: nameErrors(settings) }];
  if (which.only === 'output') matches = [{ match_output: which.names.trim() }];
  if (which.only === 'services') {
    const services = which.names.split(',').map((s) => s.trim());
    matches = services.filter(Boolean).map((match_service) => ({ match_service }));
  }
  const shared = which.only === 'all' && !which.onlyNew && !signal && routes.find(isForAll);
  if (shared) {
    routes = routes.map((r) => (r === shared ? { ...r, targets: [...targets(r), name] } : r));
  } else {
    const taken = new Set(routes.map((r) => r.name));
    const added = matches.map((match) => {
      let free = name;
      for (let n = 2; taken.has(free); n += 1) free = `${name}_${n}`;
      taken.add(free);
      return {
        name: free,
        ...(signal ? { match_signal: 'logs' } : {}),
        ...match,
        targets: [name],
        ...(which.onlyNew ? { only_new: true } : {}),
      };
    });
    // A final route keeps logs from the routes below it.
    routes = routes.some((r) => r.final_route) ? [...added, ...routes] : [...routes, ...added];
  }
  // One route with everything for everyone says the same as none.
  const none =
    routes.length === 1 &&
    isForAll(routes[0]) &&
    others.every((other) => targets(routes[0]).includes(other));
  return none ? [] : routes;
}

/** Settings in which the destination `name`, which was called `old`, gets the logs of `which`. */
export function withWhich(from: Settings, old: string, name: string, which: Which): Change {
  const settings = readToml(from.config_toml);
  const was = whichLogs(from, old);
  const renamed = (t: TomlValue) => (t === old ? name : t);
  const put = (routes: TomlTable[]) => {
    const { routes: _, ...rest } = isTable(settings.destinations) ? settings.destinations : {};
    settings.destinations = { ...rest, ...(routes.length > 0 ? { routes } : {}) };
  };
  put(listIn(settings, 'routes').map((r) => ({ ...r, targets: targets(r).map(renamed) })));
  const same =
    was.only === which.only &&
    was.onlyNew === which.onlyNew &&
    (was.only === 'errors' || was.names === which.names);
  if (which.only !== 'kept' && !same) put(routesFor(settings, name, which));
  if (was.only === 'errors') forgetErrors(settings, was.names);
  return { mode: 'replace', config_toml: writeToml(from.config_toml, settings) };
}
