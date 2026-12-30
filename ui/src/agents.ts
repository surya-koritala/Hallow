import type { AgentUse, ModelPrice } from './api';
import type { Change, Settings } from './changes';
import { isTable, readToml, tablesIn, writeToml, type TomlTable, type TomlValue } from './toml.ts';

export type Sums = Omit<AgentUse, 'group' | 'service' | 'kind' | 'name'>;

/** Several uses as one: those of a service, or of a model everywhere. */
export interface Row extends Sums {
  id: string;
  name: string;
  group: string;
  service: string;
  /** How often agents ran */
  runs: number;
  /** How often a model was called */
  asked: number;
}

/** Add up what has the same id. The ones with the most calls come first. */
export function rowsOf(uses: AgentUse[], idOf: (u: AgentUse) => string): Row[] {
  const rows = new Map<string, Row>();
  for (const u of uses) {
    const id = idOf(u);
    const row = rows.get(id) ?? {
      ...{ id, name: u.name, group: u.group, service: u.service, runs: 0, asked: 0 },
      ...{ calls: 0, failed: 0, input: 0, cached: 0, output: 0, cost_usd: 0, time_ms: 0, loops: 0 },
    };
    rows.set(id, row);
    row.runs += u.kind === 'agent' ? u.calls : 0;
    row.asked += u.kind === 'model' ? u.calls : 0;
    row.calls += u.calls;
    row.failed += u.failed;
    row.input += u.input;
    row.cached += u.cached;
    row.output += u.output;
    row.cost_usd += u.cost_usd;
    row.time_ms += u.time_ms;
    row.loops += u.loops;
  }
  return [...rows.values()].sort((a, b) => b.calls - a.calls || a.name.localeCompare(b.name));
}

/** What a model costs, in dollars per million tokens, as it is typed. */
export interface PriceRow {
  model: string;
  input: string;
  cached: string;
  output: string;
}

const agentsIn = (settings: TomlTable): TomlTable =>
  isTable(settings.agents) ? settings.agents : {};

const typed = (v: TomlValue | null | undefined): string => (typeof v === 'number' ? String(v) : '');

export const asTyped = (p: Partial<ModelPrice>): PriceRow => ({
  model: p.model ?? '',
  input: typed(p.input),
  cached: typed(p.cached_input),
  output: typed(p.output),
});

export const pricesFrom = (answer: { prices: ModelPrice[] }): PriceRow[] =>
  answer.prices.map(asTyped);

/** The prices in the settings of a machine */
export const pricesIn = (configToml: string): PriceRow[] =>
  tablesIn(agentsIn(readToml(configToml)).prices).map(asTyped);

/** Rows that are complete, as prices */
export const readPrices = (rows: PriceRow[]) =>
  rows
    .filter((row) => row.model.trim() && row.input !== '' && row.output !== '')
    .map((row) => ({
      model: row.model.trim(),
      input: Number(row.input),
      ...(row.cached === '' ? {} : { cached_input: Number(row.cached) }),
      output: Number(row.output),
    }));

/** Whether a price is for a model. A `*` is any text. */
export function isFor(price: string, model: string): boolean {
  const parts = price.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`^${parts.join('.*')}$`, 'i').test(model);
}

export interface AgentSettings {
  enabled: boolean;
  sendOnce: boolean;
  /** Tell people when an agent makes the same call this often. 0 is never. */
  loopCalls: number;
}

export function agentSettings(configToml: string): AgentSettings {
  const now = agentsIn(readToml(configToml));
  return {
    enabled: now.enabled === true,
    sendOnce: now.send_once !== false,
    loopCalls: typeof now.loop_calls === 'number' ? now.loop_calls : 10,
  };
}

function withAgents(now: Settings, more: TomlTable): Change {
  const settings = readToml(now.config_toml);
  const next = { ...settings, agents: { ...agentsIn(settings), ...more } };
  return { mode: 'replace', config_toml: writeToml(now.config_toml, next) };
}

/** Only what is not already so is written, so that short settings stay short. */
export function withAgentSettings(now: Settings, want: AgentSettings): Change {
  const was = agentSettings(now.config_toml);
  return withAgents(now, {
    enabled: want.enabled,
    ...(want.enabled && want.sendOnce !== was.sendOnce ? { send_once: want.sendOnce } : {}),
    ...(want.enabled && want.loopCalls !== was.loopCalls ? { loop_calls: want.loopCalls } : {}),
  });
}

export const withPrices = (now: Settings, rows: PriceRow[]): Change =>
  withAgents(now, { prices: readPrices(rows) });

/** Dollars, with as many digits as it takes to see a small amount. */
export function fmtCost(usd: number): string {
  const digits = usd === 0 || usd >= 1000 ? 0 : usd < 0.1 ? 4 : 2;
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: digits,
    minimumFractionDigits: Math.min(2, digits),
  }).format(usd);
}
