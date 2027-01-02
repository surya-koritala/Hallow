import { readModel, newId, newStep, writeModel, type VisualModel } from './rules.ts';
import { tablesIn, readToml, writeToml, isTable } from './toml.ts';

export interface Price {
  per_gb: number;
  /** For a million logs */
  per_million: number;
}

/** What a destination gets in a day */
export interface Got {
  name: string;
  kind: string;
  logs: number;
  bytes: number;
  price: Price;
}

/** Logs that could be left out */
export interface Kind {
  what: 'health_checks' | 'static_files' | 'debug' | 'same_line';
  service: string;
  example: string;
  filter: string;
  logs: number;
  /** Bytes for each destination */
  to: Record<string, number>;
  /** Logs for each destination. A leader before 0.31.2 does not say it. */
  to_logs?: Record<string, number>;
}

export interface GroupSavings {
  group: string;
  machines: number;
  seconds: number;
  logs_a_day: number;
  bytes_a_day: number;
  archived: boolean;
  /** What the full copy takes. Machines before 0.31 do not say it. */
  archive_bytes_a_day?: number;
  destinations: Got[];
  kinds: Kind[];
}

const DAYS = 30;
/** What is left of a line that is thinned out */
export const KEEP_ONE_IN = 100;

export const hasPrice = (d: Got): boolean => d.price.per_gb > 0 || d.price.per_million > 0;

/** Dollars a month for so much a day */
const cost = (price: Price, logs: number, bytes: number): number =>
  DAYS * ((bytes / 1e9) * price.per_gb + (logs / 1e6) * price.per_million);

export const paid = (d: Got): number => cost(d.price, d.logs, d.bytes);

/** What it would cost more if all that comes in went there. Fields that rules add can make logs larger. */
export const saved = (g: GroupSavings, d: Got): number =>
  Math.max(0, cost(d.price, g.logs_a_day, g.bytes_a_day) - paid(d));

export interface Total {
  measured: boolean;
  /** The time it is about, in seconds */
  seconds: number;
  priced: boolean;
  saved: number;
  paid: number;
  /** The part of all logs that destinations get, by bytes */
  share: number;
}

export function totalOf(groups: GroupSavings[]): Total {
  const all = groups.flatMap((g) => g.destinations.map((d) => ({ g, d })));
  const sum = (of: (x: { g: GroupSavings; d: Got }) => number) => all.reduce((n, x) => n + of(x), 0);
  const most = sum(({ g }) => g.bytes_a_day);
  return {
    measured: groups.some((g) => g.seconds > 0 && g.logs_a_day > 0),
    seconds: Math.max(0, ...groups.map((g) => g.seconds)),
    priced: all.some(({ d }) => hasPrice(d)),
    saved: sum(({ g, d }) => saved(g, d)),
    paid: sum(({ d }) => paid(d)),
    share: most > 0 ? sum(({ d }) => d.bytes) / most : 0,
  };
}

export interface Idea {
  group: GroupSavings;
  kind: Kind;
  /** Dollars a month, as far as prices are known */
  money: number;
  /** Bytes a day, all destinations together */
  bytes: number;
}

const partOff = (kind: Kind): number => (kind.what === 'same_line' ? 1 - 1 / KEEP_ONE_IN : 1);

/** What could be left out, the most first */
export function ideasOf(groups: GroupSavings[]): Idea[] {
  const ideas = groups.flatMap((group) =>
    group.kinds.map((kind) => {
      const parts = group.destinations.filter((d) => kind.to[d.name] > 0);
      const logs = (d: Got) => kind.to_logs?.[d.name] ?? Math.min(kind.logs, d.logs);
      const money = parts.reduce((n, d) => n + cost(d.price, logs(d), kind.to[d.name]), 0);
      const bytes = parts.reduce((n, d) => n + kind.to[d.name], 0);
      return { group, kind, money: money * partOff(kind), bytes: bytes * partOff(kind) };
    }),
  );
  return ideas.filter((i) => i.bytes > 0).sort((a, b) => b.money - a.money || b.bytes - a.bytes);
}

const slug = (text: string): string =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 40) || 'logs';

const RULE_NAMES: Record<Kind['what'], (kind: Kind) => string> = {
  health_checks: () => 'drop-health-checks',
  static_files: () => 'drop-static-files',
  debug: (kind) => `drop-debug-${slug(kind.service)}`,
  same_line: (kind) => `thin-out-${slug(kind.service)}`,
};

/** Why a rule cannot be added to these settings */
export function whyNot(m: VisualModel): string | undefined {
  if (m.parseError) return 'These settings cannot be read. Look at them in Rules.';
  if (!m.pipelinesEnabled && m.routes.length > 0) {
    return 'There are rules, but they are switched off. Switch them on in Rules first.';
  }
  return undefined;
}

/** The settings with a rule for these logs before all others. */
export function withRule(text: string, kind: Kind): string {
  const m = readModel(text);
  const problem = whyNot(m);
  if (problem) throw new Error(problem);
  const taken = new Set([...m.routes, ...m.pipelines].map((x) => x.name));
  const first = RULE_NAMES[kind.what](kind);
  let name = first;
  for (let n = 2; taken.has(name); n += 1) name = `${first}-${n}`;
  const thins = kind.what === 'same_line';
  const step = newStep(thins ? 'sample' : 'drop_event');
  if (thins) step.values.rate = KEEP_ONE_IN;
  m.pipelinesEnabled = true;
  m.pipelines.push({ id: newId(), name, steps: [step] });
  // What is kept goes where the rules after it say, as before.
  const output = thins ? 'next_rule' : 'dropped';
  const then = thins ? 'changed' : 'stop';
  m.routes.unshift({ id: newId(), name, filter: kind.filter, pipeline: name, output, then });
  return writeToml(text, writeModel(m));
}

/** The settings of a machine with the price of a destination. */
export function withPrice(text: string, destination: string, price: Price): string {
  const all = readToml(text);
  const section = isTable(all.destinations) ? all.destinations : {};
  const list = tablesIn(section.destinations).map((d) => {
    if (d.name !== destination) return d;
    const { price_per_gb: _, price_per_million: __, ...rest } = d;
    return {
      ...rest,
      ...(price.per_gb > 0 && { price_per_gb: price.per_gb }),
      ...(price.per_million > 0 && { price_per_million: price.per_million }),
    };
  });
  return writeToml(text, { ...all, destinations: { ...section, destinations: list } });
}

// ============================================================================
// Words
// ============================================================================

const grouped = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });

const short = (n: number): string => (n >= 100 ? grouped.format(n) : String(Number(n.toPrecision(2))));

/** "14 million" */
export function countText(n: number): string {
  if (n >= 1e12) return `${short(n / 1e12)} trillion`;
  if (n >= 1e9) return `${short(n / 1e9)} billion`;
  if (n >= 1e6) return `${short(n / 1e6)} million`;
  if (n >= 1e4) return grouped.format(Math.round(n / 1e3) * 1e3);
  return grouped.format(n);
}

/** Decimal units, as bills have them */
export function sizeText(bytes: number): string {
  if (bytes >= 1e12) return `${short(bytes / 1e12)} TB`;
  if (bytes >= 1e9) return `${short(bytes / 1e9)} GB`;
  if (bytes >= 1e6) return `${short(bytes / 1e6)} MB`;
  return `${short(bytes / 1e3)} KB`;
}

/** "$18,400", or "$12.40" for small sums */
export function moneyText(usd: number): string {
  if (usd >= 1e7) return `$${short(usd / 1e6)} million`;
  if (usd >= 1000) return `$${grouped.format(Math.round(usd / 10) * 10)}`;
  if (usd >= 100) return `$${grouped.format(usd)}`;
  return `$${usd.toFixed(2)}`;
}

export const percentText = (part: number): string => {
  const percent = part * 100;
  if (percent > 0 && percent < 1) return 'less than 1%';
  if (percent > 99 && percent < 100) return 'more than 99%';
  return `${Math.round(percent)}%`;
};

/** "the last 3 hours" */
export function sinceText(seconds: number): string {
  if (seconds < 90) return 'the last minute';
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `the last ${minutes} minutes`;
  return `the last ${Math.round(minutes / 60)} hours`;
}

export function kindTitle(kind: Kind): string {
  if (kind.what === 'health_checks') return 'Health checks';
  if (kind.what === 'static_files') return 'Pictures, styles and scripts';
  if (kind.what === 'debug') return `Debug logs from ${kind.service || 'a service without a name'}`;
  return `The same line, ${countText(kind.logs)} times a day`;
}

const NOTES: Record<Kind['what'], string> = {
  health_checks: 'Only those that went fine',
  static_files: 'Only files that were found',
  debug: 'Written for developers',
  same_line: 'Only its numbers change',
};
export const kindNote = (kind: Kind): string =>
  kind.what === 'same_line' && kind.service ? `${NOTES.same_line}, from ${kind.service}` : NOTES[kind.what];

/** What the page says, to send to someone. */
export function reportText(groups: GroupSavings[], nameOf: (d: Got) => string): string {
  const total = totalOf(groups);
  const lines = groups.flatMap((g) =>
    g.destinations.map((d) => {
      const part = g.bytes_a_day > 0 ? percentText(d.bytes / g.bytes_a_day) : '0%';
      const size = `${nameOf(d)} gets ${sizeText(d.bytes)} of ${sizeText(g.bytes_a_day)} a day (${part})`;
      if (!hasPrice(d)) return `- ${size}`;
      return `- ${size}. It costs ${moneyText(paid(d))} a month, and ${moneyText(saved(g, d))} less than all of it.`;
    }),
  );
  const ideas = ideasOf(groups).map(({ kind, money, bytes }) => {
    const much = money > 0 ? `${moneyText(money)} a month` : `${sizeText(bytes)} a day`;
    return `- ${kindTitle(kind)}: ${much}`;
  });
  return [
    total.priced
      ? `Hallow saves ${moneyText(total.saved)} a month on logs.`
      : `Hallow keeps ${percentText(Math.max(0, 1 - total.share))} of the logs out of paid tools.`,
    `Measured over ${sinceText(total.seconds)}, compared with sending every log.`,
    '',
    ...lines,
    ...(ideas.length > 0 ? ['', 'This could go too:', ...ideas] : []),
  ].join('\n');
}
