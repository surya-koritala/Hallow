import { isTable, readToml, sameToml, writeToml, type TomlTable, type TomlValue } from './toml.ts';

export type Path = readonly string[];

/** The value at `path`, such as ['pii', 'enabled'] */
export function valueAt(all: TomlTable, path: Path): TomlValue | undefined {
  let v: TomlValue | undefined = all;
  for (const key of path) v = isTable(v) ? v[key] : undefined;
  return v;
}

/** The same settings with another value at `path`. Without one, the setting goes away. */
export function withValue(all: TomlTable, path: Path, value: TomlValue | undefined): TomlTable {
  const [key, ...rest] = path;
  const { [key]: was, ...others } = all;
  if (rest.length > 0) {
    const inner = withValue(isTable(was) ? was : {}, rest, value);
    return Object.keys(inner).length > 0 || was !== undefined ? { ...all, [key]: inner } : others;
  }
  return value === undefined ? others : { ...all, [key]: value };
}

/** A change that is not saved yet */
export interface Edit {
  /** What it changes. A later change of the same takes its place. */
  id: string;
  /** The part of the settings where it was made */
  section: string;
  /** "Phone numbers turned on" */
  text: string;
  /** From the text of the settings to the text with the change */
  apply: (toml: string) => string;
}

/** The settings with all changes. */
export const applied = (toml: string, edits: Edit[]): string =>
  edits.reduce((text, edit) => edit.apply(text), toml);

/** The list with one more change. One that brings back what is saved takes itself out. */
export function withEdit(toml: string, edits: Edit[], edit: Edit): Edit[] {
  const others = edits.filter((e) => e.id !== edit.id);
  const before = applied(toml, others);
  const same = sameToml(readToml(before), readToml(edit.apply(before)));
  return same ? others : [...others, edit];
}

/** A setting, its new value, and what counts when the settings do not have it */
export type Put = [path: Path, value: TomlValue, usual: TomlValue];

/** One change of one or more values */
export function valueEdit(section: string, puts: Put[], text: string): Edit {
  return {
    id: puts.map(([path]) => path.join('.')).join(),
    section,
    text,
    apply: (toml) => {
      const before = readToml(toml);
      const after = puts.reduce((all, [path, value, usual]) => {
        const isUsual = JSON.stringify(value) === JSON.stringify(usual);
        return isUsual && valueAt(all, path) === undefined ? all : withValue(all, path, value);
      }, before);
      return after === before ? toml : writeToml(toml, after);
    },
  };
}

/** "2 changes" */
export const countText = (n: number): string => `${n} ${n === 1 ? 'change' : 'changes'}`;

interface Unit {
  unit: string;
  size: number;
}

/** An amount in whole numbers: "1536MiB" for 1.5 GiB. Older machines read nothing else, and no TiB. */
export function wholeAmount(amount: number, units: Unit[]): string {
  const known = units.filter((u) => u.unit !== 'TiB');
  const counted = known.map((u) => ({ ...u, count: Number((amount / u.size).toFixed(6)) }));
  const best = counted.findLast((u) => u.count >= 1 && Number.isInteger(u.count));
  return best ? `${best.count}${best.unit}` : `${Math.max(1, Math.round(counted[0].count))}${known[0].unit}`;
}

/** A time such as "10m" or "1h30m", in seconds. Nothing when it is not one. */
export function secondsOf(text: string): number | undefined {
  const size: Record<string, number> = { ms: 0.001, s: 1, m: 60, h: 3600, d: 86400 };
  let [rest, sum] = [text.trim(), 0];
  if (!rest) return undefined;
  while (rest) {
    const part = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)\s*/.exec(rest);
    if (!part) return undefined;
    sum += Number(part[1]) * size[part[2]];
    rest = rest.slice(part[0].length);
  }
  return sum;
}
