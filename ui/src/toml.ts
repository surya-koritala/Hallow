import { parse, patch, stringify } from '@decimalturn/toml-patch';

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export interface TomlTable {
  [key: string]: TomlValue;
}

/** Read settings. Throws an error with the line and a reason when they are not valid TOML. */
export const readToml = (text: string): TomlTable => parse(text) as TomlTable;

export const isTable = (v: TomlValue | undefined): v is TomlTable =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** The tables in a list. */
export const tablesIn = (v: TomlValue | undefined): TomlTable[] =>
  Array.isArray(v) ? v.filter(isTable) : [];

function sorted(v: TomlValue): TomlValue {
  if (Array.isArray(v)) return v.map(sorted);
  if (!isTable(v)) return v;
  return Object.fromEntries(
    Object.keys(v)
      .sort()
      .map((key) => [key, sorted(v[key])]),
  );
}

/** Whether two settings say the same, in whatever order. */
export const sameToml = (a: TomlTable, b: TomlTable): boolean =>
  JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

/** One value on one line. */
const inline = (v: TomlValue): string => stringify({ v }, { inlineTableStart: 0 }).slice(4).trimEnd();

/** 'service == "x"' is easier to read than "service == \"x\"". */
const readable = (text: string, before = ''): string =>
  text.replace(/\b((?:filter|expr) = )"((?:[^"\\\n]|\\")*)"/g, (was, key, inner) =>
    inner.includes('\\"') && !inner.includes("'") && !before.includes(was)
      ? `${key}'${inner.replaceAll('\\"', '"')}'`
      : was,
  );

/** The lines of an entry, with one line for each step. */
const lines = (entry: TomlTable): string[] =>
  Object.entries(entry).flatMap(([key, v]) =>
    key === 'steps' && Array.isArray(v) && v.length > 0
      ? ['steps = [', ...v.map((step) => `  ${readable(inline(step))},`), ']']
      : [readable(`${key} = ${inline(v)}`)],
  );

/** A `[table]` or an entry of a list, with the comment above it. */
interface Block {
  path: string;
  lines: string[];
}

function blocksOf(text: string): Block[] {
  if (!text.trim()) return [];
  const blocks: Block[] = [{ path: '', lines: [] }];
  for (const line of text.trimEnd().split('\n')) {
    const path = line.match(/^\s*\[{1,2}\s*([\w.-]+)\s*\]{1,2}\s*(?:#.*)?$/)?.[1];
    const last = blocks[blocks.length - 1].lines;
    if (path === undefined) {
      last.push(line);
      continue;
    }
    let above = last.length;
    while (above > 0 && last[above - 1].trimStart().startsWith('#')) above -= 1;
    blocks.push({ path, lines: [...last.splice(above), line] });
  }
  return blocks;
}

const LISTS = [
  ['agents', 'prices'],
  ['pipelines', 'routes'],
  ['pipelines', 'pipelines'],
  ['destinations', 'destinations'],
  ['destinations', 'routes'],
];

const nameOf = (entry: TomlTable | undefined) => entry?.name ?? entry?.model;

/** Put named entries where they are in `next`: new ones in, others out, and in the same order. */
function arrange(text: string, next: TomlTable): string {
  const now = readToml(text);
  let blocks = blocksOf(text);
  const follows = new Map(blocks.map((block, i) => [block, blocks[i + 1]]));
  for (const [section, value] of Object.entries(next)) {
    if (isTable(value) && !(section in now)) {
      blocks.push({ path: section, lines: [`[${section}]`, ''] });
    }
  }
  for (const [section, key] of LISTS) {
    const entries = (from: TomlTable) => (isTable(from[section]) ? tablesIn(from[section][key]) : []);
    const [had, want] = [entries(now), entries(next)];
    const same = had.filter((entry, i) => nameOf(entry) === nameOf(want[i])).length;
    const path = `${section}.${key}`;
    const groups: Block[][] = [];
    for (const block of blocks) {
      if (block.path === path) groups.push([block]);
      else if (block.path.startsWith(`${path}.`)) groups[groups.length - 1]?.push(block);
    }
    // Entries that are written in another way, or that only have other values
    if (groups.length !== had.length || (had.length === want.length && same > 0)) continue;
    const left = had.map((entry, i) => ({ entry, group: groups[i] }));
    const sorted = want.flatMap((entry) => {
      const i = left.findIndex((l) => nameOf(l.entry) === nameOf(entry));
      if (i >= 0) return left.splice(i, 1)[0].group;
      return [{ path, lines: [`[[${path}]]`, ...lines(entry), ''] }];
    });
    const first = blocks.findIndex((b) => b.path === path);
    const mine = new Set(groups.flat());
    const under = blocks.findLastIndex((b) => b.path.split('.')[0] === section) + 1;
    const start = first >= 0 ? first : under || blocks.length;
    blocks = [
      ...blocks.slice(0, start),
      ...sorted,
      ...blocks.slice(start).filter((b) => !mine.has(b)),
    ];
  }
  const gone = (path: string) => path !== '' && !(path.split('.')[0] in next);
  blocks = blocks.filter((b) => !gone(b.path));
  const out = blocks.flatMap((block, i) => {
    const apart = follows.get(block) === blocks[i + 1] || !block.lines.at(-1)?.trim();
    return apart ? block.lines : [...block.lines, ''];
  });
  return `${out.join('\n').trimEnd()}\n`;
}

/**
 * Write changed settings into the text they were read from. Everything that did not change stays
 * as it is, comments too.
 */
export function writeToml(text: string, next: TomlTable): string {
  if (sameToml(readToml(text), next)) return text;
  for (const start of [arrange, (same: string) => `${same.trimEnd()}\n`]) {
    try {
      let out = start(text, next);
      // One pass can leave an entry in the wrong place of a list. Order matters for rules.
      for (let pass = 0; pass < 5; pass += 1) {
        out = readable(patch(out, next, { inlineTableStart: 0, trailingComma: false }), text);
        if (sameToml(readToml(out), next)) return out;
      }
    } catch {
      // The next way
    }
  }
  return stringify(next);
}
