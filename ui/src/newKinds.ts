import { isTable, type TomlTable, type TomlValue } from './toml.ts';

/** Logs of one service that are written alike, and are of no known type */
export interface NewKind {
  service: string;
  logs: number;
  bytes: number;
  samples: string[];
}

/** A type of the user, as it is in the settings */
export interface OwnType {
  name: string;
  service: string;
  pattern: string;
}

/** One word of a log, and what is to become of it */
export interface Word {
  /** The spaces before it */
  gap: string;
  text: string;
  /** What stands around the value, such as `user=` and `,` */
  before: string;
  value: string;
  after: string;
  /** What the value looks like, for people */
  looks: string;
  isNumber: boolean;
  /** It is not the same in all logs */
  changes: boolean;
  isField: boolean;
  field: string;
}

const text = (table: TomlTable, key: string): string => {
  const v = table[key];
  return typeof v === 'string' ? v : '';
};

export const ownTypesOf = (value: TomlValue): OwnType[] =>
  (Array.isArray(value) ? value : []).filter(isTable).map((t) => ({
    name: text(t, 'name'),
    service: text(t, 'service'),
    pattern: text(t, 'pattern'),
  }));

export const toSettings = (types: OwnType[]): TomlValue =>
  types.map(({ name, service, pattern }) => ({
    name,
    ...(service ? { service } : {}),
    pattern,
  }));

const HIDDEN: Record<string, [looks: string, field: string]> = {
  EMAIL: ['Email address, hidden', 'user.email'],
  IP: ['IP address, hidden', 'client.ip'],
  PHONE: ['Phone number, hidden', 'user.phone'],
  CC: ['Card number, hidden', 'card_number'],
};
const UNITS: Record<string, [looks: string, field: string]> = {
  ms: ['Time, in ms', 'duration_ms'],
  s: ['Time, in seconds', 'duration_s'],
  sec: ['Time, in seconds', 'duration_s'],
  seconds: ['Time, in seconds', 'duration_s'],
  bytes: ['Size, in bytes', 'size_bytes'],
  '%': ['Percent', 'percent'],
};
const TIME = /^(\d{4}-\d\d-\d\d|\d\d\/\w{3}\/\d{4}|\d\d:\d\d(:\d\d)?)([T:\s.,\d+Z-]*)$/;
/** Words that say nothing about what comes after them */
const SMALL = new Set(
  'a an and after as at by for from in into is of on or than the to was were while with'.split(' '),
);

interface Look {
  looks: string;
  field: string;
  isNumber?: boolean;
  isTime?: boolean;
}

function lookOf(value: string, unit: string): Look | undefined {
  const hidden = /^\[REDACTED:(\w+)\]$/.exec(value)?.[1];
  if (hidden) {
    const [looks, field] = HIDDEN[hidden] ?? ['Hidden by your rules', hidden.toLowerCase()];
    return { looks, field };
  }
  if (TIME.test(value)) return { looks: 'Time', field: '', isTime: true };
  if (/^[^\s@]+@[^\s@]+\.[a-z]+$/i.test(value)) return { looks: 'Email address', field: 'user.email' };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return { looks: 'IP address', field: 'client.ip' };
  if (/^[\da-f]{8}(-[\da-f]{4}){3}-[\da-f]{12}$/i.test(value)) return { looks: 'Id', field: 'id' };
  if (/^-?\d+(\.\d+)?$/.test(value)) {
    const [looks, field] = UNITS[unit] ?? ['Number', ''];
    return { looks, field, isNumber: true };
  }
  if (/^https?:\/\//.test(value)) return { looks: 'Web address', field: 'url' };
  if (value.startsWith('/')) return { looks: 'Path', field: 'path' };
  return undefined;
}

/** `(user=ann),` as what is before the value, the value and what is after it */
function cut(word: string): [string, string, string] {
  const hidden = /\[REDACTED:\w+\]/.exec(word);
  if (hidden) {
    const end = hidden.index + hidden[0].length;
    return [word.slice(0, hidden.index), hidden[0], word.slice(end)];
  }
  const m = /^([("'[{<]*(?:[A-Za-z][\w.-]*[=:](?!\/\/))?["'[({]*)(.*?)([)"'\]}>,;:.!?%]*)$/.exec(word);
  if (!m?.[2]) return ['', word, ''];
  const unit = /^(-?\d+(?:\.\d+)?)([A-Za-z]{1,7})$/.exec(m[2]);
  if (unit && unit[2] in UNITS) return [m[1], unit[1], unit[2] + m[3]];
  return [m[1], m[2], m[3]];
}

const asField = (name: string): string =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9_.@-]+/g, '_')
    .replace(/^[_.-]+|[_.-]+$/g, '');

/** What Hallow sees in logs that are written alike */
export function wordsOf(samples: string[]): Word[] {
  const all = samples.map((s) => s.trim().split(/ +/));
  const same = all.filter((words) => words.length === all[0].length);
  const words = [...(samples[0] ?? '').trim().matchAll(/( *)([^ ]+)/g)];
  const used = new Set<string>();
  return words.map(([, gap, word], i) => {
    const changes = /\d|\[REDACTED:/.test(word) || same.some((words) => words[i] !== word);
    const [before, value, after] = cut(word);
    const unitIn = (s: string) => s.replace(/[^\w%]/g, '');
    const look = lookOf(value, unitIn(after) || unitIn(words[i + 1]?.[2] ?? ''));
    const kinds = new Set(same.map((words) => cut(words[i])[1])).size;
    const key = asField(/([A-Za-z][\w.-]*)[=:]/.exec(before)?.[1] ?? '');
    const last = asField(words[i - 1]?.[2] ?? '');
    const lastSays = last && !SMALL.has(last) && !/\d/.test(last) ? last : 'value';
    let field = key || look?.field || (look?.isTime ? '' : lastSays);
    const start = field;
    for (let n = 2; changes && field && used.has(field); n += 1) field = `${start}_${n}`;
    if (changes) used.add(field);
    return {
      gap,
      text: word,
      before,
      value,
      after,
      looks: look?.looks ?? (kinds > 1 ? 'Another word each time' : 'A word'),
      isNumber: look?.isNumber ?? false,
      changes,
      isField: changes && !look?.isTime,
      field,
    };
  });
}

const plain = (s: string): string => s.replaceAll('<', '<<');

/** The line in the settings that says how these logs are written */
export const patternOf = (words: Word[]): string =>
  words
    .map((w) => {
      if (!w.isField && !w.changes) return w.gap + plain(w.text);
      const part = w.isField ? `${w.field}${w.isNumber ? ':number' : ''}` : '_';
      return `${w.gap}${plain(w.before)}<${part}>${plain(w.after)}`;
    })
    .join('');

const KINDS: Record<string, string> = {
  word: '\\S+',
  number: '[+-]?\\d+(?:\\.\\d+)?',
  text: '.*?',
};

/** Whether a log is written like that. What was hidden in it fits everywhere. */
export function fits(pattern: string, log: string): boolean {
  const parts = pattern.trim().split(/(<<|<[^<>]*>)/);
  const rule = parts.map((part) => {
    if (part === '<<') return '<';
    if (!/^<.*>$/.test(part)) return part.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
    const kind = KINDS[part.slice(1, -1).split(':')[1] ?? 'word'] ?? '.*?';
    return `(?:\\[REDACTED:\\w+\\]|${kind})`;
  });
  return new RegExp(`^${rule.join('')}$`).test(log.trim());
}

/** "Billing, failed charge" as billing-failed-charge */
export const idOf = (name: string): string =>
  name
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9_.]+/g, '-')
    .replace(/^[-_.]+|[-_.]+$/g, '')
    .slice(0, 64);

/** What still has to be done before the name can be used */
export function problemWith(name: string, words: Word[], taken: Set<string>): string {
  const fields = words.filter((w) => w.isField).map((w) => w.field);
  const bad = fields.find((f) => !/^[\w@-]+(\.[\w@-]+)*$/.test(f));
  if (bad !== undefined) return bad ? `"${bad}" cannot be the name of a field.` : 'A field has no name.';
  if (fields.includes('_')) return '"_" cannot be the name of a field.';
  const long = fields.find((f) => f.length > 100);
  if (long) return 'The name of a field can have up to 100 letters.';
  const same = patternOf(words).replace(/<<|<[^<>]*>/g, '');
  if ((same.match(/\p{L}/gu) ?? []).length < 4) {
    return 'At least four letters have to be the same in all of these logs.';
  }
  const twice = fields.find((f, i) => fields.indexOf(f) !== i);
  if (twice) return `Two fields have the name ${twice}.`;
  const id = idOf(name);
  if (!id) return 'Give it a name.';
  if (taken.has(id) || id === 'none') return `There is already a type with the name ${id}.`;
  return '';
}
