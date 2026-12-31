import { isTable, type TomlTable, type TomlValue } from './toml.ts';

/** Logs of one service that look like a type. Nobody said yet whether it is right. */
export interface Asked {
  service: string;
  looks_like: string;
  logs: number;
  bytes: number;
  /** The start of one of them */
  sample: string;
  /** The texts in it that logs of other types do not have */
  texts: string[];
  /** The fields that it would get as one of this type */
  fields: Record<string, string>;
}

/** What someone said about them. The type `none` stands for logs that are of no type. */
export interface Answer {
  service: string;
  looksLike: string;
  type: string;
}

export const NO_TYPE = 'none';

const word = (table: TomlTable, key: string): string => {
  const v = table[key];
  return typeof v === 'string' ? v : '';
};

/** The answers in the settings */
export const answersOf = (value: TomlValue): Answer[] =>
  (Array.isArray(value) ? value : []).filter(isTable).map((t) => ({
    service: word(t, 'service'),
    looksLike: word(t, 'looks_like'),
    type: word(t, 'type') || word(t, 'looks_like'),
  }));

const isAbout = (a: Answer, asked: Pick<Asked, 'service' | 'looks_like'>): boolean =>
  a.service === asked.service && a.looksLike === asked.looks_like;

export const answerTo = (answers: Answer[], asked: Asked): Answer | undefined =>
  answers.find((a) => isAbout(a, asked));

/** The settings with one more answer, or without the one that was given */
export function withAnswer(answers: Answer[], asked: Asked, type: string | undefined): TomlValue {
  const others = answers.filter((a) => !isAbout(a, asked));
  const all =
    type === undefined
      ? others
      : [...others, { service: asked.service, looksLike: asked.looks_like, type }];
  return all.map((a) => ({
    ...(a.service ? { service: a.service } : {}),
    looks_like: a.looksLike,
    ...(a.type === a.looksLike ? {} : { type: a.type }),
  }));
}

/** `devid="FG` as "devid", and each only once */
export function namesIn(texts: string[]): string[] {
  const names = texts.map((t) => t.replace(/^[^\p{L}\p{N}%]+/u, '').replace(/[=:"\s[{(].*$/su, ''));
  return [...new Set(names)].filter((n) => n.length > 1);
}

/** The sample in pieces. Those that say which type it may be are marked. */
export function marked(sample: string, texts: string[]): { text: string; hit: boolean }[] {
  const hits = texts
    .filter((t) => t.length > 0)
    .map((t) => ({ from: sample.indexOf(t), to: sample.indexOf(t) + t.length }))
    .filter((h) => h.from >= 0)
    .sort((a, b) => a.from - b.from);
  const pieces: { text: string; hit: boolean }[] = [];
  let at = 0;
  for (const { from, to } of hits) {
    if (to <= at) continue;
    const start = Math.max(from, at);
    if (start > at) pieces.push({ text: sample.slice(at, start), hit: false });
    pieces.push({ text: sample.slice(start, to), hit: true });
    at = to;
  }
  if (at < sample.length) pieces.push({ text: sample.slice(at), hit: false });
  return pieces;
}
