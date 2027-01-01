import { createMemo, createRoot, createSignal } from 'solid-js';
import { ApiError } from './api';
import {
  askChange,
  group,
  loadGroups,
  loadSettings,
  planChange,
  sendChange,
  type Done,
  type Settings,
} from './changes';
import { applied, countText, valueAt, valueEdit, withEdit, type Edit, type Path, type Put } from './edits';
import type { SectionId } from './nav';
import { readToml, type TomlTable, type TomlValue } from './toml';

/** The settings that run now */
const [saved, setSaved] = createSignal<Settings | null>(null);
/** Changes that nobody saved yet. They stay while other pages are open. */
const [edits, setEdits] = createSignal<Edit[]>([]);
const [problem, setProblem] = createSignal('');
export { saved, edits, problem };

/** The settings as they will be */
export const staged = createRoot(() =>
  createMemo<Settings | null>(() => {
    const now = saved();
    return now && { ...now, config_toml: applied(now.config_toml, edits()) };
  }),
);
const table = createRoot(() =>
  createMemo<TomlTable>(() => {
    try {
      return readToml(staged()?.config_toml ?? '');
    } catch {
      return {};
    }
  }),
);

export async function openSettings(): Promise<void> {
  try {
    await loadGroups();
    setSaved(await loadSettings(group()));
    setProblem('');
  } catch (err) {
    setProblem(err instanceof Error ? err.message : String(err));
  }
}

/** `string` for a text that TypeScript knows letter by letter, and so on */
type Wide<T> = T extends string ? string : T extends number ? number : T extends boolean ? boolean : T;

/** One setting, with changes that are not saved yet. `usual` is what Hallow does without it. */
export function setting<T extends TomlValue>(path: Path, usual: T): Wide<T> {
  const v = valueAt(table(), path);
  return (v === undefined ? usual : v) as Wide<T>;
}

/** Keeps a change until someone saves it. */
export function change(edit: Edit): void {
  const now = saved();
  if (now) setEdits((list) => withEdit(now.config_toml, list, edit));
}

/** Changes values that belong together. */
export const putAll = (section: SectionId, puts: Put[], text: string): void =>
  change(valueEdit(section, puts, text));

/** Changes one value. */
export const put = (
  section: SectionId,
  path: Path,
  value: TomlValue,
  usual: TomlValue,
  text: string,
): void => putAll(section, [[path, value, usual]], text);

export const discard = (): void => {
  setEdits([]);
  setProblem('');
};

const words = (list: Edit[]) =>
  list.length > 2 ? `${list[0].text} and ${countText(list.length - 1)} more` : list.map((e) => e.text).join(', ');

/** Shows what the changes do to the settings file, before they are saved. */
export function lookAtChanges(): void {
  const list = edits();
  askChange({
    title: `${countText(list.length)} of the settings`,
    description: words(list),
    oneGroup: true,
    change: (now) => ({ mode: 'replace', config_toml: applied(now.config_toml, list) }),
    onSent: () => {
      discard();
      void openSettings();
    },
  });
}

/** Saves all changes. Nothing comes back when someone has to look at them first. */
export async function save(): Promise<Done | undefined> {
  const list = edits();
  setProblem('');
  for (let turn = 0; ; turn += 1) {
    try {
      const now = await loadSettings(group());
      const next = { mode: 'replace' as const, config_toml: applied(now.config_toml, list) };
      const plan = await planChange(next);
      if (plan.warnings.length > 0) {
        lookAtChanges();
        return undefined;
      }
      const done = await sendChange({
        ...next,
        based_on: plan.based_on,
        ...(now.mode === 'leader'
          ? { description: words(list), canary_pct: 100 }
          : { save: now.can_save === true }),
      });
      setEdits((all) => all.filter((e) => !list.includes(e)));
      await openSettings();
      return done;
    } catch (err) {
      // Someone else was faster. The changes go on top of theirs.
      if (err instanceof ApiError && err.status === 409 && turn === 0) continue;
      setProblem(err instanceof Error ? err.message : String(err));
      return undefined;
    }
  }
}
