import type { Settings } from './changes';
import { isTable, readToml, writeToml, type TomlTable } from './toml.ts';

/** Logs that Hallow found on a machine. */
export interface Found {
  id: string;
  /** Empty for the journal. */
  path: string;
  count: number;
  /** The programs that wrote last. */
  names: string[];
  /** Hallow may not read them. */
  locked: boolean;
  /** New lines a second, where that is known. */
  a_second: number | null;
}

export interface Look {
  found: Found[];
  /** Whether all logs are kept in an archive. */
  archive: boolean;
  /** Files that remember how far everything was read. */
  positions: string;
  journal_position: string;
  /** Whether systemd runs Hallow. */
  is_service: boolean;
  /** The machine that looked, if a leader asked it. */
  tested_by?: string;
}

const TITLES: Record<string, string> = {
  containers: 'Containers',
  nginx: 'nginx',
  apache: 'Apache',
  postgresql: 'PostgreSQL',
  mysql: 'MySQL',
  redis: 'Redis',
  journal: 'The system',
  system: 'The system',
};
export const titleOf = ({ id }: Found): string => TITLES[id] ?? id;

/** "a", "a and b" or "a, b and c" */
export const listOf = (all: string[]): string =>
  all.length < 2 ? all.join() : `${all.slice(0, -1).join(', ')} and ${all[all.length - 1]}`;

/** Logs that are locked, inside a sentence. */
export const aboutLock = (f: Found): string =>
  f.id === 'containers' ? 'the logs of containers' : f.path || 'the journal of the system';

/** Where they are, or which containers. */
export function aboutOf({ id, path, count, names }: Found): string {
  if (id === 'journal') return 'The journal of systemd';
  if (id !== 'containers' || count === 0) return path;
  return count > names.length ? `${count}, such as ${listOf(names)}` : listOf(names);
}

export const rateText = ({ a_second }: Found): string => {
  if (a_second === null) return '';
  return a_second === 0 ? 'quiet now' : `${a_second.toLocaleString('en-US')} a second`;
};

const tableIn = (from: TomlTable, key: string): TomlTable => {
  const value = from[key];
  return isTable(value) ? value : {};
};

const pathsIn = (files: TomlTable): string[] =>
  files.enabled === true && Array.isArray(files.paths) ? files.paths.map(String) : [];

/** Whether the settings already say to read them. */
export function isRead(now: Settings, { id, path }: Found): boolean {
  const sources = tableIn(readToml(now.config_toml), 'sources');
  return id === 'journal'
    ? tableIn(sources, 'journald').enabled === true
    : pathsIn(tableIn(sources, 'files')).includes(path);
}

/** The settings, and `chosen` is read from now on. What was written before stays where it is. */
export function withSources(now: Settings, look: Look, chosen: Found[]): Settings {
  if (chosen.length === 0) return now;
  const settings = readToml(now.config_toml);
  const sources = { ...tableIn(settings, 'sources') };
  const paths = chosen.map((f) => f.path).filter(Boolean);
  if (paths.length > 0) {
    const files = tableIn(sources, 'files');
    sources.files = {
      ...files,
      enabled: true,
      paths: [...new Set([...pathsIn(files), ...paths])],
      checkpoint_path: files.checkpoint_path || look.positions,
      ...(files.enabled === true ? {} : { start_at_beginning: false }),
    };
  }
  if (chosen.some((f) => f.id === 'journal')) {
    const journal = tableIn(sources, 'journald');
    sources.journald = {
      ...journal,
      enabled: true,
      checkpoint_path: journal.checkpoint_path || look.journal_position,
    };
  }
  settings.sources = sources;
  return { ...now, config_toml: writeToml(now.config_toml, settings) };
}

const FOLDER = '/etc/systemd/system/hallow.service.d';
/** What to run so that a service of systemd may read what only root may read. */
export const UNLOCK = `sudo mkdir -p ${FOLDER}
printf '[Service]\\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\\nAmbientCapabilities=CAP_DAC_READ_SEARCH\\n' | sudo tee ${FOLDER}/logs.conf
sudo systemctl daemon-reload && sudo systemctl restart hallow`;
