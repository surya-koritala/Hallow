import { ideasOf, kindTitle, moneyText, sizeText, type GroupSavings, type Idea } from './savings.ts';

/** Something on the first page that someone should look at */
export interface Look {
  id: string;
  level: 'bad' | 'warn' | 'idea';
  title: string;
  text: string;
  /** What the button says */
  action: string;
  to: { page: 'alerts' | 'connections' | 'machines' | 'settings'; sub?: string } | { idea: Idea };
}

interface Facts {
  problems: { id: string; title: string; detail: string; severity: 'critical' | 'warning' }[];
  connections: { name: string; failing: number; problem: string; lost: number; waiting: number }[];
  /** Machines that report, with the version of Hallow on them */
  machines: { worker_id: string; hallow_version: string }[];
  /** The version of the leader. Empty without one */
  version: string;
  savings: GroupSavings[];
}

const IDEAS = 3;
const count = new Intl.NumberFormat('en-US');
const logs = (n: number) => `${count.format(n)} ${n === 1 ? 'log' : 'logs'}`;

/** What needs a look, the worst first */
export function looksOf(f: Facts): Look[] {
  const out: Look[] = f.problems.map((p) => ({
    id: `problem ${p.id}`,
    level: p.severity === 'critical' ? 'bad' : 'warn',
    title: p.title,
    text: p.detail,
    action: 'Open',
    to: { page: 'alerts' },
  }));
  for (const c of f.connections) {
    const to = { page: 'connections' as const, sub: encodeURIComponent(c.name) };
    // With a problem that Hallow told about already, the same is not said twice.
    if (c.failing > 0 && f.problems.length === 0) {
      out.push({ id: `failing ${c.name}`, level: 'warn', title: `${c.name} gets no logs`, text: c.problem || 'They wait until it answers', action: 'Open', to });
    }
    if (c.lost > 0) {
      out.push({ id: `lost ${c.name}`, level: 'bad', title: `${logs(c.lost)} for ${c.name} lost`, text: 'It was down for too long, or refused them', action: 'Open', to });
    }
    if (c.waiting > 0) {
      out.push({ id: `waiting ${c.name}`, level: 'warn', title: `${logs(c.waiting)} for ${c.name} set aside`, text: 'Send them again when it works', action: 'Open', to });
    }
  }
  const old = f.version ? f.machines.filter((m) => m.hallow_version !== f.version) : [];
  if (old.length > 0) {
    out.push({
      id: 'versions',
      level: 'idea',
      title:
        old.length === 1
          ? `${old[0].worker_id} runs another version`
          : `${old.length} machines run another version`,
      text: `${[...new Set(old.map((m) => m.hallow_version))].slice(0, 3).join(', ')}, the leader ${f.version}`,
      action: 'Update',
      to: { page: 'settings', sub: 'updates' },
    });
  }
  if (f.savings.some((g) => !g.archived)) {
    out.push({
      id: 'copy',
      level: 'idea',
      title: 'There is no full copy yet',
      text: 'With one, your tools need only what is new',
      action: 'Set up',
      to: { page: 'settings', sub: 'full-copy' },
    });
  }
  for (const idea of ideasOf(f.savings).slice(0, IDEAS)) {
    const much = idea.money > 0 ? `${moneyText(idea.money)} a month` : `${sizeText(idea.bytes)} a day`;
    out.push({
      id: `idea ${idea.group.group} ${idea.kind.filter}`,
      level: 'idea',
      title: `${much} more could go`,
      text: kindTitle(idea.kind),
      action: 'Look',
      to: { idea },
    });
  }
  const rank = { bad: 0, warn: 1, idea: 2 };
  return out.sort((a, b) => rank[a.level] - rank[b.level]);
}
