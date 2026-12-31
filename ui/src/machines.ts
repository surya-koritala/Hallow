import type { GitOpsStatus, GroupUpgrade, OpAmpAgentRow, WorkerRow } from './api.ts';

const STATES: Record<WorkerRow['status'], { dot: string; text: string }> = {
  healthy: { dot: 'dot-ok', text: 'Healthy' },
  stopped: { dot: 'dot-muted', text: 'Stopped' },
  stale: { dot: 'dot-danger', text: 'Not reporting' },
};

/** How a machine is doing. */
export function machineState(w: WorkerRow): { dot: string; text: string } {
  if (w.upgrade?.state === 'busy' && w.status !== 'stale') {
    return { dot: 'dot-warn', text: 'Upgrading' };
  }
  return w.status === 'healthy' && w.last_reload_error
    ? { dot: 'dot-warn', text: 'Did not take the new settings' }
    : STATES[w.status];
}

/** Settings version summary for one machine. */
export function settingsVersionText(
  w: Pick<WorkerRow, 'applied_version' | 'target_version'>,
): string {
  if (w.target_version === 0) return 'Local file';
  if (w.applied_version === w.target_version) return `Version ${w.applied_version}`;
  return `Version ${w.applied_version}, moving to ${w.target_version}`;
}

/** Decode a machine name from the URL part (`#/machines/NAME`). */
export function machineFromSub(sub: string): string {
  if (!sub) return '';
  try {
    return decodeURIComponent(sub);
  } catch {
    return sub;
  }
}

/** Filter machines by free text and optional group. */
export function filterMachines(
  workers: WorkerRow[],
  query: string,
  groupName: string,
): WorkerRow[] {
  const q = query.trim().toLowerCase();
  return workers.filter((w) => {
    if (groupName && w.group !== groupName) return false;
    if (!q) return true;
    const state = machineState(w).text;
    const hay = `${w.worker_id} ${w.group} ${w.hallow_version} ${w.admin_url} ${state}`.toLowerCase();
    return hay.includes(q);
  });
}

/** Sorted list of unique group names across known groups and reporting machines. */
export function groupNamesOf(
  knownGroups: string[],
  workers: Pick<WorkerRow, 'group'>[],
): string[] {
  const all = new Set<string>(knownGroups.filter(Boolean));
  for (const w of workers) {
    if (w.group) all.add(w.group);
  }
  return [...all].sort((a, b) => a.localeCompare(b));
}

const OPAMP_CAPABILITY_FLAGS: ReadonlyArray<{ bit: number; label: string }> = [
  { bit: 1 << 0, label: 'Status' },
  { bit: 1 << 1, label: 'Remote settings' },
  { bit: 1 << 2, label: 'Running settings' },
  { bit: 1 << 3, label: 'Packages' },
  { bit: 1 << 4, label: 'Package status' },
  { bit: 1 << 5, label: 'Own traces' },
  { bit: 1 << 6, label: 'Own metrics' },
  { bit: 1 << 7, label: 'Own logs' },
  { bit: 1 << 10, label: 'Restart' },
  { bit: 1 << 11, label: 'Health' },
  { bit: 1 << 12, label: 'Remote status' },
  { bit: 1 << 13, label: 'Heartbeat' },
  { bit: 1 << 14, label: 'Components' },
];

/** Decode an OpenTelemetry OpAMP capability bitmask into plain labels. */
export function decodeOpAmpCapabilities(mask: number): string[] {
  if (!Number.isFinite(mask) || mask <= 0) return [];
  const out: string[] = [];
  for (const flag of OPAMP_CAPABILITY_FLAGS) {
    if ((mask & flag.bit) !== 0) out.push(flag.label);
  }
  return out;
}

/** Status tag and label for an OpenTelemetry collector's remote settings. */
export function remoteConfigState(status: OpAmpAgentRow['remote_config_status']): {
  cls: string;
  label: string;
} {
  switch (status) {
    case 'applied':
      return { cls: 'tag', label: 'Applied' };
    case 'applying':
      return { cls: 'tag tag-warn', label: 'Applying' };
    case 'failed':
      return { cls: 'tag tag-danger', label: 'Failed' };
    default:
      return { cls: 'tag', label: 'Not set' };
  }
}

/** Status dot and plain text for an OpenTelemetry collector. */
export function collectorState(agent: Pick<OpAmpAgentRow, 'status' | 'healthy' | 'health_status'>): {
  dot: string;
  text: string;
} {
  if (agent.status === 'healthy' && agent.healthy) {
    return { dot: 'dot-ok', text: agent.health_status || 'Healthy' };
  }
  if (agent.status === 'stale') {
    return { dot: 'dot-warn', text: agent.health_status || 'Not reporting' };
  }
  return { dot: 'dot-danger', text: agent.health_status || 'Unhealthy' };
}

/** Status dot and plain text for Git sync. */
export function gitOpsState(st: Pick<GitOpsStatus, 'enabled' | 'state'>): {
  dot: string;
  text: string;
} {
  if (!st.enabled || st.state === 'disabled') return { dot: 'dot-muted', text: 'Off' };
  if (st.state === 'in_sync') return { dot: 'dot-ok', text: 'Matches Git' };
  if (st.state === 'drifted') return { dot: 'dot-warn', text: 'Different from Git' };
  if (st.state === 'error') return { dot: 'dot-danger', text: 'Error' };
  return { dot: 'dot-muted', text: st.state || 'Idle' };
}

const machineCount = (n: number) => `${n} ${n === 1 ? 'machine' : 'machines'}`;

/** Headline for one group's Hallow upgrade state. */
export function upgradeTitle(g: GroupUpgrade): string {
  const able = g.done + g.waiting + g.busy + g.failed;
  if (g.state === 'running') return `${g.group}: ${g.done} of ${machineCount(able)} upgraded`;
  if (g.state === 'stopped') return `The upgrade of ${g.group} stopped`;
  const old = g.waiting + g.failed + g.blocked;
  return `${g.group}: ${machineCount(old)} ${old === 1 ? 'runs' : 'run'} an older version`;
}

/** Secondary status line for one group's Hallow upgrade state. */
export function upgradeDetail(g: GroupUpgrade, workers: WorkerRow[], version: string): string {
  if (g.state === 'stopped') return g.machine ? `${g.machine}: ${g.why}` : g.why;
  const busy = workers.filter((w) => w.group === g.group && w.upgrade.state === 'busy');
  const names = (atNew: boolean) =>
    busy
      .filter((w) => (w.hallow_version === version) === atNew)
      .map((w) => w.worker_id)
      .join(', ');
  const parts: string[] = [];
  if (names(false)) parts.push(`Changing now: ${names(false)}.`);
  if (names(true)) parts.push(`Checking that it works: ${names(true)}.`);
  if (parts.length === 0 && g.state === 'running' && g.done > 0 && g.waiting > 0) {
    parts.push('The next ones follow after a minute without problems.');
  }
  return parts.join(' ');
}

/** Reasons why some machines in a group cannot upgrade from here. */
export function upgradeBlocked(g: GroupUpgrade, workers: WorkerRow[]): [string, string[]][] {
  const reasons = new Map<string, string[]>();
  for (const w of workers) {
    if (w.group !== g.group || w.upgrade.state !== 'blocked') continue;
    reasons.set(w.upgrade.why, [...(reasons.get(w.upgrade.why) ?? []), w.worker_id]);
  }
  return [...reasons];
}

/** Address for OpenTelemetry collectors to connect to this leader. */
export function opampEndpoint(origin: string): string {
  if (origin && origin.startsWith('http')) {
    return `${origin.replace(/\/$/, '')}/v1/opamp`;
  }
  return 'http://<leader>:9095/v1/opamp';
}

/** Settings snippet for an OpenTelemetry collector to report here. */
export const forOpAmp = (origin: string): string =>
  [
    'extensions:',
    '  opamp:',
    '    server:',
    '      http:',
    `        endpoint: "${opampEndpoint(origin)}"`,
    '    capabilities:',
    '      reports_effective_config: true',
    '      reports_health: true',
  ].join('\n');

/** Settings for a machine that uses this key. Where logs go comes from the leader. */
export const machineSettings = (leader: string, group: string, key: string): string =>
  [
    '[control_plane]',
    'enabled = true',
    `leader_url = "${leader}"`,
    `worker_group = "${group}"`,
    `auth_token = "${key}"`,
    '',
    '[hot_export]',
    'enabled = false',
  ].join('\n');

/** What to run on a new server. */
export const forServer = (leader: string, group: string, key: string): string =>
  [
    'curl -fsSL https://hallow.to/install.sh | sh',
    "cat > hallow.toml <<'EOF'",
    machineSettings(leader, group, key),
    'EOF',
    'hallow run -c hallow.toml',
  ].join('\n');

/** What to run for a new Kubernetes cluster. */
export const forKubernetes = (leader: string, group: string, key: string): string =>
  [
    'kubectl create namespace hallow',
    `kubectl -n hallow create secret generic hallow-key --from-literal=key=${key}`,
    [
      'helm install hallow oci://ghcr.io/surya-koritala/charts/hallow -n hallow',
      '--set worker.mode=daemonset',
      '--set worker.controlPlane.enabled=true',
      `--set worker.controlPlane.leaderUrl=${leader}`,
      `--set worker.controlPlane.workerGroup=${group}`,
      '--set worker.authTokenSecret=hallow-key',
      '--set worker.authTokenKey=key',
      '--set config.hotExport.enabled=false',
    ].join(' \\\n  '),
  ].join('\n');
