import type { WorkerRow } from './api';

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
