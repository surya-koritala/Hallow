import type { ConnectionTestResult } from './api';
import type { Change, Settings } from './changes';
import { entryIn, waitingLines, withEntry, withWhich } from './connections.ts';
import { readToml, type TomlTable } from './toml.ts';

/** A tool that needs nothing but its address and a token. */
export interface Tool {
  /** The same as in the catalog. */
  id: string;
  name: string;
  addressLabel: string;
  example?: string;
  /** Instead of an address, one of these. */
  sites?: { value: string; text: string }[];
  tokenLabel: string;
  /** Where to find the token. */
  where: string;
  /** It can work without a token. */
  open?: boolean;
  /** Has a user name next to the token. */
  userLabel?: string;
  /** What to do when nothing listens on the port. */
  closed: string;
  /** Where logs may go for what someone typed, the most likely first. */
  addresses: (typed: string) => string[];
  settings?: TomlTable;
}

/** The parts of what someone typed or copied from a browser. Only a scheme that is there counts. */
function parts(typed: string) {
  const [, scheme = '', host = '', port = '', path = ''] =
    /^(?:(https?):\/\/)?(\[[^\]]+\]|[^/:?#]+)?(?::(\d+))?([^?#]*)/i.exec(typed.trim()) ?? [];
  return { scheme: scheme.toLowerCase() || 'https', host: host.toLowerCase(), port, path };
}

/** The address with the port that takes logs. `web` is the port of the pages for people. */
function withPort(typed: string, usual: string, web: string): string[] {
  const { scheme, host, port } = parts(typed);
  return host ? [`${scheme}://${host}:${port && port !== web ? port : usual}`] : [];
}

function splunk(typed: string): string[] {
  const { host, path, port } = parts(typed);
  const stack = /^(?:http-inputs[-.]|inputs\.)?([\w-]+)\.splunkcloud\.com$/.exec(host)?.[1];
  if (stack && !port) {
    // On AWS, on Google Cloud, and a trial
    return [
      `https://http-inputs-${stack}.splunkcloud.com:443`,
      `https://http-inputs.${stack}.splunkcloud.com:443`,
      `https://inputs.${stack}.splunkcloud.com:8088`,
    ];
  }
  if (path.includes('/services/collector')) return [typed.trim()];
  return withPort(typed, '8088', '8000');
}

function elastic(typed: string): string[] {
  const { host, port } = parts(typed);
  if (/\.(elastic\.cloud|elastic-cloud\.com|found\.io)$/.test(host)) {
    // (the address of Kibana differs in one part)
    return [`https://${host.replace('.kb.', '.es.')}${port ? `:${port}` : ''}`];
  }
  return withPort(typed, '9200', '5601');
}

function loki(typed: string): string[] {
  const { host, path } = parts(typed);
  if (host.endsWith('.grafana.net')) return [`https://${host}`];
  if (path.endsWith('/push')) return [typed.trim()];
  return withPort(typed, '3100', '3000');
}

export const TOOLS: Tool[] = [
  {
    id: 'splunk_hec',
    name: 'Splunk',
    addressLabel: 'Address',
    example: 'splunk.example.com or example.splunkcloud.com',
    tokenLabel: 'Token',
    where: 'In Splunk, open Settings, Data inputs, HTTP Event Collector.',
    closed:
      'In Splunk, open Settings, Data inputs, HTTP Event Collector, Global Settings and choose Enabled.',
    addresses: splunk,
    // Logs go to the index of the token.
    settings: { index: '' },
  },
  {
    id: 'datadog_logs',
    name: 'Datadog',
    addressLabel: 'Your Datadog address',
    sites: [
      ['datadoghq.com', 'app.datadoghq.com'],
      ['us3.datadoghq.com', 'us3.datadoghq.com'],
      ['us5.datadoghq.com', 'us5.datadoghq.com'],
      ['datadoghq.eu', 'app.datadoghq.eu'],
      ['ap1.datadoghq.com', 'ap1.datadoghq.com'],
      ['ap2.datadoghq.com', 'ap2.datadoghq.com'],
      ['ddog-gov.com', 'app.ddog-gov.com'],
    ].map(([value, text]) => ({ value, text })),
    tokenLabel: 'API key',
    where: 'In Datadog, open Organization Settings, API Keys.',
    closed: 'This machine needs a way to the internet, or a company proxy under All settings.',
    addresses: (site) => [`https://http-intake.logs.${site}`],
  },
  {
    id: 'elastic_bulk',
    name: 'Elasticsearch',
    addressLabel: 'Address',
    example: 'elastic.example.com',
    tokenLabel: 'API key',
    where: 'In Kibana, open Stack Management, API keys.',
    closed: 'Elasticsearch usually listens on port 9200.',
    addresses: elastic,
    settings: { auth_mode: 'api_key', index: 'hallow-logs' },
  },
  {
    id: 'loki',
    name: 'Grafana Loki',
    addressLabel: 'Address',
    example: 'loki.example.com',
    tokenLabel: 'Token',
    where: 'Leave both empty if yours has no sign-in. Grafana Cloud shows them under Loki, Details.',
    open: true,
    userLabel: 'User',
    closed: 'Loki usually listens on port 3100.',
    addresses: loki,
  },
];

export const toolOf = (id: string): Tool | undefined => TOOLS.find((t) => t.id === id);

/** Kibana shows a key in one piece or as an ID and a key. */
const keyFor = (tool: Tool, token: string): string =>
  tool.id === 'elastic_bulk' && token.includes(':') ? btoa(token) : token;

/** A name that no destination has yet. */
export function freeName(now: Settings, tool: Tool): string {
  const usual = tool.name.toLowerCase().split(' ').pop() ?? tool.id;
  let name = usual;
  for (let n = 2; entryIn(now, name); n += 1) name = `${usual}-${n}`;
  return name;
}

/**
 * The settings of a new destination. `trusted` is the SHA-256 of a certificate that nobody else
 * vouches for.
 */
export const entryFor = (
  tool: Tool,
  name: string,
  endpoint: string,
  { token, user = '', trusted = '' }: { token: string; user?: string; trusted?: string },
): TomlTable => ({
  name,
  kind: tool.id,
  endpoint,
  ...tool.settings,
  ...(user.trim() ? { username: user.trim() } : {}),
  ...(token.trim() ? { token: keyFor(tool, token.trim()) } : {}),
  compression: 'gzip',
  // Logs wait on the disk while it is down.
  ...readToml(waitingLines('disk', '5GiB').join('\n')),
  ...(trusted ? { tls: { trusted_cert_sha256: trusted } } : {}),
});

/** The settings with it, and all logs on their way there. */
export function connected(now: Settings, entry: TomlTable): Change {
  const name = String(entry.name);
  const next = { ...now, config_toml: withEntry(now, name, entry).config_toml ?? '' };
  return withWhich(next, name, name, { only: 'all', names: '', onlyNew: false });
}

/** One thing that a test found out. */
export interface Step {
  ok: boolean;
  text: string;
  /** What to do about it, or how long it took. */
  more: string;
}

/** Why there was no answer at all. */
export type NoAnswer = 'name' | 'closed' | 'silent' | 'certificate' | 'plain';

export function noAnswer({ message }: ConnectionTestResult): NoAnswer | undefined {
  if (/HTTP \d{3}/.test(message)) return undefined;
  if (/certificate|UnknownIssuer|NotValidForName/i.test(message)) return 'certificate';
  if (/InvalidContentType|wrong version number|corrupt message/i.test(message)) return 'plain';
  if (/dns error|lookup|name or service|nodename|no address/i.test(message)) return 'name';
  if (/refused/i.test(message)) return 'closed';
  return /time(d )?out|no answer|unreachable/i.test(message) ? 'silent' : undefined;
}

/** The certificate that was refused, so that someone can choose to trust it. */
export const certificateIn = ({ message }: ConnectionTestResult): string =>
  /certificate SHA-256 ([0-9a-f]{64})/.exec(message)?.[1] ?? '';

/** As openssl shows it. */
export const fingerprintText = (sha256: string): string =>
  (sha256.match(/../g) ?? []).join(':').toUpperCase();

const hostOf = (address: string) => address.replace(/^https?:\/\//, '').replace(/\/.*/, '');

function notFound(tool: Tool, address: string, why: NoAnswer): Step {
  const host = hostOf(address);
  const { port } = parts(address);
  const [text, more] = {
    name: [`There is no ${host.replace(/:\d+$/, '')}`, 'Check the spelling, and that the name is known where Hallow runs.'],
    closed: [`Nothing listens at ${host}`, tool.closed],
    silent: [`${host} does not answer`, `Look for a firewall in between. Port ${port || 443} has to be open.`],
    certificate: [
      `Nobody vouches for the certificate of ${host}`,
      'That is usual for a server that made its own.',
    ],
    plain: [
      `${host} has no encryption`,
      'Others in the network could read your token and logs. If that is fine, type http:// in front.',
    ],
  }[why];
  return { ok: false, text, more };
}

/** Why it answered and did not take the log. */
function refused(tool: Tool, message: string): Step {
  const status = Number(/HTTP (\d{3})/.exec(message)?.[1] ?? 0);
  const its = tool.tokenLabel === 'API key' ? 'key' : 'token';
  const no = (text: string, more: string) => ({ ok: false, text, more });
  if (/incorrect index/i.test(message)) {
    return no('The token has no index that it may write to', 'Choose one for the token in Splunk.');
  }
  if (/data channel is missing/i.test(message)) {
    return no(
      'The token asks for indexer acknowledgment',
      'Switch that off for the token in Splunk, or set splunk_hec_ack_enabled in the settings file.',
    );
  }
  if (/token disabled/i.test(message)) {
    return no('The token is switched off', 'Switch it on in Splunk, under HTTP Event Collector.');
  }
  if (status === 401 || status === 403) {
    return no(`${tool.name} does not accept this ${its}`, `${tool.where} Copy the ${its} again.`);
  }
  if (status === 404 || status === 405 || (status >= 300 && status < 400)) {
    return no(`This is not where ${tool.name} takes logs`, tool.closed);
  }
  if (status === 429 || status >= 500) {
    return no(`${tool.name} has trouble right now`, message);
  }
  return no('The test log did not arrive', message);
}

/** What a test found out, in the order in which it happened. */
export function stepsOf(tool: Tool, address: string, hasToken: boolean, res: ConnectionTestResult): Step[] {
  const found = { ok: true, text: `Found ${tool.name} at ${hostOf(address)}`, more: '' };
  const its = tool.tokenLabel === 'API key' ? 'key' : 'token';
  if (res.delivered) {
    return [
      found,
      ...(hasToken ? [{ ok: true, text: `The ${its} works`, more: '' }] : []),
      { ok: true, text: 'A test log arrived', more: `${res.latency_ms} ms` },
    ];
  }
  const why = noAnswer(res);
  if (why) return [notFound(tool, address, why)];
  if (/HTTP \d{3}|not taken|error code/i.test(res.message)) return [found, refused(tool, res.message)];
  return [{ ok: false, text: 'The test log did not arrive', more: res.message }];
}
