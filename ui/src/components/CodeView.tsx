import { For, Show, createSignal } from 'solid-js';

type TokenKind =
  | 'plain'
  | 'key'
  | 'str'
  | 'num'
  | 'bool'
  | 'punct'
  | 'section'
  | 'comment'
  | 'redacted';

interface CodeTok {
  kind: TokenKind;
  text: string;
}

const REDACT_RE = /(\[REDACTED:[A-Z0-9_]+\])/g;

function splitRedactions(text: string, baseKind: TokenKind): CodeTok[] {
  if (!text.includes('[REDACTED:')) return [{ kind: baseKind, text }];
  const parts = text.split(REDACT_RE);
  const out: CodeTok[] = [];
  for (const p of parts) {
    if (!p) continue;
    if (p.startsWith('[REDACTED:') && p.endsWith(']')) {
      out.push({ kind: 'redacted', text: p });
    } else {
      out.push({ kind: baseKind, text: p });
    }
  }
  return out;
}

function tokenizeJson(raw: string): CodeTok[] {
  const re =
    /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|[{}\[\],:])/g;
  const toks: CodeTok[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    if (m.index > last) {
      toks.push({ kind: 'plain', text: raw.slice(last, m.index) });
    }
    const seg = m[0];
    if (m[2]) {
      // JSON key + trailing colon
      const colonIdx = seg.lastIndexOf(':');
      toks.push({ kind: 'key', text: seg.slice(0, colonIdx) });
      toks.push({ kind: 'punct', text: seg.slice(colonIdx) });
    } else if (seg.startsWith('"')) {
      toks.push(...splitRedactions(seg, 'str'));
    } else if (seg === 'true' || seg === 'false' || seg === 'null') {
      toks.push({ kind: 'bool', text: seg });
    } else if (/^[{}\[\],:]$/.test(seg)) {
      toks.push({ kind: 'punct', text: seg });
    } else {
      toks.push({ kind: 'num', text: seg });
    }
    last = m.index + seg.length;
  }
  if (last < raw.length) {
    toks.push({ kind: 'plain', text: raw.slice(last) });
  }
  return toks;
}

function tokenizeTomlLine(line: string): CodeTok[] {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#')) {
    return [{ kind: 'comment', text: line }];
  }
  if (trimmed.startsWith('[')) {
    return [{ kind: 'section', text: line }];
  }
  const eq = line.indexOf('=');
  if (eq === -1) {
    return splitRedactions(line, 'plain');
  }
  const lhs = line.slice(0, eq);
  const rhs = line.slice(eq + 1);
  const toks: CodeTok[] = [
    { kind: 'key', text: lhs },
    { kind: 'punct', text: '=' },
  ];

  // Tokenize RHS values cleanly
  const re =
    /("(?:\\.|[^"\\])*"|'(?:[^']*)'|\b(?:true|false)\b|-?\d+(?:\.\d+)?|#.*$|[\[\]{},])/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(rhs)) !== null) {
    if (m.index > last) {
      toks.push({ kind: 'plain', text: rhs.slice(last, m.index) });
    }
    const seg = m[0];
    if (seg.startsWith('#')) {
      toks.push({ kind: 'comment', text: seg });
    } else if (seg.startsWith('"') || seg.startsWith("'")) {
      toks.push(...splitRedactions(seg, 'str'));
    } else if (seg === 'true' || seg === 'false') {
      toks.push({ kind: 'bool', text: seg });
    } else if (/^[\[\]{},]$/.test(seg)) {
      toks.push({ kind: 'punct', text: seg });
    } else {
      toks.push({ kind: 'num', text: seg });
    }
    last = m.index + seg.length;
  }
  if (last < rhs.length) {
    toks.push({ kind: 'plain', text: rhs.slice(last) });
  }
  return toks;
}

export function CopyButton(props: { text: () => string; label?: string }) {
  const [status, setStatus] = createSignal<'idle' | 'copied' | 'failed'>('idle');
  let timer: number | undefined;

  async function doCopy() {
    const val = props.text();
    if (!val) return;
    window.clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(val);
      setStatus('copied');
    } catch {
      try {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.setAttribute('readonly', '');
        ta.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
        document.body.append(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        setStatus(ok ? 'copied' : 'failed');
      } catch {
        setStatus('failed');
      }
    }
    timer = window.setTimeout(() => setStatus('idle'), 2000);
  }

  return (
    <span class="copy-wrap">
      <button
        type="button"
        class="btn btn-xs copy-btn"
        aria-label={props.label ?? 'Copy to clipboard'}
        onClick={() => void doCopy()}
      >
        <Show
          when={status() === 'copied'}
          fallback={
            <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
              <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
              <path d="M10.5 5.5V3.8A1.3 1.3 0 0 0 9.2 2.5H3.8A1.3 1.3 0 0 0 2.5 3.8v5.4a1.3 1.3 0 0 0 1.3 1.3h1.7" />
            </svg>
          }
        >
          <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="var(--ok)" stroke-width="1.8" aria-hidden="true">
            <path d="M3.5 8.5 6.5 11.5 12.5 4.5" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </Show>
        <span>
          {status() === 'copied'
            ? 'Copied'
            : status() === 'failed'
              ? 'Failed'
              : 'Copy'}
        </span>
      </button>
      <span class="sr-only" role="status">
        {status() === 'copied'
          ? 'Copied to clipboard'
          : status() === 'failed'
            ? 'Copy failed'
            : ''}
      </span>
    </span>
  );
}

export function JsonCodeView(props: { code: string; copyable?: boolean }) {
  const formatted = () => {
    const t = props.code.trim();
    if (t.startsWith('{') || t.startsWith('[')) {
      try {
        return { isJson: true, text: JSON.stringify(JSON.parse(t), null, 2) };
      } catch {
        return { isJson: false, text: props.code };
      }
    }
    return { isJson: false, text: props.code };
  };

  return (
    <div class="code-shell">
      <Show when={props.copyable}>
        <div class="code-copy-float">
          <CopyButton text={() => formatted().text} label="Copy JSON payload" />
        </div>
      </Show>
      <pre class="code-box" tabindex="0">
        <Show
          when={formatted().isJson}
          fallback={<StructuredLogBlock text={formatted().text} />}
        >
          <code>
            <For each={tokenizeJson(formatted().text)}>
              {(t) =>
                t.kind === 'redacted' ? (
                  <mark class="tok-redacted">{t.text}</mark>
                ) : t.kind === 'plain' ? (
                  t.text
                ) : (
                  <span class={`tok-${t.kind}`}>{t.text}</span>
                )
              }
            </For>
          </code>
        </Show>
      </pre>
    </div>
  );
}

export function TomlCodeView(props: { code: string; copyable?: boolean; maxHeight?: string }) {
  const lines = () => props.code.replace(/\n$/, '').split('\n');
  return (
    <div class="code-shell">
      <Show when={props.copyable}>
        <div class="code-copy-float">
          <CopyButton text={() => props.code} label="Copy TOML configuration" />
        </div>
      </Show>
      <pre
        class="code-box code-lines"
        tabindex="0"
        style={props.maxHeight ? { 'max-block-size': props.maxHeight } : undefined}
      >
        <code>
          <For each={lines()}>
            {(line, idx) => (
              <div class="code-line">
                <span class="code-ln" aria-hidden="true">
                  {idx() + 1}
                </span>
                <span class="code-src">
                  <For each={tokenizeTomlLine(line)}>
                    {(t) =>
                      t.kind === 'redacted' ? (
                        <mark class="tok-redacted">{t.text}</mark>
                      ) : t.kind === 'plain' ? (
                        t.text
                      ) : (
                        <span class={`tok-${t.kind}`}>{t.text}</span>
                      )
                    }
                  </For>
                  {line.length === 0 ? ' ' : ''}
                </span>
              </div>
            )}
          </For>
        </code>
      </pre>
    </div>
  );
}

export function DiffCodeView(props: { diff: string }) {
  // Without the two lines that name the files
  const lines = () =>
    props.diff
      .replace(/^--- .*\n\+\+\+ .*\n/, '')
      .replace(/\n$/, '')
      .split('\n');
  const kind = (line: string) =>
    line.startsWith('+') ? 'diff-add' : line.startsWith('-') ? 'diff-del' : '';
  return (
    <pre class="code-box code-lines diff" tabindex="0">
      <code>
        <For each={lines()}>
          {(line, idx) => (
            <Show
              when={line.startsWith('@@')}
              fallback={
                <div class={`code-line ${kind(line)}`}>
                  <span class="code-ln">{line[0]}</span>
                  <span class="code-src">{line.slice(1) || ' '}</span>
                </div>
              }
            >
              <Show when={idx() > 0}>
                <div class="diff-gap" aria-hidden="true" />
              </Show>
            </Show>
          )}
        </For>
      </code>
    </pre>
  );
}

/** Rich structured formatter for non-JSON log lines (HTTP access logs, KV pairs, PII tags) */
function StructuredLogBlock(props: { text: string }) {
  const httpMatch = () =>
    props.text.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+(\d{3})(.*)$/);

  return (
    <Show
      when={httpMatch()}
      fallback={
        <code>
          <For each={props.text.split(/(\s+)/)}>
            {(seg) => {
              const kvIdx = seg.indexOf('=');
              if (kvIdx > 0 && !seg.startsWith('=') && !seg.includes('://')) {
                const k = seg.slice(0, kvIdx);
                const v = seg.slice(kvIdx + 1);
                return (
                  <>
                    <span class="tok-key">{k}</span>
                    <span class="tok-punct">=</span>
                    <For each={splitRedactions(v, /^\d+(\.\d+)?(ms|s|ns)?$/.test(v) ? 'num' : 'str')}>
                      {(t) =>
                        t.kind === 'redacted' ? (
                          <mark class="tok-redacted">{t.text}</mark>
                        ) : (
                          <span class={`tok-${t.kind}`}>{t.text}</span>
                        )
                      }
                    </For>
                  </>
                );
              }
              return (
                <For each={splitRedactions(seg, 'plain')}>
                  {(t) =>
                    t.kind === 'redacted' ? (
                      <mark class="tok-redacted">{t.text}</mark>
                    ) : (
                      t.text
                    )
                  }
                </For>
              );
            }}
          </For>
        </code>
      }
    >
      {(m) => {
        const code = Number(m()[3]);
        const tone = code >= 500 ? 'danger' : code >= 400 ? 'warn' : 'ok';
        return (
          <code class="log-http">
            <span class="tag tag-info">{m()[1]}</span>{' '}
            <span class="tok-str">{m()[2]}</span>{' '}
            <span class={`tag tag-${tone}`}>{m()[3]}</span>
            <Show when={m()[4]}>
              <span> </span>
              <StructuredLogBlock text={m()[4].trim()} />
            </Show>
          </code>
        );
      }}
    </Show>
  );
}

/** Compact structured single-line preview for Live Tail rows (replaces raw plain text!) */
export function StructuredTailSummary(props: { body: string }) {
  const parsed = () => {
    const t = props.body.trim();
    if (t.startsWith('{')) {
      try {
        const obj = JSON.parse(t) as Record<string, unknown>;
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          return Object.entries(obj).slice(0, 5);
        }
      } catch {
        // fallback below
      }
    }
    return null;
  };

  const httpMatch = () =>
    props.body.trim().match(/^(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)\s+(\d{3})(.*)$/);

  return (
    <span class="tail-structured">
      <Show
        when={parsed()}
        fallback={
          <Show
            when={httpMatch()}
            fallback={<StructuredLogBlock text={props.body} />}
          >
            {(m) => {
              const code = Number(m()[3]);
              const tone = code >= 500 ? 'danger' : code >= 400 ? 'warn' : 'ok';
              return (
                <>
                  <span class="tail-chip tail-chip-method">{m()[1]}</span>
                  <span class="tail-path">{m()[2]}</span>
                  <span class={`tail-chip tail-chip-${tone}`}>{m()[3]}</span>
                  <Show when={m()[4]?.trim()}>
                    <span class="muted">{m()[4].trim()}</span>
                  </Show>
                </>
              );
            }}
          </Show>
        }
      >
        {(entries) => (
          <For each={entries()}>
            {([k, v]) => {
              const s = typeof v === 'string' ? v : JSON.stringify(v);
              const clipped = s.length > 42 ? `${s.slice(0, 42)}…` : s;
              const hasRedact = clipped.includes('[REDACTED:');
              return (
                <span class="tail-kv">
                  <span class="tok-key">{k}</span>
                  <span class="tok-punct">=</span>
                  <span class={hasRedact ? 'tok-redacted' : 'tail-kv-val'}>
                    {clipped}
                  </span>
                </span>
              );
            }}
          </For>
        )}
      </Show>
    </span>
  );
}
