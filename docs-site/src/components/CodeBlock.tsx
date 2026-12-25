import { createSignal, For, Show } from 'solid-js';

export type CodeLang = 'toml' | 'sh' | 'yaml' | 'json' | 'powershell' | 'text';

interface Token {
  kind: 'plain' | 'comment' | 'section' | 'key' | 'str' | 'num' | 'bool' | 'cmd';
  text: string;
}

function tokenizeLine(line: string, lang: CodeLang): Token[] {
  if (!line) return [{ kind: 'plain', text: '' }];
  const trimmed = line.trimStart();

  if ((lang === 'toml' || lang === 'sh' || lang === 'yaml' || lang === 'powershell') && trimmed.startsWith('#')) {
    return [{ kind: 'comment', text: line }];
  }

  if (lang === 'toml') {
    if (trimmed.startsWith('[')) {
      const hashIdx = line.indexOf('#');
      if (hashIdx > 0) {
        return [
          { kind: 'section', text: line.slice(0, hashIdx) },
          { kind: 'comment', text: line.slice(hashIdx) },
        ];
      }
      return [{ kind: 'section', text: line }];
    }
    const eqIdx = line.indexOf('=');
    if (eqIdx > 0 && !trimmed.startsWith('{') && !trimmed.startsWith('"')) {
      const lhs = line.slice(0, eqIdx);
      const rhs = line.slice(eqIdx);
      return [{ kind: 'key', text: lhs }, ...tokenizeValue(rhs)];
    }
    return tokenizeValue(line);
  }

  if (lang === 'json' || lang === 'yaml') {
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0 && !trimmed.startsWith('- "') && !trimmed.startsWith('http')) {
      const lhs = line.slice(0, colonIdx + 1);
      const rhs = line.slice(colonIdx + 1);
      return [{ kind: 'key', text: lhs }, ...tokenizeValue(rhs)];
    }
    return tokenizeValue(line);
  }

  if (lang === 'sh' || lang === 'powershell') {
    const tokens: Token[] = [];
    const leadMatch = /^(\s*)(curl|sudo|dpkg|dnf|brew|docker|helm|hallow|Invoke-WebRequest|Expand-Archive|&)(\b|\s)/.exec(line);
    if (leadMatch) {
      if (leadMatch[1]) tokens.push({ kind: 'plain', text: leadMatch[1] });
      tokens.push({ kind: 'cmd', text: leadMatch[2] });
      tokens.push(...tokenizeShellRest(line.slice(leadMatch[1].length + leadMatch[2].length)));
      return tokens;
    }
    return tokenizeShellRest(line);
  }

  return [{ kind: 'plain', text: line }];
}

function tokenizeValue(segment: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i];
    if (ch === '#') {
      tokens.push({ kind: 'comment', text: segment.slice(i) });
      break;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < segment.length) {
        if (segment[j] === '\\' && j + 1 < segment.length) {
          j += 2;
          continue;
        }
        if (segment[j] === ch) {
          j += 1;
          break;
        }
        j += 1;
      }
      tokens.push({ kind: 'str', text: segment.slice(i, j) });
      i = j;
      continue;
    }
    const wordMatch = /^(true|false)\b/.exec(segment.slice(i));
    if (wordMatch && (i === 0 || !/[A-Za-z0-9_]/.test(segment[i - 1]))) {
      tokens.push({ kind: 'bool', text: wordMatch[1] });
      i += wordMatch[1].length;
      continue;
    }
    const numMatch = /^-?\d+(?:\.\d+)?/.exec(segment.slice(i));
    if (numMatch && (i === 0 || /[\s=[:,(]/.test(segment[i - 1]))) {
      tokens.push({ kind: 'num', text: numMatch[0] });
      i += numMatch[0].length;
      continue;
    }
    let j = i + 1;
    while (j < segment.length && segment[j] !== '"' && segment[j] !== "'" && segment[j] !== '#') {
      if (/[\s=[:,(]/.test(segment[j - 1]) && (/^(true|false)\b/.test(segment.slice(j)) || /^-?\d/.test(segment.slice(j)))) {
        break;
      }
      j += 1;
    }
    tokens.push({ kind: 'plain', text: segment.slice(i, j) });
    i = j;
  }
  return tokens;
}

function tokenizeShellRest(segment: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i];
    if (ch === '#' && (i === 0 || /\s/.test(segment[i - 1]))) {
      tokens.push({ kind: 'comment', text: segment.slice(i) });
      break;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < segment.length) {
        if (segment[j] === '\\' && ch === '"' && j + 1 < segment.length) {
          j += 2;
          continue;
        }
        if (segment[j] === ch) {
          j += 1;
          break;
        }
        j += 1;
      }
      tokens.push({ kind: 'str', text: segment.slice(i, j) });
      i = j;
      continue;
    }
    const flagMatch = /^--?[A-Za-z0-9_-]+/.exec(segment.slice(i));
    if (flagMatch && (i === 0 || /\s/.test(segment[i - 1]))) {
      tokens.push({ kind: 'key', text: flagMatch[0] });
      i += flagMatch[0].length;
      continue;
    }
    let j = i + 1;
    while (j < segment.length && segment[j] !== '"' && segment[j] !== "'") {
      if (/\s/.test(segment[j - 1]) && (segment[j] === '-' || segment[j] === '#')) {
        break;
      }
      j += 1;
    }
    tokens.push({ kind: 'plain', text: segment.slice(i, j) });
    i = j;
  }
  return tokens;
}

interface CodeBlockProps {
  code: string;
  lang?: CodeLang;
  label?: string;
  copyLabel?: string;
  onDownload?: () => void;
  downloadLabel?: string;
}

export function CodeBlock(props: CodeBlockProps) {
  const [copied, setCopied] = createSignal(false);
  let timer: number | undefined;

  const lang = () => props.lang ?? 'text';
  const lines = () => props.code.replace(/\n$/, '').split('\n');

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(props.code);
      setCopied(true);
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = props.code;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopied(true);
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setCopied(false), 1800);
    }
  }

  return (
    <div class="code-card">
      <div class="code-header">
        <div class="code-meta">
          <span class="code-lang">{lang()}</span>
          <Show when={props.label}>
            <span class="code-filename">{props.label}</span>
          </Show>
        </div>
        <div class="code-actions">
          <Show when={props.onDownload}>
            <button type="button" class="code-btn" onClick={() => props.onDownload?.()}>
              {props.downloadLabel ?? 'Download'}
            </button>
          </Show>
          <button
            type="button"
            class="code-btn"
            classList={{ copied: copied() }}
            onClick={handleCopy}
            aria-label={copied() ? 'Copied to clipboard' : (props.copyLabel ?? 'Copy code')}
          >
            <Show
              when={copied()}
              fallback={
                <>
                  <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <rect x="5" y="5" width="9" height="9" rx="1.5" stroke="currentColor" stroke-width="1.4" />
                    <path d="M11 3.5V3A1.5 1.5 0 0 0 9.5 1.5H3A1.5 1.5 0 0 0 1.5 3v6.5A1.5 1.5 0 0 0 3 11h.5" stroke="currentColor" stroke-width="1.4" />
                  </svg>
                  <span>{props.copyLabel ?? 'Copy'}</span>
                </>
              }
            >
              <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M3 8.5L6.5 12L13 4.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <span>Copied</span>
            </Show>
          </button>
        </div>
      </div>
      <pre class="code-pre" tabindex="0">
        <code>
          <For each={lines()}>
            {(line, idx) => (
              <>
                <For each={tokenizeLine(line, lang())}>
                  {(tok) =>
                    tok.kind === 'plain' ? tok.text : <span class={`tok-${tok.kind}`}>{tok.text}</span>
                  }
                </For>
                {idx() < lines().length - 1 ? '\n' : ''}
              </>
            )}
          </For>
        </code>
      </pre>
      <span class="sr-only" aria-live="polite">
        {copied() ? 'Code snippet copied to clipboard.' : ''}
      </span>
    </div>
  );
}
