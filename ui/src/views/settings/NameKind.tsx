import { For, Show, createMemo, createSignal } from 'solid-js';
import { createStore, reconcile } from 'solid-js/store';
import { fmtBytes, fmtNumber } from '../../api';
import {
  fits,
  idOf,
  patternOf,
  problemWith,
  wordsOf,
  type NewKind,
  type OwnType,
  type Word,
} from '../../newKinds';

/** Give logs that Hallow has never seen a name, and names to the values in them */
export default function NameKind(props: {
  kinds: NewKind[];
  taken: Set<string>;
  disabled: boolean;
  onUse: (type: OwnType) => void;
  onClose: () => void;
}) {
  const [at, setAt] = createSignal(0);
  const kind = () => props.kinds[at()];
  const [words, setWords] = createStore<Word[]>(wordsOf(kind().samples));
  const [name, setName] = createSignal('');
  const [tried, setTried] = createSignal(false);

  const fields = createMemo(() =>
    words.map((word, i) => ({ word, i })).filter(({ word }) => word.isField),
  );
  const pattern = () => patternOf(words);
  const problem = () => problemWith(name(), words, props.taken);
  const fitting = () => kind().samples.filter((log) => fits(pattern(), log)).length;

  const next = () => {
    if (at() + 1 >= props.kinds.length) return props.onClose();
    setAt(at() + 1);
    setWords(reconcile(wordsOf(kind().samples)));
    setName('');
    setTried(false);
  };
  const use = () => {
    setTried(true);
    if (problem()) return;
    props.onUse({ name: idOf(name()), service: kind().service, pattern: pattern() });
    next();
  };
  const left = () => props.kinds.length - at() - 1;

  return (
    <div class="part">
      <header class="part-head">
        <button type="button" class="name-back" onClick={() => props.onClose()}>
          ‹ Log types
        </button>
        <h2>Name a new kind of log</h2>
        <p>
          From {kind().service || 'logs without a service'}. {fmtNumber(kind().logs)} logs with{' '}
          {fmtBytes(kind().bytes)} look like this one, and Hallow has never seen them before.
        </p>
      </header>

      <div class="card">
        <h3 class="name-title">
          What Hallow sees in it
          <span class="muted">Click a word to make it a field, or to take it back.</span>
        </h3>
        <p class="name-log">
          <For each={words}>
            {(word, i) => (
              <>
                {word.gap}
                <button
                  type="button"
                  class="name-word"
                  classList={{ 'is-time': word.changes && !word.isField }}
                  aria-pressed={word.isField}
                  disabled={props.disabled}
                  onClick={() => setWords(i(), 'isField', !word.isField)}
                >
                  {word.isField ? word.before : ''}
                  <span>{word.isField ? word.value : word.text}</span>
                  {word.isField ? word.after : ''}
                </button>
              </>
            )}
          </For>
        </p>
      </div>

      <Show when={fields().length > 0}>
        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Part</th>
                  <th scope="col">Looks like</th>
                  <th scope="col">Field</th>
                </tr>
              </thead>
              <tbody>
                <For each={fields()}>
                  {({ word, i }) => (
                    <tr>
                      <th scope="row" class="mono name-value">
                        {word.value}
                      </th>
                      <td class="muted">{word.looks}</td>
                      <td>
                        <input
                          class="input mono name-field"
                          aria-label={`Field for ${word.value}`}
                          value={word.field}
                          disabled={props.disabled}
                          autocomplete="off"
                          spellcheck={false}
                          onInput={(e) => setWords(i, 'field', e.currentTarget.value.trim())}
                        />
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <div class="card">
        <div class="setting">
          <div>
            <label class="setting-name" for="kind-name">
              Name of this kind
            </label>
            <p class="setting-text">
              <Show
                when={idOf(name())}
                fallback="Your log tool gets it as hallow.log_type."
              >
                Your log tool gets it as hallow.log_type = {idOf(name())}.
              </Show>
            </p>
          </div>
          <div class="setting-value">
            <input
              id="kind-name"
              class="input"
              placeholder="Billing, failed charge"
              value={name()}
              disabled={props.disabled}
              autocomplete="off"
              onInput={(e) => setName(e.currentTarget.value)}
              onKeyDown={(e) => e.key === 'Enter' && use()}
            />
          </div>
        </div>
      </div>

      <Show when={fitting() < kind().samples.length}>
        <p class="muted">
          {fitting()} of the {kind().samples.length} logs that Hallow kept are written like this. The
          others stay without a type.
        </p>
      </Show>
      <div class="types-foot">
        <button
          type="button"
          class="btn btn-primary"
          disabled={props.disabled}
          onClick={use}
        >
          Use this name
        </button>
        <button type="button" class="btn" onClick={next}>
          Skip
        </button>
        <Show when={tried() && problem()} fallback={<Show when={left() > 0}><span class="muted">{left()} more to go</span></Show>}>
          <span class="bad" role="alert">
            {problem()}
          </span>
        </Show>
      </div>
    </div>
  );
}
