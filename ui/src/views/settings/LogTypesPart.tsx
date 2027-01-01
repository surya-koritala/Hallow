import '../../styles/types.css';
import { For, Show, createMemo, createResource, createSignal, onCleanup } from 'solid-js';
import { apiFetch, fmtBytes, fmtNumber, type LogTypes } from '../../api';
import { ListSetting, PartHead, SwitchSetting } from '../../components/ui';
import { parseBodyFields } from '../../logs';
import { fits, ownTypesOf, toSettings, type NewKind, type OwnType } from '../../newKinds';
import { can, needs } from '../../session';
import { put, saved, setting } from '../../settings';
import type { TomlValue } from '../../toml';
import {
  NO_TYPE,
  answerTo,
  answersOf,
  marked,
  namesIn,
  withAnswer,
  type Asked,
} from '../../types';
import NameKind from './NameKind';

const EVERY_MS = 10_000;
const FIRST = 12;
const MAX_FIELDS = 14;
const at = (key: string) => ['log_types', key];

/** Which types of logs come in, and what Hallow makes of them */
export default function LogTypesPart(props: { leader: boolean }) {
  const [all, setAll] = createSignal(false);
  const [open, setOpen] = createSignal('');
  const [found, { refetch }] = createResource(() =>
    apiFetch<LogTypes>('/api/v1/log-types').catch(() => undefined),
  );
  const timer = window.setInterval(() => void refetch(), EVERY_MS);
  onCleanup(() => window.clearInterval(timer));

  const isOn = () => setting(at('enabled'), false);
  const off = () => !can('editor') || !isOn();
  const types = () => found.latest?.types ?? [];
  const titles = createMemo(() => new Map((found.latest?.names ?? []).map((n) => [n.id, n.name])));
  const titleOf = (id: string) => (id === NO_TYPE ? 'no type' : (titles().get(id) ?? id));

  const answers = () => answersOf(setting<TomlValue>(at('confirmed'), []));
  const confirmed = createMemo(() => new Set(answers().map((a) => a.type)));
  const keyOf = (a: Asked) => `${a.service} ${a.looks_like}`;
  const say = (asked: Asked, type: string | undefined) => {
    setOpen('');
    const list = withAnswer(answers(), asked, type);
    const from = asked.service || 'all services';
    put('log-types', at('confirmed'), list, [], `Logs of ${from}: ${titleOf(type ?? 'asked again')}`);
  };

  const own = () => ownTypesOf(setting<TomlValue>(at('own'), []));
  const ownNames = createMemo(() => new Set(own().map((o) => o.name)));
  const saveOwn = (types: OwnType[], text: string) =>
    put('log-types', at('own'), toSettings(types), [], text);
  const taken = createMemo(() => new Set([...titles().keys(), ...ownNames()]));
  /** Logs without a type, by service, that did not get a name just now */
  const unnamed = createMemo(() => {
    const has = (kind: NewKind) =>
      own().some(
        (o) => (!o.service || o.service === kind.service) && fits(o.pattern, kind.samples[0]),
      );
    const services = new Map<string, NewKind[]>();
    for (const kind of found.latest?.new ?? []) {
      if (has(kind)) continue;
      services.set(kind.service, [...(services.get(kind.service) ?? []), kind]);
    }
    return [...services].map(([service, kinds]) => ({
      service,
      kinds,
      logs: kinds.reduce((sum, kind) => sum + kind.logs, 0),
    }));
  });
  const [naming, setNaming] = createSignal<NewKind[]>();

  const others = () => {
    const { unknown = 0, unclear = 0 } = found.latest ?? {};
    const shown = unnamed().reduce((sum, u) => sum + u.logs, 0);
    return [
      // (those with a line of their own are only counted now and then)
      unknown > shown * 1.05 && `${fmtNumber(unknown)} logs are of no known type`,
      unclear > 0 && `${fmtNumber(unclear)} fit more than one`,
    ]
      .filter(Boolean)
      .join(', and ');
  };

  const Overview = () => (
    <div class="part">
      <PartHead
        title="Log types"
        text="Every log keeps the text and the fields it came with. A type is only used when the log says it itself, or when you confirm it."
      />

      <Show when={isOn() && (found.latest?.asked?.length ?? 0) > 0}>
        <div class="card types-ask">
          <div class="types-ask-head">
            <h3>Is this right?</h3>
            <p class="muted">Until you say yes, nothing about these logs changes.</p>
          </div>
          <For each={found.latest?.asked}>
            {(asked) => {
              const answer = () => answerTo(answers(), asked);
              const isOpen = () => open() === keyOf(asked);
              return (
                <section class="types-one">
                  <div class="types-row">
                    <div class="types-what">
                      <h4>
                        {titleOf(asked.looks_like)}{' '}
                        <span class="muted">from {asked.service || 'logs without a service'}</span>
                      </h4>
                      <Show
                        when={answer()}
                        fallback={
                          <p class="types-why">
                            Its logs have these texts
                            <For each={namesIn(asked.texts).slice(0, 5)}>
                              {(name) => <code>{name}</code>}
                            </For>
                          </p>
                        }
                      >
                        {(a) => (
                          <p class="types-why">
                            You said: {titleOf(a().type)}. Save to use it.
                          </p>
                        )}
                      </Show>
                    </div>
                    <span class="types-size">
                      {fmtNumber(asked.logs)} logs, {fmtBytes(asked.bytes)}
                    </span>
                    <div class="types-do">
                      <button
                        type="button"
                        class="btn btn-xs"
                        aria-expanded={isOpen()}
                        onClick={() => setOpen(isOpen() ? '' : keyOf(asked))}
                      >
                        {isOpen() ? 'Close' : 'Look'}
                      </button>
                      <Show
                        when={!answer()}
                        fallback={
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={off()}
                            onClick={() => say(asked, undefined)}
                          >
                            Take it back
                          </button>
                        }
                      >
                        <button
                          type="button"
                          class="btn btn-xs btn-primary"
                          disabled={off()}
                          title={needs('editor')}
                          onClick={() => say(asked, asked.looks_like)}
                        >
                          Yes, it is
                        </button>
                      </Show>
                    </div>
                  </div>
                  <Show when={isOpen()}>
                    <Details
                      asked={asked}
                      title={titleOf(asked.looks_like)}
                      names={found.latest?.names ?? []}
                      disabled={off()}
                      onSay={(type) => say(asked, type)}
                    />
                  </Show>
                </section>
              );
            }}
          </For>
        </div>
      </Show>

      <Show when={isOn() && types().length + unnamed().length > 0}>
        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Known</th>
                  <th scope="col">Why</th>
                  <Show when={props.leader}>
                    <th scope="col" class="cell-num">
                      Machines
                    </th>
                  </Show>
                  <th scope="col" class="cell-num">
                    Logs
                  </th>
                </tr>
              </thead>
              <tbody>
                <For each={types().slice(0, all() ? undefined : FIRST)}>
                  {(t) => (
                    <tr>
                      <th scope="row">{titleOf(t.name)}</th>
                      <td class="muted">
                        {!setting(at('only_sure'), true)
                          ? 'It looks like it'
                          : ownNames().has(t.name)
                            ? 'You made it'
                            : confirmed().has(t.name)
                              ? 'You confirmed it'
                              : 'The log says it'}
                      </td>
                      <Show when={props.leader}>
                        <td class="cell-num">{fmtNumber(t.machines)}</td>
                      </Show>
                      <td class="cell-num">{fmtNumber(t.logs)}</td>
                    </tr>
                  )}
                </For>
                <For each={unnamed()}>
                  {(u) => (
                    <tr>
                      <th scope="row" class="types-none">
                        No name yet
                      </th>
                      <td class="muted">
                        {u.service || 'Logs without a service'}
                        {u.kinds.length > 1 ? `, ${u.kinds.length} kinds of logs` : ''}
                      </td>
                      <Show when={props.leader}>
                        <td />
                      </Show>
                      <td class="cell-num">
                        <span class="types-name-it">
                          {fmtNumber(u.logs)}
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={off()}
                            title={needs('editor')}
                            onClick={() => setNaming(u.kinds)}
                          >
                            {u.kinds.length > 1 ? 'Name them' : 'Name it'}
                          </button>
                        </span>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
          <Show when={others() || (!all() && types().length > FIRST)}>
            <div class="look-foot">
              <span class="muted">{others()}</span>
              <Show when={!all() && types().length > FIRST}>
                <button type="button" class="btn btn-xs" onClick={() => setAll(true)}>
                  Show all {types().length}
                </button>
              </Show>
            </div>
          </Show>
        </div>
      </Show>

      <Show when={isOn() && own().length > 0}>
        <div class="card types-own">
          <h3>Your own types</h3>
          <For each={own()}>
            {(o) => (
              <div class="types-row">
                <div class="types-what">
                  <h4>
                    {o.name} <span class="muted">from {o.service || 'all services'}</span>
                  </h4>
                  <p class="mono types-pattern">{o.pattern}</p>
                </div>
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={off()}
                  onClick={() =>
                    saveOwn(
                      own().filter((other) => other.name !== o.name),
                      `Type ${o.name} removed`,
                    )
                  }
                >
                  Remove
                </button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <div class="card">
        <SwitchSetting
          title="Look for types"
          text={`Hallow knows ${found.latest?.known_types ?? 'many'}, such as nginx, PostgreSQL and Cisco firewalls, and makes fields of their text.`}
          value={isOn()}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) => put('log-types', at('enabled'), v, false, `Log types ${v ? 'on' : 'off'}`)}
        />
        <Show when={isOn()}>
          <SwitchSetting
            title="Ask before a type is used"
            text="Off, logs that look like a type get it at once. That can be wrong."
            value={setting(at('only_sure'), true)}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put('log-types', at('only_sure'), v, true, v ? 'Hallow asks first' : 'Types are used at once')
            }
          />
          <ListSetting
            title="Only these types"
            text="Empty looks for all of them."
            value={setting<string[]>(at('allow'), [])}
            placeholder="nginx"
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) => put('log-types', at('allow'), v, [], 'Which types are looked for')}
          />
          <SwitchSetting
            title="Also with the names of OCSF"
            text="The names that security tools share."
            value={setting(at('ocsf'), false)}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) => put('log-types', at('ocsf'), v, false, `Names of OCSF ${v ? 'on' : 'off'}`)}
          />
          <SwitchSetting
            title="Keep only the message as text"
            text="The rest of the line is in the fields already."
            value={setting(at('replace_body'), false)}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put('log-types', at('replace_body'), v, false, `${v ? 'Only the message' : 'The whole line'} stays as text`)
            }
          />
        </Show>
      </div>
      <Show when={saved()?.mode === 'leader' && isOn()}>
        <p class="muted">The answers count for all machines of this group.</p>
      </Show>
    </div>
  );

  return (
    <Show when={naming()} fallback={<Overview />}>
      {(kinds) => (
        <NameKind
          kinds={kinds()}
          taken={taken()}
          disabled={off()}
          onUse={(type) => saveOwn([...own(), type], `New type ${type.name}`)}
          onClose={() => setNaming(undefined)}
        />
      )}
    </Show>
  );
}

/** One of the logs, and what a yes would add to it */
function Details(props: {
  asked: Asked;
  title: string;
  names: { id: string; name: string }[];
  disabled: boolean;
  onSay: (type: string) => void;
}) {
  const now = createMemo(() => parseBodyFields(props.asked.sample));
  const added = createMemo(() => {
    const has = new Set(now().map(([name]) => name));
    return Object.entries(props.asked.fields).filter(([name]) => !has.has(name));
  });
  return (
    <div class="types-look">
      <pre class="types-log">
        <For each={marked(props.asked.sample, props.asked.texts)}>
          {(piece) => (piece.hit ? <mark>{piece.text}</mark> : piece.text)}
        </For>
      </pre>
      <div class="types-two">
        <Fields title="You can search these now" fields={now()} empty="Only the text itself" />
        <Fields
          title="A yes adds this to what is sent"
          fields={[['hallow.log_type', props.asked.looks_like], ...added()]}
          empty=""
        />
      </div>
      <p class="muted">Nothing is removed, and you can take it back at any time.</p>
      <div class="types-foot">
        <button
          type="button"
          class="btn btn-primary"
          disabled={props.disabled}
          onClick={() => props.onSay(props.asked.looks_like)}
        >
          Yes, it is {props.title}
        </button>
        <select
          class="select"
          aria-label="Something else"
          disabled={props.disabled}
          onChange={(e) => e.currentTarget.value && props.onSay(e.currentTarget.value)}
        >
          <option value="">Something else</option>
          <For each={props.names}>{(n) => <option value={n.id}>{n.name}</option>}</For>
        </select>
        <button
          type="button"
          class="btn btn-ghost"
          disabled={props.disabled}
          onClick={() => props.onSay(NO_TYPE)}
        >
          Leave it without a type
        </button>
      </div>
    </div>
  );
}

const Fields = (props: { title: string; fields: [string, string][]; empty: string }) => (
  <div class="card types-fields">
    <h4>{props.title}</h4>
    <For each={props.fields.slice(0, MAX_FIELDS)} fallback={<p class="muted">{props.empty}</p>}>
      {([name, value]) => (
        <p>
          <span>{name}</span>
          <span>{value}</span>
        </p>
      )}
    </For>
    <Show when={props.fields.length > MAX_FIELDS}>
      <p class="muted">{props.fields.length - MAX_FIELDS} more</p>
    </Show>
  </div>
);
