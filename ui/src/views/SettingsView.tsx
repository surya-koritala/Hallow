import { For, Match, Show, Switch, createEffect, createSignal, on, onMount } from 'solid-js';
import type { ArchiveUse, OverviewStats } from '../api';
import { group, groups, machinesText, notKept, setGroup } from '../changes';
import { ask } from '../components/AskDialog';
import type { Connection } from '../connections';
import { countText } from '../edits';
import { go, place, SECTIONS, sectionOf, type SectionId } from '../nav';
import { can, needs } from '../session';
import { discard, edits, lookAtChanges, openSettings, problem, save, saved } from '../settings';
import ChannelsPart from './settings/ChannelsPart';
import FilePart from './settings/FilePart';
import FullCopyPart from './settings/FullCopyPart';
import GeneralPart from './settings/GeneralPart';
import HistoryPart from './settings/HistoryPart';
import KeysPart from './settings/KeysPart';
import LogTypesPart from './settings/LogTypesPart';
import PeoplePart from './settings/PeoplePart';
import PersonalPart from './settings/PersonalPart';
import SentPart from './settings/SentPart';
import SignInPart from './settings/SignInPart';
import TracesPart from './settings/TracesPart';
import UpdatesPart from './settings/UpdatesPart';

/** Parts that change the settings file of the machines, with the bar to save */
const IN_FILE: SectionId[] = ['sent', 'personal-data', 'full-copy', 'log-types', 'traces-metrics'];

export default function SettingsView(props: {
  leader: boolean;
  version: string;
  overview: OverviewStats | null;
  connections: Connection[];
  archives: ArchiveUse[];
  onChanged: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = createSignal(false);
  const menu = () =>
    SECTIONS.map((s) => ({
      ...s,
      items: s.items.filter((i) => (props.leader || !i.leader) && (!i.role || can(i.role))),
    })).filter((s) => s.items.length > 0);
  const at = (): SectionId => {
    const asked = sectionOf(place().sub);
    const known = menu().some((s) => s.items.some((i) => i.id === asked?.id));
    return asked && known ? asked.id : 'sent';
  };
  const isEdited = (id: SectionId) => edits().some((e) => e.section === id);
  const machines = () =>
    props.leader
      ? (groups().find((g) => g.name === group())?.worker_count ?? 0)
      : (saved()?.machines ?? 1);

  onMount(() => void openSettings());
  let part: HTMLElement | undefined;
  createEffect(on(at, () => part?.scrollTo(0, 0), { defer: true }));

  async function saveAll() {
    setBusy(true);
    try {
      const now = saved();
      const many = machines();
      const done = await save();
      if (!done || !now) return;
      const lost = notKept(now, done);
      if (lost) props.onNotify(lost, true);
      else if (props.leader) props.onNotify(`Saved. On its way to ${machinesText(many)}.`);
      else props.onNotify('Saved');
      props.onChanged();
    } finally {
      setBusy(false);
    }
  }

  function pickGroup(name: string) {
    const pick = async () => {
      discard();
      setGroup(name);
      await openSettings();
    };
    if (edits().length === 0) void pick();
    else {
      ask({
        title: 'Discard your changes?',
        text: `${countText(edits().length)} for ${group()} ${edits().length === 1 ? 'is' : 'are'} not saved yet.`,
        action: 'Discard',
        run: pick,
      });
    }
  }

  return (
    <div class="settings">
      <nav class="sub-nav" aria-label="Settings">
        <Show when={props.leader && groups().length > 1}>
          <select
            class="select sub-nav-group"
            aria-label="Group of machines"
            onChange={(e) => {
              const name = e.currentTarget.value;
              // It changes when the group does.
              e.currentTarget.value = group();
              pickGroup(name);
            }}
          >
            <For each={groups()}>
              {(g) => (
                <option value={g.name} selected={g.name === group()}>
                  {g.name}, {machinesText(g.worker_count)}
                </option>
              )}
            </For>
          </select>
        </Show>
        <For each={menu()}>
          {(s) => (
            <>
              <h2>{s.title}</h2>
              <For each={s.items}>
                {(i) => (
                  <button
                    type="button"
                    class="rail-item"
                    aria-current={at() === i.id ? 'page' : undefined}
                    onClick={() => go('settings', i.id)}
                  >
                    {i.title}
                    <Show when={isEdited(i.id)}>
                      <span class="rail-unsaved" title="Not saved yet" />
                    </Show>
                  </button>
                )}
              </For>
            </>
          )}
        </For>
      </nav>
      <div class="sub-nav-pick">
        <select
          class="select"
          aria-label="Part of the settings"
          onChange={(e) => go('settings', e.currentTarget.value)}
        >
          <For each={menu()}>
            {(s) => (
              <optgroup label={s.title}>
                <For each={s.items}>
                  {(i) => (
                    <option value={i.id} selected={at() === i.id}>
                      {i.title}
                    </option>
                  )}
                </For>
              </optgroup>
            )}
          </For>
        </select>
      </div>

      <section class="settings-part" ref={part} aria-label={sectionOf(at())?.title}>
        <Show when={IN_FILE.includes(at()) && problem()}>
          <p class="alert-inline settings-problem" role="alert">
            {problem()}
          </p>
        </Show>
        <Show when={props.leader && IN_FILE.includes(at()) && saved()?.version === 0}>
          <p class="note-warn settings-problem">
            These machines still use the settings in their own files, which this page cannot show. What
            you save here takes the place of it.
          </p>
        </Show>
        <Switch>
          <Match when={at() === 'sent'}>
            <SentPart leader={props.leader} connections={props.connections} />
          </Match>
          <Match when={at() === 'personal-data'}>
            <PersonalPart leader={props.leader} overview={props.overview} />
          </Match>
          <Match when={at() === 'full-copy'}>
            <FullCopyPart leader={props.leader} archives={props.archives} />
          </Match>
          <Match when={at() === 'log-types'}>
            <LogTypesPart leader={props.leader} />
          </Match>
          <Match when={at() === 'traces-metrics'}>
            <TracesPart />
          </Match>
          <Match when={at() === 'general'}>
            <GeneralPart leader={props.leader} version={props.version} />
          </Match>
          <Match when={at() === 'people'}>
            <PeoplePart onNotify={props.onNotify} />
          </Match>
          <Match when={at() === 'keys'}>
            <KeysPart onNotify={props.onNotify} />
          </Match>
          <Match when={at() === 'sign-in'}>
            <SignInPart />
          </Match>
          <Match when={at() === 'updates'}>
            <UpdatesPart
              onChangeSettings={() => go('settings', 'file')}
              onNotify={props.onNotify}
            />
          </Match>
          <Match when={at() === 'channels'}>
            <ChannelsPart onNotify={props.onNotify} />
          </Match>
          <Match when={at() === 'history'}>
            <HistoryPart onNotify={props.onNotify} />
          </Match>
          <Match when={at() === 'file'}>
            <FilePart onNotify={props.onNotify} />
          </Match>
        </Switch>
      </section>

      <Show when={edits().length > 0}>
        <div class="save-bar" role="region" aria-label="Changes that are not saved">
          <span class="dot dot-warn" />
          <b>{countText(edits().length)}</b>
          <span class="muted">
            {edits().length === 1 ? edits()[0].text : 'not saved yet'}
          </span>
          <div class="row-nowrap">
            <button type="button" class="btn btn-ghost" disabled={busy()} onClick={discard}>
              Discard
            </button>
            <button type="button" class="btn" disabled={busy()} onClick={lookAtChanges}>
              Look at the changes
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={busy() || !can('editor')}
              title={needs('editor')}
              onClick={() => void saveAll()}
            >
              {busy() ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </Show>
    </div>
  );
}
