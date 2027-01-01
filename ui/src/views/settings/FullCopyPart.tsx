import { For, Show, createResource, createSignal } from 'solid-js';
import { apiFetch, type ArchiveUse } from '../../api';
import { addressIn, placeIn, PRICES, STORES, yearCost, type StoreId } from '../../archive';
import { group } from '../../changes';
import {
  PartHead,
  PickSetting,
  Setting,
  SizeSetting,
  SwitchSetting,
  TextSetting,
  TimeSetting,
} from '../../components/ui';
import type { Put } from '../../edits';
import { moneyText, sizeText, type GroupSavings } from '../../savings';
import { can, needs } from '../../session';
import { put, putAll, saved, setting } from '../../settings';

const at = (key: string) => ['cold_tap', key];
const WAITING_ROOM = '/var/lib/hallow/spool';

/** A copy of every log in storage of the company, and how it is written */
export default function FullCopyPart(props: { leader: boolean; archives: ArchiveUse[] }) {
  const [more, setMore] = createSignal(false);
  const [measured] = createResource(() =>
    apiFetch<{ groups: GroupSavings[] }>('/api/v1/savings').catch(() => undefined),
  );
  const numbers = () =>
    measured.latest?.groups.find((g) => !props.leader || g.group === group());

  const isOn = () => setting(at('enabled'), false);
  const place = () =>
    placeIn(setting(at('destination'), 'file:///tmp/hallow-cold'), setting(at('endpoint'), ''));
  /** A leader cannot change this on its machines. */
  const canChange = () => can('editor') && !props.leader;
  const off = () => !canChange() || !isOn();

  /** What it does now. Changes that are not saved yet do not count. */
  const state = () => {
    const use = props.archives.find((a) => !props.leader || a.name === group());
    if (!isOn() || !/^\s*\[cold_tap\]/m.test(saved()?.config_toml ?? '')) return undefined;
    if (!use || use.machines === 0) return undefined;
    if (use.keep_all === use.machines) return { good: true, text: 'Working. Every log is kept.' };
    return {
      good: false,
      text:
        use.machines === 1
          ? 'It does not keep every log right now.'
          : `It keeps every log on ${use.keep_all} of ${use.machines} machines.`,
    };
  };

  function turn(on: boolean) {
    const puts: Put[] = [[at('enabled'), on, false]];
    // What waits on the disk survives a crash, and only then may Hallow hold logs back.
    if (on && setting(at('spool_dir'), '') === '') puts.push([at('spool_dir'), WAITING_ROOM, '']);
    putAll('full-copy', puts, `Full copy ${on ? 'on' : 'off'}`);
  }
  function move(store: StoreId, path: string) {
    putAll(
      'full-copy',
      [
        [at('destination'), addressIn(store, path), 'file:///tmp/hallow-cold'],
        ...(store === 'r2' ? [] : [[at('endpoint'), '', ''] as Put]),
      ],
      'Where the full copy goes',
    );
  }
  const [picked, setPicked] = createSignal<StoreId>();
  const store = () => picked() ?? place().store;
  const example = () => STORES.find((s) => s.id === store())!.example;
  const size = () => numbers()?.archive_bytes_a_day ?? 0;
  const cost = () => yearCost(size(), store());

  return (
    <div class="part">
      <PartHead
        title="Full copy"
        text="Every log, in your own storage, before anything is cut. You can search it and send it on later."
      />
      <div class="card">
        <SwitchSetting
          title="Keep a full copy"
          text={state()?.text}
          before={
            <Show when={state()}>
              {(s) => <span class={`dot ${s().good ? 'dot-ok' : 'dot-warn'}`} />}
            </Show>
          }
          value={isOn()}
          disabled={!canChange()}
          hint={needs('editor')}
          onChange={turn}
        />
        <p class="muted card-body">
          {props.leader
            ? 'Each machine reads this from its own settings file. Change it there, in the part [cold_tap], and restart Hallow.'
            : 'Save a change here, then restart Hallow. It works from then on.'}
        </p>
        <Show when={isOn()}>
          <Setting title="Where">
            <select
              class="select"
              aria-label="Kind of storage"
              disabled={off()}
              title={needs('editor')}
              onChange={(e) => {
                const next = e.currentTarget.value as StoreId;
                setPicked(next);
                if (next === 'file') move(next, STORES[STORES.length - 1].example);
              }}
            >
              <For each={STORES}>
                {(s) => (
                  <option value={s.id} selected={s.id === store()}>
                    {s.name}
                  </option>
                )}
              </For>
            </select>
            <input
              class="input mono"
              style={{ 'inline-size': '250px' }}
              aria-label={store() === 'file' ? 'Folder' : 'Bucket and folder'}
              placeholder={example()}
              value={place().store === store() || (store() === 'r2' && place().store === 's3') ? place().path : ''}
              disabled={off()}
              title={needs('editor')}
              autocomplete="off"
              spellcheck={false}
              onChange={(e) => {
                if (e.currentTarget.value.trim()) move(store(), e.currentTarget.value);
              }}
            />
          </Setting>
          <Show when={store() === 'r2'}>
            <TextSetting
              title="Address of the storage"
              text="For example of Cloudflare R2 or MinIO."
              mono
              value={setting(at('endpoint'), '')}
              placeholder="https://storage.example.com"
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) => put('full-copy', at('endpoint'), v, '', 'Address of the storage')}
            />
          </Show>
          <Show when={store() === 's3' || store() === 'r2'}>
            <TextSetting
              title="Region"
              text="Empty takes the one of the machine."
              mono
              width="160px"
              value={setting(at('region'), '')}
              placeholder="us-east-1"
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) => put('full-copy', at('region'), v, '', 'Region of the storage')}
            />
          </Show>
          <Show when={store() !== 'file'}>
            <Setting
              title="Sign-in"
              text="Hallow uses the role of the machine, so no key is stored here."
            />
          </Show>
        </Show>
      </div>

      <Show when={isOn()}>
        <Show when={size() > 0}>
          <div class="card">
            <Setting title="Size" text="Compressed, with the search index.">
              <b>{sizeText(size())} a day</b>
              <span class="muted">of {sizeText(numbers()?.bytes_a_day ?? 0)}</span>
            </Setting>
            <Show when={cost()}>
              {(c) => (
                <Setting
                  title="About what it costs"
                  text={`At $${PRICES[store()]} a gigabyte a month, every log kept for a year.`}
                >
                  <b>{moneyText(c())} a month</b>
                </Setting>
              )}
            </Show>
          </div>
        </Show>

        <div class="card">
          <PickSetting
            title="When the storage is down"
            text="Logs wait on the disk of the machine."
            value={setting(at('on_backpressure'), 'block')}
            options={[
              ['block', 'Keep every log'],
              ['drop', 'Go on without the copy'],
            ]}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put('full-copy', at('on_backpressure'), v, 'block', 'What happens when the storage is down')
            }
          />
          <SizeSetting
            title="Room for logs that wait"
            value={setting(at('spool_max_bytes'), '1GiB')}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put('full-copy', at('spool_max_bytes'), v, '1GiB', `Room for logs that wait: ${v}`)
            }
          />
          <TimeSetting
            title="Write a file every"
            value={setting(at('flush_interval'), '30s')}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) => put('full-copy', at('flush_interval'), v, '30s', `A file every ${v}`)}
          />
          <Show
            when={more()}
            fallback={
              <Setting title="More" text="Compression, file size, crashes and raw logs.">
                <button type="button" class="btn btn-xs" onClick={() => setMore(true)}>
                  Show
                </button>
              </Setting>
            }
          >
            <TextSetting
              title="Folder for logs that wait"
              text="A crash loses nothing that is in it."
              mono
              value={setting(at('spool_dir'), '')}
              placeholder={WAITING_ROOM}
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) => put('full-copy', at('spool_dir'), v, '', 'Folder for logs that wait')}
            />
            <PickSetting
              title="What a crash may lose"
              value={setting(at('spool_sync_mode'), 'relaxed')}
              options={[
                ['relaxed', 'Nothing when Hallow crashes'],
                ['fsync', 'Nothing when the machine does'],
              ]}
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) =>
                put('full-copy', at('spool_sync_mode'), v, 'relaxed', 'What a crash may lose')
              }
            />
            <PickSetting
              title="Compression"
              value={setting(at('zstd_level'), 1)}
              options={[
                [1, 'Fast'],
                [3, 'Smaller'],
                [9, 'Smallest, slow'],
              ]}
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) => put('full-copy', at('zstd_level'), v, 1, 'Compression of the full copy')}
            />
            <SizeSetting
              title="Largest file"
              text="Before it is compressed."
              value={setting(at('max_bytes'), '32MiB')}
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) => put('full-copy', at('max_bytes'), v, '32MiB', `Largest file: ${v}`)}
            />
            <SwitchSetting
              title="Store personal data as it came"
              text="Off, it is hidden in the copy too."
              value={setting(at('archive_raw'), false)}
              disabled={off()}
              hint={needs('editor')}
              onChange={(v) =>
                put('full-copy', at('archive_raw'), v, false, `Personal data ${v ? 'stored as it came' : 'hidden in the copy'}`)
              }
            />
          </Show>
        </div>
      </Show>
    </div>
  );
}
