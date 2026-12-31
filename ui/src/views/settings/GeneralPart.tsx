import { Show } from 'solid-js';
import { PartHead, PickSetting, Setting } from '../../components/ui';
import { can, needs } from '../../session';
import { put, setting } from '../../settings';
import { setTheme, theme, type Theme } from '../../theme';

const LOOKS: [Theme, string][] = [
  ['dark', 'Dark'],
  ['light', 'Light'],
  ['system', 'System'],
];

/** How the console looks, and what runs here */
export default function GeneralPart(props: { leader: boolean; version: string }) {
  return (
    <div class="part">
      <PartHead title="General" />
      <div class="card">
        <Setting title="Look" text="Only for you, in this browser.">
          <div class="segmented" role="group" aria-label="Look">
            {LOOKS.map(([id, text]) => (
              <button
                type="button"
                class="seg-btn"
                aria-pressed={theme() === id}
                onClick={() => setTheme(id)}
              >
                {text}
              </button>
            ))}
          </div>
        </Setting>
      </div>

      <div class="card">
        <PickSetting
          title="What Hallow writes about itself"
          text="In its own log, on each machine."
          value={setting(['logging', 'level'], 'info')}
          options={[
            ['error', 'Only errors'],
            ['warn', 'Warnings and errors'],
            ['info', 'The usual'],
            ['debug', 'Everything'],
            ['off', 'Nothing'],
          ]}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) => put('general', ['logging', 'level'], v, 'info', 'What Hallow writes about itself')}
        />
      </div>

      <div class="card">
        <Setting title="Version" text={props.leader ? 'Of this leader.' : 'Of this machine.'}>
          <Show when={props.version} fallback={<span class="muted">Not known</span>}>
            <a href={`https://github.com/surya-koritala/Hallow/releases/tag/v${props.version}`}>
              {props.version}
            </a>
          </Show>
        </Setting>
        <Setting title="License" text="Open source. Companies that cannot use it can buy another license.">
          <a href="https://github.com/surya-koritala/Hallow/blob/main/LICENSING.md">AGPL 3.0</a>
        </Setting>
        <Setting title="Help">
          <a href="https://hallow.to/docs/">Documentation</a>
        </Setting>
      </div>
    </div>
  );
}
