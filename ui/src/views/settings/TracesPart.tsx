import { Show } from 'solid-js';
import { ListSetting, PartHead, PickSetting, SwitchSetting, TimeSetting } from '../../components/ui';
import { can, needs } from '../../session';
import { put, setting } from '../../settings';

const SECTION = 'traces-metrics';
const PARTS = [0, 0.01, 0.05, 0.1, 0.25, 0.5, 1];

const partText = (part: number) =>
  part === 0 ? 'None' : part === 1 ? 'All' : `${Number((part * 100).toFixed(2))} of 100`;

/** Which traces are kept, and how many values a metric may have */
export default function TracesPart() {
  const off = () => !can('editor');
  const keepsAll = () => setting(['sampling', 'probabilistic_rate'], 0.05) >= 1;
  const watched = () => setting(['cardinality', 'enabled'], true);
  return (
    <div class="part">
      <PartHead
        title="Traces and metrics"
        text="Traces that show a problem are always kept. Of the others, a few are enough."
      />
      <h3 class="group-title">Traces</h3>
      <div class="card">
        <SwitchSetting
          title="Keep traces with errors"
          value={setting(['sampling', 'keep_errors'], true)}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['sampling', 'keep_errors'], v, true, `Traces with errors ${v ? '' : 'not '}always kept`)
          }
        />
        <SwitchSetting
          title="Keep requests that a server failed"
          text="With a status of 500 or more."
          value={setting(['sampling', 'keep_http_5xx'], true)}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['sampling', 'keep_http_5xx'], v, true, `Failed requests ${v ? '' : 'not '}always kept`)
          }
        />
        <TimeSetting
          title="Keep traces slower than"
          value={setting(['sampling', 'latency_threshold'], '2s')}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['sampling', 'latency_threshold'], v, '2s', `Traces slower than ${v} are kept`)
          }
        />
        <PickSetting
          title="Of all others, keep"
          value={setting(['sampling', 'probabilistic_rate'], 0.05)}
          options={PARTS.map((p): [number, string] => [p, partText(p)])}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['sampling', 'probabilistic_rate'], v, 0.05, `Other traces kept: ${partText(v).toLowerCase()}`)
          }
        />
        <Show when={!keepsAll()}>
          <TimeSetting
            title="Wait for the whole trace"
            text="Hallow decides when no more of it came for this long."
            value={setting(['arena', 'decision_wait'], '10s')}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put(SECTION, ['arena', 'decision_wait'], v, '10s', `Wait ${v} for the whole trace`)
            }
          />
        </Show>
        <SwitchSetting
          title="Count all requests before that"
          text="Rate, errors and duration of each service, of every trace."
          value={setting(['red_metrics', 'enabled'], true)}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['red_metrics', 'enabled'], v, true, `Counting all requests ${v ? 'on' : 'off'}`)
          }
        />
      </div>

      <h3 class="group-title">Metrics</h3>
      <div class="card">
        <SwitchSetting
          title="Watch for labels with too many values"
          text="One user id in a label can multiply the bill."
          value={watched()}
          disabled={off()}
          hint={needs('editor')}
          onChange={(v) =>
            put(SECTION, ['cardinality', 'enabled'], v, true, `Watching labels ${v ? 'on' : 'off'}`)
          }
        />
        <Show when={watched()}>
          <PickSetting
            title="Too many is more than"
            value={setting(['cardinality', 'default_max_label_cardinality'], 1000)}
            options={[
              [100, '100 values'],
              [1000, '1,000 values'],
              [10_000, '10,000 values'],
              [100_000, '100,000 values'],
            ]}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put(
                SECTION,
                ['cardinality', 'default_max_label_cardinality'],
                v,
                1000,
                `Labels may have ${v.toLocaleString('en-US')} values`,
              )
            }
          />
          <PickSetting
            title="Then"
            value={setting(['cardinality', 'action'], 'rewrite_overflow')}
            options={[
              ['rewrite_overflow', 'Put the rest together'],
              ['drop_tag', 'Leave out the label'],
              ['audit_only', 'Only count it'],
            ]}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put(SECTION, ['cardinality', 'action'], v, 'rewrite_overflow', 'What happens with too many values')
            }
          />
          <ListSetting
            title="Never touch these labels"
            value={setting<string[]>(['cardinality', 'allowlist_keys'], [
              'service.name',
              'deployment.environment',
            ])}
            placeholder="env"
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put(
                SECTION,
                ['cardinality', 'allowlist_keys'],
                v,
                ['service.name', 'deployment.environment'],
                'Labels that are never touched',
              )
            }
          />
        </Show>
      </div>
    </div>
  );
}
