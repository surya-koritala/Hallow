import { For, Show, createMemo, createSignal } from 'solid-js';
import { Icon } from '../../components/ui';
import { go } from '../../nav';
import { describeRule, type VisualModel } from '../../rules';
import { RULES_ICONS } from './StepList';

export interface RulesListProps {
  model: () => VisualModel;
  ready: () => boolean;
  onToggleEnabled: (on: boolean) => void;
  onSelect: (routeId: number) => void;
  onMove: (from: number, to: number) => void;
  onAdd: () => void;
  onRemoveUnusedPipeline: (pipelineId: number) => void;
}

/** Dense ordered list of rules; click a row to edit it in place. */
export default function RulesList(props: RulesListProps) {
  const [dragFrom, setDragFrom] = createSignal<number | null>(null);
  const [dragOver, setDragOver] = createSignal<number | null>(null);

  const byName = createMemo(() => {
    const map = new Map<string, VisualModel['pipelines'][number]>();
    for (const p of props.model().pipelines) map.set(p.name, p);
    return map;
  });

  const unusedPipelines = createMemo(() => {
    const used = new Set(props.model().routes.map((r) => r.pipeline));
    return props.model().pipelines.filter((p) => !used.has(p.name));
  });

  function clearDrag() {
    setDragFrom(null);
    setDragOver(null);
  }

  return (
    <>
      <Show when={props.model().parseError}>
        {(err) => (
          <p class="alert-inline" role="alert">
            These settings have a mistake: {err()}.{' '}
            <button type="button" class="link-btn" onClick={() => go('settings', 'file')}>
              Fix it in the settings file
            </button>
          </p>
        )}
      </Show>

      <section class="card" aria-label="Rules in order">
        <div class="card-head">
          <div class="row">
            <h3>Rules</h3>
            <Show when={props.model().routes.length > 0}>
              <span class="muted">{props.model().routes.length}</span>
            </Show>
          </div>
          <label class="rules-master" for="rules-master-switch">
            <span>{props.model().pipelinesEnabled ? 'Active' : 'Switched off'}</span>
            <input
              id="rules-master-switch"
              type="checkbox"
              role="switch"
              aria-label="Run these rules"
              checked={props.model().pipelinesEnabled}
              disabled={!props.ready() || Boolean(props.model().parseError)}
              onChange={(e) => props.onToggleEnabled(e.currentTarget.checked)}
            />
          </label>
        </div>

        <Show
          when={props.model().routes.length > 0}
          fallback={
            <div class="empty">
              No rules yet. Every log passes through as it came, or start from{' '}
              <button type="button" class="link-btn" onClick={() => go('rules', 'packs')}>
                ready-made rules
              </button>
              .
            </div>
          }
        >
          <div class="rules-list" classList={{ 'is-off': !props.model().pipelinesEnabled }}>
            <For each={props.model().routes}>
              {(route, idx) => {
                const pipeline = () => byName().get(route.pipeline);
                const isOrphan = () => route.output !== 'null' && !pipeline();
                const label = () => route.name || `rule ${idx() + 1}`;
                return (
                  <div
                    class="rules-row"
                    classList={{
                      'is-dragging': dragFrom() === idx(),
                      'is-over':
                        dragOver() === idx() && dragFrom() !== null && dragFrom() !== idx(),
                    }}
                    draggable={true}
                    onDragStart={(e) => {
                      setDragFrom(idx());
                      e.dataTransfer?.setData('text/plain', String(idx()));
                    }}
                    onDragOver={(e) => {
                      if (dragFrom() === null) return;
                      e.preventDefault();
                      setDragOver(idx());
                    }}
                    onDrop={(e) => {
                      e.preventDefault();
                      const from = dragFrom();
                      clearDrag();
                      if (from !== null && from !== idx()) props.onMove(from, idx());
                    }}
                    onDragEnd={clearDrag}
                  >
                    <span class="rules-row-num" title="Drag to reorder" aria-hidden="true">
                      {idx() + 1}
                    </span>

                    <button
                      type="button"
                      class="rules-row-btn"
                      onClick={() => props.onSelect(route.id)}
                    >
                      <span class="rules-row-top">
                        <span class="rules-row-name">{route.name || 'Unnamed rule'}</span>
                        <Show
                          when={isOrphan()}
                          fallback={
                            <span class="rules-row-what">{describeRule(route, pipeline())}</span>
                          }
                        >
                          <span class="tag tag-danger">Missing steps</span>
                        </Show>
                      </span>
                      <span class="rules-row-when" title={route.filter || 'true'}>
                        {route.filter || 'true'}
                      </span>
                    </button>

                    <div class="rules-row-move">
                      <button
                        type="button"
                        class="btn btn-xs btn-ghost btn-icon"
                        aria-label={`Move ${label()} up`}
                        disabled={idx() === 0}
                        onClick={() => props.onMove(idx(), idx() - 1)}
                      >
                        <Icon path={RULES_ICONS.up} size={13} />
                      </button>
                      <button
                        type="button"
                        class="btn btn-xs btn-ghost btn-icon"
                        aria-label={`Move ${label()} down`}
                        disabled={idx() === props.model().routes.length - 1}
                        onClick={() => props.onMove(idx(), idx() + 1)}
                      >
                        <Icon path={RULES_ICONS.down} size={13} />
                      </button>
                    </div>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>
      </section>

      <div class="rules-list-foot">
        <button
          type="button"
          class="btn"
          disabled={!props.ready() || Boolean(props.model().parseError)}
          onClick={() => props.onAdd()}
        >
          Add a rule
        </button>
      </div>

      <Show when={unusedPipelines().length > 0}>
        <details class="rules-unused">
          <summary>
            {unusedPipelines().length} unused{' '}
            {unusedPipelines().length === 1 ? 'rule set' : 'rule sets'}
          </summary>
          <div class="rules-unused-list">
            <For each={unusedPipelines()}>
              {(p) => (
                <div class="rules-unused-row">
                  <span>
                    <span class="rules-mono">{p.name || '(unnamed)'}</span>{' '}
                    <span class="muted">
                      ({p.steps.length} {p.steps.length === 1 ? 'step' : 'steps'})
                    </span>
                  </span>
                  <button
                    type="button"
                    class="btn btn-xs btn-ghost btn-danger"
                    onClick={() => props.onRemoveUnusedPipeline(p.id)}
                  >
                    Remove
                  </button>
                </div>
              )}
            </For>
          </div>
        </details>
      </Show>

      <p class="rules-settings-note">
        Personal data, repeats and log types are in{' '}
        <button type="button" class="link-btn" onClick={() => go('settings')}>
          Settings
        </button>
        . For the full text, open the{' '}
        <button type="button" class="link-btn" onClick={() => go('settings', 'file')}>
          settings file
        </button>
        .
      </p>
    </>
  );
}
