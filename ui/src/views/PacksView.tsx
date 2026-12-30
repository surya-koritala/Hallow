import { For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import { apiFetch, severityLabel, type PreviewInputEvent } from '../api';
import { askChange } from '../changes';
import { ConnectorIcon } from '../components/ConnectorIcon';
import { TomlCodeView } from '../components/CodeView';
import { can, needs } from '../session';

export interface TelemetryPack {
  id: string;
  name: string;
  category: string;
  icon: string;
  summary: string;
  est_volume_cut_pct: number;
  tags: string[];
  config_toml: string;
  sample_events: PreviewInputEvent[];
}

export interface PacksViewProps {
  mode: () => 'leader' | 'standalone';
  onNotify: (msg: string, isError?: boolean) => void;
  onLoadIntoWorkbench: (pack: TelemetryPack) => void;
}

const CATEGORIES = [
  'All',
  'Cloud',
  'Network',
  'Security',
  'Kubernetes',
  'Compliance',
  'Observability',
] as const;

type CategoryFilter = (typeof CATEGORIES)[number];

export default function PacksView(props: PacksViewProps) {
  const [packs, setPacks] = createSignal<TelemetryPack[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [category, setCategory] = createSignal<CategoryFilter>('All');
  const [search, setSearch] = createSignal('');
  const [installedVersions, setInstalledVersions] = createSignal<Record<string, number | null>>({});

  // Details Modal state
  let inspectDialogRef: HTMLDialogElement | undefined;
  const [inspectedPack, setInspectedPack] = createSignal<TelemetryPack | null>(null);

  async function loadPacks() {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await apiFetch<{ packs: TelemetryPack[] }>('/api/v1/packs');
      setPacks(Array.isArray(res.packs) ? res.packs : []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLoadError(msg);
      props.onNotify(`Could not load the packs: ${msg}`, true);
    } finally {
      setLoading(false);
    }
  }

  onMount(() => {
    void loadPacks();

    const dlg = inspectDialogRef;
    if (dlg && !('closedBy' in HTMLDialogElement.prototype)) {
      let downOutside = false;
      const outside = (e: PointerEvent) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      const onPointerDown = (e: PointerEvent) => {
        downOutside = outside(e);
      };
      const onPointerUp = (e: PointerEvent) => {
        if (downOutside && outside(e)) dlg.close();
      };
      dlg.addEventListener('pointerdown', onPointerDown);
      dlg.addEventListener('pointerup', onPointerUp);
      onCleanup(() => {
        dlg.removeEventListener('pointerdown', onPointerDown);
        dlg.removeEventListener('pointerup', onPointerUp);
      });
    }
  });

  const filteredPacks = createMemo(() => {
    const activeCat = category().toLowerCase();
    const q = search().trim().toLowerCase();
    return packs().filter((p) => {
      if (activeCat !== 'all' && p.category.toLowerCase() !== activeCat) {
        return false;
      }
      if (!q) return true;
      const haystack = [p.name, p.category, p.summary, ...(p.tags ?? [])]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  });

  const isInstalled = (id: string) => Object.prototype.hasOwnProperty.call(installedVersions(), id);

  function openInspector(pack: TelemetryPack) {
    setInspectedPack(pack);
    inspectDialogRef?.showModal();
  }

  function reviewPack(pack: TelemetryPack) {
    inspectDialogRef?.close();
    askChange({
      title: `Add ${pack.name}?`,
      change: { pack: pack.id, mode: 'add' },
      description: `Added the pack ${pack.name}`,
      onSent: (done) =>
        setInstalledVersions((was) => ({ ...was, [pack.id]: done.version ?? null })),
    });
  }

  return (
    <>
      <p class="muted">
        Ready-made rules for common log types. Your own rules stay. The pack runs first, on the logs it is made for.
      </p>

      <section class="panel">
        <div class="panel-head">
          <div class="row">
            <div class="segmented" role="group" aria-label="Filter packs by category">
              <For each={CATEGORIES}>
                {(cat) => (
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={category() === cat}
                    onClick={() => setCategory(cat)}
                  >
                    {cat}
                  </button>
                )}
              </For>
            </div>
          </div>

          <search>
            <label for="pack-search" class="sr-only">
              Search packs
            </label>
            <input
              id="pack-search"
              type="search"
              class="input"
              style="min-inline-size: 240px"
              placeholder="Search packs"
              autocomplete="off"
              autocorrect="off"
              autocapitalize="none"
              spellcheck={false}
              value={search()}
              onInput={(e) => setSearch(e.currentTarget.value)}
            />
          </search>
        </div>

        <Show
          when={!loading()}
          fallback={
            <div class="empty" role="status">
              Loading packs…
            </div>
          }
        >
          <Show
            when={!loadError()}
            fallback={
              <div class="empty" role="alert">
                <p>Could not load packs: {loadError()}</p>
                <button type="button" class="btn btn-xs" onClick={() => void loadPacks()}>
                  Try again
                </button>
              </div>
            }
          >
            <div class="conn-grid pack-grid">
              <Show
                when={filteredPacks().length > 0}
                fallback={
                  <div class="empty" style="grid-column: 1 / -1">
                    No packs match
                    {search().trim() ? ` "${search().trim()}"` : ''}.
                  </div>
                }
              >
                <For each={filteredPacks()}>
                  {(pack) => {
                    const installedVer = () => installedVersions()[pack.id];
                    return (
                      <article class="conn-card pack-card">
                        <div class="conn-card-top">
                          <div
                            class="row"
                            style="gap: 14px; min-inline-size: 0; flex-wrap: nowrap"
                          >
                            <ConnectorIcon kind={pack.icon} size={44} />
                            <div class="conn-cell-meta">
                              <h3 class="conn-card-title">{pack.name}</h3>
                              <span class="conn-card-desc">
                                {pack.est_volume_cut_pct > 0
                                  ? `${pack.est_volume_cut_pct}% smaller on its ${pack.sample_events.length} sample logs`
                                  : 'Hides personal data'}
                              </span>
                            </div>
                          </div>

                          <Show when={isInstalled(pack.id)}>
                            <span class="tag tag-ok">
                              <span class="dot dot-ok" aria-hidden="true" />
                              {installedVer() !== null
                                ? `Added in version ${installedVer()}`
                                : 'Added'}
                            </span>
                          </Show>
                        </div>

                        <p class="conn-card-desc">{pack.summary}</p>

                        <div class="pack-card-foot">
                          <div class="row-nowrap">
                            <button
                              type="button"
                              class="btn btn-xs"
                              onClick={() => props.onLoadIntoWorkbench(pack)}
                            >
                              Preview
                            </button>
                            <button
                              type="button"
                              class={`btn btn-xs ${isInstalled(pack.id) ? '' : 'btn-primary'}`}
                              onClick={() => openInspector(pack)}
                            >
                              {isInstalled(pack.id) ? 'Look again' : 'Look inside'}
                            </button>
                          </div>
                        </div>
                      </article>
                    );
                  }}
                </For>
              </Show>
            </div>
          </Show>
        </Show>
      </section>

      {/* Pack TOML & Sample Events Inspector Modal */}
      <dialog
        ref={inspectDialogRef}
        class="dlg-wide"
        aria-labelledby="dlg-pack-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <Show when={inspectedPack()}>
          {(p) => {
            const installedVer = () => installedVersions()[p().id];
            const samples = () => p().sample_events ?? [];
            return (
              <>
                <div class="dlg-head dlg-head-tool">
                  <ConnectorIcon kind={p().icon} size={40} />
                  <div>
                    <h1 id="dlg-pack-title" class="conn-dlg-title">
                      {p().name}
                    </h1>
                    <div class="row" style="gap: 5px; margin-block-start: 2px">
                      <span class="tag">{p().est_volume_cut_pct}% smaller on its samples</span>
                      <Show when={isInstalled(p().id)}>
                        <span class="tag tag-ok">
                          <span class="dot dot-ok" aria-hidden="true" />
                          {installedVer() !== null ? `Added in version ${installedVer()}` : 'Added'}
                        </span>
                      </Show>
                    </div>
                  </div>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    aria-label="Close pack inspector"
                    onClick={() => inspectDialogRef?.close()}
                  >
                    ×
                  </button>
                </div>

                <div class="dlg-body pack-dlg-body">
                  <p class="conn-card-desc">{p().summary}</p>

                  <Show when={(p().tags ?? []).length > 0}>
                    <div class="row pack-tags">
                      <For each={p().tags}>{(tag) => <span class="tag">{tag}</span>}</For>
                    </div>
                  </Show>

                  <div class="between">
                    <span class="panel-title">Rules</span>
                    <span class="muted">
                      You see what changes before anything is sent
                    </span>
                  </div>
                  <TomlCodeView code={p().config_toml} copyable maxHeight="280px" />

                  <div class="between">
                    <span class="panel-title">
                      Sample logs
                    </span>
                    <span class="muted">Used when you preview this pack</span>
                  </div>
                  <Show
                    when={samples().length > 0}
                    fallback={
                      <div class="muted">This pack has no sample logs.</div>
                    }
                  >
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">Service</th>
                            <th scope="col">Severity</th>
                            <th scope="col">Log</th>
                          </tr>
                        </thead>
                        <tbody>
                          <For each={samples()}>
                            {(ev) => {
                              const sev = () => severityLabel(ev.severity);
                              return (
                                <tr>
                                  <th scope="row" class="num">
                                    {ev.service}
                                  </th>
                                  <td>
                                    <span class={`tag tag-${sev().tone}`}>
                                      {sev().label}
                                    </span>
                                  </td>
                                  <td>
                                    <div class="mono-trunc" style="max-inline-size: 520px">
                                      {ev.body}
                                    </div>
                                  </td>
                                </tr>
                              );
                            }}
                          </For>
                        </tbody>
                      </table>
                    </div>
                  </Show>
                </div>

                <div class="dlg-foot">
                  <button
                    type="button"
                    class="btn"
                    autofocus
                    onClick={() => inspectDialogRef?.close()}
                  >
                    Close
                  </button>
                  <button
                    type="button"
                    class="btn"
                    onClick={() => {
                      const target = p();
                      inspectDialogRef?.close();
                      props.onLoadIntoWorkbench(target);
                    }}
                  >
                    Preview
                  </button>
                  <button
                    type="button"
                    class="btn btn-primary"
                    disabled={!can('editor')}
                    title={needs('editor')}
                    onClick={() => reviewPack(p())}
                  >
                    {isInstalled(p().id) ? 'Add again' : 'Add'}
                  </button>
                </div>
              </>
            );
          }}
        </Show>
      </dialog>
    </>
  );
}
