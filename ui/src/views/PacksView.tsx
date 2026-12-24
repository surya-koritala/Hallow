import { For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import { apiFetch, severityLabel, type PreviewInputEvent } from '../api';
import { ConnectorIcon } from '../components/ConnectorIcon';
import { TomlCodeView } from '../components/CodeView';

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
  onInstalled: () => void;
}

interface InstallPackResponse {
  ok?: boolean;
  version?: number;
  bundle_version?: number;
  group?: string;
  message?: string;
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
  const [installingId, setInstallingId] = createSignal<string | null>(null);
  const [installedVersions, setInstalledVersions] = createSignal<Record<string, number | null>>({});

  // Inspect TOML Modal state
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
      props.onNotify(`Failed to load solution packs: ${msg}`, true);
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

  async function installPack(pack: TelemetryPack) {
    setInstallingId(pack.id);
    try {
      const res = await apiFetch<InstallPackResponse>('/api/v1/packs/install', {
        method: 'POST',
        body: JSON.stringify({
          id: pack.id,
          group: 'default',
          canary_pct: 100,
        }),
      });
      const ver =
        typeof res?.bundle_version === 'number' && res.bundle_version > 0
          ? res.bundle_version
          : typeof res?.version === 'number' && res.version > 0
            ? res.version
            : null;
      setInstalledVersions((prev) => ({ ...prev, [pack.id]: ver }));
      if (props.mode() === 'leader' && ver !== null) {
        props.onNotify(`Installed ${pack.name} as bundle v${ver}`);
      } else {
        props.onNotify(`Installed ${pack.name} live`);
      }
      props.onInstalled();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setInstallingId(null);
    }
  }

  return (
    <>
      <div class="between">
        <span class="muted">
          Deploy turnkey telemetry pipelines for noise reduction, OCSF normalization, and PII masking — preview against realistic payloads or install live.
        </span>
        <div class="row">
          <span class="tag">{filteredPacks().length} of {packs().length} packs</span>
          <Show when={!loading() && loadError()}>
            <button type="button" class="btn btn-xs" onClick={() => void loadPacks()}>
              Retry
            </button>
          </Show>
        </div>
      </div>

      <section class="panel">
        <div class="panel-head">
          <div class="row">
            <h2 class="panel-title">Solution Packs</h2>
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
              Search solution packs
            </label>
            <input
              id="pack-search"
              type="search"
              class="input"
              style="min-inline-size: 240px"
              placeholder="Search packs (CloudTrail, OCSF, PII…)"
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
              Loading solution packs…
            </div>
          }
        >
          <Show
            when={!loadError()}
            fallback={
              <div class="empty" role="alert">
                Could not load packs: {loadError()}
              </div>
            }
          >
            <div class="conn-grid pack-grid">
              <Show
                when={filteredPacks().length > 0}
                fallback={
                  <div class="empty" style="grid-column: 1 / -1">
                    No solution packs match the current filter
                    {search().trim() ? ` "${search().trim()}"` : ''}.
                  </div>
                }
              >
                <For each={filteredPacks()}>
                  {(pack) => {
                    const installedVer = () => installedVersions()[pack.id];
                    const busy = () => installingId() === pack.id;
                    return (
                      <article class="conn-card pack-card">
                        <div class="conn-card-top">
                          <div
                            class="row"
                            style="gap: 10px; min-inline-size: 0; flex-wrap: nowrap"
                          >
                            <ConnectorIcon kind={pack.icon} size={28} />
                            <div class="conn-cell-meta">
                              <h3 class="conn-card-title">{pack.name}</h3>
                              <div class="row" style="gap: 5px; margin-block-start: 2px">
                                <span class="tag">{pack.category}</span>
                                <Show
                                  when={pack.est_volume_cut_pct > 0}
                                  fallback={<span class="tag tag-info">Compliance</span>}
                                >
                                  <span class="tag tag-ok num">
                                    -{pack.est_volume_cut_pct}% est. cut
                                  </span>
                                </Show>
                              </div>
                            </div>
                          </div>

                          <Show when={isInstalled(pack.id)}>
                            <span class="tag tag-ok">
                              <span class="dot dot-ok" aria-hidden="true" />
                              {installedVer() !== null
                                ? `Installed v${installedVer()}`
                                : 'Installed'}
                            </span>
                          </Show>
                        </div>

                        <p class="conn-card-desc">{pack.summary}</p>

                        <Show when={(pack.tags ?? []).length > 0}>
                          <div class="row pack-tags">
                            <For each={pack.tags}>
                              {(tag) => <span class="tag">{tag}</span>}
                            </For>
                          </div>
                        </Show>

                        <div class="between pack-card-foot">
                          <button
                            type="button"
                            class="btn btn-xs btn-ghost"
                            onClick={() => openInspector(pack)}
                          >
                            Inspect TOML
                          </button>
                          <div class="row-nowrap">
                            <button
                              type="button"
                              class="btn btn-xs"
                              onClick={() => props.onLoadIntoWorkbench(pack)}
                            >
                              Preview in Workbench
                            </button>
                            <button
                              type="button"
                              class={`btn btn-xs ${isInstalled(pack.id) ? '' : 'btn-primary'}`}
                              disabled={busy()}
                              onClick={() => void installPack(pack)}
                            >
                              {busy()
                                ? 'Installing…'
                                : isInstalled(pack.id)
                                  ? 'Re-install'
                                  : 'Install Live'}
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
            const busy = () => installingId() === p().id;
            const samples = () => p().sample_events ?? [];
            return (
              <>
                <div class="dlg-head between">
                  <div class="row" style="gap: 10px">
                    <ConnectorIcon kind={p().icon} size={28} />
                    <div>
                      <h1 id="dlg-pack-title" class="conn-dlg-title">
                        {p().name}
                      </h1>
                      <div class="row" style="gap: 5px; margin-block-start: 2px">
                        <span class="tag">{p().category}</span>
                        <Show
                          when={p().est_volume_cut_pct > 0}
                          fallback={<span class="tag tag-info">Compliance</span>}
                        >
                          <span class="tag tag-ok num">
                            -{p().est_volume_cut_pct}% est. cut
                          </span>
                        </Show>
                        <Show when={isInstalled(p().id)}>
                          <span class="tag tag-ok">
                            <span class="dot dot-ok" aria-hidden="true" />
                            {installedVer() !== null
                              ? `Installed v${installedVer()}`
                              : 'Installed'}
                          </span>
                        </Show>
                      </div>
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
                    <span class="panel-title">Pipeline Configuration (TOML)</span>
                    <span class="muted">
                      {props.mode() === 'leader'
                        ? 'Installs as active bundle on group "default"'
                        : 'Applies live to the running pipeline'}
                    </span>
                  </div>
                  <TomlCodeView code={p().config_toml} copyable maxHeight="280px" />

                  <div class="between">
                    <span class="panel-title">
                      Included Sample Events ({samples().length})
                    </span>
                    <span class="muted">Loaded automatically when tested in Workbench</span>
                  </div>
                  <Show
                    when={samples().length > 0}
                    fallback={
                      <div class="muted">No sample events bundled with this pack.</div>
                    }
                  >
                    <div class="table-wrap" style="border: 1px solid var(--line); border-radius: var(--radius-sm); max-block-size: 180px">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">Service</th>
                            <th scope="col">Severity</th>
                            <th scope="col">Payload Preview</th>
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
                    Test in Workbench
                  </button>
                  <button
                    type="button"
                    class="btn btn-primary"
                    disabled={busy()}
                    onClick={() => void installPack(p())}
                  >
                    {busy()
                      ? 'Installing…'
                      : isInstalled(p().id)
                        ? 'Re-install'
                        : 'Install Live'}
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
