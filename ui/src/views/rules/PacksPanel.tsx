import { For, Show, createMemo, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  type PreviewEventDiff,
  type PreviewInputEvent,
  type PreviewReport,
} from '../../api';
import { askChange, group } from '../../changes';
import { JsonCodeView, TomlCodeView } from '../../components/CodeView';
import { ConnectorIcon } from '../../components/ConnectorIcon';
import { Side } from '../../components/ui';
import {
  describeRule,
  diffKind,
  filterPacks,
  packCategories,
  packCutText,
  readModel,
} from '../../rules';
import { can, needs } from '../../session';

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

export interface PacksPanelProps {
  mode: () => 'leader' | 'standalone';
  onNotify: (msg: string, isError?: boolean) => void;
  onTryInRules: (pack: TelemetryPack) => void;
  onPackAdded: () => void;
}

/** Ready-made rule packs in a compact card grid with a detail side panel. */
export default function PacksPanel(props: PacksPanelProps) {
  const [packs, setPacks] = createSignal<TelemetryPack[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [category, setCategory] = createSignal('all');
  const [search, setSearch] = createSignal('');
  const [selected, setSelected] = createSignal<TelemetryPack | null>(null);
  const [installedVersions, setInstalledVersions] = createSignal<Record<string, number | null>>({});

  // Cached before/after sample preview per pack id
  const [previews, setPreviews] = createSignal<Record<string, PreviewReport>>({});
  const [previewBusy, setPreviewBusy] = createSignal(false);
  const [previewErr, setPreviewErr] = createSignal<string | null>(null);
  const [openSample, setOpenSample] = createSignal<number | null>(0);
  let latestPreview = 0;

  async function loadPacks() {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await apiFetch<{ packs: TelemetryPack[] }>('/api/v1/packs');
      setPacks(Array.isArray(res.packs) ? res.packs : []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLoadError(msg);
      props.onNotify(`Could not load ready-made rules: ${msg}`, true);
    } finally {
      setLoading(false);
    }
  }

  onMount(() => void loadPacks());

  const categories = createMemo(() => packCategories(packs()));
  const filteredPacks = createMemo(() => filterPacks(packs(), category(), search()));
  const isInstalled = (id: string) =>
    Object.prototype.hasOwnProperty.call(installedVersions(), id);

  function pickFirstInteresting(diffs: PreviewEventDiff[]): number | null {
    if (diffs.length === 0) return null;
    const hit = diffs.find((d) => diffKind(d) !== 'same');
    return (hit ?? diffs[0]).index;
  }

  async function selectPack(pack: TelemetryPack) {
    setSelected(pack);
    setPreviewErr(null);
    const cached = previews()[pack.id];
    if (cached) {
      setOpenSample(pickFirstInteresting(cached.diffs));
      return;
    }
    const samples = pack.sample_events ?? [];
    if (samples.length === 0) {
      setOpenSample(null);
      return;
    }
    latestPreview += 1;
    const mine = latestPreview;
    setPreviewBusy(true);
    try {
      const res = await apiFetch<PreviewReport>('/api/v1/preview', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: pack.config_toml,
          events: samples,
          ...(props.mode() === 'leader' && group() ? { group: group() } : {}),
          iterations: 1,
        }),
      });
      if (mine !== latestPreview) return;
      setPreviews((prev) => ({ ...prev, [pack.id]: res }));
      setOpenSample(pickFirstInteresting(res.diffs));
    } catch (err) {
      if (mine !== latestPreview) return;
      setPreviewErr(err instanceof Error ? err.message : String(err));
    } finally {
      if (mine === latestPreview) setPreviewBusy(false);
    }
  }

  function reviewPack(pack: TelemetryPack) {
    askChange({
      title: `Add ${pack.name}?`,
      change: { pack: pack.id, mode: 'add' },
      description: `Added ${pack.name}`,
      onSent: (done) => {
        setInstalledVersions((was) => ({ ...was, [pack.id]: done.version ?? null }));
        props.onPackAdded();
      },
    });
  }

  const parsedPack = createMemo(() => {
    const p = selected();
    if (!p) return null;
    const m = readModel(p.config_toml);
    const byName = new Map(m.pipelines.map((pipe) => [pipe.name, pipe]));
    return m.routes.map((route) => ({
      route,
      summary: describeRule(route, byName.get(route.pipeline)),
    }));
  });

  const activePreview = () => {
    const p = selected();
    return p ? previews()[p.id] ?? null : null;
  };

  return (
    <div class="with-side" classList={{ 'is-open': selected() !== null }}>
      <div class="side-main">
        <div class="rules-packs-bar">
          <label for="rules-pack-search" class="sr-only">
            Search ready-made rules
          </label>
          <input
            id="rules-pack-search"
            type="search"
            class="input rules-packs-search"
            placeholder="Search ready-made rules"
            autocomplete="off"
            autocorrect="off"
            autocapitalize="none"
            spellcheck={false}
            value={search()}
            onInput={(e) => setSearch(e.currentTarget.value)}
          />
          <label for="rules-pack-kind" class="sr-only">
            Kind
          </label>
          <select
            id="rules-pack-kind"
            class="select"
            value={category()}
            onChange={(e) => setCategory(e.currentTarget.value)}
          >
            <option value="all">All kinds</option>
            <For each={categories()}>{(cat) => <option value={cat}>{cat}</option>}</For>
          </select>
        </div>

        <Show
          when={!loading()}
          fallback={
            <div class="empty" role="status">
              Loading ready-made rules…
            </div>
          }
        >
          <Show
            when={!loadError()}
            fallback={
              <div class="empty" role="alert">
                <p>Could not load ready-made rules: {loadError()}</p>
                <button
                  type="button"
                  class="btn btn-xs"
                  style={{ 'margin-block-start': '10px' }}
                  onClick={() => void loadPacks()}
                >
                  Try again
                </button>
              </div>
            }
          >
            <Show
              when={filteredPacks().length > 0}
              fallback={
                <div class="empty">
                  No ready-made rules match
                  {search().trim() ? ` "${search().trim()}"` : ''}.
                </div>
              }
            >
              <div class="rules-pack-grid">
                <For each={filteredPacks()}>
                  {(pack) => (
                    <button
                      type="button"
                      class="rules-pack-card"
                      aria-current={selected()?.id === pack.id ? 'true' : undefined}
                      onClick={() => void selectPack(pack)}
                    >
                      <div class="rules-pack-head">
                        <ConnectorIcon kind={pack.icon} size={22} />
                        <span class="rules-pack-name">{pack.name}</span>
                        <Show when={isInstalled(pack.id)}>
                          <span class="tag">
                            <span class="dot dot-ok" aria-hidden="true" />
                            Added
                          </span>
                        </Show>
                      </div>
                      <span class="rules-pack-one">{pack.summary}</span>
                      <span class="rules-pack-cut">
                        {packCutText(pack.est_volume_cut_pct)}
                      </span>
                    </button>
                  )}
                </For>
              </div>
            </Show>
          </Show>
        </Show>
      </div>

      <Show when={selected()}>
        {(pack) => {
          const installedVer = () => installedVersions()[pack().id];
          return (
            <Side
              title={pack().name}
              picture={<ConnectorIcon kind={pack().icon} size={22} />}
              note={
                <Show when={isInstalled(pack().id)}>
                  <span class="tag">
                    <span class="dot dot-ok" aria-hidden="true" />
                    {installedVer() !== null ? `Version ${installedVer()}` : 'Added'}
                  </span>
                </Show>
              }
              onClose={() => setSelected(null)}
              foot={
                <>
                  <button
                    type="button"
                    class="btn"
                    onClick={() => {
                      const target = pack();
                      setSelected(null);
                      props.onTryInRules(target);
                    }}
                  >
                    Try in rules
                  </button>
                  <div class="row-nowrap">
                    <button
                      type="button"
                      class="btn btn-primary"
                      disabled={!can('editor')}
                      title={needs('editor')}
                      onClick={() => reviewPack(pack())}
                    >
                      {isInstalled(pack().id) ? 'Add again' : 'Add'}
                    </button>
                  </div>
                </>
              }
            >
              <p class="rules-pack-summary">{pack().summary}</p>
              <p class="rules-pack-cut">{packCutText(pack().est_volume_cut_pct)}</p>

              <Show when={(parsedPack()?.length ?? 0) > 0}>
                <div class="rules-pack-section">
                  <span class="rules-pack-label">What it does</span>
                  <div class="rules-pack-rules">
                    <For each={parsedPack()}>
                      {(item) => (
                        <div class="rules-pack-rule">
                          <div class="rules-row-top">
                            <span class="rules-row-name">
                              {item.route.name || 'Unnamed rule'}
                            </span>
                            <span class="rules-row-what">{item.summary}</span>
                          </div>
                          <span class="rules-row-when" title={item.route.filter || 'true'}>
                            {item.route.filter || 'true'}
                          </span>
                        </div>
                      )}
                    </For>
                  </div>
                </div>
              </Show>

              <div class="rules-pack-section">
                <div class="between">
                  <span class="rules-pack-label">Sample before and after</span>
                  <Show when={activePreview()}>
                    {(r) => (
                      <span class="muted">
                        {r().bytes_saved_pct >= 0
                          ? `${Math.round(r().bytes_saved_pct)}% less`
                          : `${Math.abs(Math.round(r().bytes_saved_pct))}% larger`}
                        , {r().events_dropped} of {r().events_in} dropped
                      </span>
                    )}
                  </Show>
                </div>

                <Show
                  when={(pack().sample_events ?? []).length > 0}
                  fallback={<p class="muted">This pack has no sample logs.</p>}
                >
                  <Show
                    when={!previewBusy() || activePreview()}
                    fallback={
                      <p class="muted" role="status">
                        Running on sample logs…
                      </p>
                    }
                  >
                    <Show
                      when={activePreview()}
                      fallback={
                        <div class="rules-pack-sample">
                          <Show when={previewErr()}>
                            {(err) => (
                              <p class="alert-inline" role="alert">
                                {err()}
                              </p>
                            )}
                          </Show>
                          <For each={pack().sample_events ?? []}>
                            {(ev) => (
                              <div class="rules-pack-rule">
                                <span class="rules-log-svc">{ev.service}</span>
                                <span class="rules-log-body">{ev.body}</span>
                              </div>
                            )}
                          </For>
                        </div>
                      }
                    >
                      {(report) => (
                        <div class="rules-pack-sample">
                          <For each={report().diffs}>
                            {(d) => {
                              const kind = () => diffKind(d);
                              const isOpen = () => openSample() === d.index;
                              return (
                                <div class="rules-log-row">
                                  <button
                                    type="button"
                                    class="rules-log-trigger"
                                    aria-expanded={isOpen()}
                                    onClick={() =>
                                      setOpenSample((prev) => (prev === d.index ? null : d.index))
                                    }
                                  >
                                    <span class="rules-log-svc" title={d.before_service}>
                                      {d.before_service || 'unknown'}
                                    </span>
                                    <span class="rules-log-body">{d.before_body}</span>
                                    <span
                                      class="tag"
                                      classList={{
                                        'tag-warn': kind() === 'dropped',
                                        'rules-tag-changed': kind() === 'changed',
                                        'rules-tag-same': kind() === 'same',
                                      }}
                                    >
                                      {kind() === 'dropped'
                                        ? 'Dropped'
                                        : kind() === 'changed'
                                          ? 'Changed'
                                          : 'Same'}
                                    </span>
                                  </button>

                                  <Show when={isOpen()}>
                                    <div class="rules-log-detail">
                                      <div class="rules-diff-block">
                                        <span class="rules-diff-label">Before</span>
                                        <JsonCodeView code={d.before_body} />
                                      </div>
                                      <div class="rules-diff-block">
                                        <span class="rules-diff-label">After</span>
                                        <Show
                                          when={!d.dropped}
                                          fallback={
                                            <div class="dropped-box">Dropped, not sent</div>
                                          }
                                        >
                                          <JsonCodeView code={d.after_body} />
                                        </Show>
                                      </div>
                                    </div>
                                  </Show>
                                </div>
                              );
                            }}
                          </For>
                        </div>
                      )}
                    </Show>
                  </Show>
                </Show>
              </div>

              <details class="rules-pack-details">
                <summary>Settings text</summary>
                <TomlCodeView code={pack().config_toml} copyable maxHeight="220px" />
              </details>
            </Side>
          );
        }}
      </Show>
    </div>
  );
}
