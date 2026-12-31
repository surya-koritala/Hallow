import { createEffect, createSignal } from 'solid-js';
import { apiFetch } from '../../api';
import { loadSettings, sendChange } from '../../changes';
import { withPrice, type Got } from '../../savings';

interface Asked {
  group: string;
  title: string;
  got: Got;
}

const [asked, askPrice] = createSignal<Asked | null>(null);
export { askPrice };

/** What a tool costs, so that Hallow can say what it saves */
export default function PriceDialog(props: {
  leader: boolean;
  onDone: () => Promise<void>;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [price, setPrice] = createSignal('');
  const [per, setPer] = createSignal<'gb' | 'million'>('gb');
  const [busy, setBusy] = createSignal(false);
  let dialog: HTMLDialogElement | undefined;

  createEffect(() => {
    const now = asked()?.got.price;
    if (!now) return;
    const byLogs = now.per_million > 0 && !(now.per_gb > 0);
    const known = byLogs ? now.per_million : now.per_gb;
    setPer(byLogs ? 'million' : 'gb');
    setPrice(known > 0 ? String(known) : '');
    dialog?.showModal();
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    const now = asked();
    const usd = Number(price());
    if (!now || !Number.isFinite(usd) || usd < 0) return;
    const next = { per_gb: per() === 'gb' ? usd : 0, per_million: per() === 'gb' ? 0 : usd };
    setBusy(true);
    try {
      if (props.leader) {
        const body = JSON.stringify({ group: now.group, destination: now.got.name, ...next });
        await apiFetch('/api/v1/savings/prices', { method: 'PUT', body });
      } else {
        const settings = await loadSettings();
        const done = await sendChange({
          config_toml: withPrice(settings.config_toml, now.got.name, next),
          mode: 'replace',
          based_on: settings.version,
          save: settings.can_save,
          description: `Price of ${now.got.name}`,
        });
        if (done.save_error) props.onNotify(`Not saved to the file: ${done.save_error}`, true);
      }
      dialog?.close();
      await props.onDone();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={dialog}
      class="price-dialog"
      aria-labelledby="dlg-price-title"
      onClose={() => askPrice(null)}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <form onSubmit={(e) => void save(e)}>
        <h1 id="dlg-price-title" class="dlg-head">
          What do you pay for {asked()?.title}?
        </h1>
        <div class="dlg-body">
          <div class="price-row">
            <span aria-hidden="true">$</span>
            <input
              class="input"
              type="number"
              min="0"
              max="999999"
              step="any"
              inputmode="decimal"
              required
              autofocus
              aria-label="Dollars"
              value={price()}
              onInput={(e) => setPrice(e.currentTarget.value)}
            />
            <select
              class="select"
              aria-label="For how much"
              onChange={(e) => setPer(e.currentTarget.value === 'million' ? 'million' : 'gb')}
            >
              <option value="gb" selected={per() === 'gb'}>
                for a gigabyte
              </option>
              <option value="million" selected={per() === 'million'}>
                for a million logs
              </option>
            </select>
          </div>
          <p class="muted">It stands in your contract or on the last bill. Only this console uses it.</p>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn" onClick={() => dialog?.close()}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={busy()}>
            Save
          </button>
        </div>
      </form>
    </dialog>
  );
}
