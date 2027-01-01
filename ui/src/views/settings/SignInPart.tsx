import { Show, createResource } from 'solid-js';
import { apiFetch, type AuthOptions } from '../../api';
import { openAccount } from '../../components/Account';
import { PartHead, Setting } from '../../components/ui';
import { go } from '../../nav';
import { can, whoami } from '../../session';

/** The ways to sign in. The settings file of the leader switches company logins on. */
export default function SignInPart() {
  const [options] = createResource(() =>
    apiFetch<AuthOptions>('/api/v1/auth/options').catch(() => undefined),
  );
  const State = (props: { on: boolean | undefined }) => (
    <span class="row-nowrap">
      <span class={`dot ${props.on ? 'dot-ok' : 'dot-muted'}`} />
      {props.on ? 'On' : 'Off'}
    </span>
  );
  const companies = () => options.latest?.company ?? [];
  return (
    <div class="part">
      <PartHead title="Sign-in" text="How people get into this console." />
      <Show when={options.latest?.open}>
        <p class="note-warn">
          There is no sign-in. Everyone who can open this page is an admin.{' '}
          <a href="https://hallow.to/docs/">How to switch it on</a>
        </p>
      </Show>
      <div class="card">
        <Setting title="Name and password" text="With a passkey, no password is needed.">
          <State on={options.latest?.password} />
        </Setting>
        <Setting title="Passkeys" text="A fingerprint, a face or a key on the computer.">
          <State on={options.latest?.passkeys} />
        </Setting>
      </div>
      <div class="card">
        <Setting
          title="Company login"
          text={
            companies().length > 0
              ? companies()
                  .map((c) => c.name)
                  .join(', ')
              : 'Okta, Entra ID, Google and others, with OpenID Connect or SAML.'
          }
        >
          <State on={companies().length > 0} />
        </Setting>
        <Setting title="Certificates" text="For machines and scripts that have one of the company.">
          <State on={whoami()?.mtls_enabled} />
        </Setting>
        <Setting title="Tokens of the company" text="For scripts that sign in with a JWT.">
          <State on={whoami()?.jwt_enabled} />
        </Setting>
      </div>
      <p class="muted">
        Company logins, certificates and tokens are set up in the settings file of the leader, because
        a mistake there can lock everyone out.
      </p>
      <div class="card">
        <Setting title="Your account" text="Your password, passkeys and other browsers.">
          <button type="button" class="btn btn-xs" onClick={openAccount}>
            Open
          </button>
        </Setting>
        <Show when={can('admin')}>
          <Setting title="Everyone else" text="Who has an account, and what they may do.">
            <button type="button" class="btn btn-xs" onClick={() => go('settings', 'people')}>
              Open
            </button>
          </Setting>
        </Show>
      </div>
    </div>
  );
}
