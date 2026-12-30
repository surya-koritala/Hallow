import { ApiError, apiFetch, type PasskeyInfo } from './api';

export interface LoginResult {
  signed_in: string;
  must_change: boolean;
  via_link?: boolean;
  has_passkey?: boolean;
}

interface RegisterStartOptions {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: PublicKeyCredentialParameters[];
  timeout: number;
  authenticatorSelection: AuthenticatorSelectionCriteria;
  attestation: AttestationConveyancePreference;
  excludeCredentials: { type: PublicKeyCredentialType; id: string }[];
}

interface LoginStartOptions {
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: UserVerificationRequirement;
  allowCredentials: { type: PublicKeyCredentialType; id: string }[];
}

const OFFER_PREFIX = 'hallow_passkey_offered:';

/** Whether this browser and address can create and use passkeys. */
export function browserCanPasskey(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential === 'function' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials)
  );
}

export function b64urlToBytes(raw: string): Uint8Array<ArrayBuffer> {
  const pad = raw.length % 4 === 0 ? '' : '='.repeat(4 - (raw.length % 4));
  const bin = atob(raw.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToB64url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Turn WebAuthn or API errors into plain English that says what to do. */
export function passkeyError(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof DOMException) {
    switch (err.name) {
      case 'NotAllowedError':
        return 'The passkey prompt was cancelled or timed out. Try again, or sign in another way.';
      case 'InvalidStateError':
        return 'This device already has a passkey for your account. Sign in with it, or use a different device.';
      case 'SecurityError':
        return 'Passkeys only work over HTTPS or localhost. Open Hallow over HTTPS, or sign in with a password.';
      case 'NotSupportedError':
        return 'This browser or device cannot use passkeys here. Sign in with a password instead.';
      case 'AbortError':
        return 'The passkey prompt was cancelled. Try again when you are ready.';
      default:
        return `${err.message} Try again, or sign in with a password.`;
    }
  }
  return err instanceof Error ? err.message : String(err);
}

/** A short default label for a new passkey. */
export function defaultPasskeyName(): string {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  if (/iPhone/i.test(ua)) return 'iPhone';
  if (/iPad/i.test(ua)) return 'iPad';
  if (/Macintosh|Mac OS/i.test(ua)) return 'Mac';
  if (/Windows/i.test(ua)) return 'Windows PC';
  if (/Android/i.test(ua)) return 'Android phone';
  if (/Linux/i.test(ua)) return 'Linux device';
  return 'This device';
}

export function wasPasskeyOffered(user: string): boolean {
  try {
    return localStorage.getItem(`${OFFER_PREFIX}${user}`) === '1';
  } catch {
    return false;
  }
}

export function markPasskeyOffered(user: string): void {
  try {
    localStorage.setItem(`${OFFER_PREFIX}${user}`, '1');
  } catch {
    // ignore restricted storage
  }
}

/** Register a discoverable passkey for the currently signed-in person. */
export async function registerPasskey(name: string): Promise<PasskeyInfo> {
  if (!browserCanPasskey()) {
    throw new Error('Passkeys need HTTPS or localhost in a browser that supports them.');
  }
  const opts = await apiFetch<RegisterStartOptions>('/api/v1/auth/passkeys/register/start', {
    method: 'POST',
  });
  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: b64urlToBytes(opts.challenge),
    rp: opts.rp,
    user: {
      id: b64urlToBytes(opts.user.id),
      name: opts.user.name,
      displayName: opts.user.displayName,
    },
    pubKeyCredParams: opts.pubKeyCredParams,
    timeout: opts.timeout,
    authenticatorSelection: opts.authenticatorSelection,
    attestation: opts.attestation,
    excludeCredentials: opts.excludeCredentials.map((c) => ({
      type: c.type,
      id: b64urlToBytes(c.id),
    })),
  };
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('No passkey was created. Try again.');
  }
  const response = cred.response as AuthenticatorAttestationResponse;
  return apiFetch<PasskeyInfo>('/api/v1/auth/passkeys/register/finish', {
    method: 'POST',
    body: JSON.stringify({
      name: name.trim() || defaultPasskeyName(),
      id: bytesToB64url(cred.rawId),
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      attestationObject: bytesToB64url(response.attestationObject),
    }),
  });
}

/** Sign in with a discoverable passkey without typing a name. */
export async function signInWithPasskey(): Promise<LoginResult> {
  if (!browserCanPasskey()) {
    throw new Error('Passkeys need HTTPS or localhost in a browser that supports them.');
  }
  const opts = await apiFetch<LoginStartOptions>('/api/v1/auth/passkeys/login/start', {
    method: 'POST',
  });
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: b64urlToBytes(opts.challenge),
    rpId: opts.rpId,
    timeout: opts.timeout,
    userVerification: opts.userVerification,
    allowCredentials: opts.allowCredentials.map((c) => ({
      type: c.type,
      id: b64urlToBytes(c.id),
    })),
  };
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('No passkey was chosen. Try again, or sign in another way.');
  }
  const response = cred.response as AuthenticatorAssertionResponse;
  if (!response.userHandle || response.userHandle.byteLength === 0) {
    throw new Error(
      'This passkey did not identify your account. Try another passkey or sign in with a password.',
    );
  }
  return apiFetch<LoginResult>('/api/v1/auth/passkeys/login/finish', {
    method: 'POST',
    body: JSON.stringify({
      id: bytesToB64url(cred.rawId),
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      authenticatorData: bytesToB64url(response.authenticatorData),
      signature: bytesToB64url(response.signature),
      userHandle: bytesToB64url(response.userHandle),
    }),
  });
}
