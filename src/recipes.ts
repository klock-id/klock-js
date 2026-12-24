import type { components, KlockClient } from './index.js';

export type SessionTokens = components['schemas']['SessionTokens'];
export type MfaTicket = components['responses']['SecondFactor']['content']['application/json'];
export type AuthSignInResult =
  | { status: 'signed_in'; tokens: SessionTokens }
  | { status: 'mfa_required'; mfaTicket: string };
export type PasswordlessStart = { email: string; method: 'otp' | 'magic_link' };
export type SsoDiscovery = components['schemas']['SsoDiscovery'];
export type AuthBrokers = components['schemas']['AuthBrokers'];
export type UpdateProfileInput = components['schemas']['UpdateProfileRequest'];
export type OwnSession = components['schemas']['OwnSession'];
export type PasskeyInfo = components['schemas']['Passkey'];
export type LinkAccountInput = {
  linkToken?: string;
  provider?: string;
  providerSub?: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  groups?: string[];
};

export class KlockClientError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly traceId?: string;

  constructor(message: string, status: number, code?: string, traceId?: string) {
    super(message);
    this.name = 'KlockClientError';
    this.status = status;
    this.code = code;
    this.traceId = traceId;
  }
}

function toError(error: unknown, status: number, fallback: string): KlockClientError {
  if (error && typeof error === 'object') {
    const record = error as { message?: unknown; code?: unknown; trace_id?: unknown };
    return new KlockClientError(
      typeof record.message === 'string' ? record.message : fallback,
      status,
      typeof record.code === 'string' ? record.code : undefined,
      typeof record.trace_id === 'string' ? record.trace_id : undefined,
    );
  }
  return new KlockClientError(fallback, status);
}

function toSignInResult(
  status: number,
  data: SessionTokens | MfaTicket | undefined,
  error: unknown,
  fallback: string,
): AuthSignInResult {
  if (status === 202 && data && 'mfaTicket' in data && typeof data.mfaTicket === 'string') {
    return { status: 'mfa_required', mfaTicket: data.mfaTicket };
  }
  if (status >= 200 && status < 300 && data && 'accessToken' in data) {
    return { status: 'signed_in', tokens: data };
  }
  throw toError(error, status, fallback);
}

export async function signIn(
  client: KlockClient,
  email: string,
  password: string,
): Promise<AuthSignInResult> {
  const { data, response, error } = await client.POST('/auth/signin', { body: { email, password } });
  return toSignInResult(response.status, data, error, 'Unable to sign in');
}

export async function signUp(
  client: KlockClient,
  email: string,
  password: string,
): Promise<{ enrollmentToken?: string }> {
  const { response, error } = await client.POST('/auth/signup', { body: { email, password } });
  if (!response.ok) throw toError(error, response.status, 'Unable to create account');
  const enrollmentToken = response.headers.get('X-Klock-Enrollment-Token') ?? undefined;
  return { enrollmentToken };
}

export async function signOut(client: KlockClient): Promise<void> {
  const { response, error } = await client.POST('/auth/session/signout');
  if (!response.ok) throw toError(error, response.status, 'Unable to sign out');
}

export async function forgotPassword(client: KlockClient, email: string): Promise<void> {
  const { response, error } = await client.POST('/auth/password/forgot', { body: { email } });
  if (!response.ok) throw toError(error, response.status, 'Unable to start password reset');
}

export async function resetPassword(
  client: KlockClient,
  code: string,
  password: string,
): Promise<void> {
  const { response, error } = await client.POST('/auth/password/reset', {
    body: { code, password },
  });
  if (!response.ok) throw toError(error, response.status, 'Unable to reset password');
}

export async function changePassword(
  client: KlockClient,
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  const { response, error } = await client.POST('/auth/password/change', {
    body: { currentPassword, newPassword },
  });
  if (!response.ok) throw toError(error, response.status, 'Unable to change password');
}

export async function verifyEmail(
  client: KlockClient,
  code: string,
  enrollmentToken?: string,
): Promise<void> {
  const { response, error } = await client.POST('/auth/email/verify', {
    body: { code, ...(enrollmentToken ? { enrollmentToken } : {}) },
  });
  if (!response.ok) throw toError(error, response.status, 'Unable to verify email');
}

export async function resendVerification(
  client: KlockClient,
  email: string,
  enrollmentToken?: string,
): Promise<void> {
  const { response, error } = await client.POST('/auth/email/resend', {
    body: { email, ...(enrollmentToken ? { enrollmentToken } : {}) },
  });
  if (!response.ok) throw toError(error, response.status, 'Unable to resend verification email');
}

export async function requestEmailChange(client: KlockClient, email: string): Promise<void> {
  const { response, error } = await client.POST('/auth/email/change-request', { body: { email } });
  if (!response.ok) throw toError(error, response.status, 'Unable to request email change');
}

export async function startEmailPasswordless(
  client: KlockClient,
  input: PasswordlessStart,
): Promise<{ challengeId: string }> {
  const { data, response, error } = await client.POST('/auth/passwordless/start', { body: input });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to start email sign-in');
  return data;
}

export async function verifyEmailPasswordless(
  client: KlockClient,
  challengeId: string,
  code: string,
): Promise<AuthSignInResult> {
  const { data, response, error } = await client.POST('/auth/passwordless/verify', {
    body: { challengeId, code },
  });
  return toSignInResult(response.status, data, error, 'Unable to verify email code');
}

export async function startSmsPasswordless(
  client: KlockClient,
  phone: string,
): Promise<{ challengeId: string }> {
  const { data, response, error } = await client.POST('/auth/passwordless/sms/start', {
    body: { phone },
  });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to start SMS sign-in');
  return data;
}

export async function verifySmsPasswordless(
  client: KlockClient,
  challengeId: string,
  code: string,
): Promise<AuthSignInResult> {
  const { data, response, error } = await client.POST('/auth/passwordless/sms/verify', {
    body: { challengeId, code },
  });
  return toSignInResult(response.status, data, error, 'Unable to verify SMS code');
}

export async function discoverSSO(client: KlockClient, email: string): Promise<SsoDiscovery> {
  const { data, response, error } = await client.POST('/auth/discover', { body: { email } });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to discover SSO provider');
  return data;
}

export async function listBrokers(client: KlockClient): Promise<AuthBrokers> {
  const { data, response, error } = await client.GET('/auth/brokers');
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to load auth brokers');
  return data;
}

export function brokerStartUrl(baseUrl: string, provider: string, returnTo?: string): string {
  const root = baseUrl.replace(/\/+$/, '');
  const path = `${root}/auth/broker/${encodeURIComponent(provider)}/start`;
  if (!returnTo) return path;
  return `${path}?returnTo=${encodeURIComponent(returnTo)}`;
}

// --- Passkeys / WebAuthn ---

export function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64Url(buffer: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buffer instanceof ArrayBuffer
      ? new Uint8Array(buffer)
      : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  let bin = '';
  for (const byte of bytes) bin += String.fromCharCode(byte);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

type RawCredentialOptions = Record<string, unknown>;

function toCreationOptions(raw: RawCredentialOptions): CredentialCreationOptions {
  const pk = (raw.publicKey ?? raw) as Record<string, unknown>;
  const user = pk.user as Record<string, unknown> | undefined;
  const excludeCredentials = Array.isArray(pk.excludeCredentials)
    ? pk.excludeCredentials.map((cred) => ({
        ...(cred as Record<string, unknown>),
        id: base64UrlToBytes(String((cred as { id: string }).id)),
      }))
    : undefined;
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: base64UrlToBytes(String(pk.challenge)) as BufferSource,
      ...(user
        ? {
            user: {
              ...(user as unknown as PublicKeyCredentialUserEntity),
              id: base64UrlToBytes(String(user.id)) as BufferSource,
            },
          }
        : {}),
      ...(excludeCredentials
        ? { excludeCredentials: excludeCredentials as unknown as PublicKeyCredentialDescriptor[] }
        : {}),
    },
  };
}

function toRequestOptions(raw: RawCredentialOptions): CredentialRequestOptions {
  const pk = (raw.publicKey ?? raw) as Record<string, unknown>;
  const allowCredentials = Array.isArray(pk.allowCredentials)
    ? pk.allowCredentials.map((cred) => ({
        ...(cred as Record<string, unknown>),
        id: base64UrlToBytes(String((cred as { id: string }).id)),
      }))
    : undefined;
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: base64UrlToBytes(String(pk.challenge)) as BufferSource,
      ...(allowCredentials
        ? { allowCredentials: allowCredentials as unknown as PublicKeyCredentialDescriptor[] }
        : {}),
    },
  };
}

function serializeCredential(cred: PublicKeyCredential): Record<string, unknown> {
  const response = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const payload: Record<string, unknown> = {
    id: cred.id,
    rawId: bytesToBase64Url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
      ...(response.attestationObject ? { attestationObject: bytesToBase64Url(response.attestationObject) } : {}),
      ...(response.authenticatorData ? { authenticatorData: bytesToBase64Url(response.authenticatorData) } : {}),
      ...(response.signature ? { signature: bytesToBase64Url(response.signature) } : {}),
      ...(response.userHandle ? { userHandle: bytesToBase64Url(response.userHandle) } : {}),
    },
  };
  if (cred.authenticatorAttachment) payload.authenticatorAttachment = cred.authenticatorAttachment;
  return payload;
}

export async function listPasskeys(client: KlockClient): Promise<PasskeyInfo[]> {
  const { data, response, error } = await client.GET('/auth/passkeys');
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to list passkeys');
  return data;
}

export async function deletePasskey(client: KlockClient, id: string): Promise<void> {
  const { response, error } = await client.DELETE('/auth/passkeys/{id}', { params: { path: { id } } });
  if (!response.ok) throw toError(error, response.status, 'Unable to delete passkey');
}

export async function registerPasskey(client: KlockClient): Promise<void> {
  const { data, response, error } = await client.POST('/auth/passkeys/register/begin');
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to start passkey registration');
  const created = await navigator.credentials.create(toCreationOptions(data.options as RawCredentialOptions));
  if (!created) throw new KlockClientError('Passkey registration was cancelled', 0);
  const finish = await client.POST('/auth/passkeys/register/finish', {
    body: {
      ceremonyId: data.ceremonyId,
      credential: serializeCredential(created as PublicKeyCredential),
    },
  });
  if (!finish.response.ok) throw toError(finish.error, finish.response.status, 'Unable to register passkey');
}

export async function signInWithPasskey(client: KlockClient, email = ''): Promise<SessionTokens> {
  const { data, response, error } = await client.POST('/auth/passkeys/login/begin', { body: { email } });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to start passkey sign-in');
  const assertion = await navigator.credentials.get(toRequestOptions(data.options as RawCredentialOptions));
  if (!assertion) throw new KlockClientError('Passkey sign-in was cancelled', 0);
  const finish = await client.POST('/auth/passkeys/login/finish', {
    body: {
      ceremonyId: data.ceremonyId,
      credential: serializeCredential(assertion as PublicKeyCredential),
    },
  });
  if (!finish.response.ok || !finish.data) {
    throw toError(finish.error, finish.response.status, 'Unable to complete passkey sign-in');
  }
  return finish.data;
}

// --- MFA ---

export async function enrollTotp(client: KlockClient) {
  const { data, response, error } = await client.POST('/auth/mfa/enroll');
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to enroll TOTP MFA');
  return data;
}

export async function confirmTotp(client: KlockClient, code: string) {
  const { data, response, error } = await client.POST('/auth/mfa/confirm', { body: { code } });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to confirm TOTP MFA');
  return data;
}

export async function verifyMfa(
  client: KlockClient,
  mfaTicket: string,
  code: string,
): Promise<SessionTokens> {
  const { data, response, error } = await client.POST('/auth/mfa/verify', {
    body: { mfaTicket, code },
  });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to verify MFA code');
  return data;
}

export async function disableMfa(client: KlockClient, code: string): Promise<void> {
  const { response, error } = await client.POST('/auth/mfa/disable', { body: { code } });
  if (!response.ok) throw toError(error, response.status, 'Unable to disable MFA');
}

export async function regenerateBackupCodes(client: KlockClient, code: string) {
  const { data, response, error } = await client.POST('/auth/mfa/backup-codes/regenerate', {
    body: { code },
  });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to regenerate backup codes');
  return data;
}

export async function enrollEmailOtp(client: KlockClient): Promise<void> {
  const { response, error } = await client.POST('/auth/mfa/email-otp/enroll');
  if (!response.ok) throw toError(error, response.status, 'Unable to enroll email OTP');
}

export async function challengeEmailOtp(client: KlockClient): Promise<void> {
  const { response, error } = await client.POST('/auth/mfa/email-otp/challenge');
  if (!response.ok) throw toError(error, response.status, 'Unable to send email OTP challenge');
}

export async function verifyEmailOtp(client: KlockClient, code: string): Promise<SessionTokens> {
  const { data, response, error } = await client.POST('/auth/mfa/email-otp/verify', {
    body: { code },
  });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to verify email OTP');
  return data;
}

export async function disableEmailOtp(client: KlockClient): Promise<void> {
  const { response, error } = await client.POST('/auth/mfa/email-otp/disable');
  if (!response.ok) throw toError(error, response.status, 'Unable to disable email OTP');
}

// --- Account & Organizations ---

export async function updateProfile(client: KlockClient, input: UpdateProfileInput) {
  const { data, response, error } = await client.PATCH('/auth/account/profile', { body: input });
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to update profile');
  return data;
}

export async function listSessions(client: KlockClient): Promise<OwnSession[]> {
  const { data, response, error } = await client.GET('/auth/sessions');
  if (!response.ok || !data) throw toError(error, response.status, 'Unable to list sessions');
  return data;
}

export async function revokeSession(client: KlockClient, id: string): Promise<void> {
  const { response, error } = await client.DELETE('/auth/sessions/{id}', { params: { path: { id } } });
  if (!response.ok) throw toError(error, response.status, 'Unable to revoke session');
}

export async function linkAccount(client: KlockClient, input: LinkAccountInput): Promise<void> {
  const { response, error } = await client.POST('/auth/account/link', { body: input });
  if (!response.ok) throw toError(error, response.status, 'Unable to link account');
}

export async function unlinkAccount(client: KlockClient, provider: string): Promise<void> {
  const { response, error } = await client.DELETE('/auth/account/link/{provider}', {
    params: { path: { provider } },
  });
  if (!response.ok) throw toError(error, response.status, 'Unable to unlink account');
}

export async function acceptOrganizationInvite(client: KlockClient, secret: string): Promise<void> {
  const { response, error } = await client.POST('/auth/organization/accept', { body: { secret } });
  if (!response.ok) throw toError(error, response.status, 'Unable to accept organization invite');
}
