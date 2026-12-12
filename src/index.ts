import createClient, { type Client } from 'openapi-fetch';
import type { components, paths } from './api/schema.js';

export type { components, paths };
export type KlockClient = Client<paths>;
export type CurrentSession = components['schemas']['CurrentSession'];

export type KlockOptions = {
  /** Tenant-scoped API root, e.g. /t/default or https://login.example.com. */
  baseUrl: string;
  tenant: string;
  onStepUpRequired?: () => void;
};

const refreshPath = '/auth/session/refresh' satisfies keyof paths;

// A 401 on a public sign-in or proof exchange is not an expired session.
type Route = 'protected' | 'tokens';
const routes: Partial<Record<string, Route>> = {
  '/auth/session/me': 'protected',
  '/auth/session/switch-org': 'protected',
  '/auth/organization/accept': 'protected',
  '/auth/email/change-request': 'protected',
  '/auth/forward': 'protected',
  '/auth/mfa/enroll': 'protected',
  '/auth/mfa/confirm': 'protected',
  '/auth/mfa/challenge': 'protected',
  '/auth/passkeys/register/begin': 'protected',
  '/auth/passkeys/register/finish': 'protected',
  [refreshPath]: 'tokens',
  '/auth/signin': 'tokens',
  '/auth/passwordless/verify': 'tokens',
  '/auth/mfa/verify': 'tokens',
  '/auth/passkeys/login/finish': 'tokens',
} satisfies Partial<Record<keyof paths, Route>>;

async function inspectJSON(response: Response) {
  try {
    return await response.clone().json();
  } catch (error) {
    // A plain-text proxy error must still reach openapi-fetch unchanged.
    if (!(error instanceof SyntaxError)) throw error;
  }
}

export function createKlockClient({ baseUrl, tenant, onStepUpRequired }: KlockOptions): KlockClient {
  const endpoint = new URL(baseUrl, globalThis.location?.href);
  const base = endpoint.href.replace(/\/+$/, '');
  const sameHost = !globalThis.location || endpoint.hostname === location.hostname;
  const prefix = `__Host-klk_csrf_${tenant}=`;
  let remoteProof: string | undefined;

  function proof() {
    // Host-only cookies on a different login host aren't visible to this page.
    if (!sameHost) return remoteProof;
    return globalThis.document?.cookie.split(/;\s*/)
      .find(cookie => cookie.startsWith(prefix))?.slice(prefix.length);
  }

  async function send(request: Request, path: string) {
    if (request.credentials !== 'omit' && !/^(GET|HEAD|OPTIONS)$/.test(request.method)) {
      const token = proof();
      if (token) request.headers.set('X-CSRF-Token', token);
    }
    const response = await fetch(request);
    if (response.status === 403 && onStepUpRequired) {
      const error: components['schemas']['ErrorResponse'] | undefined = await inspectJSON(response);
      if (error?.code === 'step_up_required') onStepUpRequired();
    }
    if (!sameHost && request.credentials === 'include' && response.status === 200 &&
        (routes[path] === 'tokens' || /^\/(?:auth\/broker\/[^/]+\/callback|saml\/[^/]+\/acs)$/.test(path))) {
      const tokens: components['schemas']['SessionTokens'] | undefined = await inspectJSON(response);
      remoteProof = tokens?.csrfToken;
    }
    return response;
  }

  // Keep the result on the batch that issued each request. A slow 401 arriving
  // after rotation must reuse that result rather than consume another token.
  let batch: { refresh?: Promise<boolean> } = {};
  async function rotate() {
    try {
      const response = await send(new Request(base + refreshPath, {
        method: 'POST', credentials: 'include',
      }), refreshPath);
      await response.body?.cancel();
      return response.ok;
    } finally {
      batch = {};
    }
  }

  return createClient<paths>({
    baseUrl: base,
    credentials: 'include',
    async fetch(request) {
      // Per-call base URL overrides must not receive this tenant's proof.
      if (!request.url.startsWith(`${base}/`)) return fetch(request);
      const path = request.url.slice(base.length).split('?', 1)[0];
      const protectedRoute = path.startsWith('/api/v1/admin/') || routes[path] === 'protected' ||
        (path.startsWith('/auth/broker/') && path.endsWith('/link'));
      if (!protectedRoute || request.credentials === 'omit' || request.headers.has('Authorization')) {
        return send(request, path);
      }

      const issued = batch;
      if (issued.refresh) {
        await issued.refresh;
        return send(request, path);
      }
      // Fetch consumes a request body. Save one readable copy before sending.
      const replay = request.body ? request.clone() : request;
      const response = await send(request, path);
      if (response.status !== 401 || !(await (issued.refresh ??= rotate()))) return response;
      await response.body?.cancel();
      return send(replay, path);
    },
  });
}
