import createClient, { type Client } from 'openapi-fetch';
import type { components, paths } from './api/schema.js';

export type { components, paths };
export type KlockClient = Client<paths>;
export type CurrentSession = components['schemas']['CurrentSession'];

export type KlockOptions = {
  /** Tenant-scoped API root, e.g. /t/default or https://login.example.com. */
  baseUrl: string;
  /**
   * Tenant identifier used for the CSRF cookie prefix. Optional when baseUrl
   * is path-scoped as /t/<tenant>; required for custom-domain roots without a
   * tenant path segment.
   */
  tenant?: string;
  /** Fixed package identifier of the Klock adapter constructing this client. */
  sdkAdapter?: `${'react' | 'klock-ui'}/${number}.${number}.${number}`;
  onStepUpRequired?: () => void;
};

const sessionPath = '/auth/session/me' satisfies keyof paths;
const refreshPath = '/auth/session/refresh' satisfies keyof paths;
const csrfHeader = 'X-CSRF-Token';

// A 401 on a public sign-in or proof exchange is not an expired session.
type Route = 'protected' | 'tokens';
const routes: Partial<Record<string, Route>> = {
  [sessionPath]: 'protected',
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

function tenantFromBaseUrl(endpoint: URL): string | undefined {
  const match = endpoint.pathname.match(/^\/t\/([^/]+)\/?$/);
  if (!match) return undefined;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return undefined;
  }
}

export function createKlockClient({ baseUrl, tenant, sdkAdapter, onStepUpRequired }: KlockOptions): KlockClient {
  if (sdkAdapter !== undefined &&
      (typeof sdkAdapter !== 'string' || !/^(?:react|klock-ui)\/\d+\.\d+\.\d+$/.test(sdkAdapter))) {
    throw new TypeError('Expected a Klock adapter name and version, e.g. react/0.1.0');
  }
  const sdk = 'klock-js/0.2.0' + (sdkAdapter ? `; ${sdkAdapter}` : '');
  const endpoint = new URL(baseUrl, globalThis.location?.href);
  if (/[?#]/.test(endpoint.href)) throw new TypeError('Expected an API root without a query or fragment');
  const base = endpoint.href.replace(/\/+$/, '');
  const derivedTenant = tenantFromBaseUrl(endpoint);
  if (tenant !== undefined && derivedTenant !== undefined && tenant !== derivedTenant) {
    throw new TypeError('Expected tenant to match the baseUrl /t/<tenant> path segment');
  }
  const resolvedTenant = tenant ?? derivedTenant;
  if (!resolvedTenant) {
    throw new TypeError('Expected tenant or a baseUrl under /t/<tenant>');
  }
  const sameOrigin = !globalThis.location || endpoint.origin === location.origin;
  const prefix = `__Host-klk_csrf_${resolvedTenant}=`;
  let remoteProof: string | undefined;
  let restoring: Promise<void> | undefined;

  function rememberSessionProof(response: Response, previous: string | undefined) {
    // A slow discovery response must not overwrite a proof from a newer session.
    if (response.ok && !response.redirected && remoteProof === previous) {
      const token = response.headers.get(csrfHeader);
      if (token) remoteProof = token;
    }
  }

  async function restoreProof() {
    const previous = remoteProof;
    const response = await fetch(new Request(base + sessionPath, {
      credentials: 'include', cache: 'no-store', redirect: 'manual', headers: { 'X-Klock-SDK': sdk },
    }));
    rememberSessionProof(response, previous);
    await response.body?.cancel();
  }

  async function send(request: Request, path: string) {
    const cookieRequest = request.credentials === 'include' ||
      (sameOrigin && request.credentials === 'same-origin');
    if (cookieRequest && !/^(GET|HEAD|OPTIONS)$/.test(request.method)) {
      if (!sameOrigin && !remoteProof && !request.headers.has(csrfHeader)) {
        await (restoring ??= restoreProof().finally(() => { restoring = undefined; }));
      }
      const token = sameOrigin
        ? globalThis.document?.cookie.split(/;\s*/).find(cookie => cookie.startsWith(prefix))?.slice(prefix.length)
        : remoteProof;
      if (token) {
        // Return the redirect instead of letting Fetch forward the proof.
        if (request.redirect === 'follow') request = new Request(request, { redirect: 'manual' });
        request.headers.set(csrfHeader, token);
      }
    }
    const previous = remoteProof;
    const response = await fetch(request);
    if (!sameOrigin && cookieRequest) {
      if (request.method === 'GET' && path === sessionPath) {
        rememberSessionProof(response, previous);
      } else if (response.status === 200 && !response.redirected &&
          (routes[path] === 'tokens' || /^\/(?:auth\/broker\/[^/]+\/callback|saml\/[^/]+\/acs)$/.test(path))) {
        const tokens: components['schemas']['SessionTokens'] | undefined = await inspectJSON(response);
        remoteProof = tokens?.csrfToken;
      }
    }
    if (response.status === 403 && onStepUpRequired) {
      const error: components['schemas']['ErrorResponse'] | undefined = await inspectJSON(response);
      if (error?.code === 'step_up_required') onStepUpRequired();
    }
    return response;
  }

  // Keep the result on the batch that issued each request. A slow 401 arriving
  // after rotation must reuse that result rather than consume another token.
  let batch: { refresh?: Promise<boolean> } = {};
  async function rotate() {
    try {
      const response = await send(new Request(base + refreshPath, {
        method: 'POST', credentials: 'include', headers: { 'X-Klock-SDK': sdk },
      }), refreshPath);
      await response.body?.cancel();
      return response.ok;
    } finally {
      batch = {};
    }
  }

  const scopedRequests = new WeakSet<Request>();
  const client = createClient<paths>({
    baseUrl: base,
    credentials: 'include',
    async fetch(request) {
      if (!scopedRequests.has(request) || !request.url.startsWith(`${base}/`)) return fetch(request);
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
  // Per-call fetch adapters bypass the client fetch hook, but not middleware.
  client.use({
    onRequest({ request, options }) {
      request.headers.set('X-Klock-SDK', sdk);
      // An override can also point at a nested path on the same server.
      if (options.baseUrl === base || new URL(options.baseUrl, globalThis.location?.href).href.replace(/\/+$/, '') === base) {
        scopedRequests.add(request);
      }
    },
  });
  return client;
}
