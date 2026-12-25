import createClient, { type Client } from 'openapi-fetch';
import type { paths } from '../api/schema.js';

const SDK_HEADER_VALUE = 'klock-js/0.4.0; node';

export type AdminClientOptions = {
  /** Tenant-scoped API root, e.g. https://auth.klock.id/t/<tenantId>. */
  baseUrl: string;
  /** Tenant admin API key (`klk_api_...`). */
  apiKey?: string;
  /** Alternative Bearer access token. */
  bearerToken?: string;
  /** Optional tenant identifier sent via `X-Klock-Tenant` for custom domains. */
  tenant?: string;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof globalThis.fetch;
  /** Invoked at most once when Klock responds with `X-Klock-SDK-Warning`. */
  onWarning?: (message: string) => void;
};

/**
 * Creates a typed OpenAPI client for Klock Admin, SCIM, and server-side endpoints.
 */
export function createAdminClient(options: AdminClientOptions): Client<paths> {
  const endpoint = new URL(options.baseUrl);
  if (/[?#]/.test(endpoint.href)) {
    throw new TypeError('Expected an API root without a query or fragment');
  }
  const baseUrl = endpoint.href.replace(/\/+$/, '');
  const token = options.apiKey ?? options.bearerToken;
  let warned = false;

  const client = createClient<paths>({
    baseUrl,
    fetch: options.fetch ?? globalThis.fetch,
  });

  client.use({
    onRequest({ request }) {
      request.headers.set('X-Klock-SDK', SDK_HEADER_VALUE);
      if (options.tenant) {
        request.headers.set('X-Klock-Tenant', options.tenant);
      }
      if (token && !request.headers.has('Authorization')) {
        request.headers.set('Authorization', `Bearer ${token}`);
      }
      return request;
    },
    onResponse({ response }) {
      const warning = response.headers.get('X-Klock-SDK-Warning');
      if (warning && !warned && options.onWarning) {
        warned = true;
        options.onWarning(warning);
      }
      return response;
    },
  });

  return client;
}
