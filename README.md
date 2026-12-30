# @klock-id/js

Browser and backend/edge JavaScript/TypeScript SDK for the Klock API:

- **`@klock-id/js`** — Browser client with tenant-scoped CSRF proofs, cross-tab `BroadcastChannel` refresh coordination, OpenAPI types, and single-flight refresh handling.
- **`@klock-id/js/node`** — Zero-dependency Web Crypto backend/edge SDK with local Ed25519 JWKS verification, Express/Fastify/edge middleware, webhook signature verification, and typed Admin API client.

## Install

```sh
pnpm add @klock-id/js
```

## Browser Client (`@klock-id/js`)

Create a client with the tenant-scoped issuer URL:

```ts
import { createKlockClient } from '@klock-id/js'

const client = createKlockClient({ baseUrl: 'https://auth.example.com/t/default' })
```

For path-scoped issuers (`/t/<tenant>`), the tenant is derived from `baseUrl`. Pass `tenant` only for a custom-domain root without a `/t/<tenant>` path segment, or when you want to assert the tenant explicitly; it must match the path segment when both are provided.

The client includes credentials, attaches the tenant CSRF proof to state-changing requests, and queues concurrent refreshes. Generate API types from `klock-core/api/openapi.yaml` with `pnpm run generate`.

## Backend & Edge SDK (`@klock-id/js/node`)

Verify Ed25519 access tokens locally against a tenant JWKS endpoint (compatible with Node.js, Bun, Deno, and Cloudflare Workers):

```ts
import {
  createAdminClient,
  createVerifier,
  requireAuth,
  requirePermission,
  requireStepUpAuth,
  verifyWebhookSignature,
} from '@klock-id/js/node'

const verifier = createVerifier({
  jwksUrl: 'https://auth.example.com/t/default/.well-known/jwks.json',
  issuer: 'https://auth.example.com/t/default',
})

// Express / Fastify / Fetch-compatible middleware:
// requireAuth(verifier), requirePermission('billing.write'), requireStepUpAuth(900), fastifyAuth(verifier)
// Pre-token & outbox webhooks:
// verifyWebhookSignature(rawBody, signatureHeader, secret), parsePreTokenWebhook(...), preTokenWebhookMiddleware(...)
// Server-side Admin API (requires HTTPS baseUrl except loopback):
const admin = createAdminClient({
  baseUrl: 'https://auth.example.com/t/default',
  apiKey: process.env.KLOCK_API_KEY!,
})
```

`verifyWebhookSignature` requires a non-empty signing secret and a positive timestamp tolerance (default `300` seconds).

## Build and test

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
