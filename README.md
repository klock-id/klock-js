# @klock-id/js

Browser client for the Klock API, with tenant-scoped CSRF proofs, OpenAPI types, and single-flight refresh handling.

## Install

```sh
pnpm add @klock-id/js
```

Create a client with the tenant-scoped issuer URL:

```ts
import { createKlockClient } from '@klock-id/js'

const client = createKlockClient({ baseUrl: 'https://auth.example.com/t/default' })
```

For path-scoped issuers (`/t/<tenant>`), the tenant is derived from `baseUrl`. Pass `tenant` only for a custom-domain root without a `/t/<tenant>` path segment, or when you want to assert the tenant explicitly; it must match the path segment when both are provided.

The client includes credentials, attaches the tenant CSRF proof to state-changing requests, and queues concurrent refreshes. Generate API types from `klock-core/api/openapi.yaml` with `pnpm run generate`.

## Build and test

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
