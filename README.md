# @klock-id/js

Browser client for the Klock API, with tenant-scoped CSRF proofs, OpenAPI types, and single-flight refresh handling.

## Install

```sh
pnpm add @klock-id/js
```

Create a client with the API base URL and tenant slug:

```ts
import { createKlockClient } from '@klock-id/js'

const client = createKlockClient({ baseUrl: '/t/default', tenant: 'default' })
```

The client includes credentials, attaches the tenant CSRF proof to state-changing requests, and queues concurrent refreshes. Generate API types from `klock-core/api/openapi.yaml` with `pnpm run generate`.

## Build and test

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
