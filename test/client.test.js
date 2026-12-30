import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { text } from 'node:stream/consumers';
import test from 'node:test';
import { createKlockClient, subscribeSessionEvents } from '@klock-id/js';
import pkg from '../package.json' with { type: 'json' };

const sdk = `klock-js/${pkg.version}`;
const root = '/t/acme';
const session = `${root}/auth/session/me`;
const refresh = `${root}/auth/session/refresh`;
const switchOrg = `${root}/auth/session/switch-org`;
const denied = [401, { code: 'session_expired' }];
const require = createRequire(import.meta.url);

function deferred() {
  let resolve;
  const promise = new Promise(resolvePromise => {
    resolve = resolvePromise;
  });
  return { promise, resolve };
}

// Use native fetch over loopback so bodies really are consumed, signals abort
// requests, and the client has to preserve the original response for parsing.
async function serve(t, handle) {
  const server = createServer(async (req, res) => {
    const [status, value, headers] = await handle({
      path: req.url,
      method: req.method,
      proof: req.headers['x-csrf-token'],
      sdk: req.headers['x-klock-sdk'],
      body: await text(req),
    });
    const plain = typeof value === 'string';
    res.writeHead(status, { 'Content-Type': plain ? 'text/plain' : 'application/json', ...headers });
    res.end(plain ? value : JSON.stringify(value));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  globalThis.location = new URL(`${origin}${root}/users`);
  globalThis.document = { cookie: '__Host-klk_csrf_acme2=wrong; __Host-klk_csrf_acme=old' };
  t.after(() => {
    delete globalThis.document;
    delete globalThis.location;
    server.close();
    server.closeAllConnections();
  });
  return origin;
}

test('CommonJS export exposes the client facade', () => {
  assert.equal(typeof require('@klock-id/js').createKlockClient, 'function');
});

test('concurrent mutations and a late 401 share rotation and replay their own bodies with the new proof',
  { timeout: 5000 }, async t => {
    const arrived = deferred();
    const replayed = deferred();
    const rotations = [];
    const calls = [];
    const ids = ['first', 'second', 'late'];
    await serve(t, async request => {
      if (request.path === refresh) {
        rotations.push(request);
        document.cookie = '__Host-klk_csrf_acme=new';
        return [200, { accessToken: 'rotated', csrfToken: 'new' }];
      }
      calls.push(request);
      const { orgId } = JSON.parse(request.body);
      if (calls.length === ids.length) arrived.resolve();
      await arrived.promise;
      if (request.proof === 'old') {
        if (orgId === 'late') await replayed.promise;
        return denied;
      }
      replayed.resolve();
      return [200, { accessToken: orgId }];
    });
    const client = createKlockClient({ baseUrl: `${root}/`, tenant: 'acme' });
    const results = await Promise.all(ids.map(orgId =>
      client.POST('/auth/session/switch-org', { body: { orgId } })));
    assert.deepEqual(results.map(result => result.data.accessToken), ids);
    assert.deepEqual(rotations, [{ path: refresh, method: 'POST', proof: 'old', sdk, body: '' }]);
    for (const orgId of ids) {
      const body = JSON.stringify({ orgId });
      assert.deepEqual(calls.filter(call => call.body === body), [
        { path: switchOrg, method: 'POST', proof: 'old', sdk, body },
        { path: switchOrg, method: 'POST', proof: 'new', sdk, body },
      ]);
    }
  });

test('aborting the first caller does not abort rotation or send a queued caller with stale cookies',
  { timeout: 5000 }, async t => {
    const started = deferred();
    const proceed = deferred();
    let ready = false;
    let reads = 0;
    await serve(t, async ({ path }) => {
      if (path === refresh) {
        started.resolve();
        await proceed.promise;
        ready = true;
        return [200, { accessToken: 'rotated' }];
      }
      reads++;
      return ready ? [200, { id: 'user' }] : denied;
    });
    const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
    const controller = new AbortController();
    const aborted = assert.rejects(client.GET('/auth/session/me', { signal: controller.signal }),
      { name: 'AbortError' });
    await started.promise;
    const queued = client.GET('/auth/session/me');
    controller.abort();
    proceed.resolve();
    await aborted;
    assert.equal((await queued).data.id, 'user');
    assert.equal(reads, 2);
  });

test('failed refresh preserves the original error; subsequent batches recover and replay at most once', async t => {
  let reads = 0;
  let rotations = 0;
  await serve(t, ({ path }) => {
    if (path === refresh) {
      return ++rotations === 1 ? [401, { code: 'invalid_refresh' }] : [200, { accessToken: 'new' }];
    }
    reads++;
    return reads > 3 ? [500, {}] : denied;
  });
  const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
  assert.equal((await client.GET('/api/v1/admin/users')).error.code, 'session_expired');
  assert.equal((await client.GET('/api/v1/admin/users')).error.code, 'session_expired');
  assert.deepEqual({ rotations, reads }, { rotations: 2, reads: 3 });
});

test('derives tenant from a path-scoped baseUrl and rejects missing or conflicting tenants', async t => {
  const calls = [];
  const origin = await serve(t, ({ path, proof }) => {
    calls.push([path, proof]);
    return [200, { accessToken: 'token' }];
  });
  const client = createKlockClient({ baseUrl: origin + root });
  await client.POST('/auth/session/switch-org', { body: { orgId: 'org' } });
  assert.deepEqual(calls, [[switchOrg, 'old']]);
  assert.throws(() => createKlockClient({ baseUrl: origin }), /tenant/);
  assert.throws(() => createKlockClient({ baseUrl: origin + root, tenant: 'other' }), /match/);
});

test('bad login proofs, explicit credentials and direct refresh failures do not cause cookie retries', async t => {
  const paths = [];
  await serve(t, ({ path }) => {
    paths.push(path);
    return paths.length > 7 ? [500, {}] : denied;
  });
  const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
  const publicPaths = ['/auth/signin', '/auth/passwordless/verify', '/auth/mfa/verify',
    '/auth/passkeys/login/finish', '/auth/session/refresh'];
  for (const path of publicPaths) await client.POST(path);
  await client.GET('/auth/session/me', { headers: { Authorization: 'Bearer invalid' } });
  await client.GET('/auth/session/me', { credentials: 'omit' });
  assert.deepEqual(paths, [...publicPaths, '/auth/session/me', '/auth/session/me'].map(path => root + path));
});

test('admin SCIM routes are typed and reuse authenticated refresh handling', async t => {
  const calls = [];
  let rotated = false;
  await serve(t, ({ path, method, proof, body }) => {
    calls.push({ path, method, proof, body });
    if (path === refresh) {
      rotated = true;
      document.cookie = '__Host-klk_csrf_acme=new';
      return [200, { accessToken: 'rotated', csrfToken: 'new' }];
    }
    if (!rotated) return denied;
    return [201, { secret: 'klk_scim_once', token: { id: 'token-1', name: 'Okta', prefix: 'klk_scim' } }];
  });
  const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
  const created = await client.POST('/api/v1/admin/scim/tokens', {
    body: { name: 'Okta' },
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.data.secret, 'klk_scim_once');
  assert.deepEqual(calls, [
    { path: '/t/acme/api/v1/admin/scim/tokens', method: 'POST', proof: 'old', body: '{"name":"Okta"}' },
    { path: refresh, method: 'POST', proof: 'old', body: '' },
    { path: '/t/acme/api/v1/admin/scim/tokens', method: 'POST', proof: 'new', body: '{"name":"Okta"}' },
  ]);
});

test('step-up on replay emits once and preserves both JSON and non-JSON error bodies', async t => {
  const replies = [denied, [200, { accessToken: 'new' }], [403, { code: 'step_up_required' }],
    [403, { code: 'forbidden' }], [403, 'proxy denial']];
  await serve(t, () => replies.shift());
  let prompts = 0;
  const client = createKlockClient({ baseUrl: root, tenant: 'acme', onStepUpRequired: () => prompts++ });
  assert.equal((await client.GET('/auth/session/me')).error.code, 'step_up_required');
  assert.equal((await client.GET('/auth/session/me')).error.code, 'forbidden');
  assert.equal((await client.GET('/auth/session/me')).error, 'proxy denial');
  assert.equal(prompts, 1);
});

test('per-call fetch receives only package identifiers, not caller-supplied SDK metadata', async t => {
  const calls = [];
  await serve(t, request => {
    calls.push(request.sdk);
    return [200, { id: 'user' }];
  });
  const options = { baseUrl: root, tenant: 'acme' };
  assert.throws(() => createKlockClient({ ...options, sdkAdapter: 'react/0.1.0; user@example.test' }),
    TypeError);
  const client = createKlockClient({ ...options, sdkAdapter: 'react/0.1.0' });
  await client.GET('/auth/session/me', {
    credentials: 'omit',
    headers: { 'x-klock-sdk': 'user@example.test' },
    fetch,
  });
  assert.deepEqual(calls, [`${sdk}; react/0.1.0`]);
});

test('a separate login host uses JSON proofs, never a page cookie or another tenant’s proof', async t => {
  const calls = [];
  const origin = await serve(t, ({ path, proof, sdk }) => {
    calls.push([path, proof, sdk]);
    if (path === session) return denied;
    if (path === switchOrg && proof === 'signed-in') return denied;
    return [200, { accessToken: 'token', csrfToken: path === refresh ? 'rotated' : 'signed-in' }];
  });
  globalThis.location = new URL('https://app.example.test');
  const sdkAdapter = 'klock-ui/0.1.0';
  const adapted = `${sdk}; ${sdkAdapter}`;
  const client = createKlockClient({ baseUrl: origin + root, tenant: 'acme', sdkAdapter });
  await client.POST('/auth/signin', { body: { email: 'a@example.test', password: 'example' } });
  await client.POST('/auth/session/switch-org', { body: { orgId: 'org' } });
  await client.POST('/auth/mfa/challenge', { baseUrl: `${origin}/t/acme2` });
  assert.deepEqual(calls, [
    [session, undefined, adapted], [`${root}/auth/signin`, undefined, adapted],
    [switchOrg, 'signed-in', adapted], [refresh, 'signed-in', adapted],
    [switchOrg, 'rotated', adapted], ['/t/acme2/auth/mfa/challenge', undefined, adapted],
  ]);
});

test('a cross-origin session read restores the proof for the next mutation', async t => {
  const calls = [];
  const origin = await serve(t, ({ path, proof }) => {
    calls.push([path, proof]);
    return path === session
      ? [200, { id: 'user' }, { 'X-CSRF-Token': 'restored' }]
      : [200, { accessToken: 'token' }];
  });
  // Same host, different origin. The page cookie must not replace the API proof.
  globalThis.location = new URL(`http://127.0.0.1${root}/users`);
  const client = createKlockClient({ baseUrl: origin + root, tenant: 'acme' });
  assert.equal((await client.GET('/auth/session/me')).data.id, 'user');
  await client.POST('/auth/session/switch-org', { body: { orgId: 'org' } });
  assert.deepEqual(calls, [[session, undefined], [switchOrg, 'restored']]);
});

test('concurrent post-reload mutations discover a proof once, ignoring unrelated or failed reads', async t => {
  const calls = [];
  const system = `${root}/api/v1/system/config`;
  const untrustedHeader = { 'X-CSRF-Token': 'untrusted' };
  const sessionReplies = [
    [200, { id: 'user' }, untrustedHeader], // Explicitly omitted cookies.
    [403, { code: 'forbidden' }, untrustedHeader],
    [302, {}, { Location: system }],
    [200, { id: 'user' }, { 'X-CSRF-Token': 'restored' }],
  ];
  const origin = await serve(t, ({ path, proof }) => {
    calls.push([path, proof]);
    if (path === session) return sessionReplies.shift() ?? [500, {}];
    if (path === system) return [200, {}, untrustedHeader];
    return [200, { accessToken: 'token' }];
  });
  globalThis.location = new URL('https://app.example.test');
  const client = createKlockClient({ baseUrl: origin + root, tenant: 'acme' });
  await client.GET('/api/v1/system/config');
  await client.GET('/auth/session/me', { credentials: 'omit' });
  await client.GET('/auth/session/me');
  await client.GET('/auth/session/me');
  await Promise.all([1, 2].map(orgId =>
    client.POST('/auth/session/switch-org', { body: { orgId: String(orgId) } })));
  assert.deepEqual(calls, [
    [system, undefined], [session, undefined], [session, undefined], [session, undefined],
    [system, undefined], [session, undefined], [switchOrg, 'restored'], [switchOrg, 'restored'],
  ]);
});

test('same-origin overrides and redirects cannot send a proof outside the configured API root', async t => {
  const calls = [];
  const outside = '/t/acme2/auth/session/switch-org';
  const nested = `${root}/proxy`;
  const origin = await serve(t, ({ path, proof, body }) => {
    calls.push([path, proof]);
    if (path === switchOrg && JSON.parse(body).orgId === 'redirect') {
      return [307, {}, { Location: outside }];
    }
    return [200, { accessToken: 'token' }];
  });
  const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
  await client.POST('/auth/session/switch-org', {
    baseUrl: `${origin}${root}/`, body: { orgId: 'org' },
  });
  await client.POST('/auth/session/switch-org', {
    baseUrl: origin + nested, body: { orgId: 'org' },
  });
  const { response } = await client.POST('/auth/session/switch-org', { body: { orgId: 'redirect' } });
  assert.equal(response.status, 307);
  assert.equal(response.headers.get('Location'), outside);
  assert.deepEqual(calls, [[switchOrg, 'old'], [`${nested}/auth/session/switch-org`, undefined], [switchOrg, 'old']]);
});

test('protected orgs and my-apps routes trigger single-flight refresh on 401 (P2-12)', async t => {
  let rotated = false;
  let refreshes = 0;
  await serve(t, ({ path }) => {
    if (path === refresh) {
      refreshes++;
      rotated = true;
      return [200, { accessToken: 'new' }];
    }
    if (!rotated) return denied;
    return [200, { items: [] }];
  });
  const client = createKlockClient({ baseUrl: root, tenant: 'acme' });
  const [orgsRes, appsRes] = await Promise.all([
    client.GET('/api/v1/orgs/{orgId}/members', { params: { path: { orgId: 'org-1' } } }),
    client.GET('/api/v1/my-apps'),
  ]);
  assert.equal(orgsRes.response.status, 200);
  assert.equal(appsRes.response.status, 200);
  assert.equal(refreshes, 1);
});

test('baseUrl validation allows safe relative paths during SSR and rejects unsafe schemes (P2-28, P2-39)', () => {
  const prevLocation = globalThis.location;
  delete globalThis.location;
  try {
    const ssrClient = createKlockClient({ baseUrl: '/t/acme' });
    assert.equal(ssrClient.baseUrl, '/t/acme');
    assert.equal(ssrClient.tenant, 'acme');

    assert.throws(() => createKlockClient({ baseUrl: 'javascript:alert(1)', tenant: 'acme' }), TypeError);
    assert.throws(() => createKlockClient({ baseUrl: 'data:text/html,hi', tenant: 'acme' }), TypeError);
    assert.throws(() => createKlockClient({ baseUrl: 'ftp://example.com/t/acme', tenant: 'acme' }), TypeError);
    assert.throws(() => createKlockClient({ baseUrl: '//evil.example/t/acme', tenant: 'acme' }), TypeError);
    assert.throws(() => createKlockClient({ baseUrl: 't/acme', tenant: 'acme' }), TypeError);
  } finally {
    if (prevLocation !== undefined) globalThis.location = prevLocation;
  }
});

test('BroadcastChannel events validate tenant and origin and clear cross-origin remoteProof (P2-34, P2-38)', async t => {
  const received = [];
  globalThis.location = new URL('https://app.example.test/dashboard');
  t.after(() => {
    delete globalThis.location;
  });

  const unsubscribe = subscribeSessionEvents('acme', event => received.push(event));
  t.after(unsubscribe);

  const sender = new BroadcastChannel('klock-session:acme');
  t.after(() => sender.close());

  // Missing tenant/origin or mismatched tenant/origin must be ignored
  sender.postMessage({ type: 'signed_out' });
  sender.postMessage({ type: 'signed_out', tenant: 'other', origin: 'https://app.example.test' });
  sender.postMessage({ type: 'signed_out', tenant: 'acme', origin: 'https://evil.example.test' });
  sender.postMessage({ type: 'session_refreshed', tenant: 'acme', origin: 'https://app.example.test' });

  await new Promise(resolve => setTimeout(resolve, 25));
  assert.deepEqual(received, [{ type: 'session_refreshed' }]);

  // Cross-origin CSRF proof recovery across tabs: Tab A rotates -> Tab B clears stale remoteProof
  let currentProof = 'csrf-v1';
  const calls = [];
  const origin = await serve(t, ({ path, proof }) => {
    calls.push([path, proof]);
    if (path === session) {
      return [200, { id: 'user' }, { 'X-CSRF-Token': currentProof }];
    }
    if (path === refresh) {
      currentProof = 'csrf-v2';
      return [200, { accessToken: 'rotated', csrfToken: currentProof }];
    }
    if (path === switchOrg && proof !== currentProof) {
      return denied;
    }
    return [200, { accessToken: 'ok' }];
  });
  globalThis.location = new URL('https://app.example.test/dashboard');

  const tabA = createKlockClient({ baseUrl: origin + root, tenant: 'acme' });
  const tabB = createKlockClient({ baseUrl: origin + root, tenant: 'acme' });

  // Both tabs load initial proof csrf-v1
  await tabA.GET('/auth/session/me');
  await tabB.GET('/auth/session/me');

  // Force rotation on Tab A (simulate stale token on Tab A)
  currentProof = 'csrf-stale-trigger';
  await tabA.POST('/auth/session/switch-org', { body: { orgId: 'org-a' } });

  // Give BroadcastChannel a tick to notify Tab B
  await new Promise(resolve => setTimeout(resolve, 25));

  // Tab B must have cleared its stale csrf-v1 and re-fetched csrf-v2 via /auth/session/me before mutating
  calls.length = 0;
  const resB = await tabB.POST('/auth/session/switch-org', { body: { orgId: 'org-b' } });
  assert.equal(resB.response.status, 200);
  assert.deepEqual(calls, [
    [session, undefined],
    [switchOrg, 'csrf-v2'],
  ]);
});
