import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { text } from 'node:stream/consumers';
import test from 'node:test';
import { createKlockClient } from '@klock/js';

const root = '/t/acme';
const refresh = `${root}/auth/session/refresh`;
const switchOrg = `${root}/auth/session/switch-org`;
const denied = [401, { code: 'session_expired' }];

// Use native fetch over loopback so bodies really are consumed, signals abort
// requests, and the client has to preserve the original response for parsing.
async function serve(t, handle) {
  const server = createServer(async (req, res) => {
    const [status, value] = await handle({
      path: req.url,
      method: req.method,
      proof: req.headers['x-csrf-token'],
      body: await text(req),
    });
    const plain = typeof value === 'string';
    res.writeHead(status, { 'Content-Type': plain ? 'text/plain' : 'application/json' });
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

test('concurrent mutations and a late 401 share rotation and replay their own bodies with the new proof',
  { timeout: 5000 }, async t => {
    const arrived = Promise.withResolvers();
    const replayed = Promise.withResolvers();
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
    assert.deepEqual(rotations, [{ path: refresh, method: 'POST', proof: 'old', body: '' }]);
    for (const orgId of ids) {
      const body = JSON.stringify({ orgId });
      assert.deepEqual(calls.filter(call => call.body === body), [
        { path: switchOrg, method: 'POST', proof: 'old', body },
        { path: switchOrg, method: 'POST', proof: 'new', body },
      ]);
    }
  });

test('aborting the first caller does not abort rotation or send a queued caller with stale cookies',
  { timeout: 5000 }, async t => {
    const started = Promise.withResolvers();
    const proceed = Promise.withResolvers();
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

test('a separate login host uses JSON proofs, never a page cookie or another tenant’s proof', async t => {
  const calls = [];
  const origin = await serve(t, ({ path, proof }) => {
    calls.push([path, proof]);
    if (path === switchOrg && proof === 'signed-in') return denied;
    return [200, { accessToken: 'token', csrfToken: path === refresh ? 'rotated' : 'signed-in' }];
  });
  globalThis.location = new URL('https://app.example.test');
  const client = createKlockClient({ baseUrl: origin + root, tenant: 'acme' });
  await client.POST('/auth/signin', { body: { email: 'a@example.test', password: 'example' } });
  await client.POST('/auth/session/switch-org', { body: { orgId: 'org' } });
  await client.POST('/auth/mfa/challenge', { baseUrl: `${origin}/t/acme2` });
  assert.deepEqual(calls, [
    [`${root}/auth/signin`, undefined], [switchOrg, 'signed-in'], [refresh, 'signed-in'],
    [switchOrg, 'rotated'], ['/t/acme2/auth/mfa/challenge', undefined],
  ]);
});
