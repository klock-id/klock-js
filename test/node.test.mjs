import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import http from 'node:http';
import { Readable } from 'node:stream';
import test from 'node:test';

import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  KlockAuthError,
  KlockWebhookError,
  authenticateRequest,
  createAdminClient,
  createVerifier,
  fastifyAuth,
  hasAllPermissions,
  hasAnyPermission,
  hasOrg,
  hasPermission,
  hasRecentAuth,
  hasRole,
  optionalAuth,
  parsePreTokenWebhook,
  preTokenWebhookMiddleware,
  requireAllPermissions,
  requireAnyPermission,
  requireAuth,
  requireOrg,
  requirePermission,
  requireRole,
  requireStepUpAuth,
  verifyWebhookSignature,
} from '../dist/node/index.js';

function base64UrlEncode(input) {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  return bytes.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function makeUUIDv7() {
  const hex = randomUUID().replace(/-/g, '');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

async function signJwt(header, payload, privateKey, alg) {
  const h = base64UrlEncode(JSON.stringify(header));
  const p = base64UrlEncode(JSON.stringify(payload));
  const signingInput = new TextEncoder().encode(`${h}.${p}`);
  const algorithm = alg === 'EdDSA' ? { name: 'Ed25519' } : { name: 'RSASSA-PKCS1-v1_5' };
  const sig = await crypto.subtle.sign(algorithm, privateKey, signingInput);
  return `${h}.${p}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function validClaims(issuer, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    sub: '01950000-0000-7000-8000-000000000001',
    jti: makeUUIDv7(),
    iss: issuer,
    aud: ['klock'],
    iat: now,
    exp: now + 300,
    tid: '01950000-0000-7000-8000-000000000002',
    sid: '01950000-0000-7000-8000-000000000003',
    org_id: '01950000-0000-7000-8000-000000000004',
    roles: ['admin'],
    permissions: ['users.read', 'billing.manage'],
    amr: ['pwd', 'totp'],
    auth_time: now - 30,
    ...overrides,
  };
}

function mockExpressRes() {
  return {
    statusCode: 200,
    headers: {},
    body: '',
    setHeader(k, v) {
      this.headers[k.toLowerCase()] = v;
    },
    end(chunk = '') {
      this.body = String(chunk);
    },
  };
}

test('KlockVerifier verifies EdDSA and RS256 tokens, ETag 304, headers, and warning once', async () => {
  const edKp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const edJwk = await crypto.subtle.exportKey('jwk', edKp.publicKey);
  const rsaKp = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const rsaJwk = await crypto.subtle.exportKey('jwk', rsaKp.publicKey);

  let requests = 0;
  let seenHeaders = {};
  const server = http.createServer((req, res) => {
    requests++;
    seenHeaders = req.headers;
    if (req.headers['if-none-match'] === '"v1"') {
      res.writeHead(304, { ETag: '"v1"', 'X-Klock-SDK-Warning': 'upgrade soon' });
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      ETag: '"v1"',
      'X-Klock-SDK-Warning': 'upgrade soon',
    });
    res.end(
      JSON.stringify({
        keys: [
          { ...edJwk, kid: 'ed-1', use: 'sig', alg: 'EdDSA' },
          { ...rsaJwk, kid: 'rsa-1', use: 'sig', alg: 'RS256' },
        ],
      }),
    );
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const issuer = `http://127.0.0.1:${port}/t/acme`;
    const jwksURL = `${issuer}/.well-known/jwks.json`;

    const warnings = [];
    const verifier = createVerifier(jwksURL, {
      tenant: 'acme',
      ttlMs: 100,
      onWarning: (msg) => warnings.push(msg),
    });

    const edToken = await signJwt({ alg: 'EdDSA', typ: 'JWT', kid: 'ed-1' }, validClaims(issuer), edKp.privateKey, 'EdDSA');
    const rsaToken = await signJwt({ alg: 'RS256', typ: 'JWT', kid: 'rsa-1' }, validClaims(issuer), rsaKp.privateKey, 'RS256');

    const c1 = await verifier.verifyToken(edToken);
    assert.equal(c1.tid, '01950000-0000-7000-8000-000000000002');
    assert.deepEqual(c1.roles, ['admin']);
    assert.equal(seenHeaders['x-klock-tenant'], 'acme');
    assert.match(seenHeaders['x-klock-sdk'], /^klock-js\//);

    const c2 = await verifier.verifyToken(rsaToken);
    assert.equal(c2.sub, '01950000-0000-7000-8000-000000000001');
    assert.equal(requests, 1, 'warm cache should not refetch');

    // Wait for TTL expiry to trigger 304 ETag revalidation
    await new Promise((r) => setTimeout(r, 120));
    await verifier.verifyToken(edToken);
    assert.equal(requests, 2);
    assert.deepEqual(warnings, ['upgrade soon'], 'warning callback should fire once');

    // Warm miss with unknown kid triggers throttled background refresh and rejects immediately
    const badKidToken = await signJwt({ alg: 'EdDSA', typ: 'JWT', kid: 'unknown-kid' }, validClaims(issuer), edKp.privateKey, 'EdDSA');
    await assert.rejects(() => verifier.verifyToken(badKidToken), (err) => err instanceof KlockAuthError && err.status === 401);
  } finally {
    server.close();
  }
});

test('KlockVerifier enforces strict session-token contract', async () => {
  const edKp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const edJwk = await crypto.subtle.exportKey('jwk', edKp.publicKey);
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ keys: [{ ...edJwk, kid: 'ed-1', use: 'sig', alg: 'EdDSA' }] }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const issuer = `http://127.0.0.1:${port}/t/acme`;
    const verifier = createVerifier(`${issuer}/.well-known/jwks.json`);
    const now = Math.floor(Date.now() / 1000);

    const invalidCases = [
      [{ alg: 'EdDSA', kid: 'ed-1', crit: ['exp'] }, validClaims(issuer)],
      [{ alg: 'RS256', kid: 'ed-1' }, validClaims(issuer)],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims('https://other.example/t/acme')],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { aud: ['other'] })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { exp: now - 10, iat: now - 20 })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { exp: now + 601, iat: now })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { jti: '01950000-0000-4000-8000-000000000001' })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { sub: '00000000-0000-0000-0000-000000000000' })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { auth_time: now + 10 })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { roles: 'admin' })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { roles: null })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { permissions: { read: true } })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { permissions: [123] })],
      [{ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer, { amr: 'pwd' })],
    ];

    for (const [header, payload] of invalidCases) {
      const tok = await signJwt(header, payload, edKp.privateKey, 'EdDSA');
      await assert.rejects(() => verifier.verifyToken(tok), (err) => err instanceof KlockAuthError && err.status === 401);
    }

    // Absent roles/permissions/amr default cleanly to empty arrays (P2-23)
    const minimalClaims = validClaims(issuer);
    delete minimalClaims.roles;
    delete minimalClaims.permissions;
    delete minimalClaims.amr;
    const minimalToken = await signJwt({ alg: 'EdDSA', kid: 'ed-1' }, minimalClaims, edKp.privateKey, 'EdDSA');
    const verifiedMinimal = await verifier.verifyToken(minimalToken);
    assert.deepEqual(verifiedMinimal.roles, []);
    assert.deepEqual(verifiedMinimal.permissions, []);
    assert.deepEqual(verifiedMinimal.amr, []);

    // Malformed base64url signature length wraps in KlockAuthError (P3-46)
    const parts = minimalToken.split('.');
    await assert.rejects(
      () => verifier.verifyToken(`${parts[0]}.${parts[1]}.a`),
      (err) => err instanceof KlockAuthError && err.status === 401,
    );
  } finally {
    server.close();
  }
});

test('KlockVerifier enforces 1 MiB JWKS limit via Content-Length and bounded streaming (P1-9, P3-46)', async () => {
  const edKp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const issuer = 'https://auth.klock.id/t/acme';
  const token = await signJwt({ alg: 'EdDSA', kid: 'ed-1' }, validClaims(issuer), edKp.privateKey, 'EdDSA');

  // 1) Oversized Content-Length header rejected without reading stream
  let streamPulled = false;
  let streamCancelled = false;
  const headerVerifier = createVerifier(`${issuer}/.well-known/jwks.json`, {
    fetch: async () =>
      new Response(
        new ReadableStream(
          {
            pull(controller) {
              streamPulled = true;
              controller.close();
            },
            cancel() {
              streamCancelled = true;
            },
          },
          { highWaterMark: 0 },
        ),
        { status: 200, headers: { 'Content-Length': String(2 * 1024 * 1024) } },
      ),
  });
  await assert.rejects(
    () => headerVerifier.verifyToken(token),
    (err) => err instanceof KlockAuthError && err.status === 401,
  );
  assert.equal(streamPulled, false);
  assert.equal(streamCancelled, true);

  // 2) Oversized chunked stream (no Content-Length) aborts early and rejects with KlockAuthError
  let chunksServed = 0;
  const streamVerifier = createVerifier(`${issuer}/.well-known/jwks.json`, {
    fetch: async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            chunksServed++;
            controller.enqueue(new Uint8Array(256 * 1024));
            if (chunksServed >= 20) controller.close();
          },
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => streamVerifier.verifyToken(token),
    (err) => err instanceof KlockAuthError && err.status === 401,
  );
  assert.ok(chunksServed <= 6, `expected early abort, served ${chunksServed} chunks`);
});

test('Express, Fastify, Web Request, and RBAC/step-up middleware enforce claims', async () => {
  const edKp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const edJwk = await crypto.subtle.exportKey('jwk', edKp.publicKey);
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ keys: [{ ...edJwk, kid: 'ed-1', use: 'sig', alg: 'EdDSA' }] }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const issuer = `http://127.0.0.1:${port}/t/acme`;
    const verifier = createVerifier(`${issuer}/.well-known/jwks.json`);
    const now = Math.floor(Date.now() / 1000);
    const token = await signJwt(
      { alg: 'EdDSA', kid: 'ed-1' },
      validClaims(issuer, { auth_time: now - 120 }),
      edKp.privateKey,
      'EdDSA',
    );

    // Web Request helper
    const webClaims = await authenticateRequest(
      new Request('https://api.example.com/me', { headers: { authorization: `Bearer ${token}` } }),
      verifier,
    );
    assert.equal(hasRole(webClaims, 'admin'), true);
    assert.equal(hasPermission(webClaims, 'users.read'), true);
    assert.equal(hasAnyPermission(webClaims, ['nope', 'billing.manage']), true);
    assert.equal(hasAllPermissions(webClaims, ['users.read', 'billing.manage']), true);
    assert.equal(hasOrg(webClaims, '01950000-0000-7000-8000-000000000004'), true);
    assert.equal(hasRecentAuth(webClaims, 900), true);
    assert.equal(hasRecentAuth(webClaims, 60), false);
    // Future auth_time beyond clock skew must be rejected (P3-47)
    const nowMs = now * 1000;
    assert.equal(hasRecentAuth({ ...webClaims, auth_time: now + 5 }, 900, nowMs), true);
    assert.equal(hasRecentAuth({ ...webClaims, auth_time: now + 60 }, 900, nowMs), false);
    assert.equal(hasRecentAuth({ ...webClaims, auth_time: now + 1 }, 900, nowMs, 0), false);

    // Express requireAuth + optionalAuth
    const req = { headers: { authorization: `Bearer ${token}` } };
    const res = mockExpressRes();
    let nextCalled = false;
    await requireAuth(verifier)(req, res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(req.klock.sub, webClaims.sub);

    const optReq = { headers: {} };
    let optNext = false;
    await optionalAuth(verifier)(optReq, mockExpressRes(), () => {
      optNext = true;
    });
    assert.equal(optNext, true);
    assert.equal(optReq.klock, undefined);

    // Guards pass and fail cleanly
    let guardPassed = false;
    await requireRole('admin')(req, mockExpressRes(), () => { guardPassed = true; });
    assert.equal(guardPassed, true);

    const forbiddenRes = mockExpressRes();
    await requirePermission('missing.perm')(req, forbiddenRes, () => {
      assert.fail('should not call next');
    });
    assert.equal(forbiddenRes.statusCode, 403);
    assert.deepEqual(JSON.parse(forbiddenRes.body), { code: 'forbidden' });

    const anyRes = mockExpressRes();
    let anyPassed = false;
    await requireAnyPermission('x', 'users.read')(req, anyRes, () => { anyPassed = true; });
    assert.equal(anyPassed, true);

    const allRes = mockExpressRes();
    await requireAllPermissions('users.read', 'missing')(req, allRes, () => {
      assert.fail('should not call next');
    });
    assert.equal(allRes.statusCode, 403);

    const orgRes = mockExpressRes();
    let orgPassed = false;
    await requireOrg('01950000-0000-7000-8000-000000000004')(req, orgRes, () => { orgPassed = true; });
    assert.equal(orgPassed, true);

    const stepUpRes = mockExpressRes();
    await requireStepUpAuth(60)(req, stepUpRes, () => {
      assert.fail('stale auth_time should fail step-up');
    });
    assert.equal(stepUpRes.statusCode, 403);
    assert.deepEqual(JSON.parse(stepUpRes.body), { code: 'step_up_required' });

    // Fastify adapter
    const fastifyReq = { headers: { authorization: `Bearer ${token}` } };
    let fastifyStatus = 200;
    await fastifyAuth(verifier)(fastifyReq, {
      code(s) {
        fastifyStatus = s;
        return { send() {} };
      },
    });
    assert.equal(fastifyStatus, 200);
    assert.equal(fastifyReq.klock.sub, webClaims.sub);
  } finally {
    server.close();
  }
});

test('Webhook signature verification, pre-token parsing, middleware, and admin client', async () => {
  assert.equal(DEFAULT_WEBHOOK_TOLERANCE_SECONDS, 300);
  const secret = 'whsec_test_12345';
  const nowSec = Math.floor(Date.now() / 1000);
  const payloadObj = {
    tenant: 'acme',
    user_id: '01950000-0000-7000-8000-000000000001',
    session_id: '01950000-0000-7000-8000-000000000003',
    issued_at: new Date().toISOString(),
  };
  const body = JSON.stringify(payloadObj);
  const sigHex = createHmac('sha256', secret).update(`${nowSec}.${body}`).digest('hex');
  const header = `t=${nowSec},v1=${sigHex}`;

  await verifyWebhookSignature(body, header, secret);
  const parsed = await parsePreTokenWebhook(body, header, secret);
  assert.equal(parsed.tenant, 'acme');

  await assert.rejects(
    () => verifyWebhookSignature(body, '', secret),
    (err) => err instanceof KlockWebhookError && err.code === 'missing_signature',
  );
  await assert.rejects(
    () => verifyWebhookSignature(body, `t=${nowSec - 400},v1=${sigHex}`, secret),
    (err) => err instanceof KlockWebhookError && err.code === 'expired_signature',
  );
  // toleranceSeconds <= 0 must be rejected (P2-29)
  await assert.rejects(
    () => verifyWebhookSignature(body, header, secret, { toleranceSeconds: 0 }),
    (err) => err instanceof KlockWebhookError && err.code === 'invalid_signature',
  );
  await assert.rejects(
    () => verifyWebhookSignature(body, header, secret, { toleranceSeconds: -1 }),
    (err) => err instanceof KlockWebhookError && err.code === 'invalid_signature',
  );
  assert.throws(() => preTokenWebhookMiddleware(secret, () => true, { toleranceSeconds: 0 }), RangeError);

  // Empty webhook secret fails closed everywhere (P2-21)
  await assert.rejects(
    () => verifyWebhookSignature(body, header, ''),
    (err) => err instanceof KlockWebhookError && err.code === 'invalid_signature',
  );
  await assert.rejects(
    () => parsePreTokenWebhook(body, header, ''),
    (err) => err instanceof KlockWebhookError && err.code === 'invalid_signature',
  );
  assert.throws(() => preTokenWebhookMiddleware('', () => true), TypeError);

  // Parsed object req.body without rawBody/stream must fail closed (P2-22)
  const parsedObjRes = mockExpressRes();
  await preTokenWebhookMiddleware(secret, () => true)(
    { method: 'POST', headers: { 'x-klock-signature': header }, body: payloadObj },
    parsedObjRes,
  );
  assert.equal(parsedObjRes.statusCode, 400);
  assert.deepEqual(JSON.parse(parsedObjRes.body), { code: 'invalid_payload' });

  // Pre-token middleware: 200, 403, 401, 405
  const okMiddleware = preTokenWebhookMiddleware(secret, async (p) => {
    assert.equal(p.user_id, payloadObj.user_id);
  });
  const streamReq = Object.assign(Readable.from([Buffer.from(body)]), {
    method: 'POST',
    headers: { 'x-klock-signature': header },
  });
  const okRes = mockExpressRes();
  await okMiddleware(streamReq, okRes);
  assert.equal(okRes.statusCode, 200);
  assert.deepEqual(JSON.parse(okRes.body), { ok: true });

  const denyMiddleware = preTokenWebhookMiddleware(secret, () => false);
  const denyRes = mockExpressRes();
  await denyMiddleware({ method: 'POST', headers: { 'x-klock-signature': header }, rawBody: body }, denyRes);
  assert.equal(denyRes.statusCode, 403);

  const badSigRes = mockExpressRes();
  await okMiddleware({ method: 'POST', headers: { 'x-klock-signature': 't=1,v1=deadbeef' }, rawBody: body }, badSigRes);
  assert.equal(badSigRes.statusCode, 401);

  const getRes = mockExpressRes();
  await okMiddleware({ method: 'GET', headers: {} }, getRes);
  assert.equal(getRes.statusCode, 405);

  // Admin client enforces HTTPS (allowing HTTP only for loopback) (P2-18)
  assert.throws(() => createAdminClient({ baseUrl: 'http://auth.klock.id/t/acme' }), TypeError);
  assert.throws(() => createAdminClient({ baseUrl: 'ftp://auth.klock.id/t/acme' }), TypeError);
  assert.ok(createAdminClient({ baseUrl: 'http://localhost:8080/t/acme' }));
  assert.ok(createAdminClient({ baseUrl: 'http://127.0.0.1:8080/t/acme' }));
  assert.ok(createAdminClient({ baseUrl: 'http://[::1]:8080/t/acme' }));

  // Admin client headers + one-time warning
  const warnings = [];
  let capturedHeaders;
  const admin = createAdminClient({
    baseUrl: 'https://auth.klock.id/t/acme',
    apiKey: 'klk_api_test',
    tenant: 'acme',
    onWarning: (w) => warnings.push(w),
    fetch: async (input) => {
      const req = input instanceof Request ? input : new Request(input);
      capturedHeaders = Object.fromEntries(req.headers.entries());
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'X-Klock-SDK-Warning': 'security; update',
        },
      });
    },
  });
  await admin.GET('/api/v1/admin/users');
  await admin.GET('/api/v1/admin/users');
  assert.equal(capturedHeaders.authorization, 'Bearer klk_api_test');
  assert.equal(capturedHeaders['x-klock-tenant'], 'acme');
  assert.match(capturedHeaders['x-klock-sdk'], /^klock-js\//);
  assert.deepEqual(warnings, ['security; update']);
});
