import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { text } from 'node:stream/consumers';
import test from 'node:test';
import {
  acceptOrganizationInvite,
  base64UrlToBytes,
  brokerStartUrl,
  bytesToBase64Url,
  challengeEmailOtp,
  createKlockClient,
  listBrokers,
  regenerateBackupCodes,
  signIn,
  signOut,
  signUp,
  updateProfile,
  verifyEmailOtp,
} from '@klock-id/js';

const root = '/t/acme';

async function serve(t, handle) {
  const server = createServer(async (req, res) => {
    const [status, value, headers] = await handle({
      path: req.url,
      method: req.method,
      proof: req.headers['x-csrf-token'],
      body: await text(req),
    });
    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    res.end(value === undefined ? '' : JSON.stringify(value));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  globalThis.location = new URL(`${origin}${root}/app`);
  globalThis.document = { cookie: '__Host-klk_csrf_acme=proof-1' };
  t.after(() => {
    delete globalThis.document;
    delete globalThis.location;
    server.close();
    server.closeAllConnections();
  });
  return origin;
}

test('expanded protected routes trigger single-flight refresh, onEvent, and one-time SDK warning', async t => {
  let refreshes = 0;
  let warnings = 0;
  const origWarn = console.warn;
  console.warn = () => {
    warnings++;
  };
  t.after(() => {
    console.warn = origWarn;
  });

  const events = [];
  await serve(t, async req => {
    if (req.path === `${root}/auth/session/refresh`) {
      refreshes++;
      document.cookie = '__Host-klk_csrf_acme=proof-2';
      return [200, { accessToken: 'tok-2', csrfToken: 'proof-2' }];
    }
    if (req.path === `${root}/auth/account/profile` && req.proof === 'proof-1') {
      return [401, { code: 'session_expired' }, { 'X-Klock-SDK-Warning': 'security; version="<0.3.0"' }];
    }
    if (req.path === `${root}/auth/account/profile` && req.proof === 'proof-2') {
      return [200, { id: 'u1', email: 'ada@acme.example', name: 'Ada' }, { 'X-Klock-SDK-Warning': 'security; version="<0.3.0"' }];
    }
    if (req.path === `${root}/auth/session/signout`) {
      return [204, undefined];
    }
    return [404, { code: 'not_found' }];
  });

  const client = createKlockClient({
    baseUrl: root,
    onEvent: ev => events.push(ev.type),
  });

  const profile = await updateProfile(client, { name: 'Ada' });
  assert.equal(profile.name, 'Ada');
  assert.equal(refreshes, 1);
  assert.equal(warnings, 1);

  await signOut(client);
  assert.deepEqual(events, ['session_refreshed', 'signed_out']);
});

test('cross-origin SMS and Email OTP verify responses capture remoteProof', async t => {
  const seenProofs = [];
  const origin = await serve(t, async req => {
    seenProofs.push({ path: req.path, proof: req.proof });
    if (req.path === `${root}/auth/passwordless/sms/verify`) {
      return [200, { accessToken: 'a1', csrfToken: 'remote-sms-csrf' }];
    }
    if (req.path === `${root}/auth/mfa/email-otp/verify`) {
      return [200, { accessToken: 'a2', csrfToken: 'remote-email-csrf' }];
    }
    if (req.path === `${root}/auth/organization/accept`) {
      return [204, undefined];
    }
    return [200, {}];
  });
  globalThis.location = new URL('https://app.example.com/');

  const client = createKlockClient({ baseUrl: `${origin}${root}` });
  const tokens = await verifyEmailOtp(client, '123456');
  assert.equal(tokens.accessToken, 'a2');

  await acceptOrganizationInvite(client, 'invite-secret');
  assert.deepEqual(seenProofs.at(-1), { path: `${root}/auth/organization/accept`, proof: 'remote-email-csrf' });
});

test('recipes handle signIn 202 MFA, signUp enrollment token, brokers, and base64url round-trip', async t => {
  const origin = await serve(t, async req => {
    if (req.path === `${root}/auth/signin`) {
      return [202, { mfaTicket: 'mfa-123' }];
    }
    if (req.path === `${root}/auth/signup`) {
      return [202, { status: 'pending' }, { 'X-Klock-Enrollment-Token': 'enroll-xyz' }];
    }
    if (req.path === `${root}/auth/brokers`) {
      return [200, { smsEnabled: true, brokers: [{ slug: 'google', name: 'Google' }] }];
    }
    if (req.path === `${root}/auth/mfa/backup-codes/regenerate`) {
      return [200, { backupCodes: ['code-1', 'code-2'] }];
    }
    if (req.path === `${root}/auth/mfa/email-otp/challenge`) {
      return [204, undefined];
    }
    return [404, {}];
  });

  const client = createKlockClient({ baseUrl: `${origin}${root}` });
  const res = await signIn(client, 'ada@acme.example', 'pw');
  assert.deepEqual(res, { status: 'mfa_required', mfaTicket: 'mfa-123' });

  const reg = await signUp(client, 'ada@acme.example', 'pw');
  assert.equal(reg.enrollmentToken, 'enroll-xyz');

  const brokers = await listBrokers(client);
  assert.equal(brokers.brokers[0].slug, 'google');
  assert.equal(
    brokerStartUrl(`${origin}${root}`, 'google', '/dashboard'),
    `${origin}${root}/auth/broker/google/start?returnTo=%2Fdashboard`,
  );

  const codes = await regenerateBackupCodes(client, '123456');
  assert.deepEqual(codes.backupCodes, ['code-1', 'code-2']);
  await challengeEmailOtp(client);

  const bytes = new Uint8Array([0, 255, 16, 42, 199]);
  assert.deepEqual(base64UrlToBytes(bytesToBase64Url(bytes)), bytes);
});
