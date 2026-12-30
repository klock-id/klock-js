const DEFAULT_AUDIENCE = 'klock';
const DEFAULT_TTL_MS = 60 * 60 * 1000;
const UNKNOWN_KID_THROTTLE_MS = 10 * 1000;
const MAX_JWKS_BYTES = 1 << 20;
const MAX_TOKEN_LIFETIME_SECONDS = 600;
const SDK_HEADER_VALUE = 'klock-js/0.4.0; node';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUIDV7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const NIL_UUID = '00000000-0000-0000-0000-000000000000';
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export type SessionClaims = {
  sub: string;
  jti: string;
  iss: string;
  aud: string[];
  exp: number;
  iat: number;
  tid: string;
  sid: string;
  org_id?: string;
  roles: string[];
  permissions: string[];
  amr: string[];
  auth_time: number;
};

export type VerifierOptions = {
  /** Expected JWT audience claim (defaults to "klock"). */
  audience?: string;
  /** Expected JWT issuer (defaults to jwksURL without "/.well-known/jwks.json"). */
  issuer?: string;
  /** Tenant ID sent as X-Klock-Tenant on JWKS fetches for custom domains. */
  tenant?: string;
  /** Clock-skew leeway in seconds for exp/iat checks (defaults to 0). */
  leewaySeconds?: number;
  /** JWKS cache TTL in milliseconds (defaults to 1 hour). */
  ttlMs?: number;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof globalThis.fetch;
  /** Invoked at most once per verifier when Klock returns X-Klock-SDK-Warning. */
  onWarning?: (message: string) => void;
};

export type KlockAuthErrorCode = 'unauthorized' | 'forbidden' | 'step_up_required';

export class KlockAuthError extends Error {
  readonly status: number;
  readonly code: KlockAuthErrorCode;

  constructor(status: number, code: KlockAuthErrorCode, message?: string) {
    super(message ?? code);
    this.name = 'KlockAuthError';
    this.status = status;
    this.code = code;
  }
}

type SupportedAlg = 'EdDSA' | 'RS256';

type CachedKey = {
  alg: SupportedAlg;
  key: CryptoKey;
};

type RawJWK = {
  kid?: unknown;
  kty?: unknown;
  alg?: unknown;
  use?: unknown;
  key_ops?: unknown;
  crv?: unknown;
  x?: unknown;
  n?: unknown;
  e?: unknown;
};

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
}

function validateJwksUrl(jwksURL: string): URL {
  const parsed = new URL(jwksURL);
  if (!parsed.hostname || parsed.username || parsed.password || parsed.hash) {
    throw new TypeError('Invalid JWKS URL');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new TypeError('JWKS URL must use https (or http for localhost/loopback)');
  }
  return parsed;
}

function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_RE.test(input) || input.length % 4 === 1) {
    throw new KlockAuthError(401, 'unauthorized', 'invalid base64url encoding');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new KlockAuthError(401, 'unauthorized', 'invalid base64url encoding');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJsonSegment(segment: string): Record<string, unknown> {
  try {
    const bytes = decodeBase64Url(segment);
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid JWT segment');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof KlockAuthError) throw err;
    throw new KlockAuthError(401, 'unauthorized', 'malformed JWT JSON');
  }
}

function isNonNilUUID(value: unknown): value is string {
  return typeof value === 'string' && UUID_RE.test(value) && value.toLowerCase() !== NIL_UUID;
}

function isUUIDv7(value: unknown): value is string {
  return typeof value === 'string' && UUIDV7_RE.test(value);
}

function parseStringArray(value: unknown, field: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new KlockAuthError(401, 'unauthorized', `invalid ${field} claim`);
  }
  return [...value];
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const rawLength = res.headers.get('content-length');
  if (rawLength !== null) {
    const trimmed = rawLength.trim();
    if (!/^\d+$/.test(trimmed) || Number(trimmed) > maxBytes) {
      await res.body?.cancel().catch(() => undefined);
      throw new KlockAuthError(401, 'unauthorized', 'JWKS response exceeds maximum size');
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new KlockAuthError(401, 'unauthorized', 'JWKS response exceeds maximum size');
          }
          chunks.push(value);
        }
      }
    } catch (err) {
      if (err instanceof KlockAuthError) throw err;
      throw new KlockAuthError(401, 'unauthorized', 'failed to read JWKS response');
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(merged);
  }

  let bodyText: string;
  try {
    bodyText = await res.text();
  } catch {
    throw new KlockAuthError(401, 'unauthorized', 'failed to read JWKS response');
  }
  if (new TextEncoder().encode(bodyText).byteLength > maxBytes) {
    throw new KlockAuthError(401, 'unauthorized', 'JWKS response exceeds maximum size');
  }
  return bodyText;
}

async function decodeJWK(raw: RawJWK): Promise<[string, CachedKey] | null> {
  if (typeof raw.kid !== 'string' || raw.kid === '') return null;
  if (raw.use !== undefined && raw.use !== 'sig') return null;
  if (raw.key_ops !== undefined) {
    if (!Array.isArray(raw.key_ops) || !raw.key_ops.includes('verify')) {
      return null;
    }
  }

  if (raw.kty === 'OKP' && raw.crv === 'Ed25519') {
    if (raw.alg !== undefined && raw.alg !== 'EdDSA') return null;
    if (typeof raw.x !== 'string' || raw.x === '') return null;
    try {
      const key = await globalThis.crypto.subtle.importKey(
        'jwk',
        { kty: 'OKP', crv: 'Ed25519', x: raw.x, ext: true },
        { name: 'Ed25519' },
        false,
        ['verify'],
      );
      return [raw.kid, { alg: 'EdDSA', key }];
    } catch {
      return null;
    }
  }

  if (raw.kty === 'RSA') {
    if (raw.alg !== undefined && raw.alg !== 'RS256') return null;
    if (typeof raw.n !== 'string' || typeof raw.e !== 'string' || raw.n === '' || raw.e === '') {
      return null;
    }
    try {
      const modulus = decodeBase64Url(raw.n);
      if (modulus.byteLength < 256) return null; // Require >= 2048-bit RSA
      const key = await globalThis.crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: raw.n, e: raw.e, alg: 'RS256', ext: true },
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      return [raw.kid, { alg: 'RS256', key }];
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * Local Ed25519 / RS256 JWKS verifier for Klock session access tokens.
 * Create one instance at startup and reuse it across requests to share its key cache.
 */
export class KlockVerifier {
  readonly jwksURL: string;
  readonly issuer: string;
  readonly audience: string;

  private readonly tenant?: string;
  private readonly leewaySeconds: number;
  private readonly ttlMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly onWarning?: (message: string) => void;

  private warned = false;
  private keys = new Map<string, CachedKey>();
  private etag = '';
  private expiresAt = 0;
  private nextRefreshAt = 0;
  private loadingPromise: Promise<void> | null = null;

  constructor(jwksURL: string, options: VerifierOptions = {}) {
    validateJwksUrl(jwksURL);
    this.jwksURL = jwksURL;
    this.issuer = options.issuer ?? jwksURL.replace(/\/\.well-known\/jwks\.json$/, '');
    this.audience = options.audience && options.audience !== '' ? options.audience : DEFAULT_AUDIENCE;
    this.tenant = options.tenant;
    this.leewaySeconds = options.leewaySeconds && options.leewaySeconds > 0 ? options.leewaySeconds : 0;
    this.ttlMs = options.ttlMs && options.ttlMs > 0 ? options.ttlMs : DEFAULT_TTL_MS;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    this.onWarning = options.onWarning;
  }

  async verifyToken(rawToken: string): Promise<SessionClaims> {
    if (typeof rawToken !== 'string' || rawToken === '') {
      throw new KlockAuthError(401, 'unauthorized', 'missing token');
    }
    const parts = rawToken.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new KlockAuthError(401, 'unauthorized', 'malformed JWT');
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const header = decodeJsonSegment(headerB64);

    if (header.crit !== undefined) {
      throw new KlockAuthError(401, 'unauthorized', 'unsupported crit header');
    }
    const alg = header.alg;
    const kid = header.kid;
    if ((alg !== 'EdDSA' && alg !== 'RS256') || typeof kid !== 'string' || kid === '') {
      throw new KlockAuthError(401, 'unauthorized', 'unsupported JWT header');
    }

    const cachedKey = await this.lookupKey(kid);
    if (!cachedKey || cachedKey.alg !== alg) {
      throw new KlockAuthError(401, 'unauthorized', 'unknown or mismatched signing key');
    }

    const signature = decodeBase64Url(sigB64);
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const algorithm = alg === 'EdDSA' ? { name: 'Ed25519' } : { name: 'RSASSA-PKCS1-v1_5' };

    let valid: boolean;
    try {
      valid = await globalThis.crypto.subtle.verify(algorithm, cachedKey.key, signature, signingInput);
    } catch {
      throw new KlockAuthError(401, 'unauthorized', 'invalid token signature');
    }
    if (!valid) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid token signature');
    }

    const payload = decodeJsonSegment(payloadB64);
    return this.validateClaims(payload);
  }

  private validateClaims(payload: Record<string, unknown>): SessionClaims {
    if (payload.iss !== this.issuer) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid issuer');
    }
    const aud = Array.isArray(payload.aud)
      ? payload.aud
      : typeof payload.aud === 'string'
        ? [payload.aud]
        : null;
    if (!aud || aud.some((a) => typeof a !== 'string') || !aud.includes(this.audience)) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid audience');
    }

    const exp = payload.exp;
    const iat = payload.iat;
    if (typeof exp !== 'number' || !Number.isFinite(exp) || typeof iat !== 'number' || !Number.isFinite(iat)) {
      throw new KlockAuthError(401, 'unauthorized', 'missing exp or iat');
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec > exp + this.leewaySeconds) {
      throw new KlockAuthError(401, 'unauthorized', 'token expired');
    }
    if (iat > nowSec + this.leewaySeconds) {
      throw new KlockAuthError(401, 'unauthorized', 'token issued in the future');
    }
    if (exp <= iat || exp - iat > MAX_TOKEN_LIFETIME_SECONDS) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid token lifetime');
    }

    if (!isNonNilUUID(payload.sub) || !isNonNilUUID(payload.tid) || !isNonNilUUID(payload.sid)) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid subject, tenant, or session ID');
    }
    if (!isUUIDv7(payload.jti)) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid jti');
    }
    if (payload.org_id !== undefined && !isNonNilUUID(payload.org_id)) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid org_id');
    }

    const authTime = payload.auth_time;
    if (typeof authTime !== 'number' || !Number.isInteger(authTime) || authTime < 0 || authTime > iat) {
      throw new KlockAuthError(401, 'unauthorized', 'invalid auth_time');
    }

    const roles = parseStringArray(payload.roles, 'roles');
    const permissions = parseStringArray(payload.permissions, 'permissions');
    const amr = parseStringArray(payload.amr, 'amr');

    return {
      sub: payload.sub,
      jti: payload.jti,
      iss: payload.iss,
      aud: aud as string[],
      exp,
      iat,
      tid: payload.tid,
      sid: payload.sid,
      ...(payload.org_id !== undefined ? { org_id: payload.org_id } : {}),
      roles,
      permissions,
      amr,
      auth_time: authTime,
    };
  }

  private async lookupKey(kid: string): Promise<CachedKey | undefined> {
    const now = Date.now();
    const fresh = now < this.expiresAt;
    const existing = this.keys.get(kid);
    if (fresh && existing) {
      return existing;
    }

    if (!this.loadingPromise && now >= this.nextRefreshAt) {
      this.nextRefreshAt = now + UNKNOWN_KID_THROTTLE_MS;
      this.loadingPromise = this.refreshKeys(kid, !fresh, now).finally(() => {
        this.loadingPromise = null;
      });
    }

    // Warm cache miss rejects without blocking on the network.
    if (fresh || !this.loadingPromise) {
      return undefined;
    }

    await this.loadingPromise;
    if (Date.now() >= this.expiresAt) {
      return undefined;
    }
    return this.keys.get(kid);
  }

  private async refreshKeys(requestedKid: string, cold: boolean, now: number): Promise<void> {
    const headers: Record<string, string> = {
      'Cache-Control': 'no-cache',
      'X-Klock-SDK': SDK_HEADER_VALUE,
    };
    if (this.tenant) {
      headers['X-Klock-Tenant'] = this.tenant;
    }
    if (this.etag) {
      headers['If-None-Match'] = this.etag;
    }

    let res: Response;
    try {
      res = await this.fetchImpl(this.jwksURL, {
        method: 'GET',
        headers,
        redirect: 'manual',
      });
    } catch {
      return;
    }

    const warning = res.headers.get('X-Klock-SDK-Warning');
    if (warning && !this.warned && this.onWarning) {
      this.warned = true;
      this.onWarning(warning);
    }

    if (res.status === 304) {
      await res.body?.cancel().catch(() => undefined);
      if (this.etag) {
        this.expiresAt = now + this.ttlMs;
        if (cold && this.keys.has(requestedKid)) {
          this.nextRefreshAt = 0;
        }
      }
      return;
    }

    if (res.status !== 200) {
      await res.body?.cancel().catch(() => undefined);
      return;
    }

    let bodyText: string;
    try {
      bodyText = await readBoundedText(res, MAX_JWKS_BYTES);
    } catch {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || !Array.isArray((parsed as { keys?: unknown }).keys)) {
      return;
    }

    const rawKeys = (parsed as { keys: RawJWK[] }).keys;
    const nextKeys = new Map<string, CachedKey>();
    for (const raw of rawKeys) {
      if (typeof raw?.kid === 'string' && nextKeys.has(raw.kid)) {
        return; // Duplicate kid invalidates the set
      }
      const decoded = await decodeJWK(raw);
      if (decoded) {
        nextKeys.set(decoded[0], decoded[1]);
      }
    }

    this.keys = nextKeys;
    this.etag = res.headers.get('ETag') ?? '';
    this.expiresAt = now + this.ttlMs;
    if (cold && this.keys.has(requestedKid)) {
      this.nextRefreshAt = 0;
    }
  }
}

export function createVerifier(jwksURL: string, options?: VerifierOptions): KlockVerifier {
  return new KlockVerifier(jwksURL, options);
}
