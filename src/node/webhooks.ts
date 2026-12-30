import type { ExpressLikeRequest, ExpressLikeResponse, NextFunction } from './middleware.js';

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const MAX_WEBHOOK_BODY_BYTES = 1 << 20;

export type WebhookErrorCode =
  | 'missing_signature'
  | 'invalid_signature'
  | 'expired_signature'
  | 'invalid_payload';

export class KlockWebhookError extends Error {
  readonly code: WebhookErrorCode;

  constructor(code: WebhookErrorCode, message?: string) {
    super(message ?? code);
    this.name = 'KlockWebhookError';
    this.code = code;
  }
}

export type WebhookVerifyOptions = {
  /** Maximum allowed signature age in seconds (defaults to 300; must be > 0). */
  toleranceSeconds?: number;
  /** Current timestamp override in milliseconds for deterministic testing. */
  nowMs?: number;
};

export type PreTokenPayload = {
  tenant: string;
  user_id: string;
  session_id: string;
  issued_at: string;
};

function toBytes(payload: string | ArrayBufferView): Uint8Array<ArrayBuffer> {
  if (typeof payload === 'string') {
    return new TextEncoder().encode(payload);
  }
  const view = new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy;
}

function decodeHex(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Verifies Klock's `X-Klock-Signature: t=<unix>,v1=<hex>` HMAC-SHA256 signature.
 */
export async function verifyWebhookSignature(
  payload: string | ArrayBufferView,
  header: string | null | undefined,
  secret: string,
  options: WebhookVerifyOptions = {},
): Promise<void> {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new KlockWebhookError('invalid_signature', 'webhook secret must be a non-empty string');
  }
  if (typeof payload !== 'string' && !ArrayBuffer.isView(payload)) {
    throw new KlockWebhookError('invalid_payload', 'webhook payload must be a raw string, Buffer, or Uint8Array');
  }
  if (!header) {
    throw new KlockWebhookError('missing_signature', 'missing X-Klock-Signature header');
  }

  let tsStr = '';
  let sigHex = '';
  for (const part of header.split(',')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === 't') tsStr = v;
    else if (k === 'v1') sigHex = v;
  }

  if (!tsStr || !sigHex || !/^-?\d+$/.test(tsStr)) {
    throw new KlockWebhookError('invalid_signature', 'malformed X-Klock-Signature header');
  }

  const ts = Number.parseInt(tsStr, 10);
  if (!Number.isSafeInteger(ts)) {
    throw new KlockWebhookError('invalid_signature', 'invalid signature timestamp');
  }

  const tolerance =
    options.toleranceSeconds === undefined ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS : options.toleranceSeconds;
  if (typeof tolerance !== 'number' || !Number.isFinite(tolerance) || tolerance <= 0) {
    throw new KlockWebhookError('invalid_signature', 'toleranceSeconds must be a positive number');
  }
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const age = nowSec - ts;
  if (age < -tolerance || age > tolerance) {
    throw new KlockWebhookError('expired_signature', 'expired X-Klock-Signature timestamp');
  }

  const gotMac = decodeHex(sigHex);
  if (!gotMac || gotMac.byteLength !== 32) {
    throw new KlockWebhookError('invalid_signature', 'invalid X-Klock-Signature digest');
  }

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );

  const prefix = new TextEncoder().encode(`${tsStr}.`);
  const bodyBytes = toBytes(payload);
  const signedInput = new Uint8Array(prefix.byteLength + bodyBytes.byteLength);
  signedInput.set(prefix, 0);
  signedInput.set(bodyBytes, prefix.byteLength);

  const expectedMac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, signedInput));
  if (!constantTimeEqual(gotMac, expectedMac)) {
    throw new KlockWebhookError('invalid_signature', 'X-Klock-Signature mismatch');
  }
}

/**
 * Verifies `X-Klock-Signature` and parses Klock's pre-token webhook JSON body.
 */
export async function parsePreTokenWebhook(
  payload: string | ArrayBufferView,
  header: string | null | undefined,
  secret: string,
  options?: WebhookVerifyOptions,
): Promise<PreTokenPayload> {
  await verifyWebhookSignature(payload, header, secret, options);
  const text = typeof payload === 'string' ? payload : new TextDecoder().decode(toBytes(payload));
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new KlockWebhookError('invalid_payload', 'invalid pre-token JSON payload');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new KlockWebhookError('invalid_payload', 'pre-token payload must be an object');
  }
  const p = parsed as Record<string, unknown>;
  if (
    typeof p.tenant !== 'string' ||
    p.tenant === '' ||
    typeof p.user_id !== 'string' ||
    p.user_id === '' ||
    typeof p.session_id !== 'string' ||
    p.session_id === '' ||
    typeof p.issued_at !== 'string' ||
    p.issued_at === ''
  ) {
    throw new KlockWebhookError('invalid_payload', 'missing required pre-token payload fields');
  }
  return {
    tenant: p.tenant,
    user_id: p.user_id,
    session_id: p.session_id,
    issued_at: p.issued_at,
  };
}

function sendJson(res: ExpressLikeResponse, status: number, body: Record<string, unknown>): void {
  res.statusCode = status;
  if (typeof res.setHeader === 'function') {
    res.setHeader('Content-Type', 'application/json');
  }
  const serialized = JSON.stringify(body);
  if (typeof res.end === 'function') {
    res.end(serialized);
  } else if (typeof res.send === 'function') {
    res.send(serialized);
  }
}

async function readRawBody(req: ExpressLikeRequest): Promise<string | ArrayBufferView> {
  if (typeof req.rawBody === 'string' || ArrayBuffer.isView(req.rawBody)) {
    if (toBytes(req.rawBody).byteLength > MAX_WEBHOOK_BODY_BYTES) {
      throw new KlockWebhookError('invalid_payload', 'payload too large');
    }
    return req.rawBody;
  }
  if (typeof req.body === 'string' || ArrayBuffer.isView(req.body)) {
    if (toBytes(req.body).byteLength > MAX_WEBHOOK_BODY_BYTES) {
      throw new KlockWebhookError('invalid_payload', 'payload too large');
    }
    return req.body;
  }
  if (Symbol.asyncIterator in req && typeof req[Symbol.asyncIterator] === 'function') {
    const chunks: Uint8Array[] = [];
    let total = 0;
    for await (const chunk of req as AsyncIterable<string | ArrayBufferView>) {
      const bytes = toBytes(chunk);
      total += bytes.byteLength;
      if (total > MAX_WEBHOOK_BODY_BYTES) {
        throw new KlockWebhookError('invalid_payload', 'payload too large');
      }
      chunks.push(bytes);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }
  throw new KlockWebhookError(
    'invalid_payload',
    'raw request body (string, Buffer, Uint8Array, or stream) is required',
  );
}

/**
 * Node HTTP / Express middleware for handling Klock pre-token webhooks.
 * Returning `false` or throwing from `handler` responds with `403 {"code":"forbidden"}`.
 */
export function preTokenWebhookMiddleware(
  secret: string,
  handler: (payload: PreTokenPayload) => Promise<void | boolean> | void | boolean,
  options?: WebhookVerifyOptions,
): (req: ExpressLikeRequest, res: ExpressLikeResponse, next?: NextFunction) => Promise<void> {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new TypeError('Webhook secret must be a non-empty string');
  }
  if (
    options?.toleranceSeconds !== undefined &&
    (typeof options.toleranceSeconds !== 'number' ||
      !Number.isFinite(options.toleranceSeconds) ||
      options.toleranceSeconds <= 0)
  ) {
    throw new RangeError('Webhook toleranceSeconds must be a positive number');
  }
  return async (req, res) => {
    if (req.method && req.method.toUpperCase() !== 'POST') {
      res.statusCode = 405;
      res.end?.();
      return;
    }

    let rawBody: string | ArrayBufferView;
    try {
      rawBody = await readRawBody(req);
    } catch {
      sendJson(res, 400, { code: 'invalid_payload' });
      return;
    }

    const sigHeader = req.headers?.['x-klock-signature'];
    const headerValue = Array.isArray(sigHeader) ? sigHeader[0] : sigHeader;

    let payload: PreTokenPayload;
    try {
      payload = await parsePreTokenWebhook(rawBody, headerValue, secret, options);
    } catch (err) {
      if (err instanceof KlockWebhookError && err.code !== 'invalid_payload') {
        sendJson(res, 401, { code: 'invalid_signature' });
      } else {
        sendJson(res, 400, { code: 'invalid_payload' });
      }
      return;
    }

    try {
      const result = await handler(payload);
      if (result === false) {
        sendJson(res, 403, { code: 'forbidden' });
        return;
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 403, { code: 'forbidden' });
    }
  };
}
