import { KlockAuthError, KlockVerifier, type SessionClaims, type VerifierOptions } from './jwks.js';

export type ExpressLikeRequest = {
  method?: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
  rawBody?: unknown;
  klock?: SessionClaims;
  [Symbol.asyncIterator]?: () => AsyncIterator<string | ArrayBufferView>;
};

export type ExpressLikeResponse = {
  statusCode?: number;
  setHeader?: (name: string, value: string) => unknown;
  end?: (chunk?: string) => unknown;
  send?: (body?: unknown) => unknown;
  status?: (code: number) => ExpressLikeResponse;
  json?: (body: unknown) => unknown;
};

export type NextFunction = (err?: unknown) => void;

export type ExpressMiddleware = (
  req: ExpressLikeRequest,
  res: ExpressLikeResponse,
  next: NextFunction,
) => Promise<void> | void;

export function hasRole(claims: SessionClaims | undefined, role: string): boolean {
  return Boolean(claims && role !== '' && claims.roles.includes(role));
}

export function hasPermission(claims: SessionClaims | undefined, permission: string): boolean {
  return Boolean(claims && permission !== '' && claims.permissions.includes(permission));
}

export function hasAnyPermission(claims: SessionClaims | undefined, permissions: readonly string[]): boolean {
  return Boolean(claims && permissions.some((p) => p !== '' && claims.permissions.includes(p)));
}

export function hasAllPermissions(claims: SessionClaims | undefined, permissions: readonly string[]): boolean {
  if (!claims || permissions.length === 0) return false;
  return permissions.every((p) => p !== '' && claims.permissions.includes(p));
}

export function hasOrg(claims: SessionClaims | undefined, orgId: string): boolean {
  return Boolean(claims && orgId !== '' && claims.org_id === orgId);
}

const DEFAULT_AUTH_TIME_SKEW_SECONDS = 30;

export function hasRecentAuth(
  claims: SessionClaims | undefined,
  maxAgeSeconds: number,
  nowMs: number = Date.now(),
  clockSkewSeconds: number = DEFAULT_AUTH_TIME_SKEW_SECONDS,
): boolean {
  if (
    !claims ||
    !Number.isFinite(claims.auth_time) ||
    claims.auth_time <= 0 ||
    !Number.isFinite(maxAgeSeconds) ||
    maxAgeSeconds <= 0 ||
    !Number.isFinite(clockSkewSeconds) ||
    clockSkewSeconds < 0
  ) {
    return false;
  }
  const nowSec = Math.floor(nowMs / 1000);
  const age = nowSec - claims.auth_time;
  return age >= -clockSkewSeconds && age < maxAgeSeconds;
}

export function extractBearerToken(authHeader: string | string[] | null | undefined): string | null {
  if (authHeader === undefined || authHeader === null) return null;
  if (Array.isArray(authHeader)) {
    if (authHeader.length !== 1) return null;
    authHeader = authHeader[0];
  }
  const space = authHeader.indexOf(' ');
  if (space <= 0) return null;
  const scheme = authHeader.slice(0, space);
  const token = authHeader.slice(space + 1);
  if (scheme.toLowerCase() !== 'bearer' || token === '') return null;
  return token;
}

/**
 * Authenticates a Web Standard `Request` (Next.js App Router, Hono, Cloudflare Workers, Bun, Deno).
 */
export async function authenticateRequest(request: Request, verifier: KlockVerifier): Promise<SessionClaims> {
  const token = extractBearerToken(request.headers.get('authorization'));
  if (!token) {
    throw new KlockAuthError(401, 'unauthorized', 'missing bearer token');
  }
  return verifier.verifyToken(token);
}

function writeAuthError(res: ExpressLikeResponse, status: number, code: string): void {
  res.statusCode = status;
  if (typeof res.setHeader === 'function') {
    res.setHeader('Content-Type', 'application/json');
  }
  const payload = JSON.stringify({ code });
  if (typeof res.end === 'function') {
    res.end(payload);
  } else if (typeof res.send === 'function') {
    res.send(payload);
  }
}

function resolveVerifier(verifierOrUrl: KlockVerifier | string, options?: VerifierOptions): KlockVerifier {
  return typeof verifierOrUrl === 'string' ? new KlockVerifier(verifierOrUrl, options) : verifierOrUrl;
}

function authMiddleware(
  verifierOrUrl: KlockVerifier | string,
  required: boolean,
  options?: VerifierOptions,
): ExpressMiddleware {
  const verifier = resolveVerifier(verifierOrUrl, options);
  return async (req, res, next) => {
    const authHeader = req.headers?.authorization ?? req.headers?.Authorization;
    if (authHeader === undefined && !required) {
      next();
      return;
    }
    const token = extractBearerToken(authHeader);
    if (!token) {
      writeAuthError(res, 401, 'unauthorized');
      return;
    }
    try {
      req.klock = await verifier.verifyToken(token);
      next();
    } catch {
      writeAuthError(res, 401, 'unauthorized');
    }
  };
}

export function requireAuth(verifierOrUrl: KlockVerifier | string, options?: VerifierOptions): ExpressMiddleware {
  return authMiddleware(verifierOrUrl, true, options);
}

export function optionalAuth(verifierOrUrl: KlockVerifier | string, options?: VerifierOptions): ExpressMiddleware {
  return authMiddleware(verifierOrUrl, false, options);
}

function guardMiddleware(
  predicate: (claims: SessionClaims | undefined) => boolean,
  code: 'forbidden' | 'step_up_required' = 'forbidden',
): ExpressMiddleware {
  return (req, res, next) => {
    if (!req.klock) {
      writeAuthError(res, 401, 'unauthorized');
      return;
    }
    if (!predicate(req.klock)) {
      writeAuthError(res, 403, code);
      return;
    }
    next();
  };
}

export function requireRole(role: string): ExpressMiddleware {
  return guardMiddleware((c) => hasRole(c, role));
}

export function requirePermission(permission: string): ExpressMiddleware {
  return guardMiddleware((c) => hasPermission(c, permission));
}

export function requireAnyPermission(...permissions: string[]): ExpressMiddleware {
  return guardMiddleware((c) => hasAnyPermission(c, permissions));
}

export function requireAllPermissions(...permissions: string[]): ExpressMiddleware {
  return guardMiddleware((c) => hasAllPermissions(c, permissions));
}

export function requireOrg(orgId: string): ExpressMiddleware {
  return guardMiddleware((c) => hasOrg(c, orgId));
}

export function requireStepUpAuth(maxAgeSeconds: number): ExpressMiddleware {
  return guardMiddleware((c) => hasRecentAuth(c, maxAgeSeconds), 'step_up_required');
}

export type FastifyLikeReply = {
  code: (statusCode: number) => { send: (payload: unknown) => unknown };
};

/**
 * Fastify `preHandler` hook that verifies the Bearer access token and attaches `request.klock`.
 */
export function fastifyAuth(
  verifierOrUrl: KlockVerifier | string,
  options?: VerifierOptions & { optional?: boolean },
): (request: ExpressLikeRequest, reply: FastifyLikeReply) => Promise<void> {
  const verifier = resolveVerifier(verifierOrUrl, options);
  const optional = options?.optional ?? false;
  return async (request, reply) => {
    const authHeader = request.headers?.authorization ?? request.headers?.Authorization;
    if (authHeader === undefined && optional) {
      return;
    }
    const token = extractBearerToken(authHeader);
    if (!token) {
      await reply.code(401).send({ code: 'unauthorized' });
      return;
    }
    try {
      request.klock = await verifier.verifyToken(token);
    } catch {
      await reply.code(401).send({ code: 'unauthorized' });
    }
  };
}
