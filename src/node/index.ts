export {
  KlockAuthError,
  KlockVerifier,
  createVerifier,
  type KlockAuthErrorCode,
  type SessionClaims,
  type VerifierOptions,
} from './jwks.js';

export {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  KlockWebhookError,
  parsePreTokenWebhook,
  preTokenWebhookMiddleware,
  verifyWebhookSignature,
  type PreTokenPayload,
  type WebhookErrorCode,
  type WebhookVerifyOptions,
} from './webhooks.js';

export {
  authenticateRequest,
  extractBearerToken,
  fastifyAuth,
  hasAllPermissions,
  hasAnyPermission,
  hasOrg,
  hasPermission,
  hasRecentAuth,
  hasRole,
  optionalAuth,
  requireAllPermissions,
  requireAnyPermission,
  requireAuth,
  requireOrg,
  requirePermission,
  requireRole,
  requireStepUpAuth,
  type ExpressLikeRequest,
  type ExpressLikeResponse,
  type ExpressMiddleware,
  type FastifyLikeReply,
  type NextFunction,
} from './middleware.js';

export { createAdminClient, type AdminClientOptions } from './admin.js';
