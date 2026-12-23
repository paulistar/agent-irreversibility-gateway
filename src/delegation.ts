import { DelegationContext } from './types.js';

const UNTRUSTED_IDENTITY_FIELDS = [
  'tenantId',
  'tenant_id',
  'userId',
  'user_id',
  'organizationId',
  'organization_id',
  'accountId',
  'account_id',
] as const;

export interface DelegationCheckResult {
  allowed: boolean;
  reason?: string;
  effectiveScopes: string[];
  sanitizedArgs: Record<string, unknown>;
}

export type TenantArgPolicy = 'reject' | 'strip';

export function computeNarrowedScopes(ctx: DelegationContext): string[] {
  const taskSet = new Set(ctx.allowedScopes);
  if (!ctx.parentScopes) {
    return [...taskSet];
  }
  const parentSet = new Set(ctx.parentScopes);
  return [...taskSet].filter((scope) => parentSet.has(scope));
}

export async function validateDelegationAndArgs(
  ctx: DelegationContext,
  requiredScope: string,
  args: Record<string, unknown>,
  options: {
    nowMs?: number;
    expectedAudience?: string;
    tenantArgPolicy?: TenantArgPolicy;
  } = {}
): Promise<DelegationCheckResult> {
  const nowMs = options.nowMs ?? Date.now();

  if (ctx.expiresAtMs <= nowMs) {
    return {
      allowed: false,
      reason: 'TASK_CREDENTIAL_EXPIRED',
      effectiveScopes: [],
      sanitizedArgs: {},
    };
  }

  if (options.expectedAudience && ctx.audience !== options.expectedAudience) {
    return {
      allowed: false,
      reason: 'AUDIENCE_MISMATCH',
      effectiveScopes: [],
      sanitizedArgs: {},
    };
  }

  if (ctx.isRevoked && (await ctx.isRevoked())) {
    return {
      allowed: false,
      reason: 'TASK_OR_PRINCIPAL_REVOKED',
      effectiveScopes: [],
      sanitizedArgs: {},
    };
  }

  const effectiveScopes = computeNarrowedScopes(ctx);
  if (!effectiveScopes.includes(requiredScope)) {
    return {
      allowed: false,
      reason: `INSUFFICIENT_DELEGATED_SCOPE:${requiredScope}`,
      effectiveScopes,
      sanitizedArgs: {},
    };
  }

  const policy = options.tenantArgPolicy ?? 'reject';
  const sanitizedArgs: Record<string, unknown> = { ...args };

  for (const field of UNTRUSTED_IDENTITY_FIELDS) {
    if (field in sanitizedArgs) {
      if (policy === 'reject') {
        return {
          allowed: false,
          reason: `UNTRUSTED_IDENTITY_ARG:${field}`,
          effectiveScopes,
          sanitizedArgs: {},
        };
      }
      delete sanitizedArgs[field];
    }
  }

  return {
    allowed: true,
    effectiveScopes,
    sanitizedArgs,
  };
}
