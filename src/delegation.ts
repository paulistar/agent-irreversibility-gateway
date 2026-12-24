import { DelegationContext } from './types.js';

const UNTRUSTED_IDENTITY_FIELDS = new Set<string>([
  'tenantId',
  'tenant_id',
  'userId',
  'user_id',
  'organizationId',
  'organization_id',
  'accountId',
  'account_id',
]);

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export interface DelegationCheckResult {
  allowed: boolean;
  reason?: string;
  effectiveScopes: string[];
  sanitizedArgs: Record<string, unknown>;
}

export type TenantArgPolicy = 'reject' | 'strip';

function sanitizeValue(
  value: unknown,
  policy: TenantArgPolicy,
  depth = 0,
  seen = new WeakSet<object>()
): { ok: true; value: unknown } | { ok: false; reason: string } {
  if (depth > 32) {
    return { ok: false, reason: 'ARGS_MAX_DEPTH_EXCEEDED' };
  }
  if (value === null || typeof value !== 'object') {
    return { ok: true, value };
  }
  if (value instanceof Date || value instanceof RegExp) {
    return { ok: true, value };
  }
  if (seen.has(value)) {
    return { ok: false, reason: 'ARGS_CIRCULAR_REFERENCE' };
  }
  seen.add(value);

  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      const res = sanitizeValue(item, policy, depth + 1, seen);
      if (!res.ok) return res;
      out.push(res.value);
    }
    return { ok: true, value: out };
  }

  const out: Record<string, unknown> = {};
  const ownNames = Object.getOwnPropertyNames(value);
  for (const key of ownNames) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      return { ok: false, reason: `UNTRUSTED_IDENTITY_ARG:${key}` };
    }
    if (!Object.prototype.propertyIsEnumerable.call(value, key)) {
      continue;
    }
    if (UNTRUSTED_IDENTITY_FIELDS.has(key)) {
      if (policy === 'reject') {
        return { ok: false, reason: `UNTRUSTED_IDENTITY_ARG:${key}` };
      }
      continue;
    }
    const rawProp = (value as Record<string, unknown>)[key];
    const res = sanitizeValue(rawProp, policy, depth + 1, seen);
    if (!res.ok) return res;
    Object.defineProperty(out, key, {
      value: res.value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return { ok: true, value: out };
}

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

  if (!Number.isFinite(ctx.expiresAtMs) || ctx.expiresAtMs <= nowMs) {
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
  const sanitized = sanitizeValue(args, policy);
  if (!sanitized.ok) {
    return {
      allowed: false,
      reason: sanitized.reason,
      effectiveScopes,
      sanitizedArgs: {},
    };
  }

  return {
    allowed: true,
    effectiveScopes,
    sanitizedArgs: sanitized.value as Record<string, unknown>,
  };
}
