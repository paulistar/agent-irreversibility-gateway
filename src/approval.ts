import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { ReversibilityTier } from './types.js';

const FORBIDDEN_CANONICAL_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function canonicalJsonString(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('CANONICAL_JSON_NON_FINITE_NUMBER');
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === 'bigint' || typeof value === 'undefined' || typeof value === 'function' || typeof value === 'symbol') {
    throw new Error(`CANONICAL_JSON_UNSUPPORTED_TYPE:${typeof value}`);
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new Error('CANONICAL_JSON_INVALID_DATE');
    }
    return JSON.stringify(value.toISOString());
  }
  if (value instanceof Map || value instanceof Set || value instanceof RegExp) {
    throw new Error('CANONICAL_JSON_UNSUPPORTED_OBJECT');
  }

  if (seen.has(value)) {
    throw new Error('CANONICAL_JSON_CIRCULAR_REFERENCE');
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      const items = value.map((item) => canonicalJsonString(item, seen));
      return `[${items.join(',')}]`;
    }
    const obj = value as Record<string, unknown>;
    const ownNames = Object.getOwnPropertyNames(obj);
    for (const k of ownNames) {
      if (FORBIDDEN_CANONICAL_KEYS.has(k)) {
        throw new Error(`CANONICAL_JSON_FORBIDDEN_KEY:${k}`);
      }
    }
    const entries = Object.keys(obj)
      .sort()
      .filter((k) => obj[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJsonString(obj[k], seen)}`);
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function computePayloadHash(
  tenantId: string,
  toolName: string,
  args: Record<string, unknown>,
  amountCents?: number
): string {
  const payload =
    amountCents !== undefined
      ? { tenantId, toolName, args, amountCents }
      : { tenantId, toolName, args };
  const canonical = canonicalJsonString(payload);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export interface ApprovalRecord {
  approvalId: string;
  tenantId: string;
  agentId: string;
  toolName: string;
  tier: ReversibilityTier;
  payloadHash: string;
  approvedBy: string;
  approvedAtMs: number;
  expiresAtMs: number;
  usedAtMs?: number;
}

export interface ApprovalVerificationResult {
  valid: boolean;
  reason?: string;
  approval?: ApprovalRecord;
}

export class PayloadApprovalStore {
  private readonly records = new Map<string, ApprovalRecord>();
  private readonly hourlyCount = new Map<string, number[]>();

  constructor(
    private readonly options: {
      maxHighTierApprovalsPerHour?: number;
      now?: () => number;
    } = {}
  ) {}

  private pruneExpired(nowMs: number): void {
    if (this.records.size > 1_000) {
      for (const [id, rec] of this.records) {
        if (!Number.isFinite(rec.expiresAtMs) || rec.expiresAtMs <= nowMs || rec.usedAtMs !== undefined) {
          this.records.delete(id);
        }
      }
    }
    if (this.hourlyCount.size > 1_000) {
      for (const [key, timestamps] of this.hourlyCount) {
        const recent = timestamps.filter((ts) => ts > nowMs - 3_600_000);
        if (recent.length === 0) {
          this.hourlyCount.delete(key);
        } else {
          this.hourlyCount.set(key, recent);
        }
      }
    }
  }

  issueApproval(input: {
    tenantId: string;
    agentId: string;
    toolName: string;
    tier: ReversibilityTier;
    args: Record<string, unknown>;
    approvedBy: string;
    ttlMs?: number;
    amountCents?: number;
  }): ApprovalRecord {
    const nowMs = (this.options.now ?? Date.now)();
    const ttlMs = input.ttlMs ?? 300_000;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error('INVALID_APPROVAL_TTL');
    }

    this.pruneExpired(nowMs);

    const maxPerHour = this.options.maxHighTierApprovalsPerHour ?? 50;
    const rateKey = JSON.stringify([input.tenantId, input.approvedBy]);
    const recent = (this.hourlyCount.get(rateKey) ?? []).filter(
      (ts) => ts > nowMs - 3_600_000
    );

    if (recent.length >= maxPerHour) {
      throw new Error(`APPROVAL_RATE_LIMIT_EXCEEDED:${input.approvedBy}`);
    }
    recent.push(nowMs);
    this.hourlyCount.set(rateKey, recent);

    const record: ApprovalRecord = {
      approvalId: randomUUID(),
      tenantId: input.tenantId,
      agentId: input.agentId,
      toolName: input.toolName,
      tier: input.tier,
      payloadHash: computePayloadHash(input.tenantId, input.toolName, input.args, input.amountCents),
      approvedBy: input.approvedBy,
      approvedAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
    };
    this.records.set(record.approvalId, record);
    return record;
  }

  verifyApproval(input: {
    approvalId: string;
    tenantId: string;
    agentId: string;
    toolName: string;
    args: Record<string, unknown>;
    amountCents?: number;
  }): ApprovalVerificationResult {
    const nowMs = (this.options.now ?? Date.now)();
    const record = this.records.get(input.approvalId);
    if (!record) {
      return { valid: false, reason: 'APPROVAL_NOT_FOUND' };
    }
    if (record.usedAtMs !== undefined) {
      return { valid: false, reason: 'APPROVAL_ALREADY_CONSUMED' };
    }
    if (!Number.isFinite(record.expiresAtMs) || record.expiresAtMs <= nowMs) {
      return { valid: false, reason: 'APPROVAL_EXPIRED' };
    }
    if (record.tenantId !== input.tenantId || record.agentId !== input.agentId || record.toolName !== input.toolName) {
      return { valid: false, reason: 'APPROVAL_CONTEXT_MISMATCH' };
    }

    let actualHash: string;
    try {
      actualHash = computePayloadHash(input.tenantId, input.toolName, input.args, input.amountCents);
    } catch {
      return { valid: false, reason: 'APPROVAL_PAYLOAD_HASH_MISMATCH' };
    }
    const matches =
      actualHash.length === record.payloadHash.length &&
      timingSafeEqual(Buffer.from(actualHash, 'utf8'), Buffer.from(record.payloadHash, 'utf8'));

    if (!matches) {
      return { valid: false, reason: 'APPROVAL_PAYLOAD_HASH_MISMATCH' };
    }

    return { valid: true, approval: record };
  }

  consumeApproval(input: {
    approvalId: string;
    tenantId: string;
    agentId: string;
    toolName: string;
    args: Record<string, unknown>;
    amountCents?: number;
  }): ApprovalVerificationResult {
    const check = this.verifyApproval(input);
    if (!check.valid || !check.approval) {
      return check;
    }
    check.approval.usedAtMs = (this.options.now ?? Date.now)();
    return check;
  }
}
