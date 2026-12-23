import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { ReversibilityTier } from './types.js';

export function canonicalJsonString(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJsonString).join(',')}]`;
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.keys(value as Record<string, unknown>)
      .sort()
      .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJsonString((value as Record<string, unknown>)[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

export function computePayloadHash(
  tenantId: string,
  toolName: string,
  args: Record<string, unknown>
): string {
  const canonical = canonicalJsonString({ tenantId, toolName, args });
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

  issueApproval(input: {
    tenantId: string;
    agentId: string;
    toolName: string;
    tier: ReversibilityTier;
    args: Record<string, unknown>;
    approvedBy: string;
    ttlMs?: number;
  }): ApprovalRecord {
    const nowMs = (this.options.now ?? Date.now)();
    const maxPerHour = this.options.maxHighTierApprovalsPerHour ?? 50;
    const recent = (this.hourlyCount.get(input.approvedBy) ?? []).filter(
      (ts) => ts > nowMs - 3_600_000
    );

    if (recent.length >= maxPerHour) {
      throw new Error(`APPROVAL_RATE_LIMIT_EXCEEDED:${input.approvedBy}`);
    }
    recent.push(nowMs);
    this.hourlyCount.set(input.approvedBy, recent);

    const record: ApprovalRecord = {
      approvalId: randomUUID(),
      tenantId: input.tenantId,
      agentId: input.agentId,
      toolName: input.toolName,
      tier: input.tier,
      payloadHash: computePayloadHash(input.tenantId, input.toolName, input.args),
      approvedBy: input.approvedBy,
      approvedAtMs: nowMs,
      expiresAtMs: nowMs + (input.ttlMs ?? 300_000),
    };
    this.records.set(record.approvalId, record);
    return record;
  }

  consumeApproval(input: {
    approvalId: string;
    tenantId: string;
    agentId: string;
    toolName: string;
    args: Record<string, unknown>;
  }): ApprovalVerificationResult {
    const nowMs = (this.options.now ?? Date.now)();
    const record = this.records.get(input.approvalId);
    if (!record) {
      return { valid: false, reason: 'APPROVAL_NOT_FOUND' };
    }
    if (record.usedAtMs !== undefined) {
      return { valid: false, reason: 'APPROVAL_ALREADY_CONSUMED' };
    }
    if (record.expiresAtMs <= nowMs) {
      return { valid: false, reason: 'APPROVAL_EXPIRED' };
    }
    if (record.tenantId !== input.tenantId || record.agentId !== input.agentId || record.toolName !== input.toolName) {
      return { valid: false, reason: 'APPROVAL_CONTEXT_MISMATCH' };
    }

    const actualHash = computePayloadHash(input.tenantId, input.toolName, input.args);
    const matches =
      actualHash.length === record.payloadHash.length &&
      timingSafeEqual(Buffer.from(actualHash, 'utf8'), Buffer.from(record.payloadHash, 'utf8'));

    if (!matches) {
      return { valid: false, reason: 'APPROVAL_PAYLOAD_HASH_MISMATCH' };
    }

    record.usedAtMs = nowMs;
    return { valid: true, approval: record };
  }
}
