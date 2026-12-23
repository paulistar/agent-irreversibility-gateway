import { randomUUID } from 'node:crypto';
import { EffectStatus, ReversibilityTier } from './types.js';

export interface EffectLedgerEntry {
  id: string;
  tenantId: string;
  taskId: string;
  agentId: string;
  toolName: string;
  tier: ReversibilityTier;
  idempotencyKey: string;
  status: EffectStatus;
  payloadHash: string;
  toolSchemaHash: string;
  approvalId?: string;
  modelRequested?: string;
  modelAnswered?: string;
  promptHash?: string;
  beforeState?: unknown;
  afterState?: unknown;
  reason?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface EffectLedgerStore {
  findByIdempotencyKey(idempotencyKey: string): Promise<EffectLedgerEntry | null>;
  append(entry: Omit<EffectLedgerEntry, 'id' | 'createdAtMs' | 'updatedAtMs'>): Promise<EffectLedgerEntry>;
  updateStatus(
    id: string,
    status: EffectStatus,
    patch?: { afterState?: unknown; reason?: string }
  ): Promise<EffectLedgerEntry | null>;
  listByTask(taskId: string): Promise<EffectLedgerEntry[]>;
}

export const AGENT_EFFECTS_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS agent_effects (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  reversibility_tier SMALLINT NOT NULL CHECK (reversibility_tier BETWEEN 0 AND 3),
  idempotency_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (
    status IN ('PROPOSED', 'PENDING_APPROVAL', 'APPROVED', 'EXECUTING', 'COMMITTED', 'COMPENSATED', 'UNKNOWN', 'FAILED', 'DENIED')
  ),
  payload_hash TEXT NOT NULL,
  tool_schema_hash TEXT NOT NULL,
  approval_id TEXT,
  model_requested TEXT,
  model_answered TEXT,
  prompt_hash TEXT,
  before_state JSONB,
  after_state JSONB,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_effects_tenant_task ON agent_effects (tenant_id, task_id);
`.trim();

export class InMemoryEffectLedger implements EffectLedgerStore {
  private readonly byId = new Map<string, EffectLedgerEntry>();
  private readonly byIdempotencyKey = new Map<string, string>();

  constructor(private readonly now: () => number = () => Date.now()) {}

  async findByIdempotencyKey(idempotencyKey: string): Promise<EffectLedgerEntry | null> {
    const id = this.byIdempotencyKey.get(idempotencyKey);
    if (!id) return null;
    return this.byId.get(id) ?? null;
  }

  async append(
    input: Omit<EffectLedgerEntry, 'id' | 'createdAtMs' | 'updatedAtMs'>
  ): Promise<EffectLedgerEntry> {
    const existingId = this.byIdempotencyKey.get(input.idempotencyKey);
    if (existingId) {
      throw new Error(`DUPLICATE_IDEMPOTENCY_KEY:${input.idempotencyKey}`);
    }

    const nowMs = this.now();
    const entry: EffectLedgerEntry = {
      ...input,
      id: randomUUID(),
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
    };
    this.byId.set(entry.id, entry);
    this.byIdempotencyKey.set(entry.idempotencyKey, entry.id);
    return entry;
  }

  async updateStatus(
    id: string,
    status: EffectStatus,
    patch: { afterState?: unknown; reason?: string } = {}
  ): Promise<EffectLedgerEntry | null> {
    const existing = this.byId.get(id);
    if (!existing) return null;
    const updated: EffectLedgerEntry = {
      ...existing,
      status,
      ...(patch.afterState !== undefined ? { afterState: patch.afterState } : {}),
      ...(patch.reason !== undefined ? { reason: patch.reason } : {}),
      updatedAtMs: this.now(),
    };
    this.byId.set(id, updated);
    return updated;
  }

  async listByTask(taskId: string): Promise<EffectLedgerEntry[]> {
    return [...this.byId.values()].filter((e) => e.taskId === taskId);
  }
}
