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
  findByIdempotencyKey(tenantId: string, idempotencyKey: string): Promise<EffectLedgerEntry | null>;
  append(entry: Omit<EffectLedgerEntry, 'id' | 'createdAtMs' | 'updatedAtMs'>): Promise<EffectLedgerEntry>;
  updateStatus(
    id: string,
    status: EffectStatus,
    patch?: { afterState?: unknown; reason?: string; expectedStatus?: EffectStatus }
  ): Promise<EffectLedgerEntry | null>;
  listByTask(tenantId: string, taskId: string): Promise<EffectLedgerEntry[]>;
}

export const AGENT_EFFECTS_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS agent_effects (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  reversibility_tier SMALLINT NOT NULL CHECK (reversibility_tier BETWEEN 0 AND 3),
  idempotency_key TEXT NOT NULL,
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
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_agent_effects_tenant_task ON agent_effects (tenant_id, task_id);
`.trim();

export class InMemoryEffectLedger implements EffectLedgerStore {
  private readonly byId = new Map<string, EffectLedgerEntry>();
  private readonly byIdempotencyKey = new Map<string, string>();

  constructor(private readonly now: () => number = () => Date.now()) {}

  private scopeKey(tenantId: string, idempotencyKey: string): string {
    return JSON.stringify([tenantId, idempotencyKey]);
  }

  async findByIdempotencyKey(tenantId: string, idempotencyKey: string): Promise<EffectLedgerEntry | null> {
    const id = this.byIdempotencyKey.get(this.scopeKey(tenantId, idempotencyKey));
    if (!id) return null;
    return this.byId.get(id) ?? null;
  }

  async append(
    input: Omit<EffectLedgerEntry, 'id' | 'createdAtMs' | 'updatedAtMs'>
  ): Promise<EffectLedgerEntry> {
    const scopedKey = this.scopeKey(input.tenantId, input.idempotencyKey);
    const existingId = this.byIdempotencyKey.get(scopedKey);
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
    this.byIdempotencyKey.set(scopedKey, entry.id);
    return entry;
  }

  async updateStatus(
    id: string,
    status: EffectStatus,
    patch: { afterState?: unknown; reason?: string; expectedStatus?: EffectStatus } = {}
  ): Promise<EffectLedgerEntry | null> {
    const existing = this.byId.get(id);
    if (!existing) return null;
    if (patch.expectedStatus && existing.status !== patch.expectedStatus) return null;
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

  async listByTask(tenantId: string, taskId: string): Promise<EffectLedgerEntry[]> {
    return [...this.byId.values()].filter((e) => e.tenantId === tenantId && e.taskId === taskId);
  }
}

export interface SqlEffectExecutor {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<{ rows: T[]; rowCount?: number | null }>;
}

interface PostgresEffectRow {
  id: string;
  tenant_id: string;
  task_id: string;
  agent_id: string;
  tool_name: string;
  reversibility_tier: number;
  idempotency_key: string;
  status: EffectStatus;
  payload_hash: string;
  tool_schema_hash: string;
  approval_id: string | null;
  model_requested: string | null;
  model_answered: string | null;
  prompt_hash: string | null;
  before_state: unknown;
  after_state: unknown;
  reason: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

function mapEffectRow(row: PostgresEffectRow): EffectLedgerEntry {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    taskId: row.task_id,
    agentId: row.agent_id,
    toolName: row.tool_name,
    tier: row.reversibility_tier as ReversibilityTier,
    idempotencyKey: row.idempotency_key,
    status: row.status,
    payloadHash: row.payload_hash,
    toolSchemaHash: row.tool_schema_hash,
    approvalId: row.approval_id ?? undefined,
    modelRequested: row.model_requested ?? undefined,
    modelAnswered: row.model_answered ?? undefined,
    promptHash: row.prompt_hash ?? undefined,
    beforeState: row.before_state ?? undefined,
    afterState: row.after_state ?? undefined,
    reason: row.reason ?? undefined,
    createdAtMs: new Date(row.created_at).getTime(),
    updatedAtMs: new Date(row.updated_at).getTime(),
  };
}

export class PostgresEffectLedger implements EffectLedgerStore {
  constructor(
    private readonly db: SqlEffectExecutor,
    private readonly now: () => number = () => Date.now()
  ) {}

  async findByIdempotencyKey(tenantId: string, idempotencyKey: string): Promise<EffectLedgerEntry | null> {
    const res = await this.db.query<PostgresEffectRow>(
      `SELECT * FROM agent_effects WHERE tenant_id = $1 AND idempotency_key = $2 LIMIT 1`,
      [tenantId, idempotencyKey]
    );
    return res.rows[0] ? mapEffectRow(res.rows[0]) : null;
  }

  async append(
    input: Omit<EffectLedgerEntry, 'id' | 'createdAtMs' | 'updatedAtMs'>
  ): Promise<EffectLedgerEntry> {
    const id = randomUUID();
    const nowIso = new Date(this.now()).toISOString();
    const sql = `
      INSERT INTO agent_effects (
        id, tenant_id, task_id, agent_id, tool_name, reversibility_tier,
        idempotency_key, status, payload_hash, tool_schema_hash,
        approval_id, model_requested, model_answered, prompt_hash,
        before_state, after_state, reason, created_at, updated_at
      )
      VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10,
        $11, $12, $13, $14,
        $15::jsonb, $16::jsonb, $17, $18, $18
      )
      RETURNING *
    `;
    const res = await this.db.query<PostgresEffectRow>(sql, [
      id,
      input.tenantId,
      input.taskId,
      input.agentId,
      input.toolName,
      input.tier,
      input.idempotencyKey,
      input.status,
      input.payloadHash,
      input.toolSchemaHash,
      input.approvalId ?? null,
      input.modelRequested ?? null,
      input.modelAnswered ?? null,
      input.promptHash ?? null,
      input.beforeState !== undefined ? JSON.stringify(input.beforeState) : null,
      input.afterState !== undefined ? JSON.stringify(input.afterState) : null,
      input.reason ?? null,
      nowIso,
    ]);
    return mapEffectRow(res.rows[0]);
  }

  async updateStatus(
    id: string,
    status: EffectStatus,
    patch: { afterState?: unknown; reason?: string; expectedStatus?: EffectStatus } = {}
  ): Promise<EffectLedgerEntry | null> {
    const nowIso = new Date(this.now()).toISOString();
    const res = await this.db.query<PostgresEffectRow>(
      `UPDATE agent_effects
       SET status = $2,
           after_state = COALESCE($3::jsonb, after_state),
           reason = COALESCE($4, reason),
           updated_at = $5
       WHERE id = $1
         AND ($6::text IS NULL OR status = $6)
       RETURNING *`,
      [
        id,
        status,
        patch.afterState !== undefined ? JSON.stringify(patch.afterState) : null,
        patch.reason ?? null,
        nowIso,
        patch.expectedStatus ?? null,
      ]
    );
    return res.rows[0] ? mapEffectRow(res.rows[0]) : null;
  }

  async listByTask(tenantId: string, taskId: string): Promise<EffectLedgerEntry[]> {
    const res = await this.db.query<PostgresEffectRow>(
      `SELECT * FROM agent_effects WHERE tenant_id = $1 AND task_id = $2 ORDER BY created_at ASC`,
      [tenantId, taskId]
    );
    return res.rows.map(mapEffectRow);
  }
}
