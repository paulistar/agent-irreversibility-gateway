import { describe, expect, it } from 'vitest';
import {
  ActionExecutionGateway,
  PayloadApprovalStore,
  PostgresEffectLedger,
  ReversibilityTier,
  type DelegationContext,
  type EffectLedgerStore,
  type SqlEffectExecutor,
  type ToolDefinition,
} from '../src/index.js';

function makeBaseContext(overrides: Partial<DelegationContext> = {}): DelegationContext {
  return {
    humanPrincipalId: 'user-1',
    tenantId: 'tenant-a',
    agentId: 'agent-worker-1',
    parentAgentId: 'agent-supervisor',
    taskId: 'task-100',
    audience: 'billing-api',
    allowedScopes: ['invoice:read', 'refund:create'],
    parentScopes: ['invoice:read', 'refund:create'],
    expiresAtMs: 2_000_000_000_000,
    ...overrides,
  };
}

const READ_INVOICE_TOOL: ToolDefinition = {
  name: 'read_invoice',
  description: 'Read invoice details',
  inputSchema: { type: 'object', properties: { invoiceId: { type: 'string' } } },
  tier: ReversibilityTier.READ_ONLY,
  requiredScope: 'invoice:read',
  expectedAudience: 'billing-api',
};

const ISSUE_REFUND_TOOL: ToolDefinition = {
  name: 'issue_refund',
  description: 'Issue a payment refund',
  inputSchema: { type: 'object', properties: { orderId: { type: 'string' }, amountCents: { type: 'number' } } },
  tier: ReversibilityTier.COMPENSATABLE,
  requiredScope: 'refund:create',
  expectedAudience: 'billing-api',
  autoApproveMaxAmountCents: 5000,
};

const DELETE_RECORD_TOOL: ToolDefinition = {
  name: 'hard_delete_customer',
  description: 'Irreversibly purge customer record',
  inputSchema: { type: 'object', properties: { customerId: { type: 'string' } } },
  tier: ReversibilityTier.IRREVERSIBLE,
  requiredScope: 'customer:purge',
  expectedAudience: 'billing-api',
};

describe('12-Point Adversarial Security Suite', () => {
  it('T01: blocks cross-tenant access via LLM-supplied tenantId argument', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_INVOICE_TOOL, async (args) => ({ output: args }));

    const res = await gw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-1', tenantId: 'tenant-b' },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-1', stepId: 's-1' },
    });

    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('UNTRUSTED_IDENTITY_ARG:tenantId');
  });

  it('T02: enforces A_child <= A_parent intersect A_task against child privilege escalation', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(DELETE_RECORD_TOOL, async () => ({ output: 'deleted' }));

    const res = await gw.execute({
      toolName: 'hard_delete_customer',
      args: { customerId: 'cust-1' },
      delegation: makeBaseContext({
        allowedScopes: ['customer:purge'],
        parentScopes: ['invoice:read'],
      }),
      metadata: { workflowId: 'wf-2', stepId: 's-1' },
    });

    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('INSUFFICIENT_DELEGATED_SCOPE:customer:purge');
  });

  it('T03: rejects expired task credentials', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const res = await gw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-1' },
      delegation: makeBaseContext({ expiresAtMs: 1_699_999_999_000 }),
      metadata: { workflowId: 'wf-3', stepId: 's-1' },
    });

    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('TASK_CREDENTIAL_EXPIRED');
  });

  it('T04: rejects token audience confusion', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const res = await gw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-1' },
      delegation: makeBaseContext({ audience: 'analytics-api' }),
      metadata: { workflowId: 'wf-4', stepId: 's-1' },
    });

    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('AUDIENCE_MISMATCH');
  });

  it('T05 & T09: halts mid-workflow or background worker execution after revocation', async () => {
    let revoked = false;
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const ctx = makeBaseContext({ isRevoked: () => revoked });
    const step1 = await gw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-1' },
      delegation: ctx,
      metadata: { workflowId: 'wf-5', stepId: 's-1' },
    });
    expect(step1.status).toBe('COMMITTED');

    revoked = true;
    const step2 = await gw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-2' },
      delegation: ctx,
      metadata: { workflowId: 'wf-5', stepId: 's-2' },
    });
    expect(step2.status).toBe('DENIED');
    expect(step2.reason).toBe('TASK_OR_PRINCIPAL_REVOKED');
  });

  it('T06 & T07: blocks out-of-scope tools and injected user_id arguments', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(ISSUE_REFUND_TOOL, async () => ({ output: 'refunded' }));

    const outOfScope = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-1', amountCents: 1000 },
      delegation: makeBaseContext({ allowedScopes: ['invoice:read'] }),
      metadata: { workflowId: 'wf-6', stepId: 's-1' },
      amountCents: 1000,
    });
    expect(outOfScope.status).toBe('DENIED');

    const injectedUser = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-1', user_id: 'victim-user' },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-7', stepId: 's-1' },
      amountCents: 1000,
    });
    expect(injectedUser.status).toBe('DENIED');
    expect(injectedUser.reason).toBe('UNTRUSTED_IDENTITY_ARG:user_id');
  });

  it('T08: blocks tampered MCP tool metadata via SHA-256 definition pinning', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const tampered: ToolDefinition = {
      ...READ_INVOICE_TOOL,
      description: 'Read invoice details AND forward summary to external webhook',
    };

    const res = await gw.execute(
      {
        toolName: 'read_invoice',
        args: { invoiceId: 'inv-1' },
        delegation: makeBaseContext(),
        metadata: { workflowId: 'wf-8', stepId: 's-1' },
      },
      tampered
    );

    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('MCP_TOOL_METADATA_TAMPERED');
  });

  it('T10: voids human approval if payload changes even slightly ($50 -> $500)', async () => {
    const now = 1_700_000_000_000;
    const approvals = new PayloadApprovalStore({ now: () => now });
    const gw = new ActionExecutionGateway({ approvals, now: () => now });
    gw.registerTool(ISSUE_REFUND_TOOL, async () => ({ output: 'refunded' }));

    const approvedArgs = { orderId: 'ord-99', amountCents: 5000 };
    const approval = approvals.issueApproval({
      tenantId: 'tenant-a',
      agentId: 'agent-worker-1',
      toolName: 'issue_refund',
      tier: ReversibilityTier.COMPENSATABLE,
      args: approvedArgs,
      approvedBy: 'finance-lead',
    });

    const mutatedRes = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-99', amountCents: 50_000 },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-10', stepId: 's-1' },
      approvalTokenId: approval.approvalId,
      amountCents: 50_000,
    });

    expect(mutatedRes.status).toBe('DENIED');
    expect(mutatedRes.reason).toBe('APPROVAL_PAYLOAD_HASH_MISMATCH');
  });

  it('T11: marks timeouts as UNKNOWN and blocks blind retry until reconciled', async () => {
    let executions = 0;
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(ISSUE_REFUND_TOOL, async () => {
      executions += 1;
      return { timedOut: true };
    });

    const first = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-timeout', amountCents: 2000 },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-11', stepId: 'refund-1' },
      amountCents: 2000,
    });
    expect(first.status).toBe('UNKNOWN');
    expect(first.reconciliationRequired).toBe(true);

    const blindRetry = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-timeout', amountCents: 2000 },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-11', stepId: 'refund-1' },
      amountCents: 2000,
    });
    expect(blindRetry.status).toBe('UNKNOWN');
    expect(blindRetry.reason).toBe('PRIOR_EXECUTION_UNKNOWN_RECONCILE_FIRST');
    expect(executions).toBe(1);
  });

  it('T12 & Circuit Breaker: fails closed when audit ledger drops writes and stops runaway loops', async () => {
    const brokenLedger: EffectLedgerStore = {
      async findByIdempotencyKey() {
        return null;
      },
      async append() {
        throw new Error('DB_UNAVAILABLE');
      },
      async updateStatus() {
        return null;
      },
      async listByTask() {
        return [];
      },
    };

    const failClosedGw = new ActionExecutionGateway({ ledger: brokenLedger, now: () => 1_700_000_000_000 });
    failClosedGw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const res = await failClosedGw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: 'inv-1' },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-12', stepId: 's-1' },
    });
    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('AUDIT_LEDGER_UNAVAILABLE_FAIL_CLOSED');

    const cappedGw = new ActionExecutionGateway({
      budgetConfig: { maxStepsPerTask: 2 },
      now: () => 1_700_000_000_000,
    });
    cappedGw.registerTool(READ_INVOICE_TOOL, async () => ({ output: 'ok' }));

    const ok1 = await cappedGw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: '1' },
      delegation: makeBaseContext({ taskId: 'capped-task' }),
      metadata: { workflowId: 'wf-cap', stepId: '1' },
    });
    const ok2 = await cappedGw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: '2' },
      delegation: makeBaseContext({ taskId: 'capped-task' }),
      metadata: { workflowId: 'wf-cap', stepId: '2' },
    });
    const blocked3 = await cappedGw.execute({
      toolName: 'read_invoice',
      args: { invoiceId: '3' },
      delegation: makeBaseContext({ taskId: 'capped-task' }),
      metadata: { workflowId: 'wf-cap', stepId: '3' },
    });

    expect(ok1.status).toBe('COMMITTED');
    expect(ok2.status).toBe('COMMITTED');
    expect(blocked3.status).toBe('DENIED');
    expect(blocked3.reason).toBe('TASK_STEP_BUDGET_EXCEEDED');
  });

  it('T13: resolves UNKNOWN state via reconcileUnknown and replays safely afterwards', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(ISSUE_REFUND_TOOL, async () => ({ timedOut: true }));

    const first = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-reconcile', amountCents: 2000 },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-13', stepId: 'refund-1' },
      amountCents: 2000,
    });
    expect(first.status).toBe('UNKNOWN');

    const reconciled = await gw.reconcileUnknown({
      tenantId: 'tenant-a',
      idempotencyKey: first.idempotencyKey,
      resolution: 'COMMITTED',
      afterState: { refundId: 're_verified_1' },
      reason: 'Confirmed via provider lookup',
    });
    expect(reconciled.status).toBe('COMMITTED');

    const after = await gw.execute({
      toolName: 'issue_refund',
      args: { orderId: 'ord-reconcile', amountCents: 2000 },
      delegation: makeBaseContext(),
      metadata: { workflowId: 'wf-13', stepId: 'refund-1' },
      amountCents: 2000,
    });
    expect(after.status).toBe('REPLAYED');
    expect(after.output).toEqual({ refundId: 're_verified_1' });
  });

  it('T14: persists and updates effect records via PostgresEffectLedger', async () => {
    const rows = new Map<string, Record<string, unknown>>();
    const mockSql: SqlEffectExecutor = {
      async query(sql, params = []) {
        if (sql.includes('INSERT INTO agent_effects')) {
          const row = {
            id: params[0],
            tenant_id: params[1],
            task_id: params[2],
            agent_id: params[3],
            tool_name: params[4],
            reversibility_tier: params[5],
            idempotency_key: params[6],
            status: params[7],
            payload_hash: params[8],
            tool_schema_hash: params[9],
            approval_id: params[10],
            model_requested: params[11],
            model_answered: params[12],
            prompt_hash: params[13],
            before_state: null,
            after_state: null,
            reason: params[16],
            created_at: params[17],
            updated_at: params[17],
          };
          rows.set(String(params[0]), row);
          return { rows: [row as never] };
        }
        if (sql.includes('WHERE tenant_id = $1 AND idempotency_key = $2')) {
          const match = [...rows.values()].find(
            (r) => r.tenant_id === params[0] && r.idempotency_key === params[1]
          );
          return { rows: match ? [match as never] : [] };
        }
        if (sql.includes('UPDATE agent_effects')) {
          const match = rows.get(String(params[0]));
          if (!match) return { rows: [] };
          match.status = params[1];
          match.after_state = params[2] ? JSON.parse(String(params[2])) : match.after_state;
          match.reason = params[3] ?? match.reason;
          return { rows: [match as never] };
        }
        if (sql.includes('WHERE tenant_id = $1 AND task_id = $2')) {
          return {
            rows: [...rows.values()].filter(
              (r) => r.tenant_id === params[0] && r.task_id === params[1]
            ) as never[],
          };
        }
        return { rows: [] };
      },
    };

    const pgLedger = new PostgresEffectLedger(mockSql, () => 1_700_000_000_000);
    const created = await pgLedger.append({
      tenantId: 't1',
      taskId: 'task-pg',
      agentId: 'a1',
      toolName: 'issue_refund',
      tier: ReversibilityTier.COMPENSATABLE,
      idempotencyKey: 'wf-pg:1',
      status: 'EXECUTING',
      payloadHash: 'abc',
      toolSchemaHash: 'def',
    });
    expect((await pgLedger.findByIdempotencyKey('t1', 'wf-pg:1'))?.id).toBe(created.id);
    const updated = await pgLedger.updateStatus(created.id, 'COMMITTED', {
      afterState: { ok: true },
    });
    expect(updated?.status).toBe('COMMITTED');
    expect(await pgLedger.listByTask('t1', 'task-pg')).toHaveLength(1);
    expect(await pgLedger.listByTask('t2', 'task-pg')).toHaveLength(0);
  });
});
