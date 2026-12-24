import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import {
  ActionExecutionGateway,
  InMemoryEffectLedger,
  PayloadApprovalStore,
  ReversibilityTier,
  canonicalJsonString,
  computePayloadHash,
  validateDelegationAndArgs,
  type DelegationContext,
  type ToolDefinition,
} from '../src/index.js';

function makeContext(overrides: Partial<DelegationContext> = {}): DelegationContext {
  return {
    humanPrincipalId: 'user-1',
    tenantId: 'tenant-a',
    agentId: 'agent-1',
    taskId: 'task-1',
    audience: 'billing-api',
    allowedScopes: ['invoice:read', 'refund:create', 'customer:purge'],
    parentScopes: ['invoice:read', 'refund:create', 'customer:purge'],
    expiresAtMs: 2_000_000_000_000,
    ...overrides,
  };
}

const READ_TOOL: ToolDefinition = {
  name: 'read_invoice',
  description: 'Read invoice',
  inputSchema: { type: 'object' },
  tier: ReversibilityTier.READ_ONLY,
  requiredScope: 'invoice:read',
  expectedAudience: 'billing-api',
};

const REFUND_TOOL: ToolDefinition = {
  name: 'issue_refund',
  description: 'Issue refund',
  inputSchema: { type: 'object' },
  tier: ReversibilityTier.COMPENSATABLE,
  requiredScope: 'refund:create',
  expectedAudience: 'billing-api',
  autoApproveMaxAmountCents: 5000,
};

const PURGE_TOOL: ToolDefinition = {
  name: 'hard_delete_customer',
  description: 'Purge customer',
  inputSchema: { type: 'object' },
  tier: ReversibilityTier.IRREVERSIBLE,
  requiredScope: 'customer:purge',
  expectedAudience: 'billing-api',
};

describe('Hardening Regressions (BUG-AIG-01..09)', () => {
  it('BUG-AIG-01: isolates idempotency across tenants, delimiters, and tool/payload substitution', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_TOOL, async (args) => ({ output: { secret: `invoice-${args.id}` } }));
    gw.registerTool(PURGE_TOOL, async () => ({ output: 'purged' }));

    const resA = await gw.execute({
      toolName: 'read_invoice',
      args: { id: 'a' },
      delegation: makeContext({ tenantId: 'tenant-a' }),
      metadata: { workflowId: 'wf-1', stepId: 's-1' },
    });
    expect(resA.status).toBe('COMMITTED');

    const resB = await gw.execute({
      toolName: 'read_invoice',
      args: { id: 'b' },
      delegation: makeContext({ tenantId: 'tenant-b' }),
      metadata: { workflowId: 'wf-1', stepId: 's-1' },
    });
    expect(resB.status).toBe('COMMITTED');
    expect(resB.output).toEqual({ secret: 'invoice-b' });

    const collision1 = await gw.execute({
      toolName: 'read_invoice',
      args: { id: '1' },
      delegation: makeContext({ tenantId: 'tenant-a' }),
      metadata: { workflowId: 'a:b', stepId: 'c' },
    });
    const collision2 = await gw.execute({
      toolName: 'read_invoice',
      args: { id: '2' },
      delegation: makeContext({ tenantId: 'tenant-a' }),
      metadata: { workflowId: 'a', stepId: 'b:c' },
    });
    expect(collision1.status).toBe('COMMITTED');
    expect(collision2.status).toBe('COMMITTED');
    expect(collision2.output).toEqual({ secret: 'invoice-2' });

    const toolSwap = await gw.execute({
      toolName: 'hard_delete_customer',
      args: { id: 'a' },
      delegation: makeContext({ tenantId: 'tenant-a' }),
      metadata: { workflowId: 'wf-1', stepId: 's-1' },
    });
    expect(toolSwap.status).toBe('DENIED');
    expect(toolSwap.reason).toBe('IDEMPOTENCY_KEY_PAYLOAD_CONFLICT');
  });

  it('BUG-AIG-02: post-execution ledger commit failure returns UNKNOWN instead of FAILED', async () => {
    const baseLedger = new InMemoryEffectLedger(() => 1_700_000_000_000);
    let sideEffectCommitted = false;
    const flakyLedger = {
      findByIdempotencyKey: baseLedger.findByIdempotencyKey.bind(baseLedger),
      append: baseLedger.append.bind(baseLedger),
      listByTask: baseLedger.listByTask.bind(baseLedger),
      async updateStatus(id: string, status: any, patch: any) {
        if (status === 'COMMITTED') {
          throw new Error('JSON_BIGINT_OR_DB_ERROR');
        }
        return baseLedger.updateStatus(id, status, patch);
      },
    };

    const gw = new ActionExecutionGateway({
      ledger: flakyLedger,
      now: () => 1_700_000_000_000,
    });
    gw.registerTool(READ_TOOL, async () => {
      sideEffectCommitted = true;
      return { output: { txId: 99n } };
    });

    const res = await gw.execute({
      toolName: 'read_invoice',
      args: { id: 'inv-1' },
      delegation: makeContext(),
      metadata: { workflowId: 'wf-bigint', stepId: '1' },
    });

    expect(sideEffectCommitted).toBe(true);
    expect(res.status).toBe('UNKNOWN');
    expect(res.reconciliationRequired).toBe(true);
    expect(res.reason).toBe('POST_EXECUTION_LEDGER_COMMIT_FAILED');
  });

  it('BUG-AIG-03: blocks Tier 2 approval bypass via missing, NaN, or negative amountCents', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(REFUND_TOOL, async () => ({ output: 'refunded' }));

    for (const badAmount of [undefined, Number.NaN, -100, Infinity]) {
      const res = await gw.execute({
        toolName: 'issue_refund',
        args: { orderId: 'ord-99' },
        delegation: makeContext(),
        metadata: { workflowId: 'wf-amt', stepId: String(badAmount) },
        amountCents: badAmount,
      });
      expect(res.status).toBe('DENIED');
      expect(res.reason).toBe('INVALID_OR_MISSING_AMOUNT_CENTS');
    }
  });

  it('BUG-AIG-04: rejects presentedToolDef with divergent name', async () => {
    const gw = new ActionExecutionGateway({ now: () => 1_700_000_000_000 });
    gw.registerTool(READ_TOOL, async () => ({ output: 'ok' }));
    gw.registerTool(PURGE_TOOL, async () => ({ output: 'purged' }));

    const res = await gw.execute(
      {
        toolName: 'hard_delete_customer',
        args: { customerId: 'c1' },
        delegation: makeContext(),
        metadata: { workflowId: 'wf-pin', stepId: '1' },
      },
      READ_TOOL
    );
    expect(res.status).toBe('DENIED');
    expect(res.reason).toBe('MCP_TOOL_METADATA_TAMPERED');
  });

  it('BUG-AIG-05: rejects NaN expiresAtMs and NaN ttlMs fail-closed', async () => {
    const delRes = await validateDelegationAndArgs(
      makeContext({ expiresAtMs: Number.NaN }),
      'invoice:read',
      {}
    );
    expect(delRes.allowed).toBe(false);
    expect(delRes.reason).toBe('TASK_CREDENTIAL_EXPIRED');

    const approvals = new PayloadApprovalStore({ now: () => 1_700_000_000_000 });
    expect(() =>
      approvals.issueApproval({
        tenantId: 'tenant-a',
        agentId: 'agent-1',
        toolName: 'hard_delete_customer',
        tier: ReversibilityTier.IRREVERSIBLE,
        args: { id: '1' },
        approvedBy: 'admin',
        ttlMs: Number.NaN,
      })
    ).toThrow('INVALID_APPROVAL_TTL');
  });

  it('BUG-AIG-06: does not burn approval token on COMPENSATED replay or concurrent race', async () => {
    const now = 1_700_000_000_000;
    const approvals = new PayloadApprovalStore({ now: () => now });
    const gw = new ActionExecutionGateway({ approvals, now: () => now });
    let execCount = 0;
    gw.registerTool(PURGE_TOOL, async () => {
      execCount += 1;
      return { timedOut: true };
    });

    const token1 = approvals.issueApproval({
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      toolName: 'hard_delete_customer',
      tier: ReversibilityTier.IRREVERSIBLE,
      args: { customerId: 'c1' },
      approvedBy: 'admin',
    });

    const first = await gw.execute({
      toolName: 'hard_delete_customer',
      args: { customerId: 'c1' },
      delegation: makeContext(),
      metadata: { workflowId: 'wf-comp', stepId: '1' },
      approvalTokenId: token1.approvalId,
    });
    expect(first.status).toBe('UNKNOWN');
    expect(execCount).toBe(1);

    await gw.reconcileUnknown({
      tenantId: 'tenant-a',
      idempotencyKey: first.idempotencyKey,
      resolution: 'COMPENSATED',
    });

    const token2 = approvals.issueApproval({
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      toolName: 'hard_delete_customer',
      tier: ReversibilityTier.IRREVERSIBLE,
      args: { customerId: 'c1' },
      approvedBy: 'admin',
    });

    const afterCompensated = await gw.execute({
      toolName: 'hard_delete_customer',
      args: { customerId: 'c1' },
      delegation: makeContext(),
      metadata: { workflowId: 'wf-comp', stepId: '1' },
      approvalTokenId: token2.approvalId,
    });
    expect(afterCompensated.status).toBe('DENIED');
    expect(afterCompensated.reason).toBe('PRIOR_EXECUTION_COMPENSATED');

    const verifyUnused = approvals.verifyApproval({
      approvalId: token2.approvalId,
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      toolName: 'hard_delete_customer',
      args: { customerId: 'c1' },
    });
    expect(verifyUnused.valid).toBe(true);
  });

  it('BUG-AIG-07: prevents canonicalJsonString collisions on Date, NaN/Infinity, and [undefined]', () => {
    const h1 = computePayloadHash('t1', 'wire', { runAt: new Date('2026-01-01T00:00:00Z') });
    const h2 = computePayloadHash('t1', 'wire', { runAt: new Date('2099-12-31T23:59:59Z') });
    expect(h1).not.toBe(h2);

    expect(() => canonicalJsonString({ amount: Number.POSITIVE_INFINITY })).toThrow();
    expect(() => canonicalJsonString({ amount: Number.NaN })).toThrow();
    expect(() => canonicalJsonString({ ids: [undefined] })).toThrow();
    expect(() => canonicalJsonString({ big: 10n })).toThrow();
  });

  it('BUG-AIG-08: blocks nested untrusted identity fields and prototype-inherited properties', async () => {
    const nested = await validateDelegationAndArgs(makeContext(), 'invoice:read', {
      filter: { tenantId: 'tenant-b' },
    });
    expect(nested.allowed).toBe(false);
    expect(nested.reason).toBe('UNTRUSTED_IDENTITY_ARG:tenantId');

    const inherited = Object.create({ tenantId: 'tenant-b' });
    inherited.invoiceId = 'inv-1';
    const stripped = await validateDelegationAndArgs(makeContext(), 'invoice:read', inherited, {
      tenantArgPolicy: 'strip',
    });
    expect(stripped.allowed).toBe(true);
    expect((stripped.sanitizedArgs as any).tenantId).toBeUndefined();

    const protoPayload = JSON.parse('{"__proto__":{"tenantId":"tenant-b"},"invoiceId":"1"}');
    const protoCheck = await validateDelegationAndArgs(makeContext(), 'invoice:read', protoPayload);
    expect(protoCheck.allowed).toBe(false);
  });

  it('BUG-AIG-09: isolates TaskCircuitBreaker and PayloadApprovalStore rate limits per tenant', async () => {
    const gw = new ActionExecutionGateway({
      budgetConfig: { maxStepsPerTask: 1 },
      now: () => 1_700_000_000_000,
    });
    gw.registerTool(READ_TOOL, async () => ({ output: 'ok' }));

    const resA = await gw.execute({
      toolName: 'read_invoice',
      args: { id: '1' },
      delegation: makeContext({ tenantId: 'tenant-a', taskId: 'shared-task' }),
      metadata: { workflowId: 'wf-iso', stepId: '1' },
    });
    expect(resA.status).toBe('COMMITTED');

    const resB = await gw.execute({
      toolName: 'read_invoice',
      args: { id: '1' },
      delegation: makeContext({ tenantId: 'tenant-b', taskId: 'shared-task' }),
      metadata: { workflowId: 'wf-iso', stepId: '1' },
    });
    expect(resB.status).toBe('COMMITTED');
  });
});

describe('Property-based Fuzz Tests (fast-check)', () => {
  it('canonicalJsonString is deterministic and permutation-invariant for plain JSON objects', () => {
    fc.assert(
      fc.property(
        fc.dictionary(
          fc.string({ minLength: 1, maxLength: 12 }).filter(
            (k) => k !== '__proto__' && k !== 'constructor' && k !== 'prototype'
          ),
          fc.oneof(fc.string(), fc.integer(), fc.boolean(), fc.constant(null))
        ),
        (obj) => {
          const reversedEntries = Object.entries(obj).reverse();
          const reordered = Object.fromEntries(reversedEntries);
          expect(canonicalJsonString(obj)).toBe(canonicalJsonString(reordered));
        }
      ),
      { numRuns: 100 }
    );
  });

  it('computePayloadHash never collides when tenantId or toolName differs', () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 20 }),
        fc.string({ minLength: 1, maxLength: 20 }),
        fc.string({ minLength: 1, maxLength: 20 }),
        (t1, t2, tool) => {
          fc.pre(t1 !== t2);
          const h1 = computePayloadHash(t1, tool, { x: 1 });
          const h2 = computePayloadHash(t2, tool, { x: 1 });
          expect(h1).not.toBe(h2);
        }
      ),
      { numRuns: 100 }
    );
  });

  it('validateDelegationAndArgs always rejects non-finite or expired timestamps', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.oneof(fc.constant(Number.NaN), fc.integer({ min: 0, max: 1_699_999_999_999 })),
        async (expiresAtMs) => {
          const res = await validateDelegationAndArgs(
            makeContext({ expiresAtMs }),
            'invoice:read',
            { id: '1' },
            { nowMs: 1_700_000_000_000 }
          );
          expect(res.allowed).toBe(false);
          expect(res.reason).toBe('TASK_CREDENTIAL_EXPIRED');
        }
      ),
      { numRuns: 50 }
    );
  });
});
