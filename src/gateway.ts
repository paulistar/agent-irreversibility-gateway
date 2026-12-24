import { computePayloadHash, PayloadApprovalStore } from './approval.js';
import { TaskBudgetConfig, TaskCircuitBreaker } from './circuit-breaker.js';
import { TenantArgPolicy, validateDelegationAndArgs } from './delegation.js';
import {
  type EffectLedgerEntry,
  type EffectLedgerStore,
  InMemoryEffectLedger,
} from './ledger.js';
import { ToolManifestRegistry } from './tool-pinning.js';
import {
  ExecutionRequest,
  GatewayExecutionResult,
  ReversibilityTier,
  ToolDefinition,
} from './types.js';

export type ToolHandler = (
  sanitizedArgs: Record<string, unknown>,
  context: { tenantId: string; taskId: string; agentId: string; idempotencyKey: string }
) => Promise<{ output?: unknown; afterState?: unknown; timedOut?: boolean }>;

export interface RegisteredTool {
  definition: ToolDefinition;
  handler: ToolHandler;
}

export interface ActionGatewayOptions {
  ledger?: EffectLedgerStore;
  approvals?: PayloadApprovalStore;
  manifest?: ToolManifestRegistry;
  circuitBreaker?: TaskCircuitBreaker;
  budgetConfig?: TaskBudgetConfig;
  tenantArgPolicy?: TenantArgPolicy;
  now?: () => number;
}

export class ActionExecutionGateway {
  private readonly tools = new Map<string, RegisteredTool>();
  private readonly ledger: EffectLedgerStore;
  private readonly approvals: PayloadApprovalStore;
  private readonly manifest: ToolManifestRegistry;
  private readonly circuitBreaker: TaskCircuitBreaker;
  private readonly tenantArgPolicy: TenantArgPolicy;
  private readonly now: () => number;

  constructor(options: ActionGatewayOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.ledger = options.ledger ?? new InMemoryEffectLedger(this.now);
    this.approvals = options.approvals ?? new PayloadApprovalStore({ now: this.now });
    this.manifest = options.manifest ?? new ToolManifestRegistry();
    this.circuitBreaker = options.circuitBreaker ?? new TaskCircuitBreaker(options.budgetConfig);
    this.tenantArgPolicy = options.tenantArgPolicy ?? 'reject';
  }

  registerTool(definition: ToolDefinition, handler: ToolHandler): string {
    const hash = this.manifest.pin(definition);
    this.tools.set(definition.name, { definition, handler });
    return hash;
  }

  async execute(
    req: ExecutionRequest,
    presentedToolDef?: ToolDefinition
  ): Promise<GatewayExecutionResult> {
    const registered = this.tools.get(req.toolName);
    const idempotencyKey = JSON.stringify([
      req.delegation.tenantId,
      req.metadata.workflowId,
      req.metadata.stepId,
    ]);

    if (!registered) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: ReversibilityTier.READ_ONLY,
        reason: `UNKNOWN_TOOL:${req.toolName}`,
      };
    }

    if (presentedToolDef && presentedToolDef.name !== req.toolName) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: 'MCP_TOOL_METADATA_TAMPERED',
      };
    }

    const activeDef = presentedToolDef ?? registered.definition;
    const pinCheck = this.manifest.verify(activeDef);
    if (!pinCheck.valid) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: 'MCP_TOOL_METADATA_TAMPERED',
      };
    }

    const delegationCheck = await validateDelegationAndArgs(
      req.delegation,
      registered.definition.requiredScope,
      req.args,
      {
        nowMs: this.now(),
        expectedAudience: registered.definition.expectedAudience,
        tenantArgPolicy: this.tenantArgPolicy,
      }
    );

    if (!delegationCheck.allowed) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: delegationCheck.reason,
      };
    }

    const hasAmountCap =
      registered.definition.tier === ReversibilityTier.COMPENSATABLE &&
      registered.definition.autoApproveMaxAmountCents !== undefined;

    if (hasAmountCap) {
      if (
        typeof req.amountCents !== 'number' ||
        !Number.isFinite(req.amountCents) ||
        req.amountCents < 0
      ) {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          reason: 'INVALID_OR_MISSING_AMOUNT_CENTS',
        };
      }
    }

    let payloadHash: string;
    try {
      payloadHash = computePayloadHash(
        req.delegation.tenantId,
        req.toolName,
        delegationCheck.sanitizedArgs,
        req.amountCents
      );
    } catch (err) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: err instanceof Error ? err.message : 'INVALID_PAYLOAD',
      };
    }

    const existing = await this.ledger.findByIdempotencyKey(req.delegation.tenantId, idempotencyKey);
    if (existing) {
      if (
        existing.tenantId !== req.delegation.tenantId ||
        existing.toolName !== req.toolName ||
        existing.payloadHash !== payloadHash
      ) {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          reason: 'IDEMPOTENCY_KEY_PAYLOAD_CONFLICT',
        };
      }
      if (existing.status === 'EXECUTING') {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          reason: 'EXECUTION_ALREADY_IN_PROGRESS',
        };
      }
      if (existing.status === 'COMPENSATED') {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          reason: 'PRIOR_EXECUTION_COMPENSATED',
        };
      }
      if (existing.status === 'UNKNOWN') {
        return {
          status: 'UNKNOWN',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          reconciliationRequired: true,
          reason: 'PRIOR_EXECUTION_UNKNOWN_RECONCILE_FIRST',
        };
      }
      if (existing.status === 'COMMITTED') {
        return {
          status: 'REPLAYED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          output: existing.afterState,
        };
      }
      if (existing.status === 'FAILED') {
        return {
          status: 'FAILED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId: existing.id,
          reason: existing.reason ?? 'PRIOR_EXECUTION_FAILED',
        };
      }
    }

    const budgetCheck = this.circuitBreaker.checkAndReserve(
      req.delegation.tenantId,
      req.delegation.taskId,
      registered.definition.estimatedCostCents ?? 0
    );
    if (!budgetCheck.allowed) {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: budgetCheck.reason,
      };
    }

    const requiresApproval =
      registered.definition.tier === ReversibilityTier.IRREVERSIBLE ||
      (hasAmountCap &&
        (req.amountCents as number) > (registered.definition.autoApproveMaxAmountCents as number));

    if (requiresApproval) {
      if (!req.approvalTokenId) {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          reason: 'HUMAN_APPROVAL_REQUIRED',
        };
      }
      const preCheck = this.approvals.verifyApproval({
        approvalId: req.approvalTokenId,
        tenantId: req.delegation.tenantId,
        agentId: req.delegation.agentId,
        toolName: req.toolName,
        args: delegationCheck.sanitizedArgs,
        amountCents: req.amountCents,
      });
      if (!preCheck.valid) {
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          reason: preCheck.reason,
        };
      }
    }

    let ledgerEntryId: string;
    try {
      const entry = await this.ledger.append({
        tenantId: req.delegation.tenantId,
        taskId: req.delegation.taskId,
        agentId: req.delegation.agentId,
        toolName: req.toolName,
        tier: registered.definition.tier,
        idempotencyKey,
        status: 'EXECUTING',
        payloadHash,
        toolSchemaHash: pinCheck.actualHash,
        approvalId: req.approvalTokenId,
        modelRequested: req.metadata.modelRequested,
        modelAnswered: req.metadata.modelAnswered,
        promptHash: req.metadata.promptHash,
        beforeState: req.beforeState,
      });
      ledgerEntryId = entry.id;
    } catch {
      return {
        status: 'DENIED',
        idempotencyKey,
        tier: registered.definition.tier,
        reason: 'AUDIT_LEDGER_UNAVAILABLE_FAIL_CLOSED',
      };
    }

    if (requiresApproval && req.approvalTokenId) {
      const approvalConsume = this.approvals.consumeApproval({
        approvalId: req.approvalTokenId,
        tenantId: req.delegation.tenantId,
        agentId: req.delegation.agentId,
        toolName: req.toolName,
        args: delegationCheck.sanitizedArgs,
        amountCents: req.amountCents,
      });
      if (!approvalConsume.valid) {
        await this.ledger
          .updateStatus(ledgerEntryId, 'DENIED', {
            reason: approvalConsume.reason ?? 'APPROVAL_CONSUME_FAILED',
            expectedStatus: 'EXECUTING',
          })
          .catch(() => {});
        return {
          status: 'DENIED',
          idempotencyKey,
          tier: registered.definition.tier,
          ledgerEntryId,
          reason: approvalConsume.reason,
        };
      }
    }

    let result: { output?: unknown; afterState?: unknown; timedOut?: boolean };
    try {
      result = await registered.handler(delegationCheck.sanitizedArgs, {
        tenantId: req.delegation.tenantId,
        taskId: req.delegation.taskId,
        agentId: req.delegation.agentId,
        idempotencyKey,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'EXECUTION_FAILED';
      await this.ledger.updateStatus(ledgerEntryId, 'FAILED', { reason: message }).catch(() => {});
      this.circuitBreaker.recordOutcome(req.delegation.tenantId, req.delegation.taskId, 'FAILED');
      return {
        status: 'FAILED',
        idempotencyKey,
        tier: registered.definition.tier,
        ledgerEntryId,
        reason: message,
      };
    }

    if (result.timedOut) {
      await this.ledger
        .updateStatus(ledgerEntryId, 'UNKNOWN', { reason: 'DOWNSTREAM_TIMEOUT' })
        .catch(() => {});
      this.circuitBreaker.recordOutcome(req.delegation.tenantId, req.delegation.taskId, 'UNKNOWN');
      return {
        status: 'UNKNOWN',
        idempotencyKey,
        tier: registered.definition.tier,
        ledgerEntryId,
        reconciliationRequired: true,
        reason: 'DOWNSTREAM_TIMEOUT',
      };
    }

    try {
      await this.ledger.updateStatus(ledgerEntryId, 'COMMITTED', {
        afterState: result.afterState ?? result.output,
      });
    } catch {
      await this.ledger
        .updateStatus(ledgerEntryId, 'UNKNOWN', {
          reason: 'POST_EXECUTION_LEDGER_COMMIT_FAILED',
        })
        .catch(() => {});
      this.circuitBreaker.recordOutcome(req.delegation.tenantId, req.delegation.taskId, 'UNKNOWN');
      return {
        status: 'UNKNOWN',
        idempotencyKey,
        tier: registered.definition.tier,
        ledgerEntryId,
        reconciliationRequired: true,
        reason: 'POST_EXECUTION_LEDGER_COMMIT_FAILED',
      };
    }

    this.circuitBreaker.recordOutcome(req.delegation.tenantId, req.delegation.taskId, 'COMMITTED');
    return {
      status: 'COMMITTED',
      idempotencyKey,
      tier: registered.definition.tier,
      ledgerEntryId,
      output: result.output,
    };
  }

  async reconcileUnknown(input: {
    tenantId: string;
    idempotencyKey: string;
    resolution: 'COMMITTED' | 'FAILED' | 'COMPENSATED';
    afterState?: unknown;
    reason?: string;
    allowStaleExecuting?: boolean;
    staleAfterMs?: number;
  }): Promise<EffectLedgerEntry> {
    const existing = await this.ledger.findByIdempotencyKey(input.tenantId, input.idempotencyKey);
    if (!existing) {
      throw new Error(`LEDGER_ENTRY_NOT_FOUND:${input.idempotencyKey}`);
    }
    if (existing.tenantId !== input.tenantId) {
      throw new Error(`LEDGER_ENTRY_TENANT_MISMATCH:${input.idempotencyKey}`);
    }

    const isStaleExecuting =
      existing.status === 'EXECUTING' &&
      (input.allowStaleExecuting === true ||
        this.now() - existing.createdAtMs >= (input.staleAfterMs ?? 30_000));

    if (existing.status !== 'UNKNOWN' && !isStaleExecuting) {
      throw new Error(`CANNOT_RECONCILE_NON_UNKNOWN_STATE:${existing.status}`);
    }

    const updated = await this.ledger.updateStatus(existing.id, input.resolution, {
      afterState: input.afterState,
      reason: input.reason ?? `Reconciled as ${input.resolution}`,
      expectedStatus: existing.status,
    });
    if (!updated) {
      throw new Error(`LEDGER_UPDATE_FAILED:${existing.id}`);
    }

    this.circuitBreaker.recordOutcome(
      existing.tenantId,
      existing.taskId,
      input.resolution === 'FAILED' ? 'FAILED' : 'COMMITTED',
      { fromReconciliation: true }
    );
    return updated;
  }
}
