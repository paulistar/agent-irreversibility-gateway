export enum ReversibilityTier {
  READ_ONLY = 0,
  REVERSIBLE = 1,
  COMPENSATABLE = 2,
  IRREVERSIBLE = 3,
}

export type EffectStatus =
  | 'PROPOSED'
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'EXECUTING'
  | 'COMMITTED'
  | 'COMPENSATED'
  | 'UNKNOWN'
  | 'FAILED'
  | 'DENIED';

export interface DelegationContext {
  humanPrincipalId: string;
  tenantId: string;
  agentId: string;
  parentAgentId?: string;
  taskId: string;
  audience?: string;
  allowedScopes: string[];
  parentScopes?: string[];
  expiresAtMs: number;
  isRevoked?: () => Promise<boolean> | boolean;
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  tier: ReversibilityTier;
  requiredScope: string;
  expectedAudience?: string;
  estimatedCostCents?: number;
  autoApproveMaxAmountCents?: number;
}

export interface ExecutionMetadata {
  workflowId: string;
  stepId: string;
  modelRequested?: string;
  modelAnswered?: string;
  promptHash?: string;
}

export interface ExecutionRequest {
  toolName: string;
  args: Record<string, unknown>;
  delegation: DelegationContext;
  metadata: ExecutionMetadata;
  approvalTokenId?: string;
  amountCents?: number;
  beforeState?: unknown;
}

export interface GatewayExecutionResult {
  status: 'COMMITTED' | 'DENIED' | 'UNKNOWN' | 'FAILED' | 'REPLAYED';
  idempotencyKey: string;
  tier: ReversibilityTier;
  reason?: string;
  output?: unknown;
  ledgerEntryId?: string;
  reconciliationRequired?: boolean;
}
