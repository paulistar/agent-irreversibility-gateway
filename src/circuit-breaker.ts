export interface TaskBudgetConfig {
  maxStepsPerTask?: number;
  maxCostCentsPerTask?: number;
  maxConsecutiveUnknowns?: number;
}

interface TaskUsage {
  steps: number;
  costCents: number;
  consecutiveUnknowns: number;
  openUnknowns: number;
  lastTouchedMs: number;
}

export class TaskCircuitBreaker {
  private readonly usage = new Map<string, TaskUsage>();
  private readonly maxSteps: number;
  private readonly maxCostCents: number;
  private readonly maxUnknowns: number;
  private readonly maxTrackedTasks: number;

  constructor(config: TaskBudgetConfig = {}) {
    this.maxSteps = config.maxStepsPerTask ?? 50;
    this.maxCostCents = config.maxCostCentsPerTask ?? 10_000;
    this.maxUnknowns = config.maxConsecutiveUnknowns ?? 3;
    this.maxTrackedTasks = 10_000;
  }

  private scopeKey(tenantId: string, taskId: string): string {
    return JSON.stringify([tenantId, taskId]);
  }

  private pruneIfNeeded(): void {
    if (this.usage.size <= this.maxTrackedTasks) return;
    let oldestKey: string | undefined;
    let oldestTs = Infinity;
    for (const [k, v] of this.usage) {
      if (v.openUnknowns === 0 && v.lastTouchedMs < oldestTs) {
        oldestTs = v.lastTouchedMs;
        oldestKey = k;
      }
    }
    if (oldestKey) {
      this.usage.delete(oldestKey);
    }
  }

  checkAndReserve(
    tenantId: string,
    taskId: string,
    estimatedCostCents = 0
  ): { allowed: boolean; reason?: string } {
    const key = this.scopeKey(tenantId, taskId);
    const nowMs = Date.now();
    const state = this.usage.get(key) ?? {
      steps: 0,
      costCents: 0,
      consecutiveUnknowns: 0,
      openUnknowns: 0,
      lastTouchedMs: nowMs,
    };

    if (state.consecutiveUnknowns >= this.maxUnknowns) {
      return { allowed: false, reason: 'CIRCUIT_OPEN_CONSECUTIVE_UNKNOWNS' };
    }
    if (state.steps + 1 > this.maxSteps) {
      return { allowed: false, reason: 'TASK_STEP_BUDGET_EXCEEDED' };
    }
    if (state.costCents + estimatedCostCents > this.maxCostCents) {
      return { allowed: false, reason: 'TASK_COST_BUDGET_EXCEEDED' };
    }

    state.steps += 1;
    state.costCents += estimatedCostCents;
    state.lastTouchedMs = nowMs;
    this.usage.set(key, state);
    this.pruneIfNeeded();
    return { allowed: true };
  }

  recordOutcome(
    tenantId: string,
    taskId: string,
    status: 'COMMITTED' | 'UNKNOWN' | 'FAILED',
    options: { fromReconciliation?: boolean } = {}
  ): void {
    const key = this.scopeKey(tenantId, taskId);
    const state = this.usage.get(key);
    if (!state) return;
    state.lastTouchedMs = Date.now();
    if (status === 'UNKNOWN') {
      state.consecutiveUnknowns += 1;
      state.openUnknowns += 1;
    } else {
      if (options.fromReconciliation) {
        state.openUnknowns = Math.max(0, state.openUnknowns - 1);
      }
      if (state.openUnknowns === 0) {
        state.consecutiveUnknowns = 0;
      }
    }
  }
}
