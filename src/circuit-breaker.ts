export interface TaskBudgetConfig {
  maxStepsPerTask?: number;
  maxCostCentsPerTask?: number;
  maxConsecutiveUnknowns?: number;
}

interface TaskUsage {
  steps: number;
  costCents: number;
  consecutiveUnknowns: number;
}

export class TaskCircuitBreaker {
  private readonly usage = new Map<string, TaskUsage>();
  private readonly maxSteps: number;
  private readonly maxCostCents: number;
  private readonly maxUnknowns: number;

  constructor(config: TaskBudgetConfig = {}) {
    this.maxSteps = config.maxStepsPerTask ?? 50;
    this.maxCostCents = config.maxCostCentsPerTask ?? 10_000;
    this.maxUnknowns = config.maxConsecutiveUnknowns ?? 3;
  }

  checkAndReserve(taskId: string, estimatedCostCents = 0): { allowed: boolean; reason?: string } {
    const state = this.usage.get(taskId) ?? { steps: 0, costCents: 0, consecutiveUnknowns: 0 };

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
    this.usage.set(taskId, state);
    return { allowed: true };
  }

  recordOutcome(taskId: string, status: 'COMMITTED' | 'UNKNOWN' | 'FAILED'): void {
    const state = this.usage.get(taskId);
    if (!state) return;
    if (status === 'UNKNOWN') {
      state.consecutiveUnknowns += 1;
    } else {
      state.consecutiveUnknowns = 0;
    }
  }
}
