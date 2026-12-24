# agent-irreversibility-gateway

Deterministic action execution gateway for AI agents and MCP tools. Enforces 4-tier reversibility budgets, task-scoped delegation narrowing (`A_child <= A_parent intersect A_task`), payload-bound human approvals, SHA-256 MCP tool metadata pinning, circuit-breaker budgets, and `UNKNOWN` timeout reconciliation.

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] --> Pin["SHA-256 Tool Pinning Check"]
  Pin --> Budget["Task Circuit Breaker"]
  Budget --> Del["Delegation & Tenant Arg Guard"]
  Del --> Idem["Idempotency & UNKNOWN Gate"]
  Idem -->|"Tier 0/1"| Exec["Execute & Log Ledger"]
  Idem -->|"Tier 2/3 Over Threshold"| Approval["Payload-Bound Approval (SHA-256)"]
  Approval --> Exec
  Exec -->|"Timeout"| Unknown["Mark UNKNOWN (Reconcile First)"]
  Exec -->|"Success"| Committed["Mark COMMITTED"]
```

## Reversibility Tiers

| Tier | Classification | Control Policy |
| :--- | :--- | :--- |
| `0` | `READ_ONLY` | Autonomous execution within tenant-scoped read credentials |
| `1` | `REVERSIBLE` | Captures `beforeState` and `afterState` in append-only ledger |
| `2` | `COMPENSATABLE` | Deterministic `workflowId:stepId` idempotency + optional amount threshold |
| `3` | `IRREVERSIBLE` | Mandatory single-use human approval bound to canonical SHA-256 payload hash |

## Quickstart

```bash
npm install
npm run typecheck
npm run build
npm test
```

## Reconciliation & PostgreSQL Ledger

- Use `PostgresEffectLedger` with `AGENT_EFFECTS_MIGRATION_SQL` for durable transactional persistence.
- When a downstream timeout records `UNKNOWN`, subsequent calls with the same `workflowId:stepId` idempotency key fail closed until `gateway.reconcileUnknown({ idempotencyKey, resolution, afterState })` verifies the external provider state.

## License

MIT
