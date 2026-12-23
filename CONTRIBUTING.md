# Contributing to agent-irreversibility-gateway

Thank you for your interest in contributing.

## Development Setup

```bash
npm install
npm run typecheck
npm run build
npm test
```

## Guidelines

1. Keep security boundaries deterministic and fail-closed.
2. Add adversarial test cases under `tests/` for any new boundary or reversibility rule.
3. Ensure `npm run typecheck`, `npm run build`, and `npm test` pass cleanly before opening a PR.
