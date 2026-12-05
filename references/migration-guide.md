# Migration Guide (`tasks-first-harness-v1`)

Upgrades an existing repository to the current `repo-harness` contract via `rh init` and `rh upgrade`.

## Contract Surface

- **Contract manifest**: `assets/workflow-contract.v1.json` (opt-in marker `.ai/harness/workflow-contract.json`).
- **Host hooks**: user-level adapters (`~/.claude/settings.json`, `~/.codex/hooks.json`, Pi extension, Antigravity hooks) invoke `repo-harness-hook`.
- **Package helpers**: run via `rh run <helper>`; helper scripts are not vendored into downstream repositories.
- **Durable state**: `docs/spec.md` (product boundary), `docs/prds/` (PRDs), `tasks/lessons.md` (correction ledger), GitHub issues/PRs (claims, dependencies, status, and merge proof). Legacy `plans/`, `tasks/todos.md`, and `tasks/contracts/` scaffolds are archived or retired during migration.
- **Private directories**: `_ops/` and `_ref/` stay gitignored and untouched.

## Commands

```bash
rh init --repo /path/to/project --dry-run
rh init --repo /path/to/project
rh upgrade --scope project
```

## Verification & Rollback

1. Inspect the transaction backup manifest under `.ai/harness/backups/fs-transaction/` and preserved user-owned files.
2. Run `rh doctor` and `bash scripts/check-agent-tooling.sh --host both` for read-only environment diagnostics.
3. Roll back by reverting the migration commit or restoring backup copies recorded by the transaction.
