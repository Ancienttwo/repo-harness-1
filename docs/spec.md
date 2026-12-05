# Product Spec

> **Status**: Approved
> **Owner**: repo-harness maintainers

## Product Outcome

`repo-harness` installs, audits, and maintains repository-local workflow contracts for AI engineering sessions while keeping executable helpers and hooks in the package runtime (`rh` and `repo-harness-hook`). Campaign coordination routes through [repo-harness](../SKILL.md), `assets/skills/repo-harness-issue-flow/SKILL.md`, [repo-harness-product](../assets/skills/repo-harness-product/SKILL.md), and [repo-harness-check](../assets/skill-commands/repo-harness-check/SKILL.md).

## Non-Goals

- Not a hosted agent gateway, hosted product runtime, or database service. The optional MCP sidecar runs locally over loopback/stdio.
- Does not replace the target repository's build, test, deploy, or release authority.
- Does not vendor helper scripts into downstream repositories; downstream callers invoke `rh run <helper>`.
- Does not treat chat transcripts or ephemeral session state as durable truth.

## Core Invariants

- **Durable truth**: GitHub issues and PRs own task identity, claim, dependencies, review status, and merge proof; `docs/prds/` owns product intent; `tasks/lessons.md` owns correction lessons; `.ai/harness/evidence/` and `.ai/harness/runs/` hold immutable execution evidence.
- **No local task scaffolds**: No local `plans/`, `tasks/todos.md`, or `tasks/contracts/` files carry task state.
- **Single-authority architecture projection**: `~/.repo-harness/config.json#architecture` owns user-level projection execution preferences, while `.archcontext/model/` and `docs/architecture/` remain repository-owned. Missing setup is reported explicitly; malformed config fails closed.
- **Safety boundaries**:
  - I1: never leak credentials, tokens, or secrets.
  - I2: never overwrite or delete user files outside authorized worktree/temp roots without explicit owner authorization or proven install-ledger ownership.
  - Hook handlers observe and guard boundaries; they never merge PRs, publish releases, or synthesize product decisions.
- **Worktree isolation**: Each writable worker operates in an isolated `/tmp/<repo>-wt-<slug>` checkout with one writer per file.
- **Independent review & publication**: Acceptance reviews (`rh review round`, `rh review status`, `rh review close`, `rh review cancel`) bind verdicts to the exact normalized Git subject and verification fingerprint in an isolated OAR host session. Merges execute through `rh board merge` / `rh publication merge` only when required CI, answered review threads, rollback notes, and risk-tier acceptance gates pass.
