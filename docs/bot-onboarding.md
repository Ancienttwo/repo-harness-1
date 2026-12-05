# Bot ↔ repo-harness Onboarding

>Scope: open-source `repo-harness` coordination contract. Product-specific checkout paths come from each dispatch brief, never hardcoded host paths.

## Role Boundary

1. Stay a read-only coordinator/router by default; coding seats own source edits, tests, and repairs.
2. Follow [Issue flow](../assets/skills/repo-harness-issue-flow/SKILL.md): GitHub issues and PRs hold task identity, claims, dependencies, and status; `docs/prds/` holds product intent; `tasks/lessons.md` holds lessons. Do not create local plan, sprint, contract, todo, or handoff files.
3. For PRs meeting the Low accept-seat skip in [Review by risk](reference-configs/agentic-development-flow.md#review-by-risk), skip seating an acceptance reviewer and merge on green `Required / CI` + verification evidence + rollback line.
4. See [Control Bot integration boundary](control-bot-boundary.md#bot-modes-and-merge) for local Herdr vs cloud-only merge gates (`rh publication merge` requires `publication.acceptance_merge: "on"`, required checks, and `enforce_admins`).

## Seat & Worktree Lifecycle

- **Event-driven completion**: Seats report completion via `hcEvents` / issue-flow notices. Never poll terminal waits in a loop; inspect an unresponsive seat once with `hc read <seat>`.
- **Dispatch brief fields**: repository checkout, isolated worktree path (`/tmp/<repo>-wt-<slug>`), explicit `hc` pane/terminal target, verification command, and forbidden paths.
- **Cleanup**: Close only panes opened for the finished task (`herdr-app do pane.close --pane <id>`). Automatically prune only merged, clean, unlocked worktrees (`rh worktrees sweep`); retain dirty, locked, or open-PR checkouts unless the owner approves removal.
