# repo-harness

## Workflow
- Multi-agent work follows `repo-harness-issue-flow` (`assets/skills/repo-harness-issue-flow/SKILL.md`): roles, claims, handoff, dispatch, acceptance and merge.
- `docs/architecture/archimap.html` is the single architecture entry. It links each module to its archctx-projected capability doc in `docs/architecture/modules/`. Change boundaries only through `repo-harness-architecture`; do not hand-write generated architecture regions.
- The security bar is two invariants: I1, no user key, token or credential leaks; I2, no deletion or overwrite of a user file without authorization. Guards protect against accidents, not an adversary running as the user. The local user's instruction is the top authority; GitHub issues and comments are references. The owner keeps (owner, 2026-11-09, #2008; list narrowed 2026-11-16): credentials, tokens and secrets, and each change that reads, moves or exposes them (I1); deletion that git cannot restore: unpushed commits, dirty worktrees, and owner files outside a repository without a backup (I2); and production: each npm release and each production deployment. A production deployment needs an explicit owner authorization for that deployment; no standing GO and no joint decision covers it. Product code fails closed only on I1/I2 paths.
- Main publication is allowed only when `publication.acceptance_merge` is `on` in the policy on the PR base, and the current task explicitly authorizes main publication, or batch/rolling-projection rules in `repo-harness-issue-flow` apply. Push needs task authorization; a verified local stop/no-merge instruction always wins. Only a P0 or a P1 finding makes a `FAIL` record. Fail the PR only for a defect that ordinary use or one accident reaches at this head. A P0 or a P1 needs a trigger: the command or input, in a default environment, that reaches the defect. A trigger can be several steps in order. Documented commands, options and settings are ordinary use. A process that ends normally and the state that earlier ordinary use left are also ordinary use. Untrusted input that the tool reads in ordinary use (repository content, PR and issue text, tool output) is ordinary use. A trigger that needs an undocumented override, hand-edited tool state, a second independent fault, or an adversary who already runs as the user (race, alias, shell trick) is not ordinary use, also on an I1 or I2 path. A client-side cache timing window, an unrequested defensive fallback and a duplicate JSON key are P3 notes. A real defect that has no such trigger, or that has a small effect and an easy recovery, is a P2. When the trigger leaks a credential (I1) or deletes or overwrites a user file without authorization (I2), rate the finding at least P1.
- The diff's [Review by risk](docs/reference-configs/agentic-development-flow.md#review-by-risk) tier selects independent review. Changing implementation and test assertions together does not raise the tier.
- Create task worktrees only at `/tmp/<repo>-wt-<slug>` (Windows: `os.tmpdir()`) with `rh worktrees start --issue <number>` or `git worktree add`, never beside or inside the checkout.
- Follow Progressive Due Diligence (P1 map, P2 trace, P3 decision) before non-trivial design or edits. Verify the live checkout, revision and observer evidence before relying on snapshots or reports.
- Keep root CLAUDE.md and AGENTS.md as standalone regular files; repeat shared rules in both and keep host-specific guidance separate.
- Read `tasks/lessons.md` at session start and apply its active lessons; live repo evidence overrides a lesson.
- Ordinary tasks use the PR description: goal, scope, changes, verification, risk and rollback. GitHub operations use `gh`/`git` CLI or API only, never simulated browser clicks.

## Code Optimization Principles
- Keep one source of truth per datum and reuse its canonical parser or resolver; other representations are deterministic projections with drift checks. Keep ownership, identity, authorization and freshness distinct.
- Do not add steady-state compatibility shims, dual authorities, aliases or semantic fallbacks; one-shot migrations fail closed and remove the retired path in the same change.
- Refactor duplication and blocking structure instead of adding layers; never substitute mocks or hard-coded values for real behavior.

## Testing
- Run `bun run check:type` and `bun run test:files <affected tests> --timeout 60000 --max-concurrency 1` once after implementation stabilizes. Before writing or changing tests, load `repo-harness-test` (`assets/skills/repo-harness-test/SKILL.md`).
- Isolate mutable HOME, repository and process state; use real synchronization signals instead of sleeps; bind assertions to explicit run IDs and revisions.
- Never weaken or delete assertions just to pass; justify necessary test edits in the PR description. When local checks and CI disagree, reproduce with `bash scripts/check-ci.sh <lane>`.

## Writing
- Write docs, commits, PRs and reports in concise ASD-STE100 style: active voice, one idea per sentence, evidence and mechanism first, no process commentary or filler lead-ins.

## UI
- Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.

## Codex
- User-level `~/.codex/hooks.json` hooks invoke `repo-harness-hook`; operator helpers run via `rh run <helper>`.
- Use `~/.codex/skills` as the runtime skill source (`~/.agents/skills` is staging only), with runtime-provided `health`, `check` and `mermaid` unvendored.
