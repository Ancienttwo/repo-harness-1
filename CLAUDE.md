# repo-harness

## Workflow
- Multi-agent work follows `repo-harness-issue-flow` (`assets/skills/repo-harness-issue-flow/SKILL.md`): roles, claims, handoff, dispatch, acceptance and merge.
- `docs/architecture/archimap.html` is the single architecture entry. It links each module to its archctx-projected capability doc in `docs/architecture/modules/`. Change boundaries only through `repo-harness-architecture`; do not hand-write generated architecture regions.
- The security bar is two invariants: I1, no user key, token or credential leaks; I2, no deletion or overwrite of a user file without authorization. The owner keeps (owner, 2026-11-09, #2008; list narrowed 2026-11-16): credentials, tokens and secrets, and each change that reads, moves or exposes them (I1); deletion that git cannot restore: unpushed commits, dirty worktrees, and owner files outside a repository without a backup (I2); and production: each npm release and each production deployment. A production deployment needs an explicit owner authorization for that deployment; no standing GO and no joint decision covers it. Product code fails closed only on I1/I2 paths.
- Main publication is allowed only when `publication.acceptance_merge` is `on` in the policy on the PR base, and the current task explicitly authorizes main publication, or batch/rolling-projection rules apply. Push needs task authorization; a verified local stop/no-merge instruction always wins. Only a P0 or a P1 finding makes a `FAIL` record. Fail the PR only for a defect that ordinary use or one accident reaches at this head. A P0 or a P1 needs a trigger: the command or input, in a default environment, that reaches the defect. A trigger can be several steps in order. Documented commands, options and settings are ordinary use. A process that ends normally and the state that earlier ordinary use left are also ordinary use. Untrusted input that the tool reads in ordinary use (repository content, PR and issue text, tool output) is ordinary use. A trigger that needs an undocumented override, hand-edited tool state, a second independent fault, or an adversary who already runs as the user (race, alias, shell trick) is not ordinary use, also on an I1 or I2 path. A client-side cache timing window, an unrequested defensive fallback and a duplicate JSON key are P3 notes. A real defect that has no such trigger, or that has a small effect and an easy recovery, is a P2. When the trigger leaks a credential (I1) or deletes or overwrites a user file without authorization (I2), rate the finding at least P1.
- The diff's [Review by risk](docs/reference-configs/agentic-development-flow.md#review-by-risk) tier selects independent review. Changing implementation and test assertions together does not raise the tier.

## Code Optimization Principles
- Keep one source of truth per rule; fail closed on invalid input without steady-state compatibility shims, dual authorities, aliases or shadow parsers.
- Keep `src/core/` pure (no filesystem, child-process, worker, OS or CLI/effects imports; enforced by `bun scripts/check-state-boundaries.ts`).

## Testing
- Verify with `bun run check:type`, `bun scripts/check-state-boundaries.ts`, `bun scripts/check-cli-manifest.ts`, and `bun run test:files <affected tests> --timeout 60000 --max-concurrency 1`.
- Extend existing owner test files rather than adding new test files for unit changes; never weaken assertions just to pass.

## Writing
- Write concise ASD-STE100 prose: active voice, one idea per sentence, evidence and mechanism first.

## UI
- Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.

## Claude Code
- User-level `~/.claude/settings.json` hooks invoke `repo-harness-hook`; operator helpers run via `rh run <helper>`.
