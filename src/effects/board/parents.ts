import { spawnSync } from 'node:child_process';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { BoardHostPortsV1 } from '../../core/board/board';
import { projectBoardParents, type BoardParentsV1 } from '../../core/board/parents';
import { decodeOpenIssuesRead, type BoardOpenIssuesReadV1, type BoardOpenIssueSummaryV1 } from '../../core/board/source';
import { GH_MAX_BUFFER_BYTES } from './collect';

const GH_TIMEOUT_MS = 60_000;

/** The open issues of the local repository with their creation/update times and sub-issue counts, newest update first; gh follows `endCursor`. */
export const OPEN_ISSUES_QUERY = `query($owner: String!, $name: String!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    databaseId nameWithOwner
    issues(states: OPEN, first: 100, after: $endCursor, orderBy: { field: UPDATED_AT, direction: DESC }) {
      pageInfo { hasNextPage endCursor }
      nodes { number title body url createdAt updatedAt labels(first: 100) { pageInfo { hasNextPage } nodes { name } } parent { number } subIssuesSummary { total completed } }
    }
  }
}`;

/** A failed GitHub read refuses the parent facts document. */
export class BoardParentsError extends Error {
  constructor(readonly code: 'parents_github_failed', message: string) {
    super(message);
    this.name = 'BoardParentsError';
  }
}

export interface BoardParentsCollectInput {
  readonly repo_root: string;
  /** Kept in the CLI composition input; parent facts do not read hc. */
  readonly host: BoardHostPortsV1;
  /** Effect seam for tests: answers the gh argument list. */
  readonly gh_runner?: (args: readonly string[]) => { readonly status: number; readonly stdout: string; readonly stderr?: string };
  readonly now?: () => Date;
}

export interface BoardParentsReadWithRepositoryV1 {
  readonly repository_id: number;
  readonly parents: BoardParentsV1;
  readonly open_issues?: readonly BoardOpenIssueSummaryV1[];
}

/** One paginated GitHub read returning the decoded open-issues document (including `repository.database_id`). */
function readBoardOpenIssues(input: BoardParentsCollectInput): {
  readonly observed_at: string;
  readonly issues: BoardOpenIssuesReadV1;
} {
  const observedAt = (input.now?.() ?? new Date()).toISOString();
  const args = ['api', 'graphql', '--hostname', 'github.com', '--paginate', '--slurp', '-f', `query=${OPEN_ISSUES_QUERY}`, '-F', 'owner={owner}', '-F', 'name={repo}'];
  let status: number | null;
  let stdoutText: string;
  let stderrText: string;
  let errorMessage: string | undefined;
  if (input.gh_runner !== undefined) {
    const result = input.gh_runner(args);
    status = result.status;
    stdoutText = result.stdout;
    stderrText = result.stderr ?? '';
  } else {
    // Open-issue GraphQL `--slurp` pages include full issue bodies and can exceed Node's 1 MiB default maxBuffer.
    const tempDir = mkdtempSync(join(tmpdir(), 'rh-parents-'));
    const outPath = join(tempDir, 'stdout.json');
    let stdoutFd: number | null = null;
    try {
      stdoutFd = openSync(outPath, 'wx', 0o600);
      const result = spawnSync(process.env.REPO_HARNESS_GH_BIN ?? 'gh', args, {
        cwd: input.repo_root,
        env: { ...process.env, GH_HOST: 'github.com' },
        encoding: 'utf-8',
        stdio: ['ignore', stdoutFd, 'pipe'],
        maxBuffer: GH_MAX_BUFFER_BYTES,
        timeout: GH_TIMEOUT_MS,
        killSignal: 'SIGKILL',
      });
      closeSync(stdoutFd);
      stdoutFd = null;
      status = result.status;
      stderrText = typeof result.stderr === 'string' ? result.stderr : '';
      errorMessage = result.error?.message;
      stdoutText = status === 0 ? readFileSync(outPath, 'utf-8') : '';
    } finally {
      if (stdoutFd !== null) {
        try { closeSync(stdoutFd); } catch {}
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
  if (status !== 0) {
    const details = [stderrText.trim(), errorMessage?.trim()].filter((part): part is string => Boolean(part));
    throw new BoardParentsError('parents_github_failed', `gh api graphql failed: ${details.join('; ') || `exit ${status}`}`);
  }
  let pages: unknown;
  try {
    pages = JSON.parse(stdoutText);
  } catch {
    throw new BoardParentsError('parents_github_failed', 'gh api graphql returned invalid JSON');
  }
  return { observed_at: observedAt, issues: decodeOpenIssuesRead(pages) };
}

/** One paginated GitHub read. gh resolves the repository from the checkout. */
export function collectBoardParents(input: BoardParentsCollectInput): BoardParentsV1 {
  return projectBoardParents(readBoardOpenIssues(input));
}

/** Same single GitHub read as `collectBoardParents`, carrying `repository.database_id` and decoded open issues for the advisor timer (#3762, #3833). */
export function collectBoardParentsWithRepository(input: BoardParentsCollectInput): BoardParentsReadWithRepositoryV1 {
  const read = readBoardOpenIssues(input);
  return { repository_id: read.issues.repository.database_id, parents: projectBoardParents(read), open_issues: read.issues.issues };
}
