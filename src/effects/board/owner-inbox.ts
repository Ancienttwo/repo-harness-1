import { randomBytes } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { BoardHostPortsV1, BoardV1 } from '../../core/board/board';
import {
  DEFAULT_OWNER_DIGEST_TIMES,
  OWNER_DIGEST_LOCK_RELATIVE_PATH,
  OWNER_DIGEST_STATE_RELATIVE_PATH,
  OWNER_INBOX_PROTOCOL,
  OwnerInboxError,
  decodeOwnerDigestState,
  defaultOwnerDigestState,
  dueDigestSlot,
  formatOwnerInboxDigest,
  notifyEventRepositoryName,
  parseDigestTimes,
  projectOwnerInbox,
  recordOwnerDigestSentState,
  type OwnerDigestStateV1,
  type OwnerInboxBoardInputV1,
  type OwnerInboxV1,
} from '../../core/board/owner-inbox';
import type { BoardParentsV1 } from '../../core/board/parents';
import { BoardSourceError, type BoardCommentPageV1 } from '../../core/board/source';
import { publishFileByRename } from '../atomic-append';
import { resolveGitCommonDirectory } from '../git/common-directory';
import { acquireExclusiveDirectoryLock } from '../locking/exclusive-directory-lock';
import { BoardCollectError, collectBoard, readIssueComments, type BoardCollectInput, type GhCallResult } from './collect';
import { BoardParentsError, collectBoardParents } from './parents';

export const OWNER_DIGEST_KIND = 'repo-harness.owner-digest' as const;

/** Core notify port for owner digests; composition root (`src/cli/index.ts`) supplies `postNotifyEvent` when `peer-runtime` is selected. */
export type OwnerDigestNotify = (
  env: NodeJS.ProcessEnv,
  event: {
    readonly repository: string | null;
    readonly kind: string;
    readonly data: Record<string, unknown>;
    readonly text: string;
  },
) => Promise<'sent' | 'failed' | 'not_configured'>;

export interface OwnerDigestStateReadV1 {
  readonly path: string;
  readonly exists: boolean;
  readonly state: OwnerDigestStateV1;
}

export interface OwnerInboxCollectInput {
  readonly repo_root: string;
  readonly host: BoardHostPortsV1;
  readonly gh_bin?: string;
  readonly timeout_ms?: number;
  readonly gh_runner?: (args: readonly string[]) => GhCallResult;
  readonly readiness?: BoardCollectInput['readiness'];
  readonly archctx?: BoardCollectInput['archctx'];
  readonly now?: () => Date;
  /** Effect seam for tests: override open-parent discovery. */
  readonly collect_parents?: () => BoardParentsV1;
  /** Effect seam for tests: override single-parent board collection. */
  readonly collect_board?: (parent: number, repository: string) => BoardV1;
  /** Effect seam for tests: override comment reads for a thread number. */
  readonly read_comments?: (repository: string, number: number) => BoardCommentPageV1;
}

export interface OwnerDigestRunInput extends OwnerInboxCollectInput {
  readonly env?: NodeJS.ProcessEnv;
  readonly times?: readonly string[];
  readonly at?: Date;
  readonly dry_run?: boolean;
  readonly notify?: OwnerDigestNotify;
  /** Effect seam for tests: provide an already-collected inbox directly. */
  readonly collect_inbox?: () => OwnerInboxV1;
}

export type OwnerDigestOutcome =
  | 'sent'
  | 'dry_run'
  | 'skipped_not_due'
  | 'skipped_empty'
  | 'not_configured'
  | 'failed';

export interface OwnerDigestResultV1 {
  readonly protocol: typeof OWNER_INBOX_PROTOCOL;
  readonly kind: typeof OWNER_DIGEST_KIND;
  readonly outcome: OwnerDigestOutcome;
  readonly slot: string | null;
  readonly times: readonly [string, string];
  readonly state_path: string;
  readonly last_sent_slot: string | null;
  readonly item_count: number;
  readonly text: string | null;
  readonly inbox: OwnerInboxV1 | null;
}

function assertSafeLocalPath(target: string): void {
  const dir = dirname(target);
  const dirStat = lstatSync(dir, { throwIfNoEntry: false });
  if (dirStat !== undefined && (!dirStat.isDirectory() || dirStat.isSymbolicLink())) {
    throw new OwnerInboxError('owner_inbox_store_failed', `owner digest state directory is not a regular directory: ${dir}`);
  }
  const fileStat = lstatSync(target, { throwIfNoEntry: false });
  if (fileStat !== undefined && (!fileStat.isFile() || fileStat.isSymbolicLink())) {
    throw new OwnerInboxError('owner_inbox_store_failed', `owner digest state path is not a regular file: ${target}`);
  }
}

function resolveCommonDir(repoRoot: string): string {
  try {
    return resolveGitCommonDirectory(repoRoot);
  } catch (error) {
    throw new OwnerInboxError(
      'owner_inbox_store_failed',
      `cannot resolve git common directory for ${repoRoot}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/** Local per-repository path: `<git-common-dir>/repo-harness/owner-digest-state.json`. */
export function ownerDigestStatePath(repoRoot: string): string {
  return join(resolveCommonDir(repoRoot), OWNER_DIGEST_STATE_RELATIVE_PATH);
}

/** Read and strictly validate the owner digest state file; missing file returns default empty state. */
export function readOwnerDigestStateAtPath(path: string): OwnerDigestStateReadV1 {
  assertSafeLocalPath(path);
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return { path, exists: false, state: defaultOwnerDigestState() };
    }
    throw new OwnerInboxError(
      'owner_inbox_store_failed',
      `failed to read owner digest state at ${path}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new OwnerInboxError('owner_inbox_invalid_state', `owner digest state at ${path} is not valid JSON`);
  }
  return { path, exists: true, state: decodeOwnerDigestState(parsed) };
}

export function readOwnerDigestState(repoRoot: string): OwnerDigestStateReadV1 {
  return readOwnerDigestStateAtPath(ownerDigestStatePath(repoRoot));
}

function writeOwnerDigestStateAtomically(target: string, state: OwnerDigestStateV1): void {
  assertSafeLocalPath(target);
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  const temporary = `${target}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  publishFileByRename(target, Buffer.from(`${JSON.stringify(state, null, 2)}\n`, 'utf8'), temporary);
}

function threadNumbersToRead(board: BoardV1): number[] {
  const numbers = new Set<number>([board.parent.number]);
  for (const item of board.items) {
    if (item.state === 'open' && item.merge_hold.status !== 'none') numbers.add(item.number);
  }
  for (const pr of board.pull_requests) {
    if (pr.state === 'open' && pr.merge_hold.status !== 'none') numbers.add(pr.number);
  }
  return [...numbers].sort((left, right) => left - right);
}

/**
 * Read-only owner inbox collector across all open batch parents.
 * Reuses `collectBoardParents` and `collectBoard`, then fetches thread comments only for open parents
 * and open items/PRs with active or unknown holds so field extraction reads directly from GitHub comments.
 */
export function collectOwnerInbox(input: OwnerInboxCollectInput): OwnerInboxV1 {
  const now = input.now ?? (() => new Date());
  const observedAt = now().toISOString();
  try {
    const parentsDoc = input.collect_parents
      ? input.collect_parents()
      : collectBoardParents({
          repo_root: input.repo_root,
          host: input.host,
          gh_runner: input.gh_runner
            ? (args) => {
                const res = input.gh_runner!(args);
                return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
              }
            : undefined,
          now,
        });
    const commentCache = new Map<number, BoardCommentPageV1>();
    const readThread = (repository: string, number: number): BoardCommentPageV1 => {
      const cached = commentCache.get(number);
      if (cached !== undefined) return cached;
      const page = input.read_comments
        ? input.read_comments(repository, number)
        : readIssueComments(input, repository, number);
      commentCache.set(number, page);
      return page;
    };
    const boards: OwnerInboxBoardInputV1[] = [];
    for (const parentEntry of parentsDoc.parents) {
      const board = input.collect_board
        ? input.collect_board(parentEntry.number, parentsDoc.repository)
        : collectBoard({
            repo_root: input.repo_root,
            repository: parentsDoc.repository,
            parent: parentEntry.number,
            gh_bin: input.gh_bin,
            timeout_ms: input.timeout_ms,
            gh_runner: input.gh_runner,
            readiness: input.readiness,
            archctx: input.archctx,
            host: input.host,
            now,
          });
      if (board.parent.state !== 'open') continue;
      const comments = new Map<number, BoardCommentPageV1>();
      for (const number of threadNumbersToRead(board)) {
        comments.set(number, readThread(board.repository, number));
      }
      boards.push({ board, comments });
    }
    return projectOwnerInbox({
      observed_at: observedAt,
      repository: parentsDoc.repository,
      boards,
    });
  } catch (error) {
    if (error instanceof OwnerInboxError) throw error;
    if (error instanceof BoardParentsError || error instanceof BoardCollectError || error instanceof BoardSourceError) {
      throw new OwnerInboxError('owner_inbox_read_failed', error.message);
    }
    throw error;
  }
}

/**
 * Evaluate and optionally send the scheduled owner inbox digest.
 * Checks `dueDigestSlot` against `<git-common-dir>/repo-harness/owner-digest-state.json`,
 * sends via `notify` (`postNotifyEvent`) ONLY when due and non-empty, and stamps state only after `'sent'`.
 */
export async function runOwnerInboxDigest(input: OwnerDigestRunInput): Promise<OwnerDigestResultV1> {
  const times = parseDigestTimes(input.times ?? DEFAULT_OWNER_DIGEST_TIMES);
  const effectiveNow = input.at ?? input.now?.() ?? new Date();
  if (!(effectiveNow instanceof Date) || !Number.isFinite(effectiveNow.getTime())) {
    throw new OwnerInboxError('owner_inbox_invalid_option', 'now must be a valid Date');
  }
  const commonDir = resolveCommonDir(input.repo_root);
  const statePath = join(commonDir, OWNER_DIGEST_STATE_RELATIVE_PATH);
  const readInbox = (): OwnerInboxV1 => (
    input.collect_inbox
      ? input.collect_inbox()
      : collectOwnerInbox({ ...input, now: () => effectiveNow })
  );

  const evaluate = async (locked: { readonly assertOwned: () => void } | null): Promise<OwnerDigestResultV1> => {
    const current = readOwnerDigestStateAtPath(statePath);
    const makeResult = (
      outcome: OwnerDigestOutcome,
      slot: string | null,
      inbox: OwnerInboxV1 | null,
      text: string | null,
      lastSentSlot: string | null = current.state.last_sent_slot,
    ): OwnerDigestResultV1 => Object.freeze({
      protocol: OWNER_INBOX_PROTOCOL,
      kind: OWNER_DIGEST_KIND,
      outcome,
      slot,
      times,
      state_path: statePath,
      last_sent_slot: lastSentSlot,
      item_count: inbox?.items.length ?? 0,
      text,
      inbox,
    });
    const slot = dueDigestSlot(effectiveNow, times, current.state.last_sent_slot);
    if (slot === null) return makeResult('skipped_not_due', null, null, null);
    const inbox = readInbox();
    const text = formatOwnerInboxDigest(inbox);
    if (text === null) return makeResult('skipped_empty', slot, inbox, null);
    if (input.dry_run === true) return makeResult('dry_run', slot, inbox, text);
    if (input.notify === undefined) return makeResult('not_configured', slot, inbox, text);
    const delivery = await input.notify(input.env ?? process.env, {
      repository: notifyEventRepositoryName(inbox.repository),
      kind: 'owner.digest',
      data: {
        slot,
        repository: inbox.repository,
        parents: [...inbox.parents],
        item_count: inbox.items.length,
      },
      text,
    });
    if (delivery !== 'sent') return makeResult(delivery, slot, inbox, text);
    locked?.assertOwned();
    const next = recordOwnerDigestSentState(slot, effectiveNow);
    writeOwnerDigestStateAtomically(statePath, next);
    return makeResult('sent', slot, inbox, text, next.last_sent_slot);
  };

  if (input.dry_run === true) {
    return evaluate(null);
  }
  const lock = acquireExclusiveDirectoryLock(commonDir, OWNER_DIGEST_LOCK_RELATIVE_PATH);
  try {
    lock.assertOwned();
    return await evaluate(lock);
  } finally {
    lock.release();
  }
}

export function formatOwnerDigestResultText(result: OwnerDigestResultV1): string {
  switch (result.outcome) {
    case 'sent':
      return `Owner digest sent for slot ${result.slot} (${result.item_count} open item${result.item_count === 1 ? '' : 's'}).`;
    case 'dry_run':
      return `[dry-run] Owner digest due for slot ${result.slot}:\n${result.text ?? ''}`;
    case 'skipped_not_due':
      return `Owner digest not due (times ${result.times.join(',')}; last sent ${result.last_sent_slot ?? 'never'}).`;
    case 'skipped_empty':
      return `Owner digest skipped for slot ${result.slot}: inbox is empty (0 open items).`;
    case 'not_configured':
      return `Owner digest not sent for slot ${result.slot}: notify channels are not configured.`;
    case 'failed':
      return `Owner digest delivery failed for slot ${result.slot}.`;
  }
}
