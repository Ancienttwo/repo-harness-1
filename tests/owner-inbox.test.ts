import { afterEach, describe, expect, spyOn, test } from 'bun:test';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { Command } from 'commander';
import { buildOwnerCommand, type OwnerCommandPorts } from '../src/cli/commands/autopilot';
import { buildProgram } from '../src/cli/index';
import { BOARD_PROTOCOL, type BoardHostPortsV1, type BoardItemV1, type BoardPullRequestV1, type BoardV1 } from '../src/core/board/board';
import { readMergeHold } from '../src/core/board/merge';
import {
  DECISION_HEADER,
  DEFAULT_OWNER_DIGEST_TIMES,
  OWNER_INBOX_KIND,
  OWNER_INBOX_PROTOCOL,
  OwnerInboxError,
  RELEASE_SET_GO_HEADER,
  dueDigestSlot,
  formatOwnerInboxDigest,
  parseDigestTimes,
  parseOwnerInboxCommentFields,
  projectOwnerInbox,
  shouldNotifyHumanChannel,
  type OwnerInboxV1,
} from '../src/core/board/owner-inbox';
import { BOARD_PARENTS_KIND, BOARD_PARENTS_PROTOCOL, type BoardParentsV1 } from '../src/core/board/parents';
import type { BoardCommentPageV1, BoardCommentV1 } from '../src/core/board/source';
import {
  collectOwnerInbox,
  ownerDigestStatePath,
  readOwnerDigestState,
  runOwnerInboxDigest,
  type OwnerDigestNotify,
} from '../src/effects/board/owner-inbox';
import { commitAll, initGitRepo, tmpWorkspace } from './helpers/repo-fixture';

const REPO = 'aimpact-inc/repo-harness';
const SHA = 'a'.repeat(40);
const cleanupPaths: string[] = [];

afterEach(() => {
  for (const path of cleanupPaths.splice(0)) rmSync(path, { recursive: true, force: true });
});

function createTempGitRepo(prefix = 'rh-owner-inbox-'): string {
  const dir = tmpWorkspace(prefix);
  cleanupPaths.push(dir);
  initGitRepo(dir);
  writeFileSync(join(dir, 'README.md'), 'owner inbox fixture\n');
  commitAll(dir, 'init');
  return dir;
}

function comment(
  number: number,
  id: number,
  createdAt: string,
  body: string,
  association = 'OWNER',
  kind: 'issues' | 'pull' = 'issues',
): BoardCommentV1 {
  return {
    url: `https://github.com/${REPO}/${kind}/${number}#issuecomment-${id}`,
    created_at: createdAt,
    author_association: association,
    body,
  };
}

function page(comments: readonly BoardCommentV1[], truncated = false): BoardCommentPageV1 {
  return { truncated, comments };
}

function makeItem(number: number, comments: BoardCommentPageV1, state: 'open' | 'closed' = 'open'): BoardItemV1 {
  return {
    number,
    title: `Issue #${number}`,
    url: `https://github.com/${REPO}/issues/${number}`,
    state,
    labels: ['tier:medium'],
    tier: 'medium',
    milestone: null,
    blocked_by: [],
    claim: { status: 'none' },
    claim_status: { status_kind: 'none' },
    writer_completion: null,
    open_questions: { status: 'observed', questions: [] },
    pull_requests: [],
    merge_hold: readMergeHold(comments, false),
  };
}

function makePr(number: number, comments: BoardCommentPageV1, state: 'open' | 'closed' | 'merged' = 'open'): BoardPullRequestV1 {
  return {
    number,
    url: `https://github.com/${REPO}/pull/${number}`,
    state,
    is_draft: false,
    base_ref: 'main',
    base_sha: SHA,
    head_ref: `feat/${number}`,
    head_sha: SHA,
    head_committed_at: '2026-12-03T00:00:00.000Z',
    merged_at: null,
    closes: [],
    refs: [],
    files: ['src/core/board/owner-inbox.ts'],
    cleared_hazard_paths: [],
    required_check: { status: 'success', completed_at: '2026-12-03T00:05:00.000Z', contexts: [] },
    acceptance: { status: 'not_accepted' },
    review_fail: null,
    review_records: { status: 'observed', gatekeeper: null, reviewer: null, head: { gatekeeper: false, reviewer: false } },
    open_questions: { status: 'observed', questions: [] },
    merge_readiness: null,
    merge_readiness_observed_at: null,
    tier: 'medium',
    second_review: 'not_required',
    gatekeeper_review: 'none',
    writer_models: [],
    writer_family: null,
    merge_hold: readMergeHold(comments, false, SHA),
  };
}

function makeBoard(input: {
  readonly parent: number;
  readonly observedAt: string;
  readonly parentComments: BoardCommentPageV1;
  readonly items?: readonly BoardItemV1[];
  readonly pullRequests?: readonly BoardPullRequestV1[];
  readonly state?: 'open' | 'closed';
}): BoardV1 {
  return {
    protocol: BOARD_PROTOCOL,
    kind: 'repo-harness.board',
    observed_at: input.observedAt,
    repository: REPO,
    default_branch: 'main',
    acceptance_merge: 'on',
    parent: {
      number: input.parent,
      title: `Parent #${input.parent}`,
      url: `https://github.com/${REPO}/issues/${input.parent}`,
      state: input.state ?? 'open',
      labels: [],
      milestone: null,
    },
    plan: { status: 'absent', truncated: false },
    merge_hold: readMergeHold(input.parentComments, true),
    items: input.items ?? [],
    pull_requests: input.pullRequests ?? [],
    path_owners: { status: 'observed', owners: [] },
    execution: { status: 'observed', terminals: [] },
    seat_liveness: { status: 'observed', probes: [] },
    daily_run: { status: 'unavailable', reason: 'test_fixture' },
    tooling: {
      hc: { status: 'observed', version: '0.1.25', min_version: '0.1.22' },
      herdr_app: { status: 'not_pinned' },
    },
  };
}

const unusedHost: BoardHostPortsV1 = {
  seatTerminals: () => ({ status: 'observed', terminals: [] }),
  closeoutTerminals: () => ({ status: 'observed', terminals: [] }),
  hcVersion: () => ({ status: 'observed', version: '0.1.25' }),
  advisorSend: () => ({ status: 'unavailable', reason: 'unused' }),
  seatRead: () => ({ status: 'unavailable', reason: 'unused' }),
  childProcessCounts: () => ({ status: 'unavailable', reason: 'unused' }),
  closeTerminal: () => ({ status: 'unavailable', reason: 'unused' }),
};

async function runOwnerCli(args: readonly string[], ports: OwnerCommandPorts) {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const program = new Command().name('rh');
  program.addCommand(buildOwnerCommand(ports));
  const out = spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => { stdout.push(String(chunk)); return true; });
  const err = spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => { stderr.push(String(chunk)); return true; });
  const prev = process.exitCode;
  process.exitCode = 0;
  try {
    await program.parseAsync([...args], { from: 'user' });
    return { exitCode: process.exitCode, stdout: stdout.join(''), stderr: stderr.join('') };
  } finally {
    process.exitCode = prev;
    out.mockRestore();
    err.mockRestore();
  }
}

describe('owner inbox projection and CLI', () => {
  test('multi-parent rh owner inbox --json projects all 4 fields plus provenance without synthesizing missing defaults or deadlines', async () => {
    const observedAt = '2026-12-03T01:00:00.000Z';
    const issue101Comments = page([
      comment(101, 1001, '2026-12-02T10:00:00.000Z', [
        'repo-harness merge hold',
        'Category: owner_question',
        'Non-blocking: true',
        'Reason: Keep digest default times at 09:00 and 18:00?',
        'Recommendation: Keep 09:00 and 18:00 local time.',
        'Default: Keep 09:00 and 18:00.',
        'After: 24h',
      ].join('\n')),
    ]);
    const issue102ReleasedComments = page([
      comment(102, 1002, '2026-12-02T08:00:00.000Z', 'repo-harness merge hold\nCategory: owner_question\nNon-blocking: true\nReason: Already cleared'),
      comment(102, 1003, '2026-12-02T09:00:00.000Z', 'repo-harness merge hold released\nReason: Owner answered locally'),
    ]);
    const pr201Comments = page([
      comment(201, 2001, '2026-12-02T11:30:00.000Z', [
        'repo-harness merge hold',
        'Category: high_security_uncertain',
        'Non-blocking: true',
        'Reason: Approve I1 secret-env allowlist change on PR #201.',
        'Recommendation: Approve scoped allowlist.',
      ].join('\n'), 'OWNER', 'pull'),
    ]);
    const parent3800Comments = page([]);
    const parent3810Comments = page([
      comment(3810, 3001, '2026-12-02T12:00:00.000Z', [
        'repo-harness merge hold',
        'Reason: Hold batch #3810 until owner approves schema cutover.',
        'Deadline: 2026-12-05T12:00:00Z',
      ].join('\n')),
      comment(3810, 3002, '2026-12-02T13:00:00.000Z', [
        RELEASE_SET_GO_HEADER,
        'Reason: Give GO for v0.39.0 release set (#3819, #3820).',
        'Recommendation: Ship v0.39.0 after daily CI passes.',
      ].join('\n')),
      // Resolved release-set GO must be excluded.
      comment(3810, 3003, '2026-12-01T10:00:00.000Z', `${RELEASE_SET_GO_HEADER}\nReason: Give GO for v0.38.4.`),
      comment(3810, 3004, '2026-12-01T11:00:00.000Z', `${DECISION_HEADER}\nRe: https://github.com/${REPO}/issues/3810#issuecomment-3003\nDecision: Shipped v0.38.4.`),
    ]);

    const parentsDoc: BoardParentsV1 = {
      protocol: BOARD_PARENTS_PROTOCOL,
      kind: BOARD_PARENTS_KIND,
      observed_at: observedAt,
      repository: REPO,
      parents: [
        { number: 3800, title: 'Parent #3800', url: `https://github.com/${REPO}/issues/3800`, updated_at: observedAt, sub_issues: { total: 2, completed: 0 } },
        { number: 3810, title: 'Parent #3810', url: `https://github.com/${REPO}/issues/3810`, updated_at: observedAt, sub_issues: { total: 1, completed: 0 } },
      ],
    };
    const boardsByParent = new Map<number, BoardV1>([
      [3800, makeBoard({
        parent: 3800,
        observedAt,
        parentComments: parent3800Comments,
        items: [makeItem(101, issue101Comments), makeItem(102, issue102ReleasedComments)],
        pullRequests: [makePr(201, pr201Comments)],
      })],
      [3810, makeBoard({
        parent: 3810,
        observedAt,
        parentComments: parent3810Comments,
      })],
    ]);
    const commentsByNumber = new Map<number, BoardCommentPageV1>([
      [3800, parent3800Comments],
      [3810, parent3810Comments],
      [101, issue101Comments],
      [102, issue102ReleasedComments],
      [201, pr201Comments],
    ]);

    const repoRoot = createTempGitRepo();
    const res = await runOwnerCli(['owner', 'inbox', '--json'], {
      cwd: () => repoRoot,
      now: () => new Date(observedAt),
      collectInbox: (root, at) => collectOwnerInbox({
        repo_root: root,
        host: unusedHost,
        now: () => at,
        collect_parents: () => parentsDoc,
        collect_board: (parent) => boardsByParent.get(parent)!,
        read_comments: (_repo, number) => commentsByNumber.get(number) ?? page([]),
      }),
    });

    expect(res.exitCode, res.stderr).toBe(0);
    const inbox = JSON.parse(res.stdout) as OwnerInboxV1;
    expect(inbox.protocol).toBe(OWNER_INBOX_PROTOCOL);
    expect(inbox.kind).toBe(OWNER_INBOX_KIND);
    expect(inbox.parents).toEqual([3800, 3810]);
    expect(inbox.items).toEqual([
      {
        parent: 3800,
        target_kind: 'issue',
        target_number: 101,
        category: 'owner_question',
        question: 'Keep digest default times at 09:00 and 18:00?',
        recommendation: 'Keep 09:00 and 18:00 local time.',
        default_action: 'Keep 09:00 and 18:00.',
        deadline: '2026-12-03T10:00:00.000Z',
        url: `https://github.com/${REPO}/issues/101#issuecomment-1001`,
        created_at: '2026-12-02T10:00:00.000Z',
      },
      {
        parent: 3800,
        target_kind: 'pull_request',
        target_number: 201,
        category: 'high_security_uncertain',
        question: 'Approve I1 secret-env allowlist change on PR #201.',
        recommendation: 'Approve scoped allowlist.',
        default_action: null,
        deadline: null,
        url: `https://github.com/${REPO}/pull/201#issuecomment-2001`,
        created_at: '2026-12-02T11:30:00.000Z',
      },
      {
        parent: 3810,
        target_kind: 'parent',
        target_number: 3810,
        category: 'blocking_hold',
        question: 'Hold batch #3810 until owner approves schema cutover.',
        recommendation: null,
        default_action: null,
        deadline: '2026-12-05T12:00:00.000Z',
        url: `https://github.com/${REPO}/issues/3810#issuecomment-3001`,
        created_at: '2026-12-02T12:00:00.000Z',
      },
      {
        parent: 3810,
        target_kind: 'parent',
        target_number: 3810,
        category: 'release_set_go',
        question: 'Give GO for v0.39.0 release set (#3819, #3820).',
        recommendation: 'Ship v0.39.0 after daily CI passes.',
        default_action: null,
        deadline: null,
        url: `https://github.com/${REPO}/issues/3810#issuecomment-3002`,
        created_at: '2026-12-02T13:00:00.000Z',
      },
    ]);
  });

  test('buildProgram registers rh owner inbox and rh owner digest commands', () => {
    const program = buildProgram();
    const owner = program.commands.find(command => command.name() === 'owner');
    expect(owner).toBeDefined();
    expect(owner!.commands.map(command => command.name()).sort()).toEqual(['digest', 'inbox']);
  });
});

describe('owner digest scheduling and empty suppression', () => {
  test('dueDigestSlot fires once per local morning/evening slot and rejects invalid times', () => {
    const beforeMorning = new Date(2026, 11, 3, 8, 59, 0);
    const atMorning = new Date(2026, 11, 3, 9, 0, 0);
    const midday = new Date(2026, 11, 3, 13, 30, 0);
    const atEvening = new Date(2026, 11, 3, 18, 0, 0);
    const nextMorning = new Date(2026, 11, 4, 9, 0, 0);

    expect(dueDigestSlot(beforeMorning, DEFAULT_OWNER_DIGEST_TIMES, null)).toBeNull();
    expect(dueDigestSlot(atMorning, DEFAULT_OWNER_DIGEST_TIMES, null)).toBe('2026-12-03@09:00');
    expect(dueDigestSlot(midday, DEFAULT_OWNER_DIGEST_TIMES, '2026-12-03@09:00')).toBeNull();
    expect(dueDigestSlot(atEvening, DEFAULT_OWNER_DIGEST_TIMES, '2026-12-03@09:00')).toBe('2026-12-03@18:00');
    expect(dueDigestSlot(atEvening, DEFAULT_OWNER_DIGEST_TIMES, '2026-12-03@18:00')).toBeNull();
    expect(dueDigestSlot(nextMorning, DEFAULT_OWNER_DIGEST_TIMES, '2026-12-03@18:00')).toBe('2026-12-04@09:00');
    expect(parseDigestTimes('20:15,08:30')).toEqual(['08:30', '20:15']);
    expect(() => parseDigestTimes('09:00')).toThrow(OwnerInboxError);
    expect(() => parseDigestTimes('09:00,09:00')).toThrow(OwnerInboxError);
    expect(() => parseDigestTimes('25:00,18:00')).toThrow(OwnerInboxError);
  });

  test('empty inbox sends nothing and writes no digest state; non-empty digest sends once per due slot', async () => {
    const repoRoot = createTempGitRepo();
    const stateFile = ownerDigestStatePath(repoRoot);
    const sentEvents: Array<{ readonly kind: string; readonly repository: string | null; readonly text: string; readonly data: Record<string, unknown> }> = [];
    const notify: OwnerDigestNotify = async (_env, event) => {
      sentEvents.push(event);
      return 'sent';
    };
    const morning = new Date(2026, 11, 3, 9, 5, 0);
    const evening = new Date(2026, 11, 3, 18, 5, 0);
    const emptyInbox: OwnerInboxV1 = {
      protocol: OWNER_INBOX_PROTOCOL,
      kind: OWNER_INBOX_KIND,
      observed_at: morning.toISOString(),
      repository: REPO,
      parents: [3800],
      items: [],
    };
    expect(formatOwnerInboxDigest(emptyInbox)).toBeNull();

    const emptyResult = await runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: morning,
      notify,
      collect_inbox: () => emptyInbox,
    });
    expect(emptyResult.outcome).toBe('skipped_empty');
    expect(emptyResult.text).toBeNull();
    expect(sentEvents).toHaveLength(0);
    expect(existsSync(stateFile)).toBe(false);

    const nonEmptyInbox: OwnerInboxV1 = {
      ...emptyInbox,
      items: [{
        parent: 3800,
        target_kind: 'pull_request',
        target_number: 201,
        category: 'deployment_request',
        question: 'Approve v0.39.0 release.',
        recommendation: 'Publish v0.39.0.',
        default_action: null,
        deadline: null,
        url: `https://github.com/${REPO}/pull/201#issuecomment-2001`,
        created_at: '2026-12-03T00:00:00.000Z',
      }],
    };

    const dryRun = await runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: morning,
      dry_run: true,
      notify,
      collect_inbox: () => nonEmptyInbox,
    });
    expect(dryRun.outcome).toBe('dry_run');
    expect(dryRun.text).toContain('Approve v0.39.0 release.');
    expect(sentEvents).toHaveLength(0);
    expect(existsSync(stateFile)).toBe(false);

    const firstSend = await runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: morning,
      notify,
      collect_inbox: () => nonEmptyInbox,
    });
    expect(firstSend.outcome).toBe('sent');
    expect(firstSend.slot).toBe('2026-12-03@09:00');
    expect(sentEvents).toHaveLength(1);
    expect(sentEvents[0]!.kind).toBe('owner.digest');
    expect(sentEvents[0]!.repository).toBe('repo-harness');
    expect(readOwnerDigestState(repoRoot).state.last_sent_slot).toBe('2026-12-03@09:00');

    // Same slot does not double-send.
    const repeatSameSlot = await runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: new Date(2026, 11, 3, 12, 0, 0),
      notify,
      collect_inbox: () => nonEmptyInbox,
    });
    expect(repeatSameSlot.outcome).toBe('skipped_not_due');
    expect(sentEvents).toHaveLength(1);

    // Evening slot sends once and updates state.
    const eveningSend = await runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: evening,
      notify,
      collect_inbox: () => nonEmptyInbox,
    });
    expect(eveningSend.outcome).toBe('sent');
    expect(eveningSend.slot).toBe('2026-12-03@18:00');
    expect(sentEvents).toHaveLength(2);
    expect(JSON.parse(readFileSync(stateFile, 'utf8'))).toMatchObject({ protocol: 1, last_sent_slot: '2026-12-03@18:00' });

    // Corrupted digest state fails closed.
    mkdirSync(dirname(stateFile), { recursive: true });
    writeFileSync(stateFile, '{"protocol": 99}\n');
    await expect(runOwnerInboxDigest({
      repo_root: repoRoot,
      host: unusedHost,
      at: evening,
      notify,
      collect_inbox: () => nonEmptyInbox,
    })).rejects.toThrow(OwnerInboxError);

    // CLI option handling: --times, --now, --dry-run, --json and invalid --times exit 2.
    rmSync(stateFile);
    const localMorningIso = new Date(2026, 11, 3, 8, 35, 0).toISOString();
    const cliDryRun = await runOwnerCli(['owner', 'digest', '--times', '08:30,20:15', '--now', localMorningIso, '--dry-run', '--json'], {
      cwd: () => repoRoot,
      host: unusedHost,
      notify,
      collectInbox: () => nonEmptyInbox,
    });
    expect(cliDryRun.exitCode, cliDryRun.stderr).toBe(0);
    expect(JSON.parse(cliDryRun.stdout)).toMatchObject({ outcome: 'dry_run', slot: '2026-12-03@08:30', times: ['08:30', '20:15'], item_count: 1 });
    expect(existsSync(stateFile)).toBe(false);

    const cliInvalid = await runOwnerCli(['owner', 'digest', '--times', '99:00'], { cwd: () => repoRoot, host: unusedHost });
    expect(cliInvalid.exitCode).toBe(2);
    expect(JSON.parse(cliInvalid.stderr)).toMatchObject({ ok: false, error: 'owner_inbox_invalid_option' });
  });
});

describe('human-channel immediate push gating', () => {
  test('allows immediate push only for new P0, new P1 on I1/I2, merge_outcome_unknown, and owner-park/I1-I2 agent.blocked', () => {
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P0', is_new: true })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P0', is_new: false })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P1', is_new: true, touches_i1_or_i2: true })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P1', is_new: true, touches_i1_or_i2: false })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P2', is_new: true })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'attention_finding', priority: 'P3', is_new: true })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'merge_outcome_unknown' })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'permission' })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'question' })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: null })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'high_security_uncertain' })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'deployment_request' })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'owner_question' })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'i1' })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'agent.blocked', blocked_kind: 'permission', touches_i1_or_i2: true })).toBe(true);
    expect(shouldNotifyHumanChannel({ kind: 'owner.digest', item_count: 0 })).toBe(false);
    expect(shouldNotifyHumanChannel({ kind: 'owner.digest', item_count: 1 })).toBe(true);
  });
});

describe('negative authority invariant: GitHub comment answer starts no action', () => {
  test('a GitHub comment answering an inbox park or release-set GO leaves both open and triggers zero mutations', () => {
    const observedAt = '2026-12-03T02:00:00.000Z';
    const parentComments = page([
      comment(3810, 4001, '2026-12-02T12:00:00.000Z', [
        'repo-harness merge hold',
        'Category: deployment_request',
        'Non-blocking: true',
        'Reason: Approve production release v0.39.0.',
      ].join('\n')),
      comment(3810, 4002, '2026-12-02T12:05:00.000Z', [
        RELEASE_SET_GO_HEADER,
        'Reason: Give GO for release set v0.39.0.',
      ].join('\n')),
      // Plain owner GitHub comment answering the inbox items must NOT clear them or start any action.
      comment(3810, 4003, '2026-12-02T13:00:00.000Z', '1. GO for v0.39.0\n2. Approved — ship it.', 'OWNER'),
    ]);

    const board = makeBoard({ parent: 3810, observedAt, parentComments });
    const inbox = projectOwnerInbox({
      observed_at: observedAt,
      repository: REPO,
      boards: [{ board, comments: new Map([[3810, parentComments]]) }],
    });

    expect(inbox.items.map(item => [item.category, item.url])).toEqual([
      ['deployment_request', `https://github.com/${REPO}/issues/3810#issuecomment-4001`],
      ['release_set_go', `https://github.com/${REPO}/issues/3810#issuecomment-4002`],
    ]);
    // Verify invalid relative/absolute deadlines fail closed to null rather than synthesizing values.
    expect(parseOwnerInboxCommentFields('Reason: Decide\nDeadline: tomorrow\nAfter: 24h', '2026-12-02T12:00:00.000Z').deadline).toBeNull();
  });
});
