import { isRecord } from '../evidence/is-record';
import { isAutopilotParkCategory, type AutopilotParkCategory } from './autopilot';
import type { BoardItemV1, BoardV1 } from './board';
import { readMergeHold, type BoardMergeHoldRecordV1, type BoardMergeHoldV1 } from './merge';
import {
  DECISION_HEADER,
  commentId,
  field,
  protocolComments,
  type BoardCommentPageV1,
  type BoardCommentV1,
} from './source';

/**
 * Pure owner inbox projection, digest scheduler, and human-channel immediate-push policy (#3819).
 * GitHub Board state stays the single source of truth: fields are read from protocol comments without
 * synthesizing defaults or deadlines, and a GitHub comment reply never starts an action.
 */
export const OWNER_INBOX_PROTOCOL = 1 as const;
export const OWNER_INBOX_KIND = 'repo-harness.owner-inbox' as const;
export const OWNER_DIGEST_STATE_PROTOCOL = 1 as const;
export const OWNER_DIGEST_STATE_RELATIVE_PATH = 'repo-harness/owner-digest-state.json' as const;
export const OWNER_DIGEST_LOCK_RELATIVE_PATH = `${OWNER_DIGEST_STATE_RELATIVE_PATH}.lock` as const;
export const DEFAULT_OWNER_DIGEST_TIMES = Object.freeze(['09:00', '18:00'] as const);

export const RELEASE_SET_GO_HEADER = 'repo-harness release set go' as const;
export { DECISION_HEADER };

export type OwnerInboxErrorCode =
  | 'owner_inbox_invalid_option'
  | 'owner_inbox_invalid_state'
  | 'owner_inbox_store_failed'
  | 'owner_inbox_read_failed';

export class OwnerInboxError extends Error {
  constructor(readonly code: OwnerInboxErrorCode, message: string) {
    super(message);
    this.name = 'OwnerInboxError';
  }
}

export type OwnerInboxCategory =
  | AutopilotParkCategory
  | 'blocking_hold'
  | 'release_set_go';

export type OwnerInboxTargetKind = 'parent' | 'issue' | 'pull_request';

export interface OwnerInboxItemV1 {
  readonly parent: number;
  readonly target_kind: OwnerInboxTargetKind;
  readonly target_number: number;
  readonly category: OwnerInboxCategory;
  readonly question: string;
  readonly recommendation: string | null;
  readonly default_action: string | null;
  readonly deadline: string | null;
  readonly url: string;
  readonly created_at: string;
}

export interface OwnerInboxV1 {
  readonly protocol: typeof OWNER_INBOX_PROTOCOL;
  readonly kind: typeof OWNER_INBOX_KIND;
  readonly observed_at: string;
  readonly repository: string;
  readonly parents: readonly number[];
  readonly items: readonly OwnerInboxItemV1[];
}

export interface OwnerInboxBoardInputV1 {
  readonly board: BoardV1;
  /** Optional thread comment pages keyed by GitHub issue/PR number (parent, sub-issues, open PRs). */
  readonly comments?: ReadonlyMap<number, BoardCommentPageV1>;
}

export interface OwnerInboxProjectInputV1 {
  readonly observed_at: string;
  readonly repository: string;
  readonly boards: readonly OwnerInboxBoardInputV1[];
}

export interface OwnerInboxCommentFieldsV1 {
  readonly question: string | null;
  readonly recommendation: string | null;
  readonly default_action: string | null;
  readonly deadline: string | null;
}

export interface OwnerDigestStateV1 {
  readonly protocol: typeof OWNER_DIGEST_STATE_PROTOCOL;
  readonly last_sent_slot: string | null;
  readonly last_sent_at: string | null;
}

export type HumanChannelNotifyInputV1 =
  | {
      readonly kind: 'attention_finding';
      readonly priority: 'P0' | 'P1' | 'P2' | 'P3';
      readonly is_new: boolean;
      readonly touches_i1_or_i2?: boolean;
    }
  | {
      readonly kind: 'merge_outcome_unknown';
    }
  | {
      readonly kind: 'agent.blocked';
      readonly blocked_kind: string | null;
      readonly labels?: Readonly<Record<string, string | undefined>>;
      readonly owner_park_category?: AutopilotParkCategory | null;
      readonly touches_i1_or_i2?: boolean;
    }
  | {
      readonly kind: 'owner.digest';
      readonly item_count: number;
    };

const DIGEST_TIME_PATTERN = /^([01][0-9]|2[0-3]):([0-5][0-9])$/u;
const DIGEST_SLOT_PATTERN = /^\d{4}-\d{2}-\d{2}@(?:[01][0-9]|2[0-3]):[0-5][0-9]$/u;
const ISO_UTC_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u;
const ISO_DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/u;
const ISO_DATETIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/u;
const RELATIVE_DURATION = /^([1-9][0-9]*)\s*([smhdw])$/iu;

const DURATION_UNIT_MS: Readonly<Record<string, number>> = Object.freeze({
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
});

const OWNER_IMMEDIATE_BLOCKED_KINDS: ReadonlySet<string> = new Set([
  'high_security_uncertain',
  'deployment_request',
  'owner_question',
  'owner_park',
  'security_i1',
  'security_i2',
  'i1',
  'i2',
]);

const TARGET_KIND_ORDER: Readonly<Record<OwnerInboxTargetKind, number>> = Object.freeze({
  parent: 0,
  issue: 1,
  pull_request: 2,
});

function optionalField(body: string, name: string): string | null {
  const value = field(body, name);
  return value === null || value === '' ? null : value;
}

/** Parse a positive relative duration (`30m`, `24h`, `7d`, `2w`, `60s`) into milliseconds; null when invalid. */
export function parseRelativeDurationMs(raw: string): number | null {
  const match = RELATIVE_DURATION.exec(raw.trim());
  if (match === null) return null;
  const amount = Number(match[1]);
  const unitMs = DURATION_UNIT_MS[match[2]!.toLowerCase()];
  if (!Number.isSafeInteger(amount) || unitMs === undefined) return null;
  const total = amount * unitMs;
  return Number.isSafeInteger(total) && total > 0 ? total : null;
}

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const check = new Date(Date.UTC(year, month - 1, day));
  return check.getUTCFullYear() === year && check.getUTCMonth() === month - 1 && check.getUTCDate() === day;
}

/** Parse an explicit ISO-8601 date or timestamp into canonical UTC ISO-8601; null when invalid. */
export function parseIsoDeadline(raw: string): string | null {
  const trimmed = raw.trim();
  const dateOnly = ISO_DATE_ONLY.exec(trimmed);
  if (dateOnly !== null) {
    const year = Number(dateOnly[1]);
    const month = Number(dateOnly[2]);
    const day = Number(dateOnly[3]);
    return isValidCalendarDate(year, month, day) ? new Date(Date.UTC(year, month - 1, day)).toISOString() : null;
  }
  const dateTime = ISO_DATETIME.exec(trimmed);
  if (dateTime === null) return null;
  const year = Number(dateTime[1]);
  const month = Number(dateTime[2]);
  const day = Number(dateTime[3]);
  const hour = Number(dateTime[4]);
  const minute = Number(dateTime[5]);
  const second = dateTime[6] === undefined ? 0 : Number(dateTime[6]);
  if (!isValidCalendarDate(year, month, day) || hour > 23 || minute > 59 || second > 59) return null;
  const offset = dateTime[7]!;
  if (offset !== 'Z') {
    const offHour = Number(offset.slice(1, 3));
    const offMin = Number(offset.slice(4, 6));
    if (offHour > 23 || offMin > 59) return null;
  }
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

/**
 * Parse owner inbox fields from one protocol comment body.
 * `Reason:` -> `question`, optional `Recommendation:` -> `recommendation`,
 * optional `Default:` -> `default_action`, optional `Deadline:` or relative `After:`
 * (resolved from `createdAt`) -> `deadline`. Missing fields stay `null`; nothing is synthesized.
 */
export function parseOwnerInboxCommentFields(body: string, createdAt: string): OwnerInboxCommentFieldsV1 {
  const question = optionalField(body, 'Reason');
  const recommendation = optionalField(body, 'Recommendation');
  const default_action = optionalField(body, 'Default');
  const explicitDeadline = optionalField(body, 'Deadline');
  let deadline: string | null = null;
  if (explicitDeadline !== null) {
    deadline = parseIsoDeadline(explicitDeadline);
  } else {
    const afterRaw = optionalField(body, 'After');
    if (afterRaw !== null) {
      const baseMs = Date.parse(createdAt);
      const durationMs = parseRelativeDurationMs(afterRaw);
      if (Number.isFinite(baseMs) && durationMs !== null) {
        deadline = new Date(baseMs + durationMs).toISOString();
      }
    }
  }
  return Object.freeze({ question, recommendation, default_action, deadline });
}

function findCommentByUrl(page: BoardCommentPageV1 | undefined, url: string): BoardCommentV1 | undefined {
  if (page === undefined) return undefined;
  const id = commentId(url);
  return page.comments.find(comment => comment.url === url || (id !== null && commentId(comment.url) === id));
}

function effectiveMergeHold(
  existing: BoardMergeHoldV1,
  page: BoardCommentPageV1 | undefined,
  scoped: boolean,
  headSha?: string | null,
): BoardMergeHoldV1 {
  if (existing.status === 'unknown' && page !== undefined && !page.truncated) {
    return readMergeHold(page, scoped, headSha);
  }
  return existing;
}

function projectHoldRecords(
  parentNumber: number,
  targetKind: OwnerInboxTargetKind,
  targetNumber: number,
  hold: BoardMergeHoldV1,
  page: BoardCommentPageV1 | undefined,
  observedAt: string,
): OwnerInboxItemV1[] {
  if (hold.status !== 'held') return [];
  const items: OwnerInboxItemV1[] = [];
  for (const record of hold.holds) {
    items.push(projectOneHoldRecord(parentNumber, targetKind, targetNumber, record, page, observedAt));
  }
  return items;
}

function projectOneHoldRecord(
  parentNumber: number,
  targetKind: OwnerInboxTargetKind,
  targetNumber: number,
  record: BoardMergeHoldRecordV1,
  page: BoardCommentPageV1 | undefined,
  observedAt: string,
): OwnerInboxItemV1 {
  const comment = findCommentByUrl(page, record.comment_url);
  const createdAt = comment?.created_at ?? observedAt;
  const parsed = comment === undefined
    ? { question: null, recommendation: null, default_action: null, deadline: null }
    : parseOwnerInboxCommentFields(comment.body, createdAt);
  const category: OwnerInboxCategory = record.park !== undefined ? record.park.category : 'blocking_hold';
  const question = parsed.question
    ?? record.park?.reason
    ?? `Blocking merge hold on ${targetKind} #${targetNumber} requires owner decision.`;
  return Object.freeze({
    parent: parentNumber,
    target_kind: targetKind,
    target_number: targetNumber,
    category,
    question,
    recommendation: parsed.recommendation,
    default_action: parsed.default_action,
    deadline: parsed.deadline,
    url: record.comment_url,
    created_at: createdAt,
  });
}

function commentSecond(createdAt: string): number | null {
  const ms = Date.parse(createdAt);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

/**
 * Open `repo-harness release set go` entries on a thread.
 * Only a `WRITE_ACCESS` comment counts as a protocol entry, and only a strictly newer
 * `WRITE_ACCESS` `repo-harness decision` comment whose `Re:` names its comment ID closes it.
 * Plain GitHub comments (including owner replies) never resolve or act on an inbox entry.
 */
function projectOpenReleaseSetGoEntries(
  parentNumber: number,
  targetKind: OwnerInboxTargetKind,
  targetNumber: number,
  page: BoardCommentPageV1 | undefined,
): OwnerInboxItemV1[] {
  if (page === undefined) return [];
  const entries = protocolComments(page, RELEASE_SET_GO_HEADER);
  if (entries.length === 0) return [];
  const decisions = protocolComments(page, DECISION_HEADER);
  const items: OwnerInboxItemV1[] = [];
  for (const entry of entries) {
    const id = commentId(entry.url);
    const entrySec = commentSecond(entry.created_at);
    const resolved = id !== null && entrySec !== null && decisions.some((decision) => {
      const decisionSec = commentSecond(decision.created_at);
      if (decisionSec === null || decisionSec <= entrySec) return false;
      const re = field(decision.body, 'Re') ?? '';
      return re.split(/\s+/u).some(token => commentId(token) === id);
    });
    if (resolved) continue;
    const parsed = parseOwnerInboxCommentFields(entry.body, entry.created_at);
    if (parsed.question === null) continue;
    items.push(Object.freeze({
      parent: parentNumber,
      target_kind: targetKind,
      target_number: targetNumber,
      category: 'release_set_go',
      question: parsed.question,
      recommendation: parsed.recommendation,
      default_action: parsed.default_action,
      deadline: parsed.deadline,
      url: entry.url,
      created_at: entry.created_at,
    }));
  }
  return items;
}

function projectBoardOwnerItems(entry: OwnerInboxBoardInputV1): OwnerInboxItemV1[] {
  const { board, comments } = entry;
  if (board.parent.state !== 'open') return [];
  const parentNumber = board.parent.number;
  const items: OwnerInboxItemV1[] = [];

  const parentPage = comments?.get(parentNumber);
  const parentHold = effectiveMergeHold(board.merge_hold, parentPage, true);
  items.push(...projectHoldRecords(parentNumber, 'parent', parentNumber, parentHold, parentPage, board.observed_at));
  items.push(...projectOpenReleaseSetGoEntries(parentNumber, 'parent', parentNumber, parentPage));

  const heldIssueNumbers = new Set<number>();
  const openItems = new Map<number, BoardItemV1>(
    board.items.filter(item => item.state === 'open').map(item => [item.number, item] as const),
  );
  for (const item of openItems.values()) {
    const page = comments?.get(item.number);
    const hold = effectiveMergeHold(item.merge_hold, page, false);
    const projected = projectHoldRecords(parentNumber, 'issue', item.number, hold, page, board.observed_at);
    if (projected.length > 0) heldIssueNumbers.add(item.number);
    items.push(...projected);
    items.push(...projectOpenReleaseSetGoEntries(parentNumber, 'issue', item.number, page));
  }

  if (board.plan.status === 'observed') {
    for (const planHold of board.plan.block.holds) {
      const targetKind: OwnerInboxTargetKind | null = planHold.issue === parentNumber
        ? (parentHold.status === 'held' ? null : 'parent')
        : (openItems.has(planHold.issue) && !heldIssueNumbers.has(planHold.issue) ? 'issue' : null);
      if (targetKind === null) continue;
      items.push(Object.freeze({
        parent: parentNumber,
        target_kind: targetKind,
        target_number: planHold.issue,
        category: 'blocking_hold',
        question: planHold.reason,
        recommendation: null,
        default_action: null,
        deadline: null,
        url: board.plan.comment_url,
        created_at: board.plan.created_at,
      }));
    }
  }

  for (const pr of board.pull_requests) {
    if (pr.state !== 'open') continue;
    const page = comments?.get(pr.number);
    const hold = effectiveMergeHold(pr.merge_hold, page, false, pr.head_sha);
    const projected = projectHoldRecords(parentNumber, 'pull_request', pr.number, hold, page, board.observed_at);
    items.push(...projected);
    items.push(...projectOpenReleaseSetGoEntries(parentNumber, 'pull_request', pr.number, page));
    const requiredPark = pr.autopilot_merge?.required_park;
    if (requiredPark != null && !projected.some(item => item.category === requiredPark.category)) {
      items.push(Object.freeze({
        parent: parentNumber,
        target_kind: 'pull_request',
        target_number: pr.number,
        category: requiredPark.category,
        question: requiredPark.reason,
        recommendation: null,
        default_action: null,
        deadline: null,
        url: pr.url,
        created_at: pr.head_committed_at,
      }));
    }
  }

  return items;
}

/**
 * Project open owner-facing items across open batch parents into a single read-only inbox document.
 * Deduplicates by `(parent, target_kind, target_number, url, category)` and sorts deterministically.
 */
export function projectOwnerInbox(input: OwnerInboxProjectInputV1): OwnerInboxV1 {
  const openBoards = input.boards.filter(entry => entry.board.parent.state === 'open');
  const parents = [...new Set(openBoards.map(entry => entry.board.parent.number))].sort((a, b) => a - b);
  const seen = new Set<string>();
  const items: OwnerInboxItemV1[] = [];
  for (const entry of openBoards) {
    for (const item of projectBoardOwnerItems(entry)) {
      const key = `${item.parent}:${item.target_kind}:${item.target_number}:${item.category}:${item.url}`;
      if (seen.has(key)) continue;
      seen.add(key);
      items.push(item);
    }
  }
  items.sort((left, right) =>
    left.parent - right.parent
    || TARGET_KIND_ORDER[left.target_kind] - TARGET_KIND_ORDER[right.target_kind]
    || left.target_number - right.target_number
    || left.created_at.localeCompare(right.created_at)
    || left.url.localeCompare(right.url));
  return Object.freeze({
    protocol: OWNER_INBOX_PROTOCOL,
    kind: OWNER_INBOX_KIND,
    observed_at: input.observed_at,
    repository: input.repository,
    parents: Object.freeze(parents),
    items: Object.freeze(items),
  });
}

function timeToMinutes(hhmm: string): number {
  const match = DIGEST_TIME_PATTERN.exec(hhmm);
  if (match === null) {
    throw new OwnerInboxError('owner_inbox_invalid_option', `digest time must be HH:MM (24-hour): ${JSON.stringify(hhmm)}`);
  }
  return Number(match[1]) * 60 + Number(match[2]);
}

/** Parse and validate exactly two distinct local `HH:MM` digest times, sorted ascending. */
export function parseDigestTimes(raw: string | readonly string[]): readonly [string, string] {
  const parts = typeof raw === 'string'
    ? raw.split(',').map(part => part.trim()).filter(Boolean)
    : raw.map(part => (typeof part === 'string' ? part.trim() : ''));
  if (parts.length !== 2) {
    throw new OwnerInboxError('owner_inbox_invalid_option', 'digest --times requires exactly two comma-separated HH:MM local times (for example 09:00,18:00)');
  }
  const validated = parts.map(part => ({ value: part, minutes: timeToMinutes(part) }));
  if (validated[0]!.minutes === validated[1]!.minutes) {
    throw new OwnerInboxError('owner_inbox_invalid_option', 'digest --times requires two distinct local times');
  }
  validated.sort((left, right) => left.minutes - right.minutes);
  return Object.freeze([validated[0]!.value, validated[1]!.value] as const);
}

/** Parse an explicit `--now <iso>` CLI argument into a valid Date. */
export function parseOwnerDigestNow(raw: string): Date {
  const trimmed = raw.trim();
  if (trimmed === '') {
    throw new OwnerInboxError('owner_inbox_invalid_option', '--now must be a valid ISO-8601 timestamp');
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    throw new OwnerInboxError('owner_inbox_invalid_option', `invalid --now timestamp: ${JSON.stringify(raw)}`);
  }
  return new Date(ms);
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

function localDateStamp(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
}

/**
 * Pure digest slot decision for two configurable local times (default `['09:00', '18:00']`).
 * Returns the due `YYYY-MM-DD@HH:MM` local slot when today's latest reached slot has not been sent yet,
 * or `null` before today's first slot or when `lastSentSlot` already covers the current slot.
 */
export function dueDigestSlot(
  now: Date,
  times: readonly string[] = DEFAULT_OWNER_DIGEST_TIMES,
  lastSentSlot: string | null = null,
): string | null {
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
    throw new OwnerInboxError('owner_inbox_invalid_option', 'now must be a valid Date');
  }
  if (lastSentSlot !== null && !DIGEST_SLOT_PATTERN.test(lastSentSlot)) {
    throw new OwnerInboxError('owner_inbox_invalid_state', `invalid last_sent_slot: ${JSON.stringify(lastSentSlot)}`);
  }
  const sorted = parseDigestTimes(times);
  const nowMinutes = now.getHours() * 60 + now.getMinutes();
  let latest: string | null = null;
  for (const candidate of sorted) {
    if (timeToMinutes(candidate) <= nowMinutes) latest = candidate;
  }
  if (latest === null) return null;
  const slot = `${localDateStamp(now)}@${latest}`;
  if (lastSentSlot !== null && lastSentSlot >= slot) return null;
  return slot;
}

export function defaultOwnerDigestState(): OwnerDigestStateV1 {
  return Object.freeze({
    protocol: OWNER_DIGEST_STATE_PROTOCOL,
    last_sent_slot: null,
    last_sent_at: null,
  });
}

/** Strict boundary decoder for `<git-common-dir>/repo-harness/owner-digest-state.json`. */
export function decodeOwnerDigestState(value: unknown): OwnerDigestStateV1 {
  if (!isRecord(value)) {
    throw new OwnerInboxError('owner_inbox_invalid_state', 'owner digest state must be a JSON object');
  }
  if (value.protocol !== OWNER_DIGEST_STATE_PROTOCOL) {
    throw new OwnerInboxError('owner_inbox_invalid_state', `unsupported owner digest state protocol: ${String(value.protocol)}`);
  }
  const actual = Object.keys(value).sort().join(',');
  const expected = 'last_sent_at,last_sent_slot,protocol';
  if (actual !== expected) {
    throw new OwnerInboxError('owner_inbox_invalid_state', `owner digest state fields are [${actual}], expected [${expected}]`);
  }
  const slot = value.last_sent_slot;
  const sentAt = value.last_sent_at;
  if (slot !== null && (typeof slot !== 'string' || !DIGEST_SLOT_PATTERN.test(slot))) {
    throw new OwnerInboxError('owner_inbox_invalid_state', 'owner digest state last_sent_slot must be YYYY-MM-DD@HH:MM or null');
  }
  if (sentAt !== null && (typeof sentAt !== 'string' || !ISO_UTC_INSTANT.test(sentAt) || !Number.isFinite(Date.parse(sentAt)))) {
    throw new OwnerInboxError('owner_inbox_invalid_state', 'owner digest state last_sent_at must be a UTC ISO-8601 timestamp or null');
  }
  if ((slot === null) !== (sentAt === null)) {
    throw new OwnerInboxError('owner_inbox_invalid_state', 'owner digest state last_sent_slot and last_sent_at must both be null or both be set');
  }
  return Object.freeze({
    protocol: OWNER_DIGEST_STATE_PROTOCOL,
    last_sent_slot: slot,
    last_sent_at: sentAt,
  });
}

export function recordOwnerDigestSentState(slot: string, now: Date): OwnerDigestStateV1 {
  if (!DIGEST_SLOT_PATTERN.test(slot)) {
    throw new OwnerInboxError('owner_inbox_invalid_state', `invalid digest slot: ${JSON.stringify(slot)}`);
  }
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
    throw new OwnerInboxError('owner_inbox_invalid_option', 'now must be a valid Date');
  }
  return Object.freeze({
    protocol: OWNER_DIGEST_STATE_PROTOCOL,
    last_sent_slot: slot,
    last_sent_at: now.toISOString(),
  });
}

function targetLabel(item: OwnerInboxItemV1): string {
  if (item.target_kind === 'parent') return `parent #${item.target_number}`;
  if (item.target_kind === 'pull_request') return `PR #${item.target_number}`;
  return `issue #${item.target_number}`;
}

/**
 * Format the owner inbox digest text. Returns `null` when the inbox is empty so an empty inbox sends nothing.
 */
export function formatOwnerInboxDigest(inbox: OwnerInboxV1): string | null {
  if (inbox.items.length === 0) return null;
  const header = `Owner inbox (${inbox.repository}) — ${inbox.items.length} open item${inbox.items.length === 1 ? '' : 's'}:`;
  const entries = inbox.items.map((item, index) => [
    `${index + 1}. [${item.category}] ${targetLabel(item)} (parent #${item.parent})`,
    `   Question: ${item.question}`,
    `   Recommendation: ${item.recommendation ?? 'none'}`,
    `   Default: ${item.default_action ?? 'none'}`,
    `   Deadline: ${item.deadline ?? 'none'}`,
    `   URL: ${item.url}`,
  ].join('\n'));
  const footer = 'Reply in one message in the orchestrator or advisor pane. A GitHub comment or notify reply never starts an action.';
  return [header, ...entries, footer].join('\n');
}

/** Human-readable rendering for `rh owner inbox`. */
export function formatOwnerInboxText(inbox: OwnerInboxV1): string {
  return formatOwnerInboxDigest(inbox) ?? `Owner inbox (${inbox.repository}): empty (0 open items).`;
}

/**
 * Pure human-channel immediate-push gate (`Slack`, `Discord`, `Telegram`).
 * Allows immediate push ONLY for:
 * - new P0 attention findings
 * - new P1 attention findings on I1/I2
 * - `merge_outcome_unknown`
 * - `agent.blocked` tied to owner parks or I1/I2 blocks (never routine worker permission prompts)
 * - non-empty `owner.digest` deliveries
 */
export function shouldNotifyHumanChannel(input: HumanChannelNotifyInputV1): boolean {
  switch (input.kind) {
    case 'merge_outcome_unknown':
      return true;
    case 'attention_finding':
      if (!input.is_new) return false;
      if (input.priority === 'P0') return true;
      return input.priority === 'P1' && input.touches_i1_or_i2 === true;
    case 'agent.blocked': {
      if (input.touches_i1_or_i2 === true) return true;
      if (input.owner_park_category != null && isAutopilotParkCategory(input.owner_park_category)) return true;
      if (typeof input.blocked_kind === 'string' && OWNER_IMMEDIATE_BLOCKED_KINDS.has(input.blocked_kind.trim().toLowerCase())) {
        return true;
      }
      const parkLabel = input.labels?.['repo-harness.park'];
      if (isAutopilotParkCategory(parkLabel)) return true;
      const securityLabel = input.labels?.['repo-harness.security']?.trim().toLowerCase();
      if (securityLabel === 'i1' || securityLabel === 'i2') return true;
      return false;
    }
    case 'owner.digest':
      return Number.isSafeInteger(input.item_count) && input.item_count > 0;
  }
}

/** Sanitize `owner/name` into a valid `botEvent` repository name (no slashes; null when invalid). */
export function notifyEventRepositoryName(repository: string): string | null {
  const leaf = repository.includes('/') ? repository.slice(repository.lastIndexOf('/') + 1) : repository;
  return /^[\w.-]{1,128}$/u.test(leaf) ? leaf : null;
}
