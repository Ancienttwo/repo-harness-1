import type { Nodes } from 'mdast';
import { fromMarkdown } from 'mdast-util-from-markdown';
import { ACCEPTANCE_RECORD_HEADER, type BoardPullRequestV1, type BoardRequiredCheckV1, type BoardV1 } from './board';
import { planRefusal, prHasCommentHold, requiredCheckDetail } from './merge';
import type { SeatRouteV1 } from './seat-routing';
import { DEFAULT_SEATS_CONFIG, isReviewSeat, SEAT_IDS, type SeatConfigV1, type SeatId } from './seats-settings';
import { isRecord } from '../evidence/is-record';
import { sha256Hex } from '../evidence/sha256';
import { REVIEW_SEVERITY_BAR } from '../review/finding-severity';
import { modelFamily } from '../review/model-family';
import { acceptanceReviewRound, receiptSkeleton, type SeatReviewHarness } from '../review/review-publish';
import { redactSecretAssignments, replaceSecrets } from '../security/secret-patterns';
import {
  acceptanceRowSeat,
  carriedPassContext,
  gatekeeperReviewEvidence,
  reviewRule,
  round3FixCheckContext,
  REVIEW_START_HEADER,
  REVIEW_START_STATUS_HEADER,
} from './review-rules';
import {
  ACCEPTANCE_DISPOSITION_HEADER,
  claimStatusTarget,
  parseAcceptanceDisposition,
  parseAcceptanceRecord,
  parseClaimStatus,
  parseRecordFindingEntries,
  protocolComments,
  WRITE_ACCESS,
  type AcceptanceRowV1,
  type BoardCommentPageV1,
  type BoardCommentV1,
} from './source';

export { REVIEW_START_HEADER, REVIEW_START_STATUS_HEADER };
export const REVIEW_LAUNCH_BREAKER_LIMIT = 3;

/**
 * Review start (#2002): which open pull requests need a review seat now, and which seats. It is a pure projection
 * of the board and of the start markers on each pull request. It writes nothing.
 *
 * A start marker is one `repo-harness review start` comment with `Subject: <head sha>` and `Seat: gatekeeper|reviewer`. It covers
 * that head for that seat until a `repo-harness review start status` comment with `Status: released` names it. The marker is the
 * one record that a seat started for a head, so a second run, or a seat that ended without a record, never starts a second seat
 * of the same role. A released marker permits a retry without restarting the other seat. Three releases for one head and seat stop
 * retries for that seat. Review records are attributed by
 * `acceptanceRowSeat` (explicit `Seat:` on record or claim, or an unambiguous single start marker) and `planReview` reads the
 * configured `reviewer` seat (`ReviewInputV1.reviewer`). A High head starts the gatekeeper, and the reviewer too while the board
 * reports `second_review: pending` (unless a carried seatless Round-1 PASS already covers one seat's family). A Medium head prefers
 * the gatekeeper when the effective gatekeeper's family differs from the writer's, and selects the reviewer when the writer shares
 * the gatekeeper's family or the gatekeeper cannot launch. An unknown writer family starts no seat, because no seat is sure to
 * record `different-family`. A gatekeeper starts only when the effective gatekeeper (#2253) has a known model family, is not of
 * the writer's family where it gives the different-family row (a Medium head, or a High head that takes no reviewer row), and is not
 * of the reviewer family where the head takes a reviewer row. The reviewer starts only with a known family that differs from the
 * gatekeeper's on a High head and from the writer's on a Medium head.
 *
 * The two High seats of a head that no seat reviewed start in parallel on the same head (#3190 section 2.3). The reviewer alone starts
 * when the gatekeeper of the head is `pass` (`BoardPullRequestV1.gatekeeper_review`), and the gatekeeper alone after a gatekeeper FAIL.
 * In a fix round only the seat that returned FAIL starts: the PASS of the other seat carries to the fix head (#3187). The delta base
 * stays the newest earlier head that this seat finished reviewing (by `acceptanceRowSeat`, or legacy seatless family match against the
 * configured seats when two start markers existed), else the whole diff.
 */

export type ReviewSkipReason = 'not_open' | 'draft' | 'ci_not_green' | 'accepted' | 'acceptance_unknown' | 'started' | 'launch_circuit_broken' | 'writer_family_unknown' | 'review_family_unavailable' | 'plan_hold' | 'plan_unavailable' | 'merge_hold' | 'review_round_cap';

export type ReviewSeat = 'gatekeeper' | 'reviewer';

export interface ReviewSeatStartV1 {
  readonly seat: ReviewSeat;
  readonly reviewer_family: string | null;
  /** The earlier head that this seat's own review finished; null gives the seat the whole diff. */
  readonly delta_from: string | null;
}

export type ReviewDecisionV1 =
  | {
    readonly pr: number; readonly action: 'start'; readonly head_ref: string; readonly head_sha: string;
    readonly tier: 'medium' | 'high'; readonly round: number; readonly seats: readonly ReviewSeatStartV1[];
    readonly writer_models: readonly string[]; readonly writer_family: string | null;
  }
  | { readonly pr: number; readonly action: 'skip'; readonly reason: ReviewSkipReason; readonly detail: string };

export interface ReviewInputV1 {
  readonly board: BoardV1;
  /** The comments of each open pull request of the board. */
  readonly comments: ReadonlyMap<number, BoardCommentPageV1>;
  /** `effectiveGatekeeper`: the seat that `seats argv gatekeeper` launches now, and its route line. */
  readonly gatekeeper: SeatRouteV1;
  /** Configured `reviewer` seat; defaults to `DEFAULT_SEATS_CONFIG.reviewer`. */
  readonly reviewer?: SeatConfigV1;
}

/** Why the effective gatekeeper cannot give this head its different-family review, or null when it can. */
function gatekeeperFamilyGap(gatekeeper: SeatRouteV1, writer: string | null, givesDifferentFamily: boolean, reviewer: string | null): string | null {
  const family = gatekeeperFamily(gatekeeper);
  if (gatekeeper.id === null) return 'no gatekeeper seat can launch';
  if (family === null) return `the model of seats.${gatekeeper.id}.model has no known family`;
  if (givesDifferentFamily && family === writer) return `the gatekeeper family ${family} is the writer family`;
  return reviewer !== null && family === reviewer ? `this head takes a reviewer row, so the gatekeeper family ${family} must differ from the reviewer family` : null;
}

/** A user-set model id is free text that a pasted secret can fill (#3250): a refusal names the seat, and the route line only when it holds no model. */
const routeWithoutModel = (gatekeeper: SeatRouteV1): string => (gatekeeper.id === null ? gatekeeper.line : `gatekeeper: ${gatekeeper.id}`);

const gatekeeperFamily = (gatekeeper: SeatRouteV1): string | null => gatekeeper.id === null || gatekeeper.seat.model === null ? null : modelFamily(gatekeeper.seat.model);

/** Why the configured reviewer cannot give this head an independent row, or null when it can. */
function reviewerFamilyGap(reviewer: string | null, writer: string | null, gatekeepers: readonly (string | null)[], tier: 'medium' | 'high', allowWriterFamily = false): string | null {
  // A user-set id is free text that a pasted secret can fill (#3250), so the skip names the field, not its value.
  if (reviewer === null) return 'the model of seats.reviewer.model has no known family, so its row cannot count as another family';
  if (!allowWriterFamily && tier === 'medium' && reviewer === writer) return `the reviewer family ${reviewer} is the writer family`;
  return (tier === 'high' || allowWriterFamily) && gatekeepers.includes(reviewer) ? `the reviewer family ${reviewer} is the gatekeeper family, so the two rows are not independent` : null;
}

/** Resolve the unique seat that recorded the earlier blocking FAIL on a confined fix head. */
function resolveSingleFailSeat(
  failRows: readonly AcceptanceRowV1[],
  carriedRows: readonly AcceptanceRowV1[],
  page: BoardCommentPageV1,
  reviewer: string | null,
  gkFamily: string | null,
): ReviewSeat | null {
  const failSeats = new Set<ReviewSeat>();
  for (const row of failRows) {
    const explicit = acceptanceRowSeat(row, page);
    if (explicit !== null) {
      failSeats.add(explicit);
      continue;
    }
    const family = row.model === null ? null : modelFamily(row.model);
    if (family !== null && reviewer !== null && gkFamily !== null && reviewer !== gkFamily) {
      if (family === reviewer) failSeats.add('reviewer');
      else if (family === gkFamily) failSeats.add('gatekeeper');
    }
  }
  if (failSeats.size === 1) return [...failSeats][0]!;
  if (failSeats.size > 1) return null;
  const passSeats = new Set(carriedRows.map(row => acceptanceRowSeat(row, page)).filter((seat): seat is ReviewSeat => seat !== null));
  if (passSeats.size === 1) return [...passSeats][0] === 'gatekeeper' ? 'reviewer' : 'gatekeeper';
  return null;
}

const field = (comment: BoardCommentV1, name: string): string | null => {
  const line = comment.body.replace(/\r\n/gu, '\n').split('\n').find(entry => entry.startsWith(`${name}: `));
  return line === undefined ? null : line.slice(name.length + 2).trim();
};

function releasedMarkerUrls(page: BoardCommentPageV1): ReadonlySet<string | null> {
  return new Set(protocolComments(page, REVIEW_START_STATUS_HEADER)
    .filter(comment => parseClaimStatus(comment)?.status.startsWith('released') === true)
    .map(claimStatusTarget));
}

/** The live markers of one seat: those that no `released` status names. */
function liveMarkers(page: BoardCommentPageV1, seat: ReviewSeat): BoardCommentV1[] {
  const released = releasedMarkerUrls(page);
  return protocolComments(page, REVIEW_START_HEADER).filter(comment => field(comment, 'Seat') === seat && !released.has(comment.url));
}

function releasedMarkersForHead(page: BoardCommentPageV1, head: string, seat: ReviewSeat): number {
  const released = releasedMarkerUrls(page);
  return protocolComments(page, REVIEW_START_HEADER).filter(comment =>
    released.has(comment.url) && field(comment, 'Subject') === head && field(comment, 'Seat') === seat).length;
}

/**
 * The newest earlier head that has an acceptance row belonging to this seat (`acceptanceRowSeat` first, else legacy
 * seatless row matched against distinct configured `reviewer` and `gkFamily`). Works with or without a live start
 * marker when `acceptanceRowSeat` establishes the seat; otherwise returns null so that seat reviews the whole diff.
 */
function deltaBase(page: BoardCommentPageV1, head: string, seat: ReviewSeat, reviewer: string | null, gkFamily: string | null): string | null {
  const own = (row: AcceptanceRowV1): boolean => {
    const resolved = acceptanceRowSeat(row, page);
    if (resolved !== null) return resolved === seat;
    if (reviewer === null || gkFamily === null || reviewer === gkFamily) return false;
    const family = row.model === null ? null : modelFamily(row.model);
    return family !== null && (seat === 'reviewer' ? family === reviewer : family === gkFamily);
  };
  let best: { readonly subject_sha: string; readonly created_at: string } | null = null;
  for (const record of protocolComments(page, ACCEPTANCE_RECORD_HEADER)) {
    const rows = parseAcceptanceRecord(record);
    if (rows === null) continue;
    for (const row of rows) {
      if (row.subject_sha === head || !own(row)) continue;
      if (best === null || record.created_at >= best.created_at) {
        best = { subject_sha: row.subject_sha, created_at: record.created_at };
      }
    }
  }
  return best === null ? null : best.subject_sha;
}

/**
 * The round of a head: the round of an acceptance row, claim, or live Round-3+ start marker that already names it,
 * else one past the newest round of any of them. Live Round-3+ start markers bind Round 3 to its first started SHA while released markers allow same-head retries.
 */
function roundOf(page: BoardCommentPageV1, head: string): number {
  const released = releasedMarkerUrls(page);
  const rows = [
    ...protocolComments(page, ACCEPTANCE_RECORD_HEADER).flatMap(record => parseAcceptanceRecord(record) ?? []).map(row => ({ round: row.round, subject: row.subject_sha })),
    ...protocolComments(page, 'repo-harness acceptance claim').map(claim => ({ round: Number(field(claim, 'Round')), subject: field(claim, 'Subject') })).filter(row => Number.isSafeInteger(row.round) && row.round > 0),
    ...protocolComments(page, REVIEW_START_HEADER)
      .filter(comment => !released.has(comment.url))
      .map(comment => ({ round: Number(field(comment, 'Round')), subject: field(comment, 'Subject') }))
      .filter(row => Number.isSafeInteger(row.round) && row.round >= 3 && row.subject !== null && row.subject !== ''),
  ];
  return rows.find(row => row.subject === head)?.round ?? Math.max(0, ...rows.map(row => row.round)) + 1;
}

export interface ReviewPacketBinding {
  readonly pr: number;
  readonly head_sha: string;
  readonly seat: SeatId;
  readonly tier: 'medium' | 'high';
  readonly round: number;
}

export const REVIEW_LAUNCH_LINE = '\nReview launch: ';
const REVIEW_LAUNCH_ID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u;

export function isJsonlReviewLaunch(prompt: string): boolean {
  const at = prompt.lastIndexOf(REVIEW_LAUNCH_LINE);
  return at !== -1 && REVIEW_LAUNCH_ID.test(prompt.slice(at + REVIEW_LAUNCH_LINE.length));
}

/** The packet header binds the review to its subject and round. */
const PACKET_HEAD = /Task: review PR #(?<pr>[1-9][0-9]*) at head (?<head>[0-9a-f]{40}|[0-9a-f]{64}) \(tier (?<tier>medium|high), round (?<round>[1-9][0-9]*)\), as the (?<seat>[a-z]+(?:-[a-z]+)*) of repo-harness-issue-flow\./u;

export function parseReviewPacket(text: string): ReviewPacketBinding | null {
  const fields = PACKET_HEAD.exec(text)?.groups;
  if (fields === undefined) return null;
  const { pr, head, tier, round } = fields;
  const seat = SEAT_IDS.find(id => id === fields.seat);
  if (seat === undefined || !isReviewSeat(seat) || (tier !== 'medium' && tier !== 'high') || !Number.isSafeInteger(Number(round))) return null;
  return { pr: Number(pr), head_sha: head!, seat, tier, round: Number(round) };
}

export function reviewPacketHeader(decision: Extract<ReviewDecisionV1, { action: 'start' }>, start: ReviewSeatStartV1): string {
  return `Task: review PR #${decision.pr} at head ${decision.head_sha} (tier ${decision.tier}, round ${decision.round}), as the ${start.seat} of repo-harness-issue-flow.`;
}

function reviewScope(tier: 'medium' | 'high', seat: ReviewSeat, deltaFrom: string | null): string {
  if (deltaFrom !== null) {
    return `This is a fix check. Confirm the fix of each earlier blocking finding at this head. An earlier finding stays open only when its own case still fails. Review the hunks that changed since ${deltaFrom}. A new finding blocks only when it is in those hunks and the fix introduced the defect: the trigger reaches the defect at this head and does not reach it at ${deltaFrom}. Every other new finding is at most a P2, also when the fix moved or rewrote the lines of a defect that ${deltaFrom} already had. The exceptions are a P0, and an I1 or I2 finding with a trigger.`;
  }
  if (tier === 'high' && seat === 'reviewer') {
    return 'You are the second review of a High head. Report only I1 and I2 defects, and defects on a configured I3 path. The gatekeeper reviews the rest.';
  }
  return 'Review the whole diff. Group findings by bug family: one finding lists every sibling case.';
}

export interface ReviewOpenThreadV1 {
  readonly id: string;
  readonly round: number;
  readonly finding: string | null;
  readonly url: string | null;
}

export type ReviewOpenThreadsStateV1 =
  | { readonly status: 'observed'; readonly threads: readonly ReviewOpenThreadV1[] }
  | { readonly status: 'unavailable'; readonly reason: string };

const REVIEW_THREAD_ID = /^PRRT_[A-Za-z0-9_=-]+$/u;
const REVIEW_THREAD_FINDING = /^\*\*(P[0-2]\s+[^*\r\n]+)\*\*/u;

/**
 * Open earlier-round `review publish` threads eligible for `confirmed_fixed`:
 * unresolved `PRRT_...` threads whose first comment belongs to a write-access
 * acceptance review from a round strictly before `beforeRound`. Duplicate
 * finding headers remain separate entries under their distinct thread IDs.
 */
export function extractOpenReviewPublishThreads(rawThreads: readonly unknown[], beforeRound: number): ReviewOpenThreadV1[] {
  if (!Number.isSafeInteger(beforeRound) || beforeRound < 1) return [];
  const threads: ReviewOpenThreadV1[] = [];
  const seenIds = new Set<string>();
  for (const node of rawThreads) {
    if (!isRecord(node) || node.isResolved !== false) continue;
    const id = node.id;
    if (typeof id !== 'string' || id.length > 256 || !REVIEW_THREAD_ID.test(id) || seenIds.has(id)) continue;
    const comments = isRecord(node.comments) && Array.isArray(node.comments.nodes) ? node.comments.nodes : null;
    const first = comments !== null && comments.length > 0 && isRecord(comments[0]) ? comments[0] : null;
    if (first === null) continue;
    const review = isRecord(first.pullRequestReview) ? first.pullRequestReview : null;
    if (review === null) continue;
    const reviewBody = review.body;
    const association = review.authorAssociation;
    if (typeof reviewBody !== 'string' || typeof association !== 'string' || !WRITE_ACCESS.has(association)) continue;
    const round = acceptanceReviewRound(reviewBody);
    if (round === null || !Number.isSafeInteger(round) || round < 1 || round >= beforeRound) continue;
    const firstLine = typeof first.body === 'string'
      ? (first.body.split(/\r?\n/u).find(line => line.trim() !== '')?.trim() ?? '')
      : '';
    const findingMatch = REVIEW_THREAD_FINDING.exec(firstLine);
    const finding = findingMatch === null ? null : findingMatch[1]!.trim();
    const rawUrl = typeof first.url === 'string' ? first.url.trim() : '';
    const url = rawUrl !== '' && !/[\r\n]/u.test(rawUrl) ? rawUrl : null;
    seenIds.add(id);
    threads.push(Object.freeze({ id, round, finding, url }));
  }
  return threads.sort((left, right) => left.round - right.round || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
}

export type ReviewCodeGraphStateV1 =
  | { readonly status: 'ready' }
  | { readonly status: 'unavailable'; readonly reason: string };

export type ReviewTextReadV1 =
  | { readonly status: 'observed'; readonly text: string }
  | { readonly status: 'unavailable'; readonly reason: string };

export type ReviewIssueReadV1 =
  | { readonly status: 'observed'; readonly issue: number; readonly title: string | null; readonly body: string }
  | { readonly status: 'unavailable'; readonly issue: number; readonly reason: string };

export interface ReviewInputDocumentV1 {
  readonly pr: number;
  readonly round: number;
  readonly head_sha: string;
  readonly is_draft?: boolean;
  readonly closed_issues: readonly number[];
  readonly issue_reads: readonly ReviewIssueReadV1[];
  readonly pr_body: ReviewTextReadV1;
  readonly comments?: BoardCommentPageV1 | null;
  readonly open_threads?: ReviewOpenThreadsStateV1;
  readonly required_check?: BoardRequiredCheckV1;
  readonly draft_fast_check?: BoardRequiredCheckV1;
  readonly codegraph?: ReviewCodeGraphStateV1;
}

const ISSUE_REVIEW_SECTIONS = ['Goal', 'Do', 'Acceptance', 'Out of scope'] as const;
const REVIEW_INPUT_MARKER = /^<!-- repo-harness-review-input:v1 pr=(?<pr>[1-9][0-9]*) round=(?<round>[1-9][0-9]*) sha256=(?<sha>[0-9a-f]{64}) -->$/u;

export function reviewInputRelativePath(pr: number, round: number): string {
  return `.repo-harness/review-input/${pr}-${round}.md`;
}

/** Prefix review-input packets with an integrity-bound ownership marker so existing user/edited files are never overwritten. */
export function withReviewInputOwnershipMarker(pr: number, round: number, body: string): string {
  const normalizedBody = body.replace(/\r\n/gu, '\n');
  return `<!-- repo-harness-review-input:v1 pr=${pr} round=${round} sha256=${sha256Hex(normalizedBody)} -->\n${normalizedBody}`;
}

/** True only when `content` carries a matching `repo-harness-review-input:v1` header whose SHA-256 matches lines 2..end verbatim. */
export function isHarnessOwnedReviewInput(content: string, pr: number, round: number): boolean {
  const normalized = content.replace(/\r\n/gu, '\n');
  const newline = normalized.indexOf('\n');
  if (newline === -1) return false;
  const match = REVIEW_INPUT_MARKER.exec(normalized.slice(0, newline));
  if (match === null) return false;
  const body = normalized.slice(newline + 1);
  return Number(match.groups?.pr) === pr
    && Number(match.groups?.round) === round
    && match.groups?.sha === sha256Hex(body);
}

function headingPlainText(node: Nodes): string {
  if ('value' in node && typeof node.value === 'string') return node.value;
  if ('children' in node && Array.isArray(node.children)) return node.children.map(headingPlainText).join('');
  return '';
}

function matchIssueReviewSection(title: string): (typeof ISSUE_REVIEW_SECTIONS)[number] | null {
  const lower = title.trim().toLowerCase();
  return ISSUE_REVIEW_SECTIONS.find(section => {
    const target = section.toLowerCase();
    return lower === target || lower.endsWith(`/ ${target}`);
  }) ?? null;
}

const ISSUE_SECTION_BLOCK_ONLY_EXTENSIONS = [
  { disable: { null: ['attention', 'labelStartLink', 'labelStartImage', 'labelEnd'] } },
];
const CANDIDATE_INLINE_HEADING_MARKERS = /[*_\[\]]/u;
const MAX_CANDIDATE_HEADING_CHARS = 160;
const MAX_CANDIDATE_HEADING_BYTES = 256;

function resolveCandidateHeadingTitle(normalized: string, node: Nodes, start: number, end: number): (typeof ISSUE_REVIEW_SECTIONS)[number] | null {
  const rawTitle = headingPlainText(node);
  const direct = matchIssueReviewSection(rawTitle);
  if (direct !== null) return direct;
  if (rawTitle.length > MAX_CANDIDATE_HEADING_CHARS || (end - start) > MAX_CANDIDATE_HEADING_BYTES || !CANDIDATE_INLINE_HEADING_MARKERS.test(rawTitle)) {
    return null;
  }
  const reparsed = fromMarkdown(normalized.slice(start, end)).children[0];
  return reparsed?.type === 'heading' ? matchIssueReviewSection(headingPlainText(reparsed)) : null;
}

/** Extract only Goal, Do, Acceptance, and Out of scope markdown sections from top-level AST headings (ATX, closing-hash, Setext). */
export function extractIssueReviewSections(body: string): Readonly<Record<(typeof ISSUE_REVIEW_SECTIONS)[number], string | null>> {
  const normalized = body.replace(/\r\n/gu, '\n');
  // Disable document-wide inline emphasis/link matching so adversarial repeated markers stay linear, then re-parse only short candidate headings.
  const tree = fromMarkdown(normalized, { extensions: ISSUE_SECTION_BLOCK_ONLY_EXTENSIONS });
  const headings = new Map<string, string>();
  let active: (typeof ISSUE_REVIEW_SECTIONS)[number] | null = null;
  let contentStart = 0;
  const flush = (endOffset: number) => {
    if (active !== null) {
      const text = normalized.slice(contentStart, endOffset).trim();
      if (text !== '') headings.set(active, text);
    }
    active = null;
  };
  for (const node of tree.children) {
    if (node.type !== 'heading' || node.depth > 2) continue;
    const start = node.position?.start.offset;
    const end = node.position?.end.offset;
    if (start === undefined || end === undefined) continue;
    flush(start);
    active = resolveCandidateHeadingTitle(normalized, node, start, end);
    contentStart = end;
  }
  flush(normalized.length);
  return {
    Goal: headings.get('Goal') ?? null,
    Do: headings.get('Do') ?? null,
    Acceptance: headings.get('Acceptance') ?? null,
    'Out of scope': headings.get('Out of scope') ?? null,
  };
}

const NETRC_KEYWORDS = new Set(['machine', 'default', 'login', 'user', 'account', 'macdef', 'password']);
const NETRC_DEFAULT_FOLLOWERS = new Set(['login', 'user', 'password', 'account', 'machine', 'macdef']);
const NETRC_ARG_KEYWORDS = new Set(['machine', 'login', 'user', 'account', 'macdef']);

function isHorizWs(ch: string): boolean {
  return ch === ' ' || ch === '\t';
}

function isLineBreak(ch: string): boolean {
  return ch === '\n' || ch === '\r';
}

const NETRC_BLOCKQUOTE_PREFIX_RE = /^(?:[ ]{0,3}>[ \t]?)+/u;
const NETRC_FENCE_OPEN_RE = /^[ ]{0,3}(`{3,}|~{3,})(.*)$/u;
const NETRC_FENCE_CLOSE_RE = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*$/u;

interface NetrcPhysicalLine {
  readonly start: number;
  readonly contentEnd: number;
  readonly eolEnd: number;
}

interface NetrcScanSegment {
  readonly text: string;
  readonly offsets: readonly number[];
  readonly inCodeContext: boolean;
}

interface NetrcFenceMarker {
  readonly char: '`' | '~';
  readonly len: number;
  readonly info: string;
}

function splitPhysicalLines(text: string): readonly NetrcPhysicalLine[] {
  const lines: NetrcPhysicalLine[] = [];
  let i = 0;
  while (i < text.length) {
    const start = i;
    while (i < text.length && !isLineBreak(text[i]!)) i++;
    const contentEnd = i;
    if (i < text.length) {
      i += text[i] === '\r' && text[i + 1] === '\n' ? 2 : 1;
    }
    lines.push({ start, contentEnd, eolEnd: i });
  }
  return lines;
}

function countQuoteMarkers(prefix: string): number {
  let count = 0;
  for (let i = 0; i < prefix.length; i++) {
    if (prefix[i] === '>') count++;
  }
  return count;
}

function parseNetrcFenceOpen(line: string): NetrcFenceMarker | null {
  const match = NETRC_FENCE_OPEN_RE.exec(line);
  if (match === null) return null;
  const fence = match[1]!;
  const char = fence[0] as '`' | '~';
  const info = match[2] ?? '';
  if (char === '`' && info.includes('`')) return null;
  return { char, len: fence.length, info };
}

function parseNetrcFenceClose(line: string): { readonly char: '`' | '~'; readonly len: number } | null {
  const match = NETRC_FENCE_CLOSE_RE.exec(line);
  if (match === null) return null;
  const fence = match[1]!;
  return { char: fence[0] as '`' | '~', len: fence.length };
}

/** Layer 1: strip Markdown blockquote prefixes (grouped by depth) and split CommonMark fenced blocks in linear time with exact UTF-16 source offsets. */
function extractNetrcScanSegments(text: string): readonly NetrcScanSegment[] {
  const physical = splitPhysicalLines(text);
  const segments: NetrcScanSegment[] = [];
  let idx = 0;
  while (idx < physical.length) {
    const firstRaw = text.slice(physical[idx]!.start, physical[idx]!.contentEnd);
    const firstMatch = NETRC_BLOCKQUOTE_PREFIX_RE.exec(firstRaw);
    const depth = firstMatch === null ? 0 : countQuoteMarkers(firstMatch[0]!);
    const block: Array<{
      readonly stripped: string;
      readonly eol: string;
      readonly strippedStart: number;
      readonly contentEnd: number;
      readonly eolEnd: number;
      readonly open: NetrcFenceMarker | null;
      readonly close: { readonly char: '`' | '~'; readonly len: number } | null;
    }> = [];
    while (idx < physical.length) {
      const line = physical[idx]!;
      const raw = text.slice(line.start, line.contentEnd);
      const match = NETRC_BLOCKQUOTE_PREFIX_RE.exec(raw);
      const lineDepth = match === null ? 0 : countQuoteMarkers(match[0]!);
      if (lineDepth !== depth) break;
      const prefixLen = match === null ? 0 : match[0]!.length;
      const stripped = raw.slice(prefixLen);
      block.push({
        stripped,
        eol: text.slice(line.contentEnd, line.eolEnd),
        strippedStart: line.start + prefixLen,
        contentEnd: line.contentEnd,
        eolEnd: line.eolEnd,
        open: parseNetrcFenceOpen(stripped),
        close: parseNetrcFenceClose(stripped),
      });
      idx++;
    }

    const n = block.length;
    const maxCloseBacktick = new Array<number>(n).fill(0);
    const maxCloseTilde = new Array<number>(n).fill(0);
    let bestBacktick = 0;
    let bestTilde = 0;
    for (let k = n - 1; k >= 0; k--) {
      maxCloseBacktick[k] = bestBacktick;
      maxCloseTilde[k] = bestTilde;
      const close = block[k]!.close;
      if (close !== null) {
        if (close.char === '`') bestBacktick = Math.max(bestBacktick, close.len);
        else bestTilde = Math.max(bestTilde, close.len);
      }
    }

    let openFence: { readonly char: '`' | '~'; readonly len: number } | null = null;
    let chunks: string[] = [];
    let offsets: number[] = [];
    const flush = (inCodeContext: boolean) => {
      if (chunks.length === 0) return;
      const joined = chunks.join('');
      if (joined.length > 0) {
        segments.push({ text: joined, offsets, inCodeContext });
      }
      chunks = [];
      offsets = [];
    };

    for (let k = 0; k < n; k++) {
      const entry = block[k]!;
      if (openFence === null) {
        const open = entry.open;
        if (
          open !== null
          && (open.info.trim() !== '' || (open.char === '`' ? maxCloseBacktick[k]! : maxCloseTilde[k]!) >= open.len)
        ) {
          flush(false);
          openFence = { char: open.char, len: open.len };
          continue;
        }
      } else {
        const close = entry.close;
        if (close !== null && close.char === openFence.char && close.len >= openFence.len) {
          flush(true);
          openFence = null;
          continue;
        }
      }
      chunks.push(entry.stripped, entry.eol);
      for (let p = entry.strippedStart; p < entry.contentEnd; p++) offsets.push(p);
      for (let p = entry.contentEnd; p < entry.eolEnd; p++) offsets.push(p);
    }
    flush(openFence !== null);
  }
  return segments;
}

function escapedAdvance(text: string, j: number): number {
  if (j + 1 >= text.length) return 1;
  return text[j + 1] === '\r' && text[j + 2] === '\n' ? 3 : 2;
}

function scanQuotedNetrcToken(
  text: string,
  start: number,
  findMultilineDoubleQuoteEnd?: (start: number) => number,
): { readonly end: number; readonly token: string } {
  const quote = text[start]!;
  if (quote === '"' && findMultilineDoubleQuoteEnd !== undefined) {
    const multiEnd = findMultilineDoubleQuoteEnd(start);
    if (multiEnd !== -1) {
      return { end: multiEnd, token: text.slice(start, multiEnd) };
    }
  }
  let j = start + 1;
  while (j < text.length && text[j] !== quote && !isLineBreak(text[j]!)) {
    if (text[j] === '\\') {
      j += escapedAdvance(text, j);
      continue;
    }
    j++;
  }
  if (j < text.length && text[j] === quote) j++;
  return { end: j, token: text.slice(start, j) };
}

function scanNetrcValueToken(
  text: string,
  start: number,
  findMultilineDoubleQuoteEnd?: (start: number) => number,
): { readonly end: number; readonly token: string; readonly quoted: boolean } {
  const ch = text[start];
  if (ch === '"' || ch === "'") {
    const q = scanQuotedNetrcToken(text, start, findMultilineDoubleQuoteEnd);
    return { ...q, quoted: true };
  }
  let j = start;
  while (j < text.length && !isHorizWs(text[j]!) && !isLineBreak(text[j]!)) {
    if (text[j] === '\\') {
      j += escapedAdvance(text, j);
      continue;
    }
    j++;
  }
  return { end: j, token: text.slice(start, j), quoted: false };
}

function scanNetrcWordToken(text: string, start: number): { readonly end: number; readonly token: string; readonly quoted: boolean } {
  const ch = text[start];
  if (ch === '"' || ch === "'") {
    const q = scanQuotedNetrcToken(text, start);
    return { ...q, quoted: true };
  }
  if (ch === ':') {
    return { end: start + 1, token: ':', quoted: false };
  }
  let j = start;
  while (j < text.length && !isHorizWs(text[j]!) && !isLineBreak(text[j]!) && text[j] !== ':') j++;
  return { end: j, token: text.slice(start, j), quoted: false };
}

function skipHorizWhitespace(text: string, start: number): number {
  let j = start;
  while (j < text.length && isHorizWs(text[j]!)) j++;
  return j;
}

function isStandalonePasswordSuffixValid(
  text: string,
  valueEnd: number,
  allowStanzaFollowers = false,
  wasQuoted = false,
): boolean {
  const after = skipHorizWhitespace(text, valueEnd);
  if (after >= text.length || isLineBreak(text[after]!)) return true;
  if (!wasQuoted && after === valueEnd) return false;
  if (text[after] === '#') return true;
  const next = scanNetrcWordToken(text, after);
  if (
    next.quoted
    || (next.token !== 'login'
      && (!allowStanzaFollowers || (next.token !== 'user' && next.token !== 'password'))
      && next.token !== 'account'
      && next.token !== 'machine'
      && next.token !== 'default'
      && next.token !== 'macdef')
  ) {
    return false;
  }
  const afterKw = skipHorizWhitespace(text, next.end);
  return afterKw >= text.length || isLineBreak(text[afterKw]!) || afterKw > next.end;
}

interface BacktickRunEntry {
  readonly start: number;
  readonly para: number;
}

function buildBacktickRunIndex(seg: string): ReadonlyMap<number, readonly BacktickRunEntry[]> {
  const byLen = new Map<number, BacktickRunEntry[]>();
  let para = 0;
  let seenNonWsOnLine = false;
  let i = 0;
  while (i < seg.length) {
    const ch = seg[i]!;
    if (isLineBreak(ch)) {
      i += ch === '\r' && seg[i + 1] === '\n' ? 2 : 1;
      if (!seenNonWsOnLine) para++;
      seenNonWsOnLine = false;
      continue;
    }
    if (isHorizWs(ch)) {
      i = skipHorizWhitespace(seg, i);
      continue;
    }
    seenNonWsOnLine = true;
    if (ch === '`') {
      const start = i;
      while (i < seg.length && seg[i] === '`') i++;
      const runLen = i - start;
      let bucket = byLen.get(runLen);
      if (bucket === undefined) {
        bucket = [];
        byLen.set(runLen, bucket);
      }
      bucket.push({ start, para });
      continue;
    }
    i++;
  }
  return byLen;
}

function recordSegRedaction(
  redactions: Array<readonly [number, number]>,
  offsets: readonly number[],
  segStart: number,
  segEnd: number,
): void {
  if (segEnd > segStart) {
    redactions.push([offsets[segStart]!, offsets[segEnd - 1]! + 1]);
  }
}

/** Layer 2: linear-time Python `_netrclex`-faithful scanner over an unwrapped segment. */
function scanNetrcSegment(
  seg: string,
  offsets: readonly number[],
  inCodeContext: boolean,
  redactions: Array<readonly [number, number]>,
): void {
  const backtickRuns = inCodeContext ? null : buildBacktickRunIndex(seg);
  const backtickCursors = new Map<number, number>();
  const nextClosingBacktickStart = (openStart: number, runLen: number): number => {
    if (backtickRuns === null) return -1;
    const runs = backtickRuns.get(runLen);
    if (runs === undefined) return -1;
    let c = backtickCursors.get(runLen) ?? 0;
    while (c < runs.length && runs[c]!.start < openStart) c++;
    backtickCursors.set(runLen, c);
    if (c < runs.length && runs[c]!.start === openStart && c + 1 < runs.length && runs[c + 1]!.para === runs[c]!.para) {
      return runs[c + 1]!.start;
    }
    return -1;
  };

  let noClosingDoubleQuoteFrom = Number.POSITIVE_INFINITY;
  const findMultilineDoubleQuoteEnd = (start: number): number => {
    if (start >= noClosingDoubleQuoteFrom) return -1;
    let j = start + 1;
    while (j < seg.length && seg[j] !== '"') {
      if (seg[j] === '\\') {
        j += escapedAdvance(seg, j);
        continue;
      }
      j++;
    }
    if (j < seg.length && seg[j] === '"') return j + 1;
    noClosingDoubleQuoteFrom = start;
    return -1;
  };

  const state: {
    inStanza: boolean;
    stanzaEndsAtEol: boolean;
    stanzaCrossedBlankLine: boolean;
    expectValue: 'none' | 'consume' | 'redact';
    pendingDefault: boolean;
    pendingEntryKeyword: boolean;
    atLineStart: boolean;
    afterColon: boolean;
    afterDelimiter: boolean;
    lineHasContent: boolean;
  } = {
    inStanza: false,
    stanzaEndsAtEol: false,
    stanzaCrossedBlankLine: false,
    expectValue: 'none',
    pendingDefault: false,
    pendingEntryKeyword: false,
    atLineStart: true,
    afterColon: false,
    afterDelimiter: true,
    lineHasContent: false,
  };

  const resetAll = () => {
    state.inStanza = false;
    state.stanzaEndsAtEol = false;
    state.stanzaCrossedBlankLine = false;
    state.expectValue = 'none';
    state.pendingDefault = false;
    state.pendingEntryKeyword = false;
  };

  let i = 0;
  const handleStanzaPasswordKeyword = () => {
    if (!state.stanzaCrossedBlankLine) {
      state.inStanza = true;
      state.stanzaEndsAtEol = false;
      state.expectValue = 'redact';
      return;
    }
    const valueStart = skipHorizWhitespace(seg, i);
    if (valueStart >= seg.length || isLineBreak(seg[valueStart]!)) {
      state.inStanza = true;
      state.stanzaEndsAtEol = false;
      state.stanzaCrossedBlankLine = false;
      state.expectValue = 'redact';
      return;
    }
    if (valueStart > i) {
      const val = scanNetrcValueToken(seg, valueStart, findMultilineDoubleQuoteEnd);
      if (isStandalonePasswordSuffixValid(seg, val.end, true, val.quoted)) {
        recordSegRedaction(redactions, offsets, valueStart, val.end);
        i = val.end;
        state.inStanza = true;
        state.stanzaEndsAtEol = false;
        state.stanzaCrossedBlankLine = false;
        state.expectValue = 'none';
        state.atLineStart = false;
        state.afterColon = false;
        state.afterDelimiter = val.quoted;
        return;
      }
    }
    resetAll();
  };

  while (i < seg.length) {
    const ch = seg[i]!;
    if (isLineBreak(ch)) {
      i += ch === '\r' && seg[i + 1] === '\n' ? 2 : 1;
      if (!state.lineHasContent) {
        if (state.expectValue !== 'none' || state.pendingEntryKeyword) {
          // Keep incomplete keyword/value expectations across blank lines.
        } else if (state.stanzaEndsAtEol) {
          resetAll();
        } else if (state.inStanza || state.pendingDefault) {
          state.stanzaCrossedBlankLine = true;
        }
      } else if (state.stanzaEndsAtEol) {
        resetAll();
      }
      state.atLineStart = true;
      state.afterColon = false;
      state.afterDelimiter = true;
      state.lineHasContent = false;
      continue;
    }
    if (isHorizWs(ch)) {
      i = skipHorizWhitespace(seg, i);
      state.afterDelimiter = true;
      continue;
    }
    if (
      !inCodeContext
      && ch === '`'
      && !state.inStanza
      && !state.pendingDefault
      && !state.pendingEntryKeyword
      && state.expectValue === 'none'
    ) {
      const openStart = i;
      while (i < seg.length && seg[i] === '`') i++;
      const runLen = i - openStart;
      const closeStart = nextClosingBacktickStart(openStart, runLen);
      if (closeStart !== -1) {
        const innerStart = openStart + runLen;
        if (closeStart > innerStart) {
          scanNetrcSegment(seg.slice(innerStart, closeStart), offsets.slice(innerStart, closeStart), true, redactions);
        }
        i = closeStart + runLen;
      }
      state.lineHasContent = true;
      state.atLineStart = false;
      state.afterDelimiter = true;
      state.afterColon = false;
      continue;
    }
    if (state.expectValue !== 'none' || state.pendingEntryKeyword) {
      if (state.expectValue !== 'none' && state.atLineStart && ch === '#') {
        const afterHashWs = skipHorizWhitespace(seg, i + 1);
        if (afterHashWs > i + 1 && afterHashWs < seg.length && !isLineBreak(seg[afterHashWs]!)) {
          while (i < seg.length && !isLineBreak(seg[i]!)) i++;
          state.lineHasContent = true;
          continue;
        }
      }
      const valueStart = i;
      const val = scanNetrcValueToken(
        seg,
        valueStart,
        state.expectValue !== 'none' ? findMultilineDoubleQuoteEnd : undefined,
      );
      i = val.end;
      state.lineHasContent = true;
      state.atLineStart = false;
      state.afterColon = false;
      state.afterDelimiter = val.quoted;
      if (state.expectValue === 'redact') {
        recordSegRedaction(redactions, offsets, valueStart, val.end);
        state.expectValue = 'none';
      } else if (state.expectValue === 'consume') {
        state.expectValue = 'none';
      } else {
        state.pendingEntryKeyword = false;
        if (!val.quoted && NETRC_KEYWORDS.has(val.token)) {
          resetAll();
        } else {
          state.inStanza = true;
        }
      }
      continue;
    }
    if (ch === '#' && state.afterDelimiter) {
      while (i < seg.length && !isLineBreak(seg[i]!)) i++;
      state.lineHasContent = true;
      continue;
    }
    const wasLineStart = state.atLineStart;
    const wasLineOrColon = state.atLineStart || state.afterColon;
    const wasBoundary = state.afterDelimiter;
    const tok = scanNetrcWordToken(seg, i);
    i = tok.end;
    state.lineHasContent = true;
    state.atLineStart = false;
    state.afterDelimiter = tok.quoted;
    if (!tok.quoted && tok.token === ':') {
      state.afterColon = true;
      state.afterDelimiter = true;
      continue;
    }
    state.afterColon = false;
    if (state.pendingDefault) {
      state.pendingDefault = false;
      if (!tok.quoted && tok.token === 'password') {
        handleStanzaPasswordKeyword();
        continue;
      }
      if (!tok.quoted && NETRC_DEFAULT_FOLLOWERS.has(tok.token)) {
        state.inStanza = true;
        state.stanzaEndsAtEol = false;
        state.stanzaCrossedBlankLine = false;
        state.expectValue = 'consume';
        continue;
      }
      state.stanzaCrossedBlankLine = false;
    }
    if (state.inStanza) {
      if (!tok.quoted && tok.token === 'password') {
        handleStanzaPasswordKeyword();
        continue;
      }
      if (!tok.quoted && NETRC_ARG_KEYWORDS.has(tok.token)) {
        state.stanzaCrossedBlankLine = false;
        state.expectValue = 'consume';
        continue;
      }
      if (!tok.quoted && tok.token === 'default') {
        continue;
      }
      resetAll();
      continue;
    }
    if (!tok.quoted && tok.token === 'machine' && wasBoundary) {
      state.inStanza = true;
      state.stanzaEndsAtEol = !wasLineOrColon;
      state.expectValue = 'consume';
    } else if (!tok.quoted && tok.token === 'default' && wasLineStart) {
      state.pendingDefault = true;
    } else if (!tok.quoted && (tok.token === 'login' || tok.token === 'account') && wasLineStart) {
      state.pendingEntryKeyword = true;
    } else if (!tok.quoted && tok.token === 'password' && wasLineStart) {
      const valueStart = skipHorizWhitespace(seg, i);
      if (valueStart > i && valueStart < seg.length && !isLineBreak(seg[valueStart]!)) {
        const val = scanNetrcValueToken(seg, valueStart);
        if (isStandalonePasswordSuffixValid(seg, val.end, false, val.quoted)) {
          recordSegRedaction(redactions, offsets, valueStart, val.end);
          i = val.end;
          state.afterDelimiter = val.quoted;
        }
      }
    }
  }
}

/** Two-layer linear-time (`O(n)`) `.netrc` password redactor: unwraps Markdown blockquotes/fences/code spans, then runs Python `_netrclex` token lexing. */
function redactNetrcPasswordFields(text: string): string {
  const redactions: Array<readonly [number, number]> = [];
  for (const segment of extractNetrcScanSegments(text)) {
    scanNetrcSegment(segment.text, segment.offsets, segment.inCodeContext, redactions);
  }
  if (redactions.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const [start, end] of redactions) {
    parts.push(text.slice(cursor, start), '[REDACTED]');
    cursor = end;
  }
  parts.push(text.slice(cursor));
  return parts.join('');
}

/** Redact credential assignments (including case-insensitive keys such as `demo_secret_*`), `.netrc` password fields, and secret token literals. */
export function redactReviewInputText(text: string): string {
  const redactedAssignments = redactSecretAssignments(text, {
    caseInsensitiveKeys: true,
    allowQuotedKeys: true,
    notificationProse: true,
  });
  return redactNetrcPasswordFields(replaceSecrets(redactedAssignments));
}

function renderCheckStatusLines(label: string, check?: BoardRequiredCheckV1): readonly string[] {
  if (check === undefined) return [`${label}: unavailable: status not queried`];
  if (check.status === 'unavailable') return [`${label}: unavailable: ${check.reason}`];
  const completed = 'completed_at' in check ? ` (completed ${check.completed_at})` : '';
  return [
    `${label}: ${check.status}${completed}`,
    ...check.contexts.map(ctx => `- ${ctx.name}: ${ctx.status}`),
  ];
}

function renderProtocolFindingsLines(input: ReviewInputDocumentV1): readonly string[] {
  const lines: string[] = ['### Acceptance Records and Findings'];
  if (input.comments == null) {
    lines.push('unavailable: PR comments not available');
  } else {
    const startLen = lines.length;
    if (input.comments.truncated) {
      lines.push('unavailable: older PR comments truncated; protocol records may be incomplete');
    }
    for (const record of protocolComments(input.comments, ACCEPTANCE_RECORD_HEADER)) {
      const rows = parseAcceptanceRecord(record);
      if (rows === null) {
        lines.push(`- Record ${record.url}: unavailable: acceptance record unparsed`);
        continue;
      }
      const earlier = rows.filter(row => row.round < input.round || row.subject_sha !== input.head_sha);
      if (earlier.length === 0) continue;
      for (const row of earlier) {
        lines.push(`- Round ${row.round} | ${row.seat ?? 'unknown'} | ${row.verdict} | Subject ${row.subject_sha} | Claim ${row.claim ?? 'none'} | ${record.url}`);
      }
      const entries = parseRecordFindingEntries(record);
      if (entries !== null) {
        const bodyLines = record.body.replace(/\r\n/gu, '\n').split('\n');
        const idx = bodyLines.findIndex(line => line.trim() === 'Findings:');
        if (idx >= 0) {
          for (const rawLine of bodyLines.slice(idx + 1)) {
            if (/^- P[0-3]\s+/u.test(rawLine.trim())) lines.push(`  ${rawLine.trim()}`);
          }
        }
      }
    }
    for (const dispComment of protocolComments(input.comments, ACCEPTANCE_DISPOSITION_HEADER)) {
      const disp = parseAcceptanceDisposition(dispComment);
      if (disp !== null) {
        lines.push(`- Disposition ${dispComment.url} | Record ${disp.record} | Subject ${disp.subject_sha} | Findings: ${disp.findings.join(', ')}`);
      }
    }
    if (lines.length === startLen) lines.push('None.');
  }
  lines.push('', '### Open Review-Publish Threads');
  if (input.open_threads === undefined) {
    lines.push(`None (round ${input.round}; open thread lookup applies to delta checks).`);
  } else if (input.open_threads.status === 'unavailable') {
    lines.push(`unavailable: ${input.open_threads.reason}`);
  } else if (input.open_threads.threads.length === 0) {
    lines.push('None.');
  } else {
    for (const thread of input.open_threads.threads) {
      lines.push(`- ${thread.id} | ${thread.finding ?? '(no finding header)'} (round ${thread.round})${thread.url === null ? '' : ` | ${thread.url}`}`);
    }
  }
  return lines;
}

/**
 * Render `.repo-harness/review-input/<pr>-<round>.md` with strictly 4 structured parts:
 * 1. Closed issues (`Goal`, `Do`, `Acceptance`, `Out of scope`),
 * 2. PR body,
 * 3. Earlier-round protocol findings, dispositions, and open review-publish threads (no third-party comments or emails),
 * 4. CI status (`Required / CI` and draft fast check) for the subject SHA,
 * redacted over the entire document before leaving this function.
 */
export function renderReviewInputDocument(input: ReviewInputDocumentV1): string {
  const sections: string[] = [
    `# Review Input: PR #${input.pr} (Round ${input.round})`,
    '',
    `Subject SHA: ${input.head_sha}`,
    ...(input.codegraph?.status === 'unavailable' ? ['codegraph: unavailable'] : []),
    '',
    '## 1. Closed Issues',
  ];
  if (input.closed_issues.length === 0) {
    sections.push('', `unavailable: no closed issues linked on PR #${input.pr}`);
  } else {
    const byNumber = new Map(input.issue_reads.map(read => [read.issue, read] as const));
    for (const issueNumber of input.closed_issues) {
      const read = byNumber.get(issueNumber);
      if (read === undefined) {
        sections.push('', `### Issue #${issueNumber}`, '', 'unavailable: issue read not available');
        continue;
      }
      if (read.status === 'unavailable') {
        sections.push('', `### Issue #${issueNumber}`, '', `unavailable: ${read.reason}`);
        continue;
      }
      sections.push('', `### Issue #${issueNumber}${read.title ? `: ${read.title}` : ''}`);
      const extracted = extractIssueReviewSections(read.body);
      for (const section of ISSUE_REVIEW_SECTIONS) {
        sections.push('', `#### ${section}`, extracted[section] ?? '(not specified)');
      }
    }
  }
  sections.push('', '## 2. PR Body', '');
  if (input.pr_body.status === 'unavailable') {
    sections.push(`unavailable: ${input.pr_body.reason}`);
  } else {
    const trimmed = input.pr_body.text.trim();
    sections.push(trimmed === '' ? '(empty PR body)' : trimmed);
  }
  sections.push('', '## 3. Earlier-Round Protocol Findings and Dispositions', '', ...renderProtocolFindingsLines(input));
  sections.push('', '## 4. CI Status for Subject SHA', '', `Subject SHA: ${input.head_sha}`);
  sections.push(...renderCheckStatusLines('Required / CI', input.required_check));
  if (input.is_draft) {
    sections.push(...renderCheckStatusLines('Draft fast check', input.draft_fast_check));
  }
  sections.push('');
  return withReviewInputOwnershipMarker(input.pr, input.round, redactReviewInputText(sections.join('\n')));
}

function deltaOpenThreadsLines(pr: number, deltaFrom: string | null, openThreads?: ReviewOpenThreadsStateV1): readonly string[] {
  if (deltaFrom === null) return [];
  if (openThreads?.status === 'observed') {
    if (openThreads.threads.length === 0) {
      return ['Open review-publish threads eligible for confirmed_fixed: none (use []).'];
    }
    return [
      'Open review-publish threads eligible for confirmed_fixed (copy exact PRRT_... thread IDs below; never use PRRC_... comment IDs, finding names, or bot threads):',
      ...openThreads.threads.map(thread => `- ${thread.id} | ${thread.finding ?? '(no finding header)'} (round ${thread.round})${thread.url === null ? '' : ` | ${thread.url}`}`),
    ];
  }
  const reason = openThreads?.reason ?? 'thread list not queried';
  return [`Open review-publish threads eligible for confirmed_fixed: unavailable (${reason}); inspect open PRRT_... review-publish threads on PR #${pr} before setting confirmed_fixed.`];
}

/** The task text and receipt format for a read-only review seat. */
export function reviewPacket(
  decision: Extract<ReviewDecisionV1, { action: 'start' }>,
  start: ReviewSeatStartV1,
  harness: SeatReviewHarness,
  openThreads?: ReviewOpenThreadsStateV1,
  codegraph?: ReviewCodeGraphStateV1,
): string {
  const receipt = receiptSkeleton({ round: decision.round, subject_sha: decision.head_sha, risk_tier: decision.tier, harness });
  const inputPath = reviewInputRelativePath(decision.pr, decision.round);
  return [
    reviewPacketHeader(decision, start),
    `The worktree is at that head. ${reviewScope(decision.tier, start.seat, start.delta_from)}`,
    `Read ${inputPath} first (online fallback: gh pr view ${decision.pr} --comments). You are read-only.`,
    `Writer models from the head branch claims: ${JSON.stringify(decision.writer_models)}. Writer model family: ${decision.writer_family ?? 'unknown'}.`,
    `Planned reviewer model family: ${start.reviewer_family ?? 'unknown'}. Set model_relation using the writer family above and the family of the model you actually used. When you ran as planned, use the planned reviewer family. Use same-family when both families are known and equal, different-family when both are known and differ, and unknown when either family is unknown.`,
    'Grade only the lines that the PR changes; a defect that main already has is a P3.',
    REVIEW_SEVERITY_BAR,
    'In each P0 or P1 finding, "trigger" holds that command or input, or those steps in order, and "fix" names the smallest change that removes the trigger. Do not ask for a guard that the trigger does not need.',
    'Write at most five P3 notes, one line each.',
    ...(codegraph?.status === 'unavailable' ? ['codegraph: unavailable'] : []),
    ...deltaOpenThreadsLines(decision.pr, start.delta_from, openThreads),
    'Do not publish. End your last reply with the line RECEIPT-JSON and then this receipt as one JSON object, with your values in place of each <...>. Include only your findings and write each line number as an integer.',
    receipt,
  ].join('\n');
}

/** Pre-comment gate for review eligibility: shared by `runReview` (to avoid wasted comment reads) and `planReview`. */
export function reviewGateSkip(board: BoardV1, pr: BoardPullRequestV1): { readonly reason: ReviewSkipReason; readonly detail: string } | null {
  if (pr.state !== 'open') return { reason: 'not_open', detail: `the pull request is ${pr.state}` };
  const refused = planRefusal(board, pr);
  if (refused !== null) return refused;
  if (prHasCommentHold(board, pr)) return { reason: 'merge_hold', detail: 'the pull request or a linked issue has a merge hold' };
  if (pr.acceptance.status === 'accepted') return { reason: 'accepted', detail: `an acceptance covers ${pr.head_sha}` };
  if (pr.acceptance.status === 'unknown') return { reason: 'acceptance_unknown', detail: pr.acceptance.reason };
  if (pr.is_draft) {
    if (pr.base_ref !== board.default_branch) {
      return { reason: 'draft', detail: `the pull request is a stacked draft on ${pr.base_ref}` };
    }
    const fastCheck = pr.draft_fast_check;
    if (fastCheck === undefined || fastCheck.status === 'missing') {
      return { reason: 'draft', detail: 'the pull request is a draft without passing fast checks' };
    }
    if (fastCheck.status !== 'success') {
      return { reason: 'ci_not_green', detail: requiredCheckDetail(fastCheck) };
    }
  } else if (pr.required_check.status !== 'success') {
    return { reason: 'ci_not_green', detail: requiredCheckDetail(pr.required_check) };
  }
  return null;
}

export function planReview(input: ReviewInputV1): readonly ReviewDecisionV1[] {
  const { board } = input;
  return board.pull_requests.map((pr): ReviewDecisionV1 => {
    const skip = (reason: ReviewSkipReason, detail: string): ReviewDecisionV1 => ({ pr: pr.number, action: 'skip', reason, detail });
    const gated = reviewGateSkip(board, pr);
    if (gated !== null) return skip(gated.reason, gated.detail);
    // Dual sign-off uses both seats for High/unknown tiers (and Low without skip); Medium keeps its single cross-family seat.
    const rule = reviewRule(pr, pr.tier, board.autopilot);
    const tier = rule === 'dual' ? 'high' : pr.tier ?? 'high';
    if (tier === 'low') return skip('accepted', 'a Low pull request takes no review seat');
    if (tier === 'medium' && pr.writer_family === null) return skip('writer_family_unknown', 'no writer claim of the head branch has a Model line with a known family, so no seat is sure to be the other family');
    const page = input.comments.get(pr.number);
    if (page === undefined) return skip('started', 'the comments of the pull request were not read');
    if (page.truncated) return skip('started', 'older comments were not read, so a start marker cannot be ruled out');
    const round = roundOf(page, pr.head_sha);
    if (round > 3) {
      return skip('review_round_cap', `pull request reached round ${round}; at most 3 review rounds are allowed on one PR`);
    }
    if (pr.is_draft && round >= 2) {
      return skip('draft', 'round 2 and later reviews require a ready pull request with green Required / CI');
    }
    const reviewerSeat = input.reviewer ?? DEFAULT_SEATS_CONFIG.reviewer;
    const reviewer = reviewerSeat.model === null ? null : modelFamily(reviewerSeat.model);
    const gkFamily = gatekeeperFamily(input.gatekeeper);
    const relayOpen = pr.gatekeeper_review === 'pass';
    if (pr.review_fail !== null && pr.second_review === 'recorded' && relayOpen) {
      return skip('started', `${pr.head_sha} already has a recorded FAIL; fix or close before another round`);
    }
    const carryCtx = carriedPassContext({ head_sha: pr.head_sha, comments: page });
    const carried = pr.carried_fix_confined !== true
      ? []
      : rule === 'medium'
        ? carryCtx.rows.filter(row => row.different_family)
        : rule === 'high' || rule === 'dual'
          ? carryCtx.rows
          : [];
    const r3Ctx = round === 3 ? round3FixCheckContext({ head_sha: pr.head_sha, comments: page }) : null;
    const r3Seat = r3Ctx === null ? null : r3Ctx.fail_seat ?? resolveSingleFailSeat(r3Ctx.fail_rows, carried, page, reviewer, gkFamily);
    if (round === 3 && (r3Ctx === null || pr.round3_fix_confined !== true || (tier === 'high' && (carryCtx.target_round !== 3 || pr.carried_fix_confined !== true || carried.length === 0)) || r3Seat === null)) {
      return skip('review_round_cap', 'round 3 only runs as a confined single-seat fix check (no unconfined, missing-delta, dual-fail, or I1/I2 carry bypass); close/narrow and redispatch');
    }
    const carriedFamilies = carried.map(row => (row.model === null ? null : modelFamily(row.model))).filter((family): family is string => family !== null);
    // When a High head carries an unattributed legacy carried PASS (`pr.gatekeeper_review === 'none'` and `pr.second_review === 'pending'`),
    // match its model family against the configured seats so only the seat that failed re-runs.
    const carriedReviewerOnly = carried.length > 0 && pr.second_review === 'pending' && !relayOpen && pr.gatekeeper_review === 'none'
      && reviewer !== null && reviewer !== gkFamily && carriedFamilies.includes(reviewer);
    const carriedGatekeeperOnly = carried.length > 0 && pr.second_review === 'pending' && !relayOpen && pr.gatekeeper_review === 'none'
      && gkFamily !== null && gkFamily !== reviewer && carriedFamilies.includes(gkFamily);
    const mediumUseReviewer = (gkFamily === null && input.gatekeeper.id === null && reviewer !== null && reviewer !== pr.writer_family)
      || (gkFamily !== null && pr.writer_family === gkFamily);
    // For a confined Medium fix head carrying a different-family PASS, route the fix check to the seat that raised the prior blocking FAIL.
    const mediumFailSeat = round === 3
      ? r3Seat
      : rule === 'medium' && pr.carried_fix_confined === true && carried.length > 0
        ? resolveSingleFailSeat(carryCtx.fail_rows, carried, page, reviewer, gkFamily)
        : null;
    const required: readonly ReviewSeat[] = round === 3
      ? [r3Seat!]
      : tier === 'medium' ? [mediumFailSeat ?? (mediumUseReviewer ? 'reviewer' : 'gatekeeper')]
      : pr.second_review !== 'pending' ? ['gatekeeper']
      : relayOpen || carriedGatekeeperOnly ? ['reviewer']
      : carriedReviewerOnly ? ['gatekeeper']
      : pr.gatekeeper_review === 'none' ? ['gatekeeper', 'reviewer']
      : ['gatekeeper'];
    const pending = required.filter(seat => !liveMarkers(page, seat).some(marker => field(marker, 'Subject') === pr.head_sha));
    if (pending.length === 0) {
      // A High head whose gatekeeper failed, or whose verdict is unknown, waits for the gatekeeper; the reviewer starts after a PASS.
      if (tier === 'high' && pr.second_review === 'pending' && !relayOpen && !carriedReviewerOnly && pr.gatekeeper_review !== 'none') {
        return skip('started', `the gatekeeper started for ${pr.head_sha} and recorded ${pr.gatekeeper_review}; the reviewer starts after a PASS`);
      }
      return skip('started', `a start marker of every required seat covers ${pr.head_sha}`);
    }
    const attempts = pending.map(seat => ({ seat, released: releasedMarkersForHead(page, pr.head_sha, seat) }));
    const seats = attempts.filter(({ released }) => released < REVIEW_LAUNCH_BREAKER_LIMIT)
      .map(({ seat }): ReviewSeatStartV1 => ({
        seat, reviewer_family: seat === 'gatekeeper' ? gkFamily : reviewer,
        delta_from: round === 3 && r3Ctx !== null ? r3Ctx.source_sha : deltaBase(page, pr.head_sha, seat, reviewer, gkFamily),
      }));
    if (seats.length === 0) {
      const counts = attempts.map(({ seat, released }) => `${seat} (${released})`).join(', ');
      return skip('launch_circuit_broken', `${counts} reached the limit of ${REVIEW_LAUNCH_BREAKER_LIMIT} released review starts for ${pr.head_sha}. Inspect before retrying or push a new head.`);
    }
    // A High head that takes a reviewer row needs a gatekeeper of another family than the reviewer's, or the two rows are one family.
    const reviewerRow = tier === 'high' && pr.second_review !== 'not_required';
    const hasCarriedDifferentFamily = carried.some(row => row.different_family);
    // Where the reviewer takes part in a High head, or a valid carried different-family PASS covers Medium/R3, the active seat does not need to differ from the writer family.
    const givesDifferentFamily = tier === 'medium'
      ? !hasCarriedDifferentFamily
      : round === 3
        ? !hasCarriedDifferentFamily
        : pr.second_review === 'not_required';
    const gatekeeperGap = seats.some(entry => entry.seat === 'gatekeeper') ? gatekeeperFamilyGap(input.gatekeeper, pr.writer_family, givesDifferentFamily, reviewerRow ? reviewer : null) : null;
    if (gatekeeperGap !== null) return skip('review_family_unavailable', `${gatekeeperGap}; ${routeWithoutModel(input.gatekeeper)}`);
    if (seats.some(entry => entry.seat === 'reviewer')) {
      const carriedGkFamilies = carried
        .filter(row => acceptanceRowSeat(row, page) === 'gatekeeper' || (acceptanceRowSeat(row, page) === null && carriedGatekeeperOnly))
        .map(row => (row.model === null ? null : modelFamily(row.model)))
        .filter((family): family is string => family !== null);
      const families = tier === 'high' && relayOpen
        ? gatekeeperReviewEvidence({ comments: page, head_sha: pr.head_sha }, carried).passFamilies
        : carriedGkFamilies.length > 0 || (tier === 'medium' && mediumFailSeat !== null && hasCarriedDifferentFamily)
          ? (carriedGkFamilies.length > 0 ? carriedGkFamilies : carriedFamilies)
          : [gkFamily];
      if (families.length === 0) return skip('review_family_unavailable', 'the gatekeeper PASS has no recorded model family');
      const gap = reviewerFamilyGap(reviewer, pr.writer_family, families, tier, tier === 'medium' && hasCarriedDifferentFamily);
      if (gap !== null) return skip('review_family_unavailable', gap);
    }
    return {
      pr: pr.number, action: 'start', head_ref: pr.head_ref, head_sha: pr.head_sha, tier, round, seats,
      writer_models: pr.writer_models, writer_family: pr.writer_family,
    };
  });
}
