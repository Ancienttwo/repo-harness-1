import { isRecord } from '../evidence/is-record';
import { AdvisorSeatError, resolveAdvisorSeat } from './advisor-seat';
import { advisorTurnState } from './advisor-turn-state';
import {
  isAutopilotParkCategory,
  type AdvisorParentsAuthorityV1,
  type AutopilotQuotaAuthorityV1,
  type AutopilotStateV1,
  type AutopilotStatusDocumentV1,
  type AutopilotTickPlanV1,
  type AutopilotTickSkipReason,
} from './autopilot';
import type { BoardHostPortsV1, BoardSeatTerminalReadV1 } from './board';
import { CREDENTIALS_LABEL, ROUTE_LABEL_PREFIX } from './dispatch';
import type { QuotaReport } from './quota';
import { tierOf } from './review-rules';
import type { SeatOverridesV1 } from './seat-overrides';
import { selectSeatRoute, type SeatAccountQuotas } from './seat-routing';
import { ROUTING_CLASSES, isWorkerSeat, type RoutingClass, type SeatId, type SeatsConfigV1 } from './seats-settings';
import {
  ADVISOR_PLAN_HEADER,
  DECISION_HEADER,
  issueClaim,
  type BoardCommentPageV1,
  type BoardIssueDependencyV1,
  type BoardOpenIssueSummaryV1,
} from './source';

export type AdvisorStallSkipReason = 'advisor_busy' | 'advisor_status_unknown' | 'advisor_in_reset';

export const ADVISOR_STALL_SKIP_REASONS: ReadonlySet<AutopilotTickSkipReason> = new Set<AdvisorStallSkipReason>([
  'advisor_busy',
  'advisor_status_unknown',
  'advisor_in_reset',
]);

/** Escalate `[rh-attention] P1 advisor-stall` once this many consecutive ticks skip on advisor stall/reset. */
export const ADVISOR_STALL_THRESHOLD = 2;

export type AdvisorTimerWakeKind = 'advisor_ready' | 'worker_changed' | 'orchestrator_ready' | 'issue_changed' | 'missed';

const BOT_ISSUE_EVENT_KINDS = new Set(['issue.opened', 'issue.ci_repair', 'issue.edited', 'issue.labeled']);
const BOT_EVENT_PROTOCOL = 'repo-harness.bot-event/v1';
const BOT_EVENT_SOURCES = new Set(['herdr', 'github']);
const BOT_EVENT_REPOSITORY_NAME_PATTERN = /^[\w.-]{1,128}$/;
const BOT_EVENT_KIND_PATTERN = /^[a-z]+(\.[a-z_]+)+$/;
const GITHUB_ISSUE_URL_REPOSITORY_PATTERN = /^https:\/\/github\.com\/([^/]+\/[^/]+)\/issues\/\d+(?:[?#].*)?$/i;
const SELF_ECHO_COMMENT_HEADERS = new Set<string>([ADVISOR_PLAN_HEADER, DECISION_HEADER]);
const SELF_ECHO_TIMESTAMP_WINDOW_MS = 2_000;
const EMPTY_ISSUE_DIFF = Object.freeze({ new_issues: Object.freeze([] as number[]), changed_issues: Object.freeze([] as number[]) });
const EMPTY_ENTRY_PATTERN = /^(?:none|n\/a|-)$/iu;

export interface ValidatedBotEventEnvelopeV1 {
  readonly protocol: typeof BOT_EVENT_PROTOCOL;
  readonly source: 'herdr' | 'github';
  readonly repository: string | null;
  readonly kind: string;
  readonly ts: string;
  readonly data: Readonly<Record<string, unknown>>;
}

function isBotEventPlainObject(value: unknown): value is Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isBotEventIsoTimestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString() === value;
}

/**
 * Strict structural check matching `assets/herdr/github-events/bot-event.mjs` (`assertBotEvent`):
 * leaf repository name (`NAME_PATTERN`), canonical UTC ISO timestamp, and plain-object `data`.
 */
export function validateBotEventEnvelope(value: unknown):
  | { readonly ok: true; readonly event: ValidatedBotEventEnvelopeV1 }
  | { readonly ok: false; readonly field: string } {
  if (!isBotEventPlainObject(value)) return { ok: false, field: 'envelope' };
  if (value.protocol !== BOT_EVENT_PROTOCOL) return { ok: false, field: 'protocol' };
  if (typeof value.source !== 'string' || !BOT_EVENT_SOURCES.has(value.source)) return { ok: false, field: 'source' };
  if (
    value.repository !== null
    && (typeof value.repository !== 'string' || !BOT_EVENT_REPOSITORY_NAME_PATTERN.test(value.repository))
  ) {
    return { ok: false, field: 'repository' };
  }
  if (typeof value.kind !== 'string' || !BOT_EVENT_KIND_PATTERN.test(value.kind)) return { ok: false, field: 'kind' };
  if (!isBotEventIsoTimestamp(value.ts)) return { ok: false, field: 'ts' };
  if (!isBotEventPlainObject(value.data)) return { ok: false, field: 'data' };
  return { ok: true, event: value as unknown as ValidatedBotEventEnvelopeV1 };
}

export interface OpenIssueStampV1 {
  readonly created_at: string;
  readonly updated_at: string;
  readonly title?: string;
  readonly body_sha256?: string;
  readonly labels?: readonly string[];
  readonly sub_issues_total?: number;
  readonly sub_issues_completed?: number;
}

export interface DiffOpenIssuesOptions {
  readonly seen?: ReadonlyMap<number, OpenIssueStampV1>;
  readonly event_issue_refs?: ReadonlySet<number>;
}

function sameIssueLabels(left: readonly string[], right: readonly string[]): boolean {
  const normalize = (labels: readonly string[]) => [...new Set(labels)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const normalizedLeft = normalize(left);
  const normalizedRight = normalize(right);
  return normalizedLeft.length === normalizedRight.length
    && normalizedLeft.every((label, index) => label === normalizedRight[index]);
}

type StampedOpenIssueFields = Partial<Pick<BoardOpenIssueSummaryV1, 'title' | 'labels' | 'sub_issues'>> & {
  readonly body_sha256?: string;
};

function hasIssueStampContentChanged(
  issue: Pick<BoardOpenIssueSummaryV1, 'number'> & StampedOpenIssueFields,
  prior: OpenIssueStampV1,
): boolean {
  return (
    (prior.title !== undefined && issue.title !== undefined && issue.title !== prior.title)
    || (prior.body_sha256 !== undefined && issue.body_sha256 !== undefined && issue.body_sha256 !== prior.body_sha256)
    || (prior.labels !== undefined && issue.labels !== undefined && !sameIssueLabels(prior.labels, issue.labels))
    || (prior.sub_issues_total !== undefined && issue.sub_issues !== undefined && issue.sub_issues.total !== prior.sub_issues_total)
    || (prior.sub_issues_completed !== undefined && issue.sub_issues !== undefined && issue.sub_issues.completed !== prior.sub_issues_completed)
  );
}

/**
 * Partition open issues created or updated since the last delivered tick timestamp.
 * Uses an inclusive overlapping 1-second boundary (for GitHub's 1s timestamp truncation)
 * paired with per-issue stamp deduplication, content change checks (`title`, `body_sha256`,
 * `labels`, `sub_issues`), and live bot-event issue refs.
 */
export function diffOpenIssuesSinceTick(
  issues: readonly (Pick<BoardOpenIssueSummaryV1, 'number' | 'created_at' | 'updated_at'> & StampedOpenIssueFields)[],
  sinceMs: number | null,
  options?: DiffOpenIssuesOptions,
): { readonly new_issues: readonly number[]; readonly changed_issues: readonly number[] } {
  if (sinceMs === null || !Number.isFinite(sinceMs) || issues.length === 0) return EMPTY_ISSUE_DIFF;
  const overlapMs = Math.floor(sinceMs / 1_000) * 1_000 - 1_000;
  const created = new Set<number>();
  const changed = new Set<number>();
  for (const issue of issues) {
    const createdMs = Date.parse(issue.created_at);
    const updatedMs = Date.parse(issue.updated_at);
    const prior = options?.seen?.get(issue.number);
    const eventRef = options?.event_issue_refs?.has(issue.number) ?? false;
    if (prior === undefined) {
      if (Number.isFinite(createdMs) && createdMs >= overlapMs) {
        created.add(issue.number);
      } else if ((Number.isFinite(updatedMs) && updatedMs >= overlapMs) || eventRef) {
        changed.add(issue.number);
      }
    } else if (
      eventRef
      || issue.updated_at !== prior.updated_at
      || issue.created_at !== prior.created_at
      || hasIssueStampContentChanged(issue, prior)
    ) {
      changed.add(issue.number);
    }
  }
  const sortAsc = (set: ReadonlySet<number>) => Object.freeze([...set].sort((left, right) => left - right));
  return Object.freeze({ new_issues: sortAsc(created), changed_issues: sortAsc(changed) });
}

/**
 * True when an open issue's post-tick `updated_at` bump came strictly from internal
 * `repo-harness advisor-plan` or `repo-harness decision` comment writes, with identical
 * title, body digest, labels, and sub-issue counts and no external edits or non-timer comments since `since_ms`.
 */
export function isTimerSelfPostEcho(input: {
  readonly issue: Pick<BoardOpenIssueSummaryV1, 'number' | 'title' | 'updated_at' | 'sub_issues'> & StampedOpenIssueFields;
  readonly prior?: OpenIssueStampV1;
  readonly thread: BoardCommentPageV1;
  readonly since_ms: number | null;
}): boolean {
  if (input.since_ms === null || !Number.isFinite(input.since_ms)) return false;
  if (input.thread.truncated || input.thread.comments.length === 0) return false;
  if (input.prior !== undefined && hasIssueStampContentChanged(input.issue, input.prior)) {
    return false;
  }
  const updatedMs = Date.parse(input.issue.updated_at);
  if (!Number.isFinite(updatedMs)) return false;
  const overlapMs = Math.floor(input.since_ms / 1_000) * 1_000 - 1_000;
  const recentComments = input.thread.comments.filter((comment) => {
    const createdMs = Date.parse(comment.created_at);
    return Number.isFinite(createdMs) && createdMs >= overlapMs;
  });
  if (recentComments.length === 0) return false;
  let latestSelfMs = -Infinity;
  for (const comment of recentComments) {
    const header = comment.body.split(/\r?\n/u, 1)[0]?.trim() ?? '';
    if (!SELF_ECHO_COMMENT_HEADERS.has(header)) return false;
    const createdMs = Date.parse(comment.created_at);
    if (createdMs > latestSelfMs) latestSelfMs = createdMs;
  }
  return Math.abs(updatedMs - latestSelfMs) <= SELF_ECHO_TIMESTAMP_WINDOW_MS;
}

/**
 * Extract the positive issue number from one valid `repo-harness.bot-event/v1` GitHub issue event, or null when irrelevant.
 * Matches `event.repository` against the expected leaf name (`repo-harness`), and when `expectedRepository` carries `<owner>/<repo>`
 * and `data.url` is present, requires the GitHub issue URL to match `<owner>/<repo>` case-insensitively.
 */
export function extractBotIssueEventNumber(
  event: unknown,
  expectedRepository?: string,
): number | null {
  if (!isRecord(event)) return null;
  if (event.protocol !== BOT_EVENT_PROTOCOL || event.source !== 'github') return null;
  if (typeof event.kind !== 'string' || !BOT_ISSUE_EVENT_KINDS.has(event.kind)) return null;
  if (!isRecord(event.data) || !Number.isSafeInteger(event.data.number) || (event.data.number as number) < 1) return null;
  if (expectedRepository !== undefined) {
    const expected = expectedRepository.trim();
    if (expected === '') return null;
    const slashIndex = expected.indexOf('/');
    const expectedLeaf = slashIndex >= 0 ? expected.slice(slashIndex + 1) : expected;
    if (typeof event.repository !== 'string' || event.repository === '') return null;
    if (event.repository.toLowerCase() !== expectedLeaf.toLowerCase()) return null;
    if (slashIndex >= 0 && event.data.url !== undefined) {
      if (typeof event.data.url !== 'string') return null;
      const urlMatch = GITHUB_ISSUE_URL_REPOSITORY_PATTERN.exec(event.data.url);
      if (urlMatch === null || urlMatch[1]!.toLowerCase() !== expected.toLowerCase()) return null;
    }
  }
  return event.data.number as number;
}

/** Classify one `repo-harness.bot-event/v1` GitHub issue event into an advisor-timer wakeup trigger, or null when irrelevant. */
export function classifyBotIssueEvent(
  event: unknown,
  expectedRepository?: string,
): 'issue_changed' | null {
  return extractBotIssueEventNumber(event, expectedRepository) !== null ? 'issue_changed' : null;
}

export interface StandaloneIssueReadinessInput {
  readonly number: number;
  readonly labels: readonly string[];
  readonly blocked_by: readonly BoardIssueDependencyV1[];
  readonly comments: BoardCommentPageV1;
  readonly has_open_pr: boolean;
  readonly has_live_worker: boolean;
  readonly parked: boolean;
  readonly labels_truncated?: boolean;
  readonly blocked_by_truncated?: boolean;
  readonly timeline_truncated?: boolean;
  readonly seats: SeatsConfigV1;
  readonly quota: SeatAccountQuotas;
  readonly overrides?: SeatOverridesV1;
}

/** True when a non-I1/I2/deployment non-parent standalone issue has no blocker, claim, open PR, park, hold, deferred label, truncated edge, or exhausted route. */
export function isStandaloneIssueReadyAfterIntake(input: StandaloneIssueReadinessInput): boolean {
  if (input.labels_truncated === true || input.blocked_by_truncated === true || input.timeline_truncated === true) return false;
  if (input.labels.some(label => label === 'status:deferred' || label === CREDENTIALS_LABEL || isAutopilotParkCategory(label))) {
    return false;
  }
  if (input.has_open_pr || input.has_live_worker || input.parked) return false;
  if (input.blocked_by.some(blocker => blocker.state === 'open')) return false;
  if (issueClaim(input.comments, input.number).status !== 'none') return false;
  try {
    tierOf(input.labels);
  } catch {
    return false;
  }
  const routeNames = input.labels
    .filter(label => label.startsWith(ROUTE_LABEL_PREFIX))
    .map(label => label.slice(ROUTE_LABEL_PREFIX.length));
  if (routeNames.length > 1) return false;
  if (routeNames.length === 1) {
    const kind = ROUTING_CLASSES.find(candidate => candidate === routeNames[0]);
    if (kind === undefined) return false;
    return selectSeatRoute(kind, input.seats, input.quota, undefined, undefined, input.overrides).id !== null;
  }
  return ROUTING_CLASSES.some(kind => selectSeatRoute(kind, input.seats, input.quota, undefined, undefined, input.overrides).id !== null);
}

/** Priority of an `[rh-notice] advisor-plan` notice in `orchestrator.md` §8.1 (`P1` with ready units and free slots, `P3` otherwise). */
export function classifyAdvisorPlanPriority(input: {
  readonly ready_to_dispatch: readonly string[] | number;
  readonly busy: number;
  readonly target: number;
}): 'P1' | 'P3' {
  const readyCount = typeof input.ready_to_dispatch === 'number'
    ? input.ready_to_dispatch
    : input.ready_to_dispatch.map(entry => entry.trim()).filter(entry => entry !== '' && !EMPTY_ENTRY_PATTERN.test(entry)).length;
  return readyCount > 0 && input.busy < input.target ? 'P1' : 'P3';
}

/** Parse leading subject issue reference(s) (`#N` or `[#a, #b]` / `[[#a, #b]]`) and whether explanatory reason text follows. */
export function parsePlanEntrySubject(line: string): { readonly subjects: readonly number[]; readonly has_reason: boolean } {
  const trimmed = line.trim().replace(/^(?:[-*]|\d+\.)\s+/u, '');
  const bundleMatch = /^\[+\s*(#[1-9][0-9]*(?:\s*(?:,|\+|&)\s*#[1-9][0-9]*)*)\s*\]+/u.exec(trimmed);
  let subjectSlice = '';
  let rest = '';
  if (bundleMatch !== null) {
    subjectSlice = bundleMatch[1]!;
    rest = trimmed.slice(bundleMatch[0].length);
  } else {
    const leadMatch = /^(#[1-9][0-9]*(?:\s*(?:,|\+|&)\s*#[1-9][0-9]*)*)(?=$|[\s:;—–\-()[\]])/u.exec(trimmed);
    if (leadMatch === null) return { subjects: [], has_reason: false };
    subjectSlice = leadMatch[1]!;
    rest = trimmed.slice(leadMatch[0].length);
  }
  const subjects = [...subjectSlice.matchAll(/#([1-9][0-9]*)/gu)].map(match => Number(match[1]));
  const cleanedReason = rest.replace(/[\s:;\-—–()[\]]+/gu, '');
  return { subjects, has_reason: cleanedReason.length > 0 };
}

export interface AdvisorPlanValidationInput {
  readonly ready_to_dispatch: readonly string[];
  readonly blocked: readonly string[];
  readonly needs_owner?: readonly string[];
  readonly dispatchable_issues?: readonly number[];
  readonly dispatchable_count?: number;
  readonly open_issues?: readonly number[];
  readonly open_issue_numbers?: readonly number[];
  readonly unavailable_scopes?: readonly string[];
  readonly busy: number;
  readonly target: number;
}

export type AdvisorPlanValidationResult =
  | {
    readonly ok: true;
    readonly priority: 'P1' | 'P3';
    readonly unavailable_scopes?: readonly string[];
  }
  | {
    readonly ok: false;
    readonly reason: 'status_only_plan_forbidden' | 'missing_open_issue_reasons' | 'non_open_ready_issue';
    readonly detail: string;
    readonly missing_issues?: readonly number[];
    readonly non_open_issues?: readonly number[];
    readonly unavailable_scopes?: readonly string[];
  };

/** Reject status-only or closed-issue Ready entries in advisor plans and require reasons for unused free capacity. */
export function validateAdvisorPlan(input: AdvisorPlanValidationInput): AdvisorPlanValidationResult {
  const clean = (entries: readonly string[]) => entries.map(entry => entry.trim()).filter(entry => entry !== '' && !EMPTY_ENTRY_PATTERN.test(entry));
  const unavailableScopes = input.unavailable_scopes === undefined
    ? []
    : [...new Set(input.unavailable_scopes.map(scope => scope.trim()).filter(Boolean))];
  const scopesExtra = unavailableScopes.length > 0 ? { unavailable_scopes: Object.freeze(unavailableScopes) } : {};
  const scopeNote = unavailableScopes.length > 0
    ? ` (degraded context; unavailable scopes: ${unavailableScopes.join(', ')})`
    : '';
  const fail = (
    reason: 'status_only_plan_forbidden' | 'missing_open_issue_reasons' | 'non_open_ready_issue',
    detail: string,
    extra: { readonly missing_issues?: readonly number[]; readonly non_open_issues?: readonly number[] } = {},
  ): AdvisorPlanValidationResult => ({
    ok: false,
    reason,
    detail: `${detail}${scopeNote}`,
    ...extra,
    ...scopesExtra,
  });

  const ready = clean(input.ready_to_dispatch);
  const readyEntries = ready.map(parsePlanEntrySubject);
  if (readyEntries.some(entry => entry.subjects.length === 0)) {
    return fail('status_only_plan_forbidden', 'status-only plan is forbidden; every Ready to dispatch entry must name an explicit #N dispatch unit');
  }
  if (input.open_issue_numbers !== undefined) {
    const openSet = new Set(input.open_issue_numbers);
    const nonOpen = [...new Set(readyEntries.flatMap(entry => entry.subjects).filter(num => !openSet.has(num)))]
      .sort((left, right) => left - right);
    if (nonOpen.length > 0) {
      return fail(
        'non_open_ready_issue',
        `Ready to dispatch references non-open or unknown issue(s): ${nonOpen.map(num => `#${num}`).join(', ')}`,
        { non_open_issues: Object.freeze(nonOpen) },
      );
    }
  }
  const explanations = [...clean(input.blocked), ...clean(input.needs_owner ?? [])].map(parsePlanEntrySubject);
  const dispatchableCount = input.dispatchable_count ?? input.dispatchable_issues?.length ?? 0;
  if (dispatchableCount > 0 && ready.length === 0) {
    const allDispatchableExplained = input.dispatchable_issues !== undefined
      && input.dispatchable_issues.length > 0
      && input.dispatchable_issues.every(num => explanations.some(entry => entry.has_reason && entry.subjects.includes(num)));
    if (!allDispatchableExplained) {
      return fail(
        'status_only_plan_forbidden',
        'status-only plan is forbidden when dispatchable work exists; Ready to dispatch must carry an explicit dispatch order or explain every blocked/held unit',
      );
    }
  }
  const free = Math.max(0, input.target - input.busy);
  if (free > 0 && ready.length === 0 && input.open_issues !== undefined && input.open_issues.length > 0) {
    const open = [...new Set(input.open_issues)].sort((left, right) => left - right);
    const missing = open.filter(issueNum =>
      !explanations.some(entry => entry.has_reason && entry.subjects.includes(issueNum)));
    if (missing.length > 0) {
      return fail(
        'missing_open_issue_reasons',
        `free worker slots (${free}) exist with empty Ready to dispatch; missing why-blocked reason for open issue(s): ${missing.map(num => `#${num}`).join(', ')}`,
        { missing_issues: Object.freeze(missing) },
      );
    }
  }
  return {
    ok: true,
    priority: classifyAdvisorPlanPriority({ ready_to_dispatch: ready, busy: input.busy, target: input.target }),
    ...scopesExtra,
  };
}

export function isAdvisorStallSkipReason(reason: string | null): reason is AdvisorStallSkipReason {
  return reason !== null && ADVISOR_STALL_SKIP_REASONS.has(reason as AutopilotTickSkipReason);
}

/** Exactly one live orchestrator terminal for the repository, or null when absent or ambiguous. */
export function resolveLiveOrchestratorSeat(terminals: readonly BoardSeatTerminalReadV1[]): BoardSeatTerminalReadV1 | null {
  const orchestrators = terminals.filter(terminal => terminal.state === 'live' && terminal.labels.seat === 'orchestrator');
  return orchestrators.length === 1 ? orchestrators[0]! : null;
}

/** True when the terminal is a live orchestrator whose turn has ended (`idle` or `done`). */
export function isOrchestratorSettled(terminal: BoardSeatTerminalReadV1): boolean {
  return terminal.state === 'live' && terminal.labels.seat === 'orchestrator' && advisorTurnState(terminal.status) === 'over';
}

/** Zero-token wakeup pointer sent to a settled orchestrator when worker slots free up on an active parent with ready units or intaken standalone issues. */
export function formatCapacityReadyNotice(input: {
  readonly repository_id: number;
  readonly parent: number | null;
  readonly busy: number;
  readonly target: number;
  readonly ready_units?: number;
  readonly standalone_issues?: readonly number[];
}): string {
  const free = Math.max(0, input.target - input.busy);
  const readyUnits = input.ready_units ?? 0;
  const standalone = [...new Set(input.standalone_issues ?? [])].sort((left, right) => left - right);
  if (standalone.length === 0) {
    if (input.parent === null) {
      throw new Error('formatCapacityReadyNotice requires parent or standalone_issues');
    }
    return `[rh-notice] capacity-ready #${input.parent} repository=${input.repository_id} workers=${input.busy}/${input.target} free=${free} ready=${readyUnits}: run \`rh board dispatch --parent ${input.parent} --space <space>\`.`;
  }
  const standaloneRefs = standalone.map(issue => `#${issue}`).join(', ');
  if (input.parent !== null && readyUnits > 0) {
    return `[rh-notice] capacity-ready #${input.parent} repository=${input.repository_id} workers=${input.busy}/${input.target} free=${free} ready=${readyUnits} standalone=${standaloneRefs}: run \`rh board dispatch --parent ${input.parent} --space <space>\` (intake standalone ${standaloneRefs} into the workshop batch via orch-adv dual sign-off with \`rh board post decision\` + \`rh board triage-apply\`, without holding for the owner).`;
  }
  return `[rh-notice] capacity-ready standalone repository=${input.repository_id} workers=${input.busy}/${input.target} free=${free} ready=${standalone.length} standalone=${standaloneRefs}: intake into the workshop batch via orch-adv dual sign-off (\`rh board post decision\` + \`rh board triage-apply\`) and dispatch without holding for the owner.`;
}

/** P1 stall notice escalated to the live orchestrator after consecutive advisor-timer skips. */
export function formatAdvisorStallNotice(input: {
  readonly repository_id: number;
  readonly consecutive_skips: number;
  readonly reason: AdvisorStallSkipReason;
  readonly terminal: string | null;
  readonly detail: string;
}): string {
  const seat = input.terminal === null ? 'advisor' : `advisor ${input.terminal}`;
  return `[rh-attention] P1 advisor-stall repository=${input.repository_id}: ${input.consecutive_skips} consecutive skipped ticks (${input.reason}) on ${seat} — ${input.detail}`;
}

/** Classify one `hc events` terminal transition into an advisor-timer wakeup trigger, or null when irrelevant. */
export function classifyAdvisorTimerSeatEvent(
  seat: string | undefined,
  event: string,
  statusState: string | null,
): Exclude<AdvisorTimerWakeKind, 'missed' | 'issue_changed'> | null {
  if (seat === undefined || seat === '') return null;
  const settled = (event === 'turn' || event === 'status') && (statusState === 'done' || statusState === 'idle');
  if (seat === 'advisor') return settled ? 'advisor_ready' : null;
  if (seat === 'orchestrator') return settled ? 'orchestrator_ready' : null;
  if (isWorkerSeat(seat as SeatId)) {
    if (event === 'exited' || event === 'finished' || event === 'removed') return 'worker_changed';
    if (settled || (event === 'status' && statusState === 'finished')) return 'worker_changed';
  }
  return null;
}

export function checkQuotaReportAccounts(
  report: QuotaReport,
): { readonly reason: 'quota_unknown'; readonly detail: string } | null {
  if (report.accounts.length === 0) {
    return { reason: 'quota_unknown', detail: 'quota report has no accounts' };
  }
  // A failed native Antigravity probe does not make it a required account for advisor ticks.
  const readable = report.accounts.filter(account => account.source !== 'unavailable'
    && !(account.source === 'agy_usage' && account.state === 'unknown'));
  if (readable.length === 0) {
    return { reason: 'quota_unknown', detail: 'quota report has no readable accounts' };
  }
  const unknown = readable.filter(account => account.state === 'unknown');
  if (unknown.length > 0) {
    const summary = unknown
      .map(account => account.reason === null ? `${account.account}: unknown` : `${account.account}: ${account.reason}`)
      .join('; ');
    return { reason: 'quota_unknown', detail: `required quota unknown (${summary})` };
  }
  return null;
}

export function checkAutopilotTickDue(
  dueAtMs: number,
  now: Date,
  parents: AdvisorParentsAuthorityV1,
  quota: AutopilotQuotaAuthorityV1,
  checkQuota: (q: AutopilotQuotaAuthorityV1) => { readonly reason: 'quota_unavailable' | 'quota_unknown'; readonly detail: string } | null,
  advisorResetAt: string | null = null,
): AutopilotTickPlanV1 | null {
  const nowMs = now.getTime();
  if (nowMs < dueAtMs) {
    return {
      action: 'skip',
      reason: 'not_due',
      terminal: null,
      detail: `next advisor tick in ${Math.ceil((dueAtMs - nowMs) / 60_000)}m`,
      next_due_ms: dueAtMs - nowMs,
    };
  }
  if (parents.status === 'unavailable') {
    return { action: 'skip', reason: 'board_unavailable', terminal: null, detail: parents.reason, next_due_ms: null };
  }
  if (advisorResetAt !== null && quota.status === 'observed') {
    const resetMs = Date.parse(advisorResetAt);
    if (resetMs > nowMs) {
      return { action: 'skip', reason: 'advisor_quota_exhausted', terminal: null, detail: `advisor quota exhausted until ${advisorResetAt}`, next_due_ms: resetMs - nowMs };
    }
  }
  const quotaIssue = checkQuota(quota);
  if (quotaIssue !== null) {
    return { action: 'skip', reason: quotaIssue.reason, terminal: null, detail: quotaIssue.detail, next_due_ms: null };
  }
  return null;
}

export function planAdvisorSeatDelivery(
  input: {
    readonly state: AutopilotStateV1;
    readonly repository_id: number;
    readonly repository: string;
    readonly parents: readonly number[];
    readonly new_issues?: readonly number[];
    readonly changed_issues?: readonly number[];
    readonly now: Date;
    readonly terminals: ReturnType<BoardHostPortsV1['seatTerminals']>;
    readonly advisor_in_reset: boolean;
    readonly defer_ms: number;
    readonly cadence_ms: number;
  },
  formatMessage: (args: {
    readonly repository_id: number;
    readonly repository: string;
    readonly parents: readonly number[];
    readonly new_issues?: readonly number[];
    readonly changed_issues?: readonly number[];
    readonly now: Date;
    readonly state: AutopilotStateV1;
  }) => string,
): AutopilotTickPlanV1 {
  if (input.terminals.status === 'unavailable') {
    return { action: 'skip', reason: 'hc_unavailable', terminal: null, detail: `hc did not list seat terminals: ${input.terminals.reason}`, next_due_ms: input.defer_ms };
  }
  let advisor: BoardSeatTerminalReadV1;
  try {
    advisor = resolveAdvisorSeat(input.terminals.terminals);
  } catch (error) {
    if (error instanceof AdvisorSeatError && (error.code === 'advisor_seat_absent' || error.code === 'advisor_seat_ambiguous')) {
      return { action: 'skip', reason: error.code, terminal: null, detail: error.message, next_due_ms: input.defer_ms };
    }
    throw error;
  }
  if (input.advisor_in_reset) {
    return { action: 'skip', reason: 'advisor_in_reset', terminal: advisor.address, detail: `advisor ${advisor.address} has an open reset request`, next_due_ms: input.defer_ms };
  }
  const turn = advisorTurnState(advisor.status);
  if (turn === 'running') {
    return { action: 'skip', reason: 'advisor_busy', terminal: advisor.address, detail: `advisor ${advisor.address} is ${advisor.status ?? 'busy'}`, next_due_ms: input.defer_ms };
  }
  if (turn !== 'over') {
    return { action: 'skip', reason: 'advisor_status_unknown', terminal: advisor.address, detail: `advisor ${advisor.address} status is ${advisor.status ?? 'unreported'}`, next_due_ms: input.defer_ms };
  }
  return {
    action: 'send',
    terminal: advisor.address,
    text: formatMessage({
      repository_id: input.repository_id,
      repository: input.repository,
      parents: input.parents,
      ...(input.new_issues !== undefined && input.new_issues.length > 0 ? { new_issues: input.new_issues } : {}),
      ...(input.changed_issues !== undefined && input.changed_issues.length > 0 ? { changed_issues: input.changed_issues } : {}),
      now: input.now,
      state: input.state,
    }),
    next_due_ms: input.cadence_ms,
  };
}

export function formatAutopilotParkedLines(doc: AutopilotStatusDocumentV1): string[] {
  if (doc.parked_unavailable !== undefined) {
    return [`Parked (Needs Owner): unavailable (${doc.parked_unavailable})`];
  }
  if (doc.parked.length === 0) {
    return ['Parked (Needs Owner): none'];
  }
  return [
    `Parked (Needs Owner): ${doc.parked.length}`,
    ...doc.parked.map(item => `- ${item.kind} #${item.number} [${item.category}]: ${item.reason}`),
  ];
}
