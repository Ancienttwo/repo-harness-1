// PEM and PGP armor fences use five dashes. The ssh.com form that PuTTYgen exports
// puts a space between four dashes and the label.
const KEY_OPEN = '----[- ]';
const KEY_CLOSE = '[- ]----';
/**
 * Key tools name many block types (TSS2, ED25519, RSA-PSS), so any uppercase
 * words may lead the label. A word holds only single inner hyphens, so no fence
 * fits inside a word.
 */
const KEY_LABEL = String.raw`\s+(?:[A-Z0-9]+(?:-[A-Z0-9]+){0,7}\s+){0,8}(?:PRIVATE\s+KEY(?:\s+BLOCK)?|SECRET\s+KEY\s+BLOCK)`;
/** The complete first line of a private key block. */
export const KEY_BEGIN = `${KEY_OPEN}BEGIN${KEY_LABEL}${KEY_CLOSE}`;
/** The complete last line of a private key block. */
export const KEY_END = `${KEY_OPEN}END${KEY_LABEL}${KEY_CLOSE}`;

/**
 * Shared token rules. Each caller uses a fresh RegExp to avoid lastIndex state.
 *
 * Each rule runs in linear time. Where one failed start proves that later
 * starts in the same run fail too, a lookbehind rejects those later starts. It
 * runs only after the complete start literal, and it stops at the previous
 * candidate, so the walks do not overlap:
 * - jwt_token, url_token: a start that fails leaves no match in its run.
 * - credential_url: every letter in a scheme run reaches the same `://`, so
 *   only the first letter of the run starts a match.
 * - private_key: an END of any label closes a BEGIN of any label. So a BEGIN that
 *   finds no END proves that no later BEGIN finds one, and only a BEGIN whose
 *   nearest earlier marker is an END, or no marker, starts a match. A lookahead
 *   for the complete BEGIN header comes first, so dashes alone start no walk.
 *   The lookbehind stops at that marker and captures it when it is a BEGIN. The
 *   next `\1` then needs a fence before the text `BEGIN`, which fails.
 *   An END can share fence characters with a BEGIN on either side, so the marker
 *   excludes a BEGIN's closing fence and a BEGIN that an END overlaps.
 *
 * The walks use one character class. A repeated group here is not an option:
 * at about 1 MiB of walk Bun's regex engine stops and reports no match.
 */
export const SECRET_TOKEN_PATTERNS = [
  { type: 'bearer_token', pattern: /Authorization:\s*Bearer\s+\S+/gi, replacement: 'Authorization: Bearer [REDACTED]' },
  { type: 'basic_auth', pattern: /Authorization:\s*Basic\s+\S+/gi, replacement: 'Authorization: Basic [REDACTED]' },
  { type: 'set_cookie_header', pattern: /(?<![A-Za-z0-9_-])Set-Cookie:[ \t]*(?!\[REDACTED\][ \t]*(?:[\r\n"'`,)\]]|$))[^\s"'][^\r\n"']*/gi, replacement: 'Set-Cookie: [REDACTED]' },
  { type: 'cookie_header', pattern: /(?<![A-Za-z0-9_-])Cookie:[ \t]*(?!\[REDACTED\][ \t]*(?:[\r\n"'`,)\]]|$))[^\s"'][^\r\n"']*/gi, replacement: 'Cookie: [REDACTED]' },
  { type: 'openai_key', pattern: /sk-[A-Za-z0-9_-]{20,}/g, replacement: 'sk-[REDACTED]' },
  { type: 'github_pat', pattern: /ghp_[A-Za-z0-9]{20,}/g, replacement: 'ghp_[REDACTED]' },
  { type: 'github_pat_v2', pattern: /github_pat_[A-Za-z0-9_]{30,}/g, replacement: 'github_pat_[REDACTED]' },
  { type: 'aws_key', pattern: /AKIA[0-9A-Z]{16}/g, replacement: 'AKIA[REDACTED]' },
  { type: 'jwt_token', pattern: /eyJ(?<!eyJ[A-Za-z0-9_-]*?eyJ)[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, replacement: '[JWT REDACTED]' },
  { type: 'private_key', pattern: new RegExp(String.raw`${KEY_OPEN}(?=BEGIN${KEY_LABEL}${KEY_CLOSE})(?<=(?:((?<!${KEY_OPEN}END${KEY_LABEL}(?:[- ]-{0,3})?)${KEY_OPEN}BEGIN${KEY_LABEL}(?=${KEY_CLOSE}))|${KEY_END}|^)[\s\S]*?${KEY_OPEN})\1BEGIN${KEY_LABEL}${KEY_CLOSE}[\s\S]*?${KEY_END}`, 'g'), replacement: '[PRIVATE KEY REDACTED]' },
  { type: 'webhook_url', pattern: /https:\/\/(?:hooks\.slack\.com\/services|(?:canary\.|ptb\.)?discord(?:app)?\.com\/api(?:\/v\d+)?\/webhooks)\/[^\s<>"']+/gi, replacement: '[WEBHOOK REDACTED]' },
  { type: 'credential_url', pattern: /[a-z](?<![a-z][0-9+.-]*[a-z])[a-z0-9+.-]*:\/\/[^\s/@:]+:[^\s/@]+@[^\s<>"']+/gi, replacement: '[CREDENTIAL URL REDACTED]' },
  { type: 'npmrc_auth', pattern: /\/\/(?<!\/\/[^ \t\r\n"'`]*?\/\/)[^ \t\r\n"'`]+:_auth=(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s"'`]+)/gi, replacement: '[NPMRC AUTH REDACTED]' },
  { type: 'url_token', pattern: /https?:\/\/(?<!https?:\/\/[^\s<>"']*?https?:\/\/)[^\s<>"']*[?&](?:(?:[A-Za-z0-9._-]*[_-])?(?:token|key|secret|auth|signature|sig|password|passwd|passphrase)|(?:api|access|auth|client|session|refresh|private|secret|signing|webhook|bearer|oauth|aws|amz)(?:token|key|secret|auth|signature|sig)|code)=[^\s<>"'&][^\s<>"']*/gi, replacement: '[ENDPOINT REDACTED]' },
  { type: 'telegram_token', pattern: /\b\d{5,16}:[A-Za-z0-9_-]{30,}\b/g, replacement: '[TELEGRAM TOKEN REDACTED]' },
  { type: 'slack_token', pattern: /xox[abposr]-[A-Za-z0-9-]{10,}/g, replacement: 'xox[REDACTED]' },
] as const;

const SECRET_ASSIGNMENT_CORE = '(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS|DATABASE_?URL|POSTGRES_?URL|MONGODB_?URI|REDIS_?URL)';
const SECRET_ASSIGNMENT_EXTENDED_CORE = '(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS|DATABASE[_-]?URL|POSTGRES[_-]?URL|MONGODB[_-]?URI|REDIS[_-]?URL|AUTHORIZATION|COOKIE)';
const SECRET_ASSIGNMENT_BARE_DEFAULT = `(?=[A-Z0-9_]*${SECRET_ASSIGNMENT_CORE})[A-Z0-9_]+`;
const buildSubscriptAssignPattern = (keyPattern: string): string =>
  `\\[[ \\t]*(?:"${keyPattern}"|'${keyPattern}'|\`${keyPattern}\`)[ \\t]*\\]\\s*[:=]`;
const SECRET_ASSIGNMENT_HEADER = new RegExp(
  `(?:(?<!\\w)${SECRET_ASSIGNMENT_BARE_DEFAULT}\\s*[:=]|${buildSubscriptAssignPattern(SECRET_ASSIGNMENT_BARE_DEFAULT)})[ \\t]*`,
  'g',
);
const SECRET_ASSIGNMENT_KEY_DEFAULT = new RegExp(`^${SECRET_ASSIGNMENT_BARE_DEFAULT}$`);
const SECRET_FIELD_NAME_PATTERN = new RegExp(`^(?:(?=[A-Za-z0-9_-]*${SECRET_ASSIGNMENT_EXTENDED_CORE})[A-Za-z0-9_-]+|_AUTH)$`, 'i');
export const ABSENT_ASSIGNMENT_VALUE = /^(?:null|none|""|''|``|<unset>|redacted|(?:(?:bearer|basic)[ \t]+)?\[redacted\]|sha256:[0-9a-f]{64})$/i;
const YAML_NODE_ANCHOR = '&[^\\s,\\[\\]{}]+';
const YAML_NODE_TAG = '!(?:<[^>\\s]+>|![^\\s,\\[\\]{}]+|[^\\s,\\[\\]{}<>]+)?';
const YAML_NODE_PROPERTIES = `(?:${YAML_NODE_ANCHOR}(?:[ \\t]+${YAML_NODE_TAG})?|${YAML_NODE_TAG}(?:[ \\t]+${YAML_NODE_ANCHOR})?)`;
const YAML_BLOCK_SCALAR_HEADER = new RegExp(`^(?:${YAML_NODE_PROPERTIES}[ \\t]+)?[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`);
const YAML_NODE_PROPERTIES_ONLY_LINE = new RegExp(`^${YAML_NODE_PROPERTIES}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`);
const YAML_NODE_PROPERTIES_QUOTED_PREFIX = new RegExp(`^${YAML_NODE_PROPERTIES}[ \\t]+(?=["'\`])`);
const SIBLING_KEY_LINE_PATTERN = /^(?:[A-Za-z_][A-Za-z0-9_-]*:[ \t]+|[A-Z_][A-Z0-9_]*=)/;
const DIGEST_FIELD_PREFIX = /^   (?:Question|Recommendation|Default): /;
const DIGEST_STRUCTURAL_LINE = /^(?:   (?:Question|Recommendation|Default|Deadline|URL): |[1-9][0-9]*\. \[(?:high_security_uncertain|deployment_request|owner_question|blocking_hold|release_set_go)\] (?:parent|issue|PR) #[1-9][0-9]* \(parent #[1-9][0-9]*\)$|Reply in one message in the orchestrator or advisor pane\.)/;
const CURL_COMMAND_START = /(?<![A-Za-z0-9_-])curl(?=[ \t]|\\\r?\n)/gi;
const CURL_NOARG_SHORT_FLAG_CHAR = /[46#BfgGiIjJklLMnNOpqRsSvVZ]/;
const CURL_VALUE_LONG_FLAGS = ['--user', '--proxy-user', '--oauth2-bearer', '--cookie'] as const;
const CURL_MAX_LONG_FLAG_PREFIX = 16; // `--oauth2-bearer=`

export interface RedactSecretAssignmentsOptions {
  readonly caseInsensitiveKeys?: boolean;
  readonly allowQuotedKeys?: boolean;
  /** Treat whitespace-preceded `#` as prose value text and scan multiline quoted, YAML block scalar, and next-line values. */
  readonly notificationProse?: boolean;
}

/** True when a structured object key names a credential/authorization field. */
export function isSecretFieldName(key: string): boolean {
  return SECRET_FIELD_NAME_PATTERN.test(key);
}

function isSecretAssignmentKey(key: string, caseInsensitive: boolean): boolean {
  return caseInsensitive ? SECRET_FIELD_NAME_PATTERN.test(key) : SECRET_ASSIGNMENT_KEY_DEFAULT.test(key);
}

const ASSIGNMENT_HEADER_CACHE = new Map<string, RegExp>();

function buildAssignmentHeaderRegex(options: RedactSecretAssignmentsOptions): RegExp {
  const caseInsensitive = options.caseInsensitiveKeys === true;
  const allowQuoted = options.allowQuotedKeys === true;
  if (!caseInsensitive && !allowQuoted) {
    return new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g');
  }
  const cacheKey = `${caseInsensitive ? 'i' : 'c'}:${allowQuoted ? 'q' : 'b'}`;
  const cached = ASSIGNMENT_HEADER_CACHE.get(cacheKey);
  if (cached !== undefined) {
    return new RegExp(cached.source, cached.flags);
  }
  const core = caseInsensitive ? SECRET_ASSIGNMENT_EXTENDED_CORE : SECRET_ASSIGNMENT_CORE;
  const keyClass = caseInsensitive ? '[A-Za-z0-9_-]' : '[A-Z0-9_]';
  const matchedBare = `(?=${keyClass}*${core})${keyClass}+`;
  const bare = caseInsensitive ? `(?:${matchedBare}|_AUTH)` : matchedBare;
  // Negative lookbehind prevents rescanning inside long runs of key characters (such as `'-'.repeat(65536)`,
  // `'a'.repeat(65536)`, or `'_'.repeat(65536)`) while allowing bare keys right after punctuation/backticks
  // (for example `.npmrc` `//registry.npmjs.org/:_authToken=...` or inline `` `_authToken=...` ``).
  const keyBoundary = caseInsensitive ? '(?<![A-Za-z0-9_-])' : '(?<!\\w)';
  const labelTarget = caseInsensitive
    ? `(?:${bare}|(?:API|ACCESS|SECRET|AUTH|PRIVATE)[ \\t]+KEY|PASS[ \\t]+PHRASE|(?:DATABASE|POSTGRES|REDIS)[ \\t]+URL|MONGODB[ \\t]+URI)`
    : bare;
  const bareAssign = `${keyBoundary}${allowQuoted ? labelTarget : bare}\\s*[:=]`;
  const subscriptAssign = buildSubscriptAssignPattern(bare);
  let compiled: RegExp;
  if (!allowQuoted) {
    compiled = new RegExp(`(?:${bareAssign}|${subscriptAssign})[ \\t]*`, caseInsensitive ? 'gi' : 'g');
  } else {
    const labelPrefix = '(?:[A-Za-z0-9_-]+[ \\t]+){0,3}';
    // Avoid re-entering wrapper runs (`~~~...`, `***...`, `"""...`, `` ```... ``) at every character.
    const wrapperBoundary = `${keyBoundary}(?<![*~_\`"'])`;
    const emphasisAfterColon = `${wrapperBoundary}[*~_]{1,6}${labelPrefix}${labelTarget}[:=][*~_]{1,6}(?=[ \\t\\r\\n"'\`]|$)`;
    const backtickAfterColon = `${wrapperBoundary}[*~_]{0,4}\`${labelPrefix}${labelTarget}[:=]\`[*~_]{0,4}(?=[ \\t\\r\\n"'\`]|$)`;
    const wrappedBeforeColon = `${wrapperBoundary}[*\`~_"']{1,8}${labelPrefix}${labelTarget}[*\`~_"']{0,8}\\s*[:=]`;
    compiled = new RegExp(
      `(?:${emphasisAfterColon}|${backtickAfterColon}|${wrappedBeforeColon}|${subscriptAssign}|${bareAssign})[ \\t]*`,
      caseInsensitive ? 'gi' : 'g',
    );
  }
  ASSIGNMENT_HEADER_CACHE.set(cacheKey, compiled);
  return new RegExp(compiled.source, compiled.flags);
}

function lineContinuationLengthAt(text: string, pos: number): number {
  if (text[pos] !== '\\' || pos + 1 >= text.length) return 0;
  return text[pos + 1] === '\n' ? 2 : (text[pos + 1] === '\r' && text[pos + 2] === '\n' ? 3 : 0);
}

function isAssignmentKeyChar(code: number, caseInsensitive: boolean): boolean {
  return (code >= 65 && code <= 90) || (code >= 48 && code <= 57) || code === 95
    || (caseInsensitive && ((code >= 97 && code <= 122) || code === 45));
}

function isWordCharCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 95;
}

const isAssignmentWrapperChar = (ch: string): boolean =>
  ch === '*' || ch === '`' || ch === '~' || ch === '_' || ch === '"' || ch === "'";

interface AssignmentHeaderMatch { readonly index: number; readonly valueStart: number; }

/** Single O(N) scan for assignment keys split by shell line continuations (`\\\n` / `\\\r\n`). */
function findSplitContinuationAssignments(text: string, caseInsensitive: boolean, allowQuoted: boolean): readonly AssignmentHeaderMatch[] {
  if (!text.includes('\\\n') && !text.includes('\\\r\n')) return [];
  const matches: AssignmentHeaderMatch[] = [];
  for (let i = 0; i < text.length;) {
    if (!isAssignmentKeyChar(text.charCodeAt(i), caseInsensitive)) { i += 1; continue; }
    if (i > 0) {
      const prev = text.charCodeAt(i - 1);
      if (caseInsensitive ? isAssignmentKeyChar(prev, true) : isWordCharCode(prev)) { i += 1; continue; }
    }
    const keyStart = i;
    let j = i, decoded = '', sawCont = false;
    while (j < text.length) {
      if (isAssignmentKeyChar(text.charCodeAt(j), caseInsensitive)) { decoded += text[j]!; j += 1; continue; }
      const contLen = lineContinuationLengthAt(text, j);
      if (contLen > 0) { sawCont = true; j += contLen; continue; }
      break;
    }
    const keyEnd = j;
    if (allowQuoted && keyStart > 0 && isAssignmentWrapperChar(text[keyStart - 1]!)) {
      for (let w = 0; w < 8 && j < text.length && isAssignmentWrapperChar(text[j]!); w += 1) j += 1;
    }
    while (j < text.length) {
      const ch = text[j]!;
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') { j += 1; continue; }
      const contLen = lineContinuationLengthAt(text, j);
      if (contLen > 0) { sawCont = true; j += contLen; continue; }
      break;
    }
    if (sawCont && j < text.length && (text[j] === '=' || text[j] === ':') && isSecretAssignmentKey(decoded, caseInsensitive)) {
      j = skipHorizontalSpaces(text, j + 1, text.length);
      matches.push({ index: keyStart, valueStart: j });
      i = j;
      continue;
    }
    i = Math.max(keyEnd, j);
  }
  return matches;
}

function endsWithUnescapedBackslash(text: string, lineStart: number, lineEnd: number): boolean {
  let backslashes = 0;
  for (let i = lineEnd - 1; i >= lineStart && text[i] === '\\'; i -= 1) backslashes += 1;
  return backslashes % 2 === 1;
}

function scanUnquotedAssignmentEnd(text: string, start: number, lineEnd: number, notificationProse = false): number {
  let limit = lineEnd;
  if (!notificationProse) {
    let prevUnescapedSpace = false;
    let quote: '"' | "'" | '`' | null = null;
    let curStart = start;
    let curLineEnd = lineEnd;
    for (;;) {
      let hitComment = false;
      for (let i = curStart; i < curLineEnd; i += 1) {
        const ch = text[i];
        if (ch === '\\' && i + 1 < curLineEnd) {
          i += 1;
          prevUnescapedSpace = false;
          continue;
        }
        if (quote !== null) {
          if (ch === quote) quote = null;
          prevUnescapedSpace = false;
          continue;
        }
        if (ch === '"' || ch === "'" || ch === '`') {
          quote = ch;
          prevUnescapedSpace = false;
          continue;
        }
        if (ch === '#' && prevUnescapedSpace) {
          limit = i;
          hitComment = true;
          break;
        }
        prevUnescapedSpace = ch === ' ' || ch === '\t';
      }
      if (hitComment) break;
      if (curLineEnd < text.length && quote !== "'" && endsWithUnescapedBackslash(text, curStart, curLineEnd)) {
        const nextStart = nextLineStartAt(text, curLineEnd);
        const nextEnd = lineEndAt(text, nextStart);
        curStart = nextStart;
        curLineEnd = nextEnd;
        limit = curLineEnd;
        prevUnescapedSpace = false;
        continue;
      }
      break;
    }
  } else {
    let curStart = start;
    let curLineEnd = lineEnd;
    while (curLineEnd < text.length && endsWithUnescapedBackslash(text, curStart, curLineEnd)) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      const nextEnd = lineEndAt(text, nextStart);
      if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
      curStart = nextStart;
      curLineEnd = nextEnd;
      limit = curLineEnd;
    }
  }
  while (limit > start && (text[limit - 1] === ' ' || text[limit - 1] === '\t')) {
    let backslashes = 0;
    for (let j = limit - 2; j >= start && text[j] === '\\'; j -= 1) backslashes += 1;
    if (backslashes % 2 === 1) break;
    limit -= 1;
  }
  return limit;
}

/**
 * True only when a closed quoted/parenthesized assignment value terminates at a structural boundary
 * (end of line, `;`, a contiguous run of `, ) ] }` followed by end of line / horizontal whitespace / `;`,
 * a matching closing Markdown inline-code backtick run not followed by an adjacent quoted/concat token,
 * or in non-prose mode a whitespace-preceded `#` comment). Any other trailing token, shell suffix, or
 * expression on the same line fails closed.
 */
function isQuotedValueBoundary(
  text: string,
  afterQuote: number,
  lineEnd: number,
  notificationProse = false,
  openInlineCodeTicks = 0,
): boolean {
  let next = afterQuote;
  while (next < lineEnd && (text[next] === ' ' || text[next] === '\t')) next += 1;
  if (next >= lineEnd) return true;
  const ch = text[next]!;
  if (ch === ';') return true;
  if (ch === ',' || ch === ')' || ch === ']' || ch === '}') {
    let k = next + 1;
    while (k < lineEnd && (text[k] === ',' || text[k] === ')' || text[k] === ']' || text[k] === '}')) k += 1;
    return k >= lineEnd || text[k] === ' ' || text[k] === '\t' || text[k] === ';';
  }
  if (openInlineCodeTicks > 0 && ch === '`') {
    let runEnd = next;
    while (runEnd < lineEnd && text[runEnd] === '`') runEnd += 1;
    if (runEnd - next === openInlineCodeTicks) {
      let afterTicks = runEnd;
      while (afterTicks < lineEnd && (text[afterTicks] === ' ' || text[afterTicks] === '\t')) afterTicks += 1;
      if (afterTicks >= lineEnd) return true;
      const tail = text[afterTicks]!;
      return tail !== '`' && tail !== '"' && tail !== "'" && tail !== '+' && !text.startsWith('<!--', afterTicks);
    }
  }
  return !notificationProse && ch === '#' && next > afterQuote;
}

function lineStartAt(text: string, from: number): number {
  for (let i = from - 1; i >= 0; i -= 1) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return i + 1;
  }
  return 0;
}

function nextLineStartAt(text: string, lineEnd: number): number {
  if (lineEnd >= text.length) return text.length;
  if (text[lineEnd] === '\r' && text[lineEnd + 1] === '\n') return lineEnd + 2;
  return lineEnd + 1;
}

function lineIndentWidth(text: string, lineStart: number, lineEnd: number): number {
  let i = lineStart;
  while (i < lineEnd && (text[i] === ' ' || text[i] === '\t')) i += 1;
  return i - lineStart;
}

function isDigestBoundaryLine(text: string, lineStart: number, lineEnd: number): boolean {
  return DIGEST_STRUCTURAL_LINE.test(text.slice(lineStart, lineEnd));
}

function headerIndentWidth(text: string, lineStart: number, lineEnd: number, notificationProse: boolean): number {
  if (notificationProse) {
    const prefix = DIGEST_FIELD_PREFIX.exec(text.slice(lineStart, Math.min(lineEnd, lineStart + 25)));
    if (prefix !== null) return lineIndentWidth(text, lineStart + prefix[0].length, lineEnd);
  }
  return lineIndentWidth(text, lineStart, lineEnd);
}

function scanYamlBlockScalarEnd(
  text: string,
  headerLineStart: number,
  headerLineEnd: number,
  notificationProse: boolean,
): number {
  const headerIndent = headerIndentWidth(text, headerLineStart, headerLineEnd, notificationProse);
  let pos = nextLineStartAt(text, headerLineEnd);
  let lastContentEnd = headerLineEnd;
  while (pos < text.length) {
    const end = lineEndAt(text, pos);
    if (notificationProse && isDigestBoundaryLine(text, pos, end)) break;
    const indent = lineIndentWidth(text, pos, end);
    if (pos + indent === end) {
      pos = nextLineStartAt(text, end);
      continue;
    }
    if (indent <= headerIndent) break;
    lastContentEnd = end;
    pos = nextLineStartAt(text, end);
  }
  return lastContentEnd;
}

interface CommandSubstCache { readonly substEnd: Map<number, number>; unclosedSubstFrom: number; }
interface InlineCodeLineState { backtickLineStart: number; backtickPos: number; openInlineCodeTicks: number; }
interface AssignmentScanState extends CommandSubstCache, InlineCodeLineState {
  unclosedDoubleFrom: number; unclosedSingleFrom: number; unclosedBacktickFrom: number;
  unclosedTripleDoubleFrom: number; unclosedTripleSingleFrom: number; unclosedParenFrom: number;
  failedContNextStart: number; failedContHeaderIndent: number;
}

const createAssignmentScanState = (): AssignmentScanState => ({
  unclosedDoubleFrom: Infinity, unclosedSingleFrom: Infinity, unclosedBacktickFrom: Infinity,
  unclosedTripleDoubleFrom: Infinity, unclosedTripleSingleFrom: Infinity, unclosedParenFrom: Infinity,
  failedContNextStart: -1, failedContHeaderIndent: -1,
  unclosedSubstFrom: Infinity, substEnd: new Map<number, number>(),
  backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0,
});

function getUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`'): number {
  return quote === '"' ? state.unclosedDoubleFrom : quote === "'" ? state.unclosedSingleFrom : state.unclosedBacktickFrom;
}

function setUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`', pos: number): void {
  if (quote === '"') state.unclosedDoubleFrom = Math.min(state.unclosedDoubleFrom, pos);
  else if (quote === "'") state.unclosedSingleFrom = Math.min(state.unclosedSingleFrom, pos);
  else state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, pos);
}

/** Incrementally track the CommonMark inline-code backtick run length open before `pos` on `lineStart` in O(N). */
function openInlineCodeTicksAt(text: string, lineStart: number, pos: number, state?: InlineCodeLineState): number {
  let i = lineStart, open = 0;
  if (state !== undefined && state.backtickLineStart === lineStart && pos >= state.backtickPos) {
    i = state.backtickPos;
    open = state.openInlineCodeTicks;
  }
  while (i < pos) {
    if (open === 0 && text[i] === '\\' && i + 1 < pos && text[i + 1] === '`') { i += 2; continue; }
    if (text[i] === '`') {
      let runEnd = i + 1;
      while (runEnd < pos && text[runEnd] === '`') runEnd += 1;
      const runLen = runEnd - i;
      if (open === 0) open = runLen;
      else if (runLen === open) open = 0;
      i = runEnd;
      continue;
    }
    i += 1;
  }
  if (state !== undefined) {
    state.backtickLineStart = lineStart;
    state.backtickPos = pos;
    state.openInlineCodeTicks = open;
  }
  return open;
}

/** Return the end index of a closing Markdown inline-code backtick run at `pos` (including inner backticks right before the outer closing delimiter), or `-1`. */
function closingInlineCodeSpanEnd(text: string, lineStart: number, pos: number, lineEnd: number, state?: InlineCodeLineState): number {
  if (pos >= lineEnd || text[pos] !== '`') return -1;
  let runEnd = pos + 1;
  while (runEnd < lineEnd && text[runEnd] === '`') runEnd += 1;
  const open = openInlineCodeTicksAt(text, lineStart, pos, state);
  if (open <= 0) return -1;
  if (runEnd - pos === open) return runEnd;
  if (runEnd - pos < open) {
    const j = skipHorizontalSpaces(text, runEnd, lineEnd);
    if (j < lineEnd && text[j] === '`') {
      let k = j + 1;
      while (k < lineEnd && text[k] === '`') k += 1;
      if (k - j === open) return k;
    }
  }
  return -1;
}

function skipHorizontalSpaces(text: string, pos: number, limit: number): number {
  let i = pos;
  while (i < limit && (text[i] === ' ' || text[i] === '\t')) i += 1;
  return i;
}

function pythonStringPrefixLength(text: string, pos: number, lineEnd: number): number {
  if (pos + 1 >= lineEnd) return 0;
  const c0 = text[pos]!.toLowerCase();
  if (c0 !== 'r' && c0 !== 'b' && c0 !== 'u' && c0 !== 'f') return 0;
  const c1 = text[pos + 1]!;
  if (c1 === '"' || c1 === "'") return 1;
  if (pos + 2 >= lineEnd) return 0;
  const c1l = c1.toLowerCase(), c2 = text[pos + 2]!;
  return (c2 === '"' || c2 === "'") && ((c0 === 'r' && (c1l === 'b' || c1l === 'f')) || (c1l === 'r' && (c0 === 'b' || c0 === 'f'))) ? 2 : 0;
}

interface PendingHeredoc { readonly delim: string; readonly quoted: boolean; readonly stripTabs: boolean; }

function parseHeredocSpec(text: string, afterOp: number, lineEnd: number): { readonly spec: PendingHeredoc; readonly nextPos: number } | null {
  let i = afterOp, stripTabs = false;
  if (i < lineEnd && text[i] === '-') { stripTabs = true; i += 1; }
  i = skipHorizontalSpaces(text, i, lineEnd);
  let delim = '', quoted = false, quote: '"' | "'" | null = null;
  while (i < lineEnd) {
    const ch = text[i]!;
    if (quote !== null) {
      if (quote === '"' && ch === '\\' && i + 1 < lineEnd) { delim += text[i + 1]!; i += 2; continue; }
      if (ch === quote) { quote = null; i += 1; continue; }
      delim += ch; i += 1; continue;
    }
    if (' \t;|&)<>#'.includes(ch)) break;
    if (ch === '"' || ch === "'") { quoted = true; quote = ch; i += 1; continue; }
    if (ch === '\\' && i + 1 < lineEnd) { quoted = true; delim += text[i + 1]!; i += 2; continue; }
    delim += ch; i += 1;
  }
  return delim.length > 0 ? { spec: { delim, quoted, stripTabs }, nextPos: i } : null;
}

function consumePendingHeredocs(text: string, from: number, heredocs: readonly PendingHeredoc[]): { readonly nextPos: number; readonly hitBoundary: boolean } {
  let pos = from;
  for (const hd of heredocs) {
    let closed = false;
    while (pos < text.length) {
      let segStart = pos, segEnd = lineEndAt(text, segStart), acc = '';
      if (isDigestBoundaryLine(text, segStart, segEnd)) return { nextPos: segStart, hitBoundary: true };
      if (!hd.quoted) {
        // Bash joins unescaped backslash-newline continuations before matching an unquoted heredoc delimiter.
        while (segEnd < text.length && endsWithUnescapedBackslash(text, segStart, segEnd)) {
          acc += text.slice(segStart, segEnd - 1);
          const nextSegStart = nextLineStartAt(text, segEnd), nextSegEnd = lineEndAt(text, nextSegStart);
          if (isDigestBoundaryLine(text, nextSegStart, nextSegEnd)) return { nextPos: nextSegStart, hitBoundary: true };
          segStart = nextSegStart; segEnd = nextSegEnd;
        }
      }
      let logical = acc.length === 0 ? text.slice(segStart, segEnd) : acc + text.slice(segStart, segEnd);
      if (hd.stripTabs) logical = logical.replace(/^\t+/, '');
      pos = nextLineStartAt(text, segEnd);
      if (logical === hd.delim) { closed = true; break; }
    }
    if (!closed) return { nextPos: pos, hitBoundary: false };
  }
  return { nextPos: pos, hitBoundary: false };
}

/**
 * Scan balanced shell `$(...)` with an explicit stack and memoized `cache.substEnd` map so
 * nested `curl $(curl ...)` and unclosed `$(` inputs run in strict O(N) time without recursion.
 */
function scanBalancedCommandSubst(text: string, start: number, outerQuote: '"' | "'" | null, cache: CommandSubstCache): number {
  const cached = cache.substEnd.get(start);
  if (cached !== undefined) return cached;
  if (start >= cache.unclosedSubstFrom) return -1;
  const stack: Array<{ readonly openPos: number; readonly isCommandSubst: boolean; readonly outerQuoteMode: '"' | "'" | null }> = [
    { openPos: start, isCommandSubst: true, outerQuoteMode: null },
  ];
  let quote: '"' | "'" | null = null, escapedQuote: '"' | "'" | null = null, pendingHeredocs: PendingHeredoc[] = [];
  let i = start + 2, curLineStart = lineStartAt(text, start), curLineEnd = lineEndAt(text, i), stoppedEarly = false;
  const advanceToNextLine = (consumeHeredocs: boolean): boolean => {
    const nextStart = nextLineStartAt(text, curLineEnd);
    if (nextStart >= text.length) { i = text.length; return false; }
    const nextEnd = lineEndAt(text, nextStart);
    if (isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedEarly = true; return false; }
    if (consumeHeredocs && pendingHeredocs.length > 0) {
      const consumed = consumePendingHeredocs(text, nextStart, pendingHeredocs);
      pendingHeredocs = [];
      if (consumed.hitBoundary) { stoppedEarly = true; return false; }
      i = consumed.nextPos; curLineStart = i; curLineEnd = lineEndAt(text, i);
      return true;
    }
    i = nextStart; curLineStart = nextStart; curLineEnd = nextEnd;
    return true;
  };
  while (i < text.length && stack.length > 0) {
    if (i >= curLineEnd) { if (!advanceToNextLine(true)) break; continue; }
    const ch = text[i]!;
    if (escapedQuote !== null) {
      if (ch === '\\') {
        if (i + 1 < curLineEnd) { if (text[i + 1] === escapedQuote) escapedQuote = null; i += 2; continue; }
        if (escapedQuote === '"' && !advanceToNextLine(false)) break;
        if (escapedQuote === '"') continue;
      }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) { stoppedEarly = true; break; }
      i += 1; continue;
    }
    if (quote !== null) {
      if (quote === '"') {
        if (ch === '\\') {
          if (i + 1 < curLineEnd) { i += 2; continue; }
          if (!advanceToNextLine(false)) break;
          continue;
        }
        if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
          stack.push({ openPos: i, isCommandSubst: true, outerQuoteMode: '"' });
          quote = null; i += 2; continue;
        }
      }
      if (ch === quote) { quote = null; i += 1; continue; }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) { stoppedEarly = true; break; }
      i += 1; continue;
    }
    if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) { stoppedEarly = true; break; }
    if (outerQuote !== null && ch === '\\' && i + 1 < curLineEnd && text[i + 1] === outerQuote) {
      escapedQuote = outerQuote; i += 2; continue;
    }
    if (ch === '\\') {
      if (i + 1 < curLineEnd) { i += 2; continue; }
      if (!advanceToNextLine(false)) break;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; i += 1; continue; }
    if (ch === '`') {
      let bt = i + 1, closedBt = false;
      while (bt < curLineEnd) {
        if (text[bt] === '\\' && bt + 1 < curLineEnd) { bt += 2; continue; }
        if (text[bt] === '`') { closedBt = true; bt += 1; break; }
        if (isOuterQuoteTerminator(text, bt, curLineEnd, outerQuote)) break;
        bt += 1;
      }
      i = closedBt ? bt : i + 1; continue;
    }
    if (ch === '#' && (i === curLineStart || text[i - 1] === ' ' || text[i - 1] === '\t' || text[i - 1] === ';')) { i = curLineEnd; continue; }
    if (ch === '<' && i + 1 < curLineEnd && text[i + 1] === '<' && text[i + 2] !== '<') {
      const parsed = parseHeredocSpec(text, i + 2, curLineEnd);
      if (parsed !== null) { pendingHeredocs.push(parsed.spec); i = parsed.nextPos; continue; }
    }
    if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') { stack.push({ openPos: i, isCommandSubst: true, outerQuoteMode: null }); i += 2; continue; }
    if (ch === '(') { stack.push({ openPos: i, isCommandSubst: false, outerQuoteMode: null }); i += 1; continue; }
    if (ch === ')') {
      const frame = stack.pop()!;
      if (frame.isCommandSubst) cache.substEnd.set(frame.openPos, i + 1);
      quote = frame.outerQuoteMode; i += 1; continue;
    }
    i += 1;
  }
  if (stack.length === 0) return cache.substEnd.get(start) ?? i;
  for (const frame of stack) if (frame.isCommandSubst) cache.substEnd.set(frame.openPos, -1);
  if (!stoppedEarly) cache.unclosedSubstFrom = Math.min(cache.unclosedSubstFrom, start);
  return -1;
}

function scanBalancedBacktickSubst(
  text: string, start: number, lineEnd: number, outerQuote: '"' | "'" | null, openMarkdownTicks: number,
): { readonly end: number; readonly lineEnd: number } | null {
  let runEnd = start + 1;
  while (runEnd < lineEnd && text[runEnd] === '`') runEnd += 1;
  if (runEnd - start !== 1 || openMarkdownTicks === 1) return null;
  let i = start + 1, curLineEnd = lineEnd;
  while (i < curLineEnd) {
    const ch = text[i]!;
    if (ch === '\\') {
      if (i + 1 < curLineEnd) { i += 2; continue; }
      if (curLineEnd < text.length) {
        const nextStart = nextLineStartAt(text, curLineEnd), nextEnd = lineEndAt(text, nextStart);
        if (isDigestBoundaryLine(text, nextStart, nextEnd)) return null;
        i = nextStart; curLineEnd = nextEnd; continue;
      }
    }
    if (ch === '`') return { end: i + 1, lineEnd: curLineEnd };
    if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) return null;
    i += 1;
  }
  return null;
}

function scanNextLineContinuation(
  text: string, start: number, headerLineStart: number, lineEnd: number, allowQuotedKeys: boolean, state?: AssignmentScanState,
): { readonly start: number; readonly end: number; readonly value: string } {
  if (lineEnd >= text.length) return { start, end: start, value: '' };
  const nextStart = nextLineStartAt(text, lineEnd);
  if (nextStart >= text.length) return { start, end: start, value: '' };
  const nextEnd = lineEndAt(text, nextStart);
  if (isDigestBoundaryLine(text, nextStart, nextEnd)) return { start, end: start, value: '' };
  const headerIndent = headerIndentWidth(text, headerLineStart, lineEnd, true);
  const nextIndent = lineIndentWidth(text, nextStart, nextEnd);
  const nextContentStart = nextStart + nextIndent;
  if (nextContentStart >= nextEnd) return { start, end: start, value: '' };
  if (nextIndent <= headerIndent && SIBLING_KEY_LINE_PATTERN.test(text.slice(nextContentStart, nextEnd))) {
    return { start, end: start, value: '' };
  }
  const firstLine = scanAssignmentValue(text, nextContentStart, nextStart, nextEnd, true, allowQuotedKeys, state);
  const firstChar = text[firstLine.start];
  const closedQuoteOnNextLine = (firstChar === '"' || firstChar === "'" || firstChar === '`')
    && firstLine.value.length >= 2 && firstLine.value[firstLine.value.length - 1] === firstChar;
  if (firstLine.end > nextEnd || closedQuoteOnNextLine || ABSENT_ASSIGNMENT_VALUE.test(firstLine.value) || nextIndent <= headerIndent) {
    return firstLine;
  }
  let end = firstLine.end, pos = nextLineStartAt(text, nextEnd);
  while (pos < text.length) {
    const curEnd = lineEndAt(text, pos);
    if (isDigestBoundaryLine(text, pos, curEnd)) break;
    const curIndent = lineIndentWidth(text, pos, curEnd);
    if (pos + curIndent === curEnd || curIndent <= headerIndent) break;
    if (curIndent <= nextIndent && SIBLING_KEY_LINE_PATTERN.test(text.slice(pos + curIndent, curEnd))) break;
    end = curEnd; pos = nextLineStartAt(text, curEnd);
  }
  return end === firstLine.end ? firstLine : { start: firstLine.start, end, value: text.slice(firstLine.start, end) };
}

function scanUntilDigestBoundaryEnd(text: string, start: number, curLineEnd: number): number {
  let end = curLineEnd, pos = nextLineStartAt(text, curLineEnd);
  while (pos < text.length) {
    const nextEnd = lineEndAt(text, pos);
    if (isDigestBoundaryLine(text, pos, nextEnd)) break;
    end = nextEnd; pos = nextLineStartAt(text, nextEnd);
  }
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
  return end;
}

interface RawLiteralScan { readonly closed: boolean; readonly end: number; readonly closeLineEnd: number; readonly stoppedAtDigestBoundary: number; }

function scanTemplateLiteralSpan(text: string, quoteStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState): RawLiteralScan {
  const searchLimit = state !== undefined && quoteStart >= state.unclosedBacktickFrom ? lineEnd : text.length;
  let closeLineEnd = lineEnd, stoppedAtDigestBoundary = -1, exprQuote: '"' | "'" | null = null, i = quoteStart + 1;
  const exprBraces: number[] = [];
  while (i < searchLimit) {
    const ch = text[i]!;
    if (ch === '\n' || ch === '\r') {
      const nextStart = ch === '\r' && text[i + 1] === '\n' ? i + 2 : i + 1;
      const nextEnd = lineEndAt(text, nextStart);
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = i; break; }
      closeLineEnd = nextEnd; i = nextStart; continue;
    }
    if (exprBraces.length > 0) {
      if (exprQuote !== null) {
        if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 2; continue; }
        if (ch === exprQuote) exprQuote = null;
        i += 1; continue;
      }
      if (exprBraces[exprBraces.length - 1] === -1) {
        if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 2; continue; }
        if (ch === '$' && text[i + 1] === '{') { exprBraces.push(1); i += 2; continue; }
        if (ch === '`') exprBraces.pop();
        i += 1; continue;
      }
      if (ch === '"' || ch === "'") { exprQuote = ch; i += 1; continue; }
      if (ch === '`') { exprBraces.push(-1); i += 1; continue; }
      if (ch === '{') exprBraces[exprBraces.length - 1] = exprBraces[exprBraces.length - 1]! + 1;
      else if (ch === '}') {
        const d = exprBraces[exprBraces.length - 1]! - 1;
        if (d === 0) exprBraces.pop(); else exprBraces[exprBraces.length - 1] = d;
      }
      i += 1; continue;
    }
    if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 2; continue; }
    if (ch === '$' && text[i + 1] === '{') { exprBraces.push(1); i += 2; continue; }
    if (ch === '`') return { closed: true, end: i + 1, closeLineEnd, stoppedAtDigestBoundary: -1 };
    i += 1;
  }
  if (stoppedAtDigestBoundary === -1 && searchLimit === text.length && state !== undefined) {
    state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, quoteStart + 1);
  }
  return { closed: false, end: stoppedAtDigestBoundary !== -1 ? stoppedAtDigestBoundary : lineEnd, closeLineEnd: stoppedAtDigestBoundary !== -1 ? closeLineEnd : lineEnd, stoppedAtDigestBoundary };
}

function scanSingleOrDoubleQuotedSpan(
  text: string, quoteStart: number, quote: '"' | "'", lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan {
  const isTriple = text[quoteStart + 1] === quote && text[quoteStart + 2] === quote;
  let closeLineEnd = lineEnd, stoppedAtDigestBoundary = -1;
  if (!isTriple && !notificationProse) {
    for (let i = quoteStart + 1; i < closeLineEnd;) {
      const ch = text[i]!;
      if (ch === '\\') {
        if (i + 1 < closeLineEnd) { i += 2; continue; }
        if (closeLineEnd < text.length) { i = nextLineStartAt(text, closeLineEnd); closeLineEnd = lineEndAt(text, i); continue; }
      }
      if (ch === quote) return { closed: true, end: i + 1, closeLineEnd, stoppedAtDigestBoundary: -1 };
      i += 1;
    }
    return { closed: false, end: closeLineEnd, closeLineEnd, stoppedAtDigestBoundary: -1 };
  }
  const unclosedFrom = state === undefined ? Infinity
    : isTriple ? (quote === '"' ? state.unclosedTripleDoubleFrom : state.unclosedTripleSingleFrom)
    : getUnclosedQuoteFrom(state, quote);
  const searchLimit = quoteStart >= unclosedFrom ? lineEnd : text.length;
  const openLen = isTriple ? 3 : 1;
  for (let i = quoteStart + openLen; i < searchLimit; i += 1) {
    const ch = text[i]!;
    if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 1; continue; }
    if (ch === quote && (!isTriple || (text[i + 1] === quote && text[i + 2] === quote))) {
      return { closed: true, end: i + openLen, closeLineEnd, stoppedAtDigestBoundary: -1 };
    }
    if (ch === '\n' || ch === '\r') {
      const nextStart = ch === '\r' && text[i + 1] === '\n' ? i + 2 : i + 1;
      const nextEnd = lineEndAt(text, nextStart);
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = i; break; }
      closeLineEnd = nextEnd;
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
    }
  }
  if (stoppedAtDigestBoundary === -1 && searchLimit === text.length && state !== undefined) {
    if (isTriple) {
      if (quote === '"') state.unclosedTripleDoubleFrom = Math.min(state.unclosedTripleDoubleFrom, quoteStart + 3);
      else state.unclosedTripleSingleFrom = Math.min(state.unclosedTripleSingleFrom, quoteStart + 3);
    } else setUnclosedQuoteFrom(state, quote, quoteStart + 1);
  }
  return { closed: false, end: stoppedAtDigestBoundary !== -1 ? stoppedAtDigestBoundary : lineEnd, closeLineEnd: stoppedAtDigestBoundary !== -1 ? closeLineEnd : lineEnd, stoppedAtDigestBoundary };
}

function scanBalancedParenthesizedSpan(
  text: string, start: number, headerLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan {
  if (state !== undefined && start >= state.unclosedParenFrom) {
    return { closed: false, end: lineEnd, closeLineEnd: lineEnd, stoppedAtDigestBoundary: -1 };
  }
  let depth = 1, i = start + 1, curLineStart = headerLineStart, curLineEnd = lineEnd, stoppedAtDigestBoundary = -1;
  while (i < text.length && depth > 0) {
    if (i >= curLineEnd) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      if (nextStart >= text.length) break;
      const nextEnd = lineEndAt(text, nextStart);
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = curLineEnd; break; }
      i = nextStart; curLineStart = nextStart; curLineEnd = nextEnd; continue;
    }
    const ch = text[i]!;
    if (ch === '"' || ch === "'" || ch === '`') {
      const lit = ch === '`'
        ? scanTemplateLiteralSpan(text, i, curLineEnd, notificationProse, state)
        : scanSingleOrDoubleQuotedSpan(text, i, ch, curLineEnd, notificationProse, state);
      if (lit.stoppedAtDigestBoundary !== -1) { stoppedAtDigestBoundary = lit.stoppedAtDigestBoundary; break; }
      i = lit.closed ? lit.end : Math.max(lit.end, i + 1);
      if (lit.closeLineEnd !== curLineEnd) { curLineEnd = lit.closed ? lit.closeLineEnd : lineEndAt(text, i); curLineStart = lineStartAt(text, i); }
      continue;
    }
    if ((ch === '#' && (i === curLineStart || text[i - 1] === ' ' || text[i - 1] === '\t'))
      || (ch === '/' && text[i + 1] === '/' && (i === curLineStart || text[i - 1] !== ':'))) {
      i = curLineEnd; continue;
    }
    if (ch === '(') { depth += 1; i += 1; continue; }
    if (ch === ')') {
      depth -= 1; i += 1;
      if (depth === 0) return { closed: true, end: i, closeLineEnd: curLineEnd, stoppedAtDigestBoundary: -1 };
      continue;
    }
    i += 1;
  }
  if (stoppedAtDigestBoundary === -1 && state !== undefined) state.unclosedParenFrom = Math.min(state.unclosedParenFrom, start + 1);
  return { closed: false, end: stoppedAtDigestBoundary !== -1 ? stoppedAtDigestBoundary : lineEnd, closeLineEnd: stoppedAtDigestBoundary !== -1 ? curLineEnd : lineEnd, stoppedAtDigestBoundary };
}

function matchConcatOperatorAt(text: string, pos: number, lineEnd: number, allowWordOr = true): number {
  if (pos >= lineEnd) return 0;
  const ch = text[pos]!;
  if (ch === '+' && text[pos + 1] !== '+' && text[pos + 1] !== '=') return 1;
  if ((ch === '?' && text[pos + 1] === '?') || (ch === '|' && text[pos + 1] === '|') || (ch === '&' && text[pos + 1] === '&')) return 2;
  if (ch === '%' && text[pos + 1] !== '=') return 1;
  return allowWordOr && ch === 'o' && text[pos + 1] === 'r' && (pos + 2 >= lineEnd || text[pos + 2] === ' ' || text[pos + 2] === '\t') ? 2 : 0;
}

const isIdentStartChar = (ch: string): boolean => {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
};
const isIdentPartChar = (ch: string): boolean => {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 36;
};
const isTrailingCommentAt = (text: string, pos: number, limit: number, notificationProse: boolean): boolean =>
  pos < limit && ((text[pos] === '/' && text[pos + 1] === '/') || (!notificationProse && text[pos] === '#'));

function scanSingleLineBracketSpan(text: string, start: number, lineEnd: number): number {
  let depth = 1, quote: '"' | "'" | '`' | null = null;
  for (let i = start + 1; i < lineEnd; i += 1) {
    const ch = text[i]!;
    if (quote !== null) {
      if (ch === '\\' && i + 1 < lineEnd) { i += 1; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '[') depth += 1;
    else if (ch === ']') { depth -= 1; if (depth === 0) return i + 1; }
  }
  return -1;
}

const isAdjacentQuotedLiteralStart = (text: string, pos: number, lineEnd: number): boolean =>
  pos < lineEnd && (text[pos] === '"' || text[pos] === "'" || pythonStringPrefixLength(text, pos, lineEnd) > 0);

const isStringOrGroupStartAt = (text: string, pos: number, lineEnd: number): boolean =>
  pos < lineEnd && (text[pos] === '`' || text[pos] === '(' || (text[pos] === '$' && pos + 1 < lineEnd && text[pos + 1] === '(') || isAdjacentQuotedLiteralStart(text, pos, lineEnd));

function scanConcatOperand(
  text: string, pos: number, curLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number } | null {
  if (pos >= lineEnd) return null;
  const ch = text[pos]!;
  if (ch === '$' && pos + 1 < lineEnd && text[pos + 1] === '(' && state !== undefined) {
    const substEnd = scanBalancedCommandSubst(text, pos, null, state);
    if (substEnd !== -1) return { end: substEnd, closeLineEnd: substEnd <= lineEnd ? lineEnd : lineEndAt(text, substEnd) };
  }
  if (ch === '(') {
    const p = scanBalancedParenthesizedSpan(text, pos, curLineStart, lineEnd, notificationProse, state);
    return { end: p.end, closeLineEnd: p.closeLineEnd };
  }
  const pyPrefix = pythonStringPrefixLength(text, pos, lineEnd);
  const qCh = text[pos + pyPrefix];
  if (qCh === '"' || qCh === "'") {
    const lit = scanSingleOrDoubleQuotedSpan(text, pos + pyPrefix, qCh, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd };
  }
  if (pyPrefix === 0 && ch === '`') {
    const lit = scanTemplateLiteralSpan(text, pos, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd };
  }
  let i = pos, curEnd = lineEnd;
  while (i < curEnd) {
    const c = text[i]!;
    if (c === '(') {
      const p = scanBalancedParenthesizedSpan(text, i, curLineStart, curEnd, notificationProse, state);
      i = p.end; curEnd = p.closeLineEnd; continue;
    }
    if (' \t;,)]}+%#'.includes(c) || (c === '\\' && i + 1 === curEnd)) break;
    if ((c === '?' && text[i + 1] === '?') || (c === '|' && text[i + 1] === '|') || (c === '&' && text[i + 1] === '&')) break;
    i += 1;
  }
  return i > pos ? { end: i, closeLineEnd: curEnd } : null;
}

interface ConcatChainResult { readonly end: number; readonly closeLineEnd: number; readonly crossedLine: boolean; readonly endedAtBoundary: boolean; }

function scanNextLineCodeOperand(
  text: string, pos: number, curLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number; readonly hasCodeSignal: boolean } | null {
  if (pos >= lineEnd) return null;
  const ch = text[pos]!;
  if (ch === '$' && pos + 1 < lineEnd && text[pos + 1] === '(' && state !== undefined) {
    const substEnd = scanBalancedCommandSubst(text, pos, null, state);
    return substEnd !== -1 ? { end: substEnd, closeLineEnd: substEnd <= lineEnd ? lineEnd : lineEndAt(text, substEnd), hasCodeSignal: true } : null;
  }
  if (ch === '(') {
    const p = scanBalancedParenthesizedSpan(text, pos, curLineStart, lineEnd, notificationProse, state);
    return p.closed ? { end: p.end, closeLineEnd: p.closeLineEnd, hasCodeSignal: true } : null;
  }
  const pyPrefix = pythonStringPrefixLength(text, pos, lineEnd);
  const qCh = text[pos + pyPrefix];
  if (qCh === '"' || qCh === "'") {
    const lit = scanSingleOrDoubleQuotedSpan(text, pos + pyPrefix, qCh, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd, hasCodeSignal: true };
  }
  if (pyPrefix === 0 && ch === '`') {
    const lit = scanTemplateLiteralSpan(text, pos, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd, hasCodeSignal: true };
  }
  if (!isIdentStartChar(ch)) return null;
  let i = pos + 1, curEnd = lineEnd, curStart = curLineStart, hasCodeSignal = false;
  while (i < curEnd && isIdentPartChar(text[i]!)) i += 1;
  while (i < curEnd) {
    const c = text[i]!;
    if (c === '.') {
      if (i + 1 >= curEnd || !isIdentStartChar(text[i + 1]!)) return null;
      i += 2;
      while (i < curEnd && isIdentPartChar(text[i]!)) i += 1;
      continue;
    }
    if (c === '(') {
      const p = scanBalancedParenthesizedSpan(text, i, curStart, curEnd, notificationProse, state);
      if (!p.closed) return null;
      i = p.end; curEnd = p.closeLineEnd; curStart = lineStartAt(text, i); hasCodeSignal = true;
      continue;
    }
    if (c === '[') {
      const bEnd = scanSingleLineBracketSpan(text, i, curEnd);
      if (bEnd === -1) return null;
      i = bEnd; hasCodeSignal = true;
      continue;
    }
    break;
  }
  if (i < curEnd) {
    const c = text[i]!;
    const validDelim = ' \t;,)]}+%#'.includes(c)
      || (c === '\\' && i + 1 === curEnd)
      || (c === '/' && text[i + 1] === '/')
      || (c === '?' && text[i + 1] === '?')
      || (c === '|' && text[i + 1] === '|')
      || (c === '&' && text[i + 1] === '&');
    if (!validDelim) return null;
  }
  return { end: i, closeLineEnd: curEnd, hasCodeSignal };
}

function isStrictContinuationBoundary(text: string, pos: number, lineEnd: number, notificationProse: boolean, isMarkdownPlus: boolean): boolean {
  if (!isQuotedValueBoundary(text, pos, lineEnd, notificationProse, 0)) return false;
  if (!isMarkdownPlus) return true;
  const next = skipHorizontalSpaces(text, pos, lineEnd);
  if (next >= lineEnd || text[next] === ';') return true;
  // Under prose `+`, `, ) ] }` only terminates a multiline expression when it closes the line (not `, then verify`).
  let k = next;
  while (k < lineEnd && (text[k] === ',' || text[k] === ')' || text[k] === ']' || text[k] === '}')) k += 1;
  const tail = skipHorizontalSpaces(text, k, lineEnd);
  return tail >= lineEnd || text[tail] === ';' || isTrailingCommentAt(text, tail, lineEnd, notificationProse);
}

/** Validate a speculative next-line continuation cleanly before committing so prose `+` list items never widen into digest scans. */
function validateContinuationLineTail(
  text: string, startEnd: number, startLineEnd: number, initialHasCodeSignal: boolean,
  isMarkdownPlus: boolean, headerIndent: number, notificationProse: boolean, allowLookahead: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number } | null {
  let curEnd = startEnd, curLineEnd = startLineEnd, curLineStart = lineStartAt(text, curEnd);
  let hasCodeSignal = initialHasCodeSignal;
  for (;;) {
    const after = skipHorizontalSpaces(text, curEnd, curLineEnd);
    const endsWithBackslash = after + 1 === curLineEnd && text[after] === '\\';
    if (after >= curLineEnd || isTrailingCommentAt(text, after, curLineEnd, notificationProse) || endsWithBackslash) {
      if (endsWithBackslash) {
        if (curLineEnd >= text.length) return null;
        const nStart = nextLineStartAt(text, curLineEnd), nEnd = lineEndAt(text, nStart);
        if (notificationProse && isDigestBoundaryLine(text, nStart, nEnd)) return null;
        let nPos = skipHorizontalSpaces(text, nStart, nEnd);
        const nOpLen = matchConcatOperatorAt(text, nPos, nEnd, !notificationProse);
        if (nOpLen > 0) nPos = skipHorizontalSpaces(text, nPos + nOpLen, nEnd);
        if (!allowLookahead) {
          return hasCodeSignal && isStringOrGroupStartAt(text, nPos, nEnd) ? { end: curEnd, closeLineEnd: curLineEnd } : null;
        }
        const nOp = scanNextLineCodeOperand(text, nPos, nStart, nEnd, notificationProse, state);
        if (nOp === null) return null;
        return validateContinuationLineTail(text, nOp.end, nOp.closeLineEnd, hasCodeSignal || nOp.hasCodeSignal, isMarkdownPlus && !hasCodeSignal && nOpLen === 0, headerIndent, notificationProse, false, state);
      }
      if (!isMarkdownPlus || hasCodeSignal) return { end: curEnd, closeLineEnd: curLineEnd };
      if (!allowLookahead || curLineEnd >= text.length) return null;
      const nStart = nextLineStartAt(text, curLineEnd), nEnd = lineEndAt(text, nStart);
      if (notificationProse && isDigestBoundaryLine(text, nStart, nEnd)) return null;
      return scanNextLineLeadingContinuation(text, nStart, nEnd, headerIndent, notificationProse, false, state);
    }
    if (isStrictContinuationBoundary(text, curEnd, curLineEnd, notificationProse, isMarkdownPlus)) {
      return { end: curEnd, closeLineEnd: curLineEnd };
    }
    if (text[after] === '.') {
      let mEnd = after + 1;
      while (mEnd < curLineEnd && isIdentPartChar(text[mEnd]!)) mEnd += 1;
      if (mEnd > after + 1 && text[mEnd] === '(') {
        const call = scanBalancedParenthesizedSpan(text, mEnd, curLineStart, curLineEnd, notificationProse, state);
        if (call.closed) {
          curEnd = call.end; curLineEnd = call.closeLineEnd; curLineStart = lineStartAt(text, curEnd);
          hasCodeSignal = true;
          continue;
        }
      }
      return null;
    }
    if (isAdjacentQuotedLiteralStart(text, after, curLineEnd)) {
      const op = scanNextLineCodeOperand(text, after, curLineStart, curLineEnd, notificationProse, state);
      if (op === null) return null;
      curEnd = op.end; curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, curEnd);
      hasCodeSignal = true;
      continue;
    }
    const opLen = matchConcatOperatorAt(text, after, curLineEnd, !notificationProse);
    if (opLen > 0) {
      const rhsPos = skipHorizontalSpaces(text, after + opLen, curLineEnd);
      if (rhsPos >= curLineEnd || isTrailingCommentAt(text, rhsPos, curLineEnd, notificationProse) || (rhsPos + 1 === curLineEnd && text[rhsPos] === '\\')) {
        if (curLineEnd >= text.length) return null;
        const nStart = nextLineStartAt(text, curLineEnd), nEnd = lineEndAt(text, nStart);
        if (notificationProse && isDigestBoundaryLine(text, nStart, nEnd)) return null;
        const nPos = skipHorizontalSpaces(text, nStart, nEnd);
        if (!allowLookahead) {
          return hasCodeSignal && isStringOrGroupStartAt(text, nPos, nEnd) ? { end: curEnd, closeLineEnd: curLineEnd } : null;
        }
        const nOp = scanNextLineCodeOperand(text, nPos, nStart, nEnd, notificationProse, state);
        if (nOp === null) return null;
        return validateContinuationLineTail(text, nOp.end, nOp.closeLineEnd, hasCodeSignal || nOp.hasCodeSignal, false, headerIndent, notificationProse, false, state);
      }
      const op = scanNextLineCodeOperand(text, rhsPos, curLineStart, curLineEnd, notificationProse, state);
      if (op === null) return null;
      curEnd = op.end; curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, curEnd);
      hasCodeSignal = true;
      continue;
    }
    return null;
  }
}

function scanNextLineLeadingContinuation(
  text: string, nextStart: number, nextEnd: number, headerIndent: number,
  notificationProse: boolean, allowLookahead: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number } | null {
  if (allowLookahead && state !== undefined && state.failedContNextStart === nextStart && state.failedContHeaderIndent === headerIndent) {
    return null;
  }
  const nextIndent = lineIndentWidth(text, nextStart, nextEnd), leadPos = nextStart + nextIndent;
  let result: { readonly end: number; readonly closeLineEnd: number } | null = null;
  const leadOpLen = matchConcatOperatorAt(text, leadPos, nextEnd, false);
  if (leadOpLen > 0) {
    const rhsPos = skipHorizontalSpaces(text, leadPos + leadOpLen, nextEnd);
    const isExplicit = isStringOrGroupStartAt(text, rhsPos, nextEnd);
    if (isExplicit || (nextIndent > headerIndent && rhsPos < nextEnd && isIdentStartChar(text[rhsPos]!))) {
      const op = scanNextLineCodeOperand(text, rhsPos, nextStart, nextEnd, notificationProse, state);
      if (op !== null) {
        const isMarkdownPlus = notificationProse && text[leadPos] === '+';
        result = validateContinuationLineTail(text, op.end, op.closeLineEnd, op.hasCodeSignal, isMarkdownPlus, headerIndent, notificationProse, allowLookahead, state);
      }
    }
  } else if (leadPos < nextEnd && (text.startsWith('.concat(', leadPos) || text.startsWith('.format(', leadPos))) {
    const call = scanBalancedParenthesizedSpan(text, text.indexOf('(', leadPos), nextStart, nextEnd, notificationProse, state);
    if (call.closed) {
      result = validateContinuationLineTail(text, call.end, call.closeLineEnd, true, false, headerIndent, notificationProse, allowLookahead, state);
    }
  }
  if (result === null && allowLookahead && state !== undefined) {
    state.failedContNextStart = nextStart;
    state.failedContHeaderIndent = headerIndent;
  }
  return result;
}

/** Extend a structured expression across Python/JS adjacent strings, `+`/`??`/`||`/`%`/`or`, `\\\r?\n`, and `.format`/`.concat` in O(N). */
function extendConcatenationChain(
  text: string, initialEnd: number, headerLineStart: number, headerLineEnd: number, initialLineEnd: number,
  notificationProse: boolean, openInlineCodeTicks: number, state?: AssignmentScanState,
): ConcatChainResult | null {
  let end = initialEnd, curLineEnd = initialLineEnd, curLineStart = initialLineEnd === headerLineEnd ? headerLineStart : lineStartAt(text, initialEnd);
  let extended = false, cachedHeaderIndent = -1;
  const getHeaderIndent = (): number => {
    if (cachedHeaderIndent < 0) cachedHeaderIndent = headerIndentWidth(text, headerLineStart, headerLineEnd, notificationProse);
    return cachedHeaderIndent;
  };
  for (;;) {
    const next = skipHorizontalSpaces(text, end, curLineEnd);
    // 1. Method chaining (`.format(...)`, `.concat(...)`, `.strip()`)
    if (next < curLineEnd && text[next] === '.') {
      let mEnd = next + 1;
      while (mEnd < curLineEnd && isIdentPartChar(text[mEnd]!)) mEnd += 1;
      if (mEnd > next + 1 && text[mEnd] === '(') {
        const call = scanBalancedParenthesizedSpan(text, mEnd, curLineStart, curLineEnd, notificationProse, state);
        if (call.closed) { end = call.end; curLineEnd = call.closeLineEnd; curLineStart = lineStartAt(text, end); extended = true; continue; }
      }
    }
    // 2. Same-line trailing backslash continuation (`'a' \\\n  'b'` or `'a' \\\n  + 'b'`)
    if (next + 1 === curLineEnd && text[next] === '\\' && curLineEnd < text.length) {
      const nextStart = nextLineStartAt(text, curLineEnd), nextEnd = lineEndAt(text, nextStart);
      if (!notificationProse || !isDigestBoundaryLine(text, nextStart, nextEnd)) {
        let opPos = skipHorizontalSpaces(text, nextStart, nextEnd);
        const opLen = matchConcatOperatorAt(text, opPos, nextEnd);
        if (opLen > 0) opPos = skipHorizontalSpaces(text, opPos + opLen, nextEnd);
        const op = scanConcatOperand(text, opPos, nextStart, nextEnd, notificationProse, state);
        if (op !== null) { end = op.end; curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, end); extended = true; continue; }
      }
    }
    // 3. Same-line adjacent Python quoted string literal (`'prefix' 'value'`; never backtick)
    if (next < curLineEnd && isAdjacentQuotedLiteralStart(text, next, curLineEnd)) {
      const op = scanConcatOperand(text, next, curLineStart, curLineEnd, notificationProse, state);
      if (op !== null) { end = op.end; curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, end); extended = true; continue; }
    }
    // 4. Same-line binary operator (`+`, `??`, `||`, `%`, `&&`, `or`), with operand on same or next line
    const opLen = matchConcatOperatorAt(text, next, curLineEnd);
    if (opLen > 0) {
      let rhsPos = skipHorizontalSpaces(text, next + opLen, curLineEnd), rhsStart = curLineStart, rhsEnd = curLineEnd;
      if ((rhsPos >= rhsEnd || isTrailingCommentAt(text, rhsPos, rhsEnd, notificationProse) || (rhsPos + 1 === rhsEnd && text[rhsPos] === '\\')) && rhsEnd < text.length) {
        const nextStart = nextLineStartAt(text, rhsEnd), nextEnd = lineEndAt(text, nextStart);
        if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) break;
        rhsPos = skipHorizontalSpaces(text, nextStart, nextEnd); rhsStart = nextStart; rhsEnd = nextEnd;
      }
      const op = scanConcatOperand(text, rhsPos, rhsStart, rhsEnd, notificationProse, state);
      if (op !== null) { end = op.end; curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, end); extended = true; continue; }
    }
    // 5. Next-line leading binary operator or `.concat(` / `.format(` (`'prefix'\n  + 'value'`)
    if ((next >= curLineEnd || isTrailingCommentAt(text, next, curLineEnd, notificationProse)) && curLineEnd < text.length) {
      const nextStart = nextLineStartAt(text, curLineEnd), nextEnd = lineEndAt(text, nextStart);
      if (!notificationProse || !isDigestBoundaryLine(text, nextStart, nextEnd)) {
        const cont = scanNextLineLeadingContinuation(text, nextStart, nextEnd, getHeaderIndent(), notificationProse, true, state);
        if (cont !== null) { end = cont.end; curLineEnd = cont.closeLineEnd; curLineStart = lineStartAt(text, end); extended = true; continue; }
      }
    }
    break;
  }
  if (!extended) return null;
  const crossedLine = curLineEnd > initialLineEnd;
  const endNext = skipHorizontalSpaces(text, end, curLineEnd);
  if (crossedLine && endNext < curLineEnd && text[endNext] === '/' && text[endNext + 1] === '/') {
    end = curLineEnd;
  }
  const endedAtBoundary = isQuotedValueBoundary(text, end, curLineEnd, notificationProse, curLineEnd === headerLineEnd ? openInlineCodeTicks : 0);
  return { end, closeLineEnd: curLineEnd, crossedLine, endedAtBoundary };
}

function finalizeStructuredValue(
  text: string, start: number, valueEnd: number, headerLineStart: number, headerLineEnd: number, closeLineEnd: number,
  notificationProse: boolean, openInlineCodeTicks: number, state?: AssignmentScanState, failClosedUntilDigest = true,
): { readonly start: number; readonly end: number; readonly value: string } {
  const chain = extendConcatenationChain(text, valueEnd, headerLineStart, headerLineEnd, closeLineEnd, notificationProse, openInlineCodeTicks, state);
  if (chain !== null) {
    if (notificationProse) {
      const end = chain.endedAtBoundary ? chain.end : (failClosedUntilDigest ? scanUntilDigestBoundaryEnd(text, start, chain.closeLineEnd) : scanUnquotedAssignmentEnd(text, chain.end, chain.closeLineEnd, true));
      return { start, end, value: text.slice(start, end) };
    }
    if (chain.crossedLine) {
      const end = chain.endedAtBoundary ? chain.end : scanUnquotedAssignmentEnd(text, chain.end, chain.closeLineEnd, false);
      return { start, end, value: text.slice(start, end) };
    }
    const end = scanUnquotedAssignmentEnd(text, valueEnd, closeLineEnd, false);
    return { start, end, value: text.slice(start, end) };
  }
  const endTicks = closeLineEnd === headerLineEnd ? openInlineCodeTicks : 0;
  if (isQuotedValueBoundary(text, valueEnd, closeLineEnd, notificationProse, endTicks)) {
    return { start, end: valueEnd, value: text.slice(start, valueEnd) };
  }
  const end = !notificationProse
    ? scanUnquotedAssignmentEnd(text, valueEnd, closeLineEnd, false)
    : (failClosedUntilDigest ? scanUntilDigestBoundaryEnd(text, start, closeLineEnd) : scanUnquotedAssignmentEnd(text, valueEnd, closeLineEnd, true));
  return { start, end, value: text.slice(start, end) };
}

function scanQuotedAssignment(
  text: string, start: number, quoteStart: number, headerLineStart: number, headerLineEnd: number,
  notificationProse: boolean, openInlineCodeTicks: number, state?: AssignmentScanState,
): { readonly start: number; readonly end: number; readonly value: string } {
  const quote = text[quoteStart] as '"' | "'" | '`';
  const scanned = quote === '`'
    ? scanTemplateLiteralSpan(text, quoteStart, headerLineEnd, notificationProse, state)
    : scanSingleOrDoubleQuotedSpan(text, quoteStart, quote, headerLineEnd, notificationProse, state);
  if (!scanned.closed) {
    let end = scanned.end;
    while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
    return { start, end, value: text.slice(start, end) };
  }
  return finalizeStructuredValue(text, start, scanned.end, headerLineStart, headerLineEnd, scanned.closeLineEnd, notificationProse, openInlineCodeTicks, state, true);
}

function scanClosingInlineCodeAssignment(
  text: string, start: number, afterClose: number, lineEnd: number, notificationProse: boolean, allowQuotedKeys: boolean,
): { readonly start: number; readonly end: number; readonly value: string } {
  const nextPos = skipHorizontalSpaces(text, afterClose, lineEnd);
  if (nextPos >= lineEnd) return { start, end: afterClose, value: '' };
  if (text.startsWith('<!--', nextPos)) {
    const idx = text.indexOf('-->', nextPos + 4);
    if (idx !== -1) {
      let hitBoundary = false;
      for (let lc = nextLineStartAt(text, lineEnd); lc <= idx && lc < text.length;) {
        const le = lineEndAt(text, lc);
        if (notificationProse && isDigestBoundaryLine(text, lc, le)) { hitBoundary = true; break; }
        lc = nextLineStartAt(text, le);
      }
      if (!hitBoundary) {
        const afterComment = idx + 3, commentLineEnd = lineEndAt(text, afterComment);
        const valStart = skipHorizontalSpaces(text, afterComment, commentLineEnd);
        if (valStart < commentLineEnd) {
          const end = scanUnquotedAssignmentEnd(text, valStart, commentLineEnd, notificationProse);
          return { start: valStart, end, value: text.slice(valStart, end) };
        }
        return { start, end: afterComment, value: '' };
      }
    }
  }
  if (text[nextPos] === ';') {
    const afterSemi = skipHorizontalSpaces(text, nextPos + 1, lineEnd);
    if (afterSemi < lineEnd && (text[afterSemi] === '`' || text[afterSemi] === '"' || text[afterSemi] === "'")) {
      const end = scanUnquotedAssignmentEnd(text, afterSemi, lineEnd, notificationProse);
      return { start: afterSemi, end, value: text.slice(afterSemi, end) };
    }
    return { start, end: afterClose, value: '' };
  }
  if (text[nextPos] === '`' || text[nextPos] === '"' || text[nextPos] === "'") {
    const end = scanUnquotedAssignmentEnd(text, nextPos, lineEnd, notificationProse);
    return { start: nextPos, end, value: text.slice(nextPos, end) };
  }
  if (nextPos === afterClose && '.,)]}?!'.includes(text[nextPos]!)) {
    const afterPunct = nextPos + 1;
    if (afterPunct >= lineEnd || ' \t)]},.'.includes(text[afterPunct]!)) return { start, end: afterClose, value: '' };
  }
  if (allowQuotedKeys && nextPos > afterClose) {
    const end = scanUnquotedAssignmentEnd(text, nextPos, lineEnd, notificationProse);
    return { start: nextPos, end, value: text.slice(nextPos, end) };
  }
  return { start, end: afterClose, value: '' };
}

/**
 * Scan one assignment value starting at `start` up to `lineEnd` in linear time.
 * Captures quoted/triple-quoted/template literals, parenthesized multiline expressions, shell
 * substitutions, backslash continuations, YAML block scalars, and next-line prose values while
 * keeping Markdown inline-code closing backticks from consuming subsequent spans.
 */
function scanAssignmentValue(
  text: string, start: number, headerLineStart: number, lineEnd: number,
  notificationProse = false, allowQuotedKeys = false, state?: AssignmentScanState,
): { readonly start: number; readonly end: number; readonly value: string } {
  if (start >= lineEnd) {
    return notificationProse ? scanNextLineContinuation(text, start, headerLineStart, lineEnd, allowQuotedKeys, state) : { start, end: start, value: '' };
  }
  const first = text[start];
  if (!notificationProse && first === '#' && start > 0 && (text[start - 1] === ' ' || text[start - 1] === '\t')) {
    return { start, end: start, value: '' };
  }
  if (notificationProse && (first === '|' || first === '>' || first === '&' || first === '!')) {
    const restOfLine = text.slice(start, lineEnd);
    if (YAML_BLOCK_SCALAR_HEADER.test(restOfLine)) {
      const blockEnd = scanYamlBlockScalarEnd(text, headerLineStart, lineEnd, notificationProse);
      if (blockEnd > lineEnd) return { start, end: blockEnd, value: text.slice(start, blockEnd) };
    } else if (YAML_NODE_PROPERTIES_ONLY_LINE.test(restOfLine)) {
      const cont = scanNextLineContinuation(text, lineEnd, headerLineStart, lineEnd, allowQuotedKeys, state);
      if (cont.end > lineEnd) return { start, end: cont.end, value: text.slice(start, cont.end) };
    } else if (first === '&' || first === '!') {
      const quotedPrefix = YAML_NODE_PROPERTIES_QUOTED_PREFIX.exec(restOfLine);
      if (quotedPrefix !== null) {
        const qPos = start + quotedPrefix[0].length;
        const quoted = scanQuotedAssignment(text, qPos, qPos, headerLineStart, lineEnd, notificationProse, 0, state);
        return { start, end: quoted.end, value: text.slice(start, quoted.end) };
      }
    }
  }
  if (first === '`') {
    const closeEnd = closingInlineCodeSpanEnd(text, headerLineStart, start, lineEnd, state);
    if (closeEnd > start) {
      return scanClosingInlineCodeAssignment(text, start, closeEnd, lineEnd, notificationProse, allowQuotedKeys);
    }
  }
  const openTicks = openInlineCodeTicksAt(text, headerLineStart, start, state);
  if (first === '$' && start + 1 < lineEnd && text[start + 1] === '(' && state !== undefined) {
    const substEnd = scanBalancedCommandSubst(text, start, null, state);
    if (substEnd !== -1) {
      return finalizeStructuredValue(text, start, substEnd, headerLineStart, lineEnd, substEnd <= lineEnd ? lineEnd : lineEndAt(text, substEnd), notificationProse, openTicks, state, false);
    }
  }
  if (first === '(') {
    const paren = scanBalancedParenthesizedSpan(text, start, headerLineStart, lineEnd, notificationProse, state);
    if (paren.closed) {
      return finalizeStructuredValue(text, start, paren.end, headerLineStart, lineEnd, paren.closeLineEnd, notificationProse, openTicks, state, false);
    }
    if (paren.stoppedAtDigestBoundary !== -1) {
      let end = paren.stoppedAtDigestBoundary;
      while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
      return { start, end, value: text.slice(start, end) };
    }
  }
  if (first === '"' || first === "'" || first === '`') {
    return scanQuotedAssignment(text, start, start, headerLineStart, lineEnd, notificationProse, openTicks, state);
  }
  const pyPrefix = pythonStringPrefixLength(text, start, lineEnd);
  if (pyPrefix > 0) {
    return scanQuotedAssignment(text, start, start + pyPrefix, headerLineStart, lineEnd, notificationProse, openTicks, state);
  }
  if (first === '[' && start + 10 <= lineEnd && text.slice(start, start + 10).toUpperCase() === '[REDACTED]') {
    const afterRedacted = start + 10;
    if (skipHorizontalSpaces(text, afterRedacted, lineEnd) < lineEnd && isQuotedValueBoundary(text, afterRedacted, lineEnd, notificationProse, openTicks)) {
      return { start, end: afterRedacted, value: text.slice(start, afterRedacted) };
    }
  }
  let end = scanUnquotedAssignmentEnd(text, start, lineEnd, notificationProse);
  const endLineEnd = end <= lineEnd ? lineEnd : lineEndAt(text, end);
  if (end > start && endLineEnd < text.length) {
    const trimmedTail = text.slice(start, end);
    if (!ABSENT_ASSIGNMENT_VALUE.test(trimmedTail)) {
      const trailingOpMatch = /(?:[+%](?!=)|\?\?|\|\||&&)[ \t]*$/.exec(trimmedTail);
      if (trailingOpMatch !== null || end >= endLineEnd) {
        const tailAnchor = trailingOpMatch !== null ? start + trailingOpMatch.index : end;
        const chain = extendConcatenationChain(text, tailAnchor, headerLineStart, lineEnd, endLineEnd, notificationProse, openTicks, state);
        if (chain !== null && chain.crossedLine) {
          end = chain.endedAtBoundary ? chain.end : scanUnquotedAssignmentEnd(text, chain.end, chain.closeLineEnd, notificationProse);
        }
      }
    }
  }
  return { start, end, value: text.slice(start, end) };
}

function lineEndAt(text: string, from: number): number {
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return i;
  }
  return text.length;
}

function lineEndWithin(text: string, from: number, limit: number): number {
  for (let i = from; i < limit; i += 1) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return i;
  }
  return limit;
}

interface CurlQuoteIndex {
  readonly scopeEnd: number;
  readonly outerQuote: '"' | "'" | null;
  readonly lastDouble: number;
  readonly lastSingle: number;
  readonly lastEscDouble: number;
  readonly lastEscSingle: number;
}

function isOuterQuoteTerminator(
  text: string,
  pos: number,
  lineEnd: number,
  outerQuote: '"' | "'" | null,
): boolean {
  if (outerQuote === null || text[pos] !== outerQuote) return false;
  const next = pos + 1 < lineEnd ? text[pos + 1] : undefined;
  return next === undefined || next === ' ' || next === '\t' || next === ',' || next === '}' || next === ']' || next === ')' || next === ';';
}

function buildCurlQuoteIndex(
  text: string,
  from: number,
  lineEnd: number,
  outerQuote: '"' | "'" | null,
): CurlQuoteIndex {
  let scopeEnd = lineEnd;
  let lastDouble = -1;
  let lastSingle = -1;
  let lastEscDouble = -1;
  let lastEscSingle = -1;
  let i = from;
  while (i < lineEnd) {
    const ch = text[i]!;
    if (ch === '\\' && i + 1 < lineEnd) {
      const next = text[i + 1]!;
      if (next === '"') lastEscDouble = i;
      else if (next === "'") {
        lastEscSingle = i;
        // POSIX single quotes treat `\` as literal, so `'` after `\` still closes a single quote.
        lastSingle = i + 1;
      }
      i += 2;
      continue;
    }
    if (isOuterQuoteTerminator(text, i, lineEnd, outerQuote)) {
      scopeEnd = i;
      break;
    }
    if (ch === '"') lastDouble = i;
    else if (ch === "'") lastSingle = i;
    i += 1;
  }
  return { scopeEnd, outerQuote, lastDouble, lastSingle, lastEscDouble, lastEscSingle };
}

function isUncapturedEnclosingQuote(
  text: string,
  pos: number,
  lineEnd: number,
  ch: '"' | "'",
  quoteIndex: CurlQuoteIndex,
): boolean {
  const next = pos + 1 < lineEnd ? text[pos + 1] : undefined;
  if (next === undefined) return true;
  const next2 = pos + 2 < lineEnd ? text[pos + 2] : undefined;
  if (next === '}' || next === ']') {
    return next2 === undefined || next2 === ' ' || next2 === '\t' || next2 === ',' || next2 === '}' || next2 === ']';
  }
  if (next === ',') {
    return next2 === undefined || next2 === ' ' || next2 === '\t' || next2 === '"' || next2 === '}' || next2 === ']';
  }
  if (next === ' ' || next === '\t') {
    const last = ch === '"' ? quoteIndex.lastDouble : quoteIndex.lastSingle;
    return pos >= last;
  }
  return false;
}

function isEscapedQuoteOpener(
  text: string,
  pos: number,
  limit: number,
  outerQuote: '"' | "'" | null,
  quoteIndex: CurlQuoteIndex,
): '"' | "'" | null {
  if (outerQuote === null || text[pos] !== '\\' || pos + 1 >= limit) return null;
  const q = text[pos + 1]!;
  if (q !== outerQuote) return null;
  const after = pos + 2 < limit ? text[pos + 2] : undefined;
  if (after === undefined || after === ',' || after === '}' || after === ']') return null;
  const lastEsc = q === '"' ? quoteIndex.lastEscDouble : quoteIndex.lastEscSingle;
  return lastEsc > pos || (q === '"' && limit < text.length && endsWithUnescapedBackslash(text, pos + 2, limit))
    ? q
    : null;
}

function scanShellArgEnd(
  text: string,
  start: number,
  lineEnd: number,
  outerQuote: '"' | "'" | null,
  quoteIndex: CurlQuoteIndex,
  substCache: CommandSubstCache,
  openMarkdownTicks: number,
): { readonly end: number; readonly lineEnd: number; readonly quoteIndex: CurlQuoteIndex; readonly sawSubst: boolean } {
  let quote: '"' | "'" | null = null;
  let escapedQuote: '"' | "'" | null = null;
  let curLineEnd = lineEnd;
  let curQuoteIndex = quoteIndex;
  let sawSubst = false;
  let i = start;
  const syncLineAt = (pos: number): void => {
    if (pos <= curLineEnd) return;
    curLineEnd = lineEndAt(text, pos);
    curQuoteIndex = buildCurlQuoteIndex(text, pos, curLineEnd, outerQuote);
  };
  const tryContinueLine = (): 'continued' | 'boundary' | 'none' => {
    if (i + 1 !== curLineEnd || curLineEnd >= text.length) return 'none';
    const nextStart = nextLineStartAt(text, curLineEnd);
    const nextEnd = lineEndAt(text, nextStart);
    if (isDigestBoundaryLine(text, nextStart, nextEnd)) return 'boundary';
    curLineEnd = nextEnd;
    curQuoteIndex = buildCurlQuoteIndex(text, nextStart, curLineEnd, outerQuote);
    i = nextStart;
    return 'continued';
  };
  for (;;) {
    while (i < curLineEnd) {
      const ch = text[i]!;
      if (escapedQuote !== null) {
        if (escapedQuote === '"' && ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
          sawSubst = true;
          const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache);
          if (substEnd !== -1) {
            i = substEnd;
            syncLineAt(i);
            continue;
          }
        }
        if (ch === '\\') {
          if (i + 1 < curLineEnd) {
            const next = text[i + 1]!;
            i += 2;
            if (next === escapedQuote) escapedQuote = null;
            continue;
          }
          if (escapedQuote === '"') {
            const cont = tryContinueLine();
            if (cont === 'continued') continue;
            if (cont === 'boundary') {
              i += 1;
              break;
            }
          }
        }
        if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
        i += 1;
        continue;
      }
      if (quote !== null) {
        if (quote === '"') {
          if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
            sawSubst = true;
            const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache);
            if (substEnd !== -1) {
              i = substEnd;
              syncLineAt(i);
              continue;
            }
          }
          if (ch === '\\') {
            if (i + 1 < curLineEnd) {
              i += 2;
              continue;
            }
            const cont = tryContinueLine();
            if (cont === 'continued') continue;
            if (cont === 'boundary') {
              i += 1;
              break;
            }
          }
        }
        if (ch === quote) {
          quote = null;
          i += 1;
          continue;
        }
        if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
        i += 1;
        continue;
      }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
      const escOpener = isEscapedQuoteOpener(text, i, curLineEnd, outerQuote, curQuoteIndex);
      if (escOpener !== null) {
        escapedQuote = escOpener;
        i += 2;
        continue;
      }
      if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
        sawSubst = true;
        const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache);
        if (substEnd !== -1) {
          i = substEnd;
          syncLineAt(i);
          continue;
        }
        // Unclosed `$(`: consume to end of the current line (or outer quote) without eating later lines.
        while (i < curLineEnd && !isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) i += 1;
        break;
      }
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, curLineEnd, outerQuote, openMarkdownTicks);
        if (bt !== null) {
          sawSubst = true;
          i = bt.end;
          if (bt.lineEnd !== curLineEnd) {
            curLineEnd = bt.lineEnd;
            curQuoteIndex = buildCurlQuoteIndex(text, i, curLineEnd, outerQuote);
          }
          continue;
        }
        break;
      }
      if (ch === '\\') {
        if (i + 1 < curLineEnd) {
          i += 2;
          continue;
        }
        const cont = tryContinueLine();
        if (cont === 'continued') continue;
        if (cont === 'boundary') {
          i += 1;
          break;
        }
      }
      if (ch === '"' || ch === "'") {
        if (isUncapturedEnclosingQuote(text, i, curLineEnd, ch, curQuoteIndex)) break;
        quote = ch;
        i += 1;
        continue;
      }
      if (ch === ' ' || ch === '\t' || ch === ';' || ch === '|' || ch === '&' || ch === ')') {
        break;
      }
      i += 1;
    }
    if (quote === "'" && i === curLineEnd && curLineEnd < text.length) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      const nextEnd = lineEndAt(text, nextStart);
      if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
      curLineEnd = nextEnd;
      curQuoteIndex = buildCurlQuoteIndex(text, nextStart, curLineEnd, outerQuote);
      i = nextStart;
      continue;
    }
    break;
  }
  return { end: i, lineEnd: curLineEnd, quoteIndex: curQuoteIndex, sawSubst };
}

function decodeShellWord(
  text: string,
  start: number,
  end: number,
  outerQuote: '"' | "'" | null,
  quoteIndex: CurlQuoteIndex,
  firstLineEnd?: number,
  forCurlFlagOnly = false,
): { readonly decoded: string; readonly rawOffsets: readonly number[] } {
  let decoded = '';
  const rawOffsets: number[] = [];
  let quote: '"' | "'" | null = null;
  let escapedQuote: '"' | "'" | null = null;
  let pendingQuoteStart: number | null = null;
  let curLineEnd = firstLineEnd !== undefined ? Math.min(end, firstLineEnd) : lineEndWithin(text, start, end);
  let curQuoteIndex = quoteIndex;
  let i = start;
  const shouldStopEarly = (): boolean => {
    if (!forCurlFlagOnly || decoded.length === 0) return false;
    if (decoded[0] !== '-') return true;
    if (decoded.length >= 2 && decoded[1] === '-') {
      if (decoded.length > CURL_MAX_LONG_FLAG_PREFIX && !CURL_VALUE_LONG_FLAGS.some(flag => decoded.startsWith(`${flag}=`))) {
        return true;
      }
      // Once we have enough decoded value characters to rule out absent placeholders, stop.
      if (decoded.length > 128) return true;
      return false;
    }
    // Short flag cluster: stop early if a non-noarg non-auth char appears before any auth flag.
    if (decoded.length === 2 && !CURL_NOARG_SHORT_FLAG_CHAR.test(decoded[1]!) && decoded[1] !== 'u' && decoded[1] !== 'U' && decoded[1] !== 'b') {
      return true;
    }
    if (decoded.length > 128) return true;
    return false;
  };
  const tryContinueLine = (): boolean => {
    if (i + 1 !== curLineEnd || curLineEnd >= end) return false;
    const nextStart = nextLineStartAt(text, curLineEnd);
    if (nextStart >= end) {
      i = end;
      return true;
    }
    curLineEnd = lineEndWithin(text, nextStart, end);
    curQuoteIndex = buildCurlQuoteIndex(text, nextStart, curLineEnd, outerQuote);
    i = nextStart;
    return true;
  };
  while (i < end) {
    if (shouldStopEarly()) break;
    if (quote === "'" && i === curLineEnd && curLineEnd < end) {
      const nextStart = Math.min(end, nextLineStartAt(text, curLineEnd));
      for (let k = curLineEnd; k < nextStart; k += 1) {
        decoded += text[k]!;
        rawOffsets.push(pendingQuoteStart ?? k);
        pendingQuoteStart = null;
      }
      i = nextStart;
      curLineEnd = lineEndWithin(text, nextStart, end);
      curQuoteIndex = buildCurlQuoteIndex(text, nextStart, curLineEnd, outerQuote);
      continue;
    }
    const ch = text[i]!;
    if (escapedQuote !== null) {
      if (ch === '\\') {
        if (i + 1 < curLineEnd) {
          const next = text[i + 1]!;
          if (next === escapedQuote) {
            escapedQuote = null;
            pendingQuoteStart = null;
          } else {
            decoded += next;
            rawOffsets.push(pendingQuoteStart ?? i);
            pendingQuoteStart = null;
          }
          i += 2;
          continue;
        }
        if (escapedQuote === '"' && tryContinueLine()) continue;
      }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
      decoded += ch;
      rawOffsets.push(pendingQuoteStart ?? i);
      pendingQuoteStart = null;
      i += 1;
      continue;
    }
    if (quote !== null) {
      if (quote === '"' && ch === '\\') {
        if (i + 1 < curLineEnd) {
          decoded += text[i + 1]!;
          rawOffsets.push(pendingQuoteStart ?? i);
          pendingQuoteStart = null;
          i += 2;
          continue;
        }
        if (tryContinueLine()) continue;
      }
      if (ch === quote) {
        quote = null;
        pendingQuoteStart = null;
        i += 1;
        continue;
      }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
      decoded += ch;
      rawOffsets.push(pendingQuoteStart ?? i);
      pendingQuoteStart = null;
      i += 1;
      continue;
    }
    if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
    const escOpener = isEscapedQuoteOpener(text, i, curLineEnd, outerQuote, curQuoteIndex);
    if (escOpener !== null) {
      escapedQuote = escOpener;
      if (pendingQuoteStart === null) pendingQuoteStart = i;
      i += 2;
      continue;
    }
    if (ch === '\\') {
      if (i + 1 < curLineEnd) {
        decoded += text[i + 1]!;
        rawOffsets.push(pendingQuoteStart ?? i);
        pendingQuoteStart = null;
        i += 2;
        continue;
      }
      if (tryContinueLine()) continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      if (pendingQuoteStart === null) pendingQuoteStart = i;
      i += 1;
      continue;
    }
    decoded += ch;
    rawOffsets.push(pendingQuoteStart ?? i);
    pendingQuoteStart = null;
    i += 1;
  }
  return { decoded, rawOffsets };
}

function advanceCurlValueStart(
  text: string,
  pos: number,
  lineEnd: number,
): { readonly valueStart: number; readonly lineEnd: number } {
  let cur = pos;
  let curLineEnd = lineEnd;
  while (true) {
    while (cur < curLineEnd && (text[cur] === ' ' || text[cur] === '\t')) cur += 1;
    if (cur + 1 === curLineEnd && text[cur] === '\\' && curLineEnd < text.length) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      const nextEnd = lineEndAt(text, nextStart);
      if (isDigestBoundaryLine(text, nextStart, nextEnd)) return { valueStart: cur, lineEnd: curLineEnd };
      cur = nextStart;
      curLineEnd = nextEnd;
      continue;
    }
    return { valueStart: cur, lineEnd: curLineEnd };
  }
}

type CurlAuthFlagMatch =
  | { readonly kind: 'next_token' }
  | { readonly kind: 'inline'; readonly valueStart: number; readonly decodedValue: string };

function matchCurlAuthFlag(decoded: string, rawOffsets: readonly number[]): CurlAuthFlagMatch | null {
  for (const flag of CURL_VALUE_LONG_FLAGS) {
    if (decoded === flag) return { kind: 'next_token' };
    if (decoded.startsWith(`${flag}=`)) {
      const valueIdx = flag.length + 1;
      if (valueIdx >= decoded.length) return null;
      return { kind: 'inline', valueStart: rawOffsets[valueIdx]!, decodedValue: decoded.slice(valueIdx) };
    }
  }
  if (!decoded.startsWith('-') || decoded.length < 2 || decoded[1] === '-') return null;
  let k = 1;
  while (k < decoded.length && CURL_NOARG_SHORT_FLAG_CHAR.test(decoded[k]!)) k += 1;
  if (k >= decoded.length || (decoded[k] !== 'u' && decoded[k] !== 'U' && decoded[k] !== 'b')) return null;
  const valueIdx = k + 1;
  if (valueIdx === decoded.length) return { kind: 'next_token' };
  return { kind: 'inline', valueStart: rawOffsets[valueIdx]!, decodedValue: decoded.slice(valueIdx) };
}

function visitCurlBasicAuth(
  text: string,
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  const curl = new RegExp(CURL_COMMAND_START.source, 'gi');
  const substCache: CommandSubstCache = { substEnd: new Map<number, number>(), unclosedSubstFrom: Infinity };
  const inlineCodeState: InlineCodeLineState = { backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0 };
  const spans: Array<readonly [number, number]> = [];
  let quoteLineStart = 0;
  let quoteLineEnd = -1;
  let quotePos = 0;
  let activeQuote: '"' | "'" | null = null;
  let cachedLineEnd = -1;
  let cachedNullIndex: CurlQuoteIndex | null = null;
  let cachedDoubleIndex: CurlQuoteIndex | null = null;
  let cachedSingleIndex: CurlQuoteIndex | null = null;
  const getQuoteIndex = (pos: number, curLineEnd: number, outerQuote: '"' | "'" | null): CurlQuoteIndex => {
    if (curLineEnd !== cachedLineEnd) {
      cachedLineEnd = curLineEnd;
      cachedNullIndex = null;
      cachedDoubleIndex = null;
      cachedSingleIndex = null;
    }
    const existing = outerQuote === null ? cachedNullIndex : (outerQuote === '"' ? cachedDoubleIndex : cachedSingleIndex);
    if (existing !== null && pos < existing.scopeEnd) return existing;
    const built = buildCurlQuoteIndex(text, pos, curLineEnd, outerQuote);
    if (outerQuote === null) cachedNullIndex = built;
    else if (outerQuote === '"') cachedDoubleIndex = built;
    else cachedSingleIndex = built;
    return built;
  };
  let match: RegExpExecArray | null;
  while ((match = curl.exec(text)) !== null) {
    let i = match.index + match[0].length;
    if (match.index > quoteLineEnd || match.index < quoteLineStart) {
      quoteLineStart = lineStartAt(text, match.index);
      quoteLineEnd = lineEndAt(text, match.index);
      quotePos = quoteLineStart;
      activeQuote = null;
    }
    let lineEnd = quoteLineEnd;
    while (quotePos < match.index) {
      const qch = text[quotePos]!;
      if (qch === '\\' && quotePos + 1 < match.index && activeQuote !== "'") {
        quotePos += 2;
        continue;
      }
      if (activeQuote !== null) {
        if (qch === activeQuote) activeQuote = null;
      } else if (qch === '"') {
        activeQuote = '"';
      } else if (qch === "'" && (quotePos === quoteLineStart || !/[A-Za-z0-9_]/.test(text[quotePos - 1]!))) {
        activeQuote = "'";
      }
      quotePos += 1;
    }
    const outerQuote = activeQuote;
    const openMarkdownTicks = openInlineCodeTicksAt(text, quoteLineStart, match.index, inlineCodeState);
    let quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
    let sawUnmaskedSubst = false;
    while (i < lineEnd) {
      while (i < lineEnd && (text[i] === ' ' || text[i] === '\t')) i += 1;
      if (i >= lineEnd) break;
      const ch = text[i]!;
      if (ch === '\\' && i + 1 === lineEnd && lineEnd < text.length) {
        const nextStart = nextLineStartAt(text, lineEnd);
        const nextEnd = lineEndAt(text, nextStart);
        if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
        i = nextStart;
        lineEnd = nextEnd;
        quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
        continue;
      }
      if (ch === ';' || ch === '|' || ch === '&' || ch === ')') break;
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, lineEnd, outerQuote, openMarkdownTicks);
        if (bt === null) break;
        sawUnmaskedSubst = true;
        i = bt.end;
        if (bt.lineEnd !== lineEnd) {
          lineEnd = bt.lineEnd;
          quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
        }
        continue;
      }
      if (isOuterQuoteTerminator(text, i, lineEnd, outerQuote)) break;
      if (outerQuote === null && (ch === '"' || ch === "'") && isUncapturedEnclosingQuote(text, i, lineEnd, ch, quoteIndex)) {
        break;
      }
      if (i >= quoteIndex.scopeEnd) {
        quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
      }
      const tokenStartQuoteIndex = quoteIndex;
      const tokenStartLineEnd = lineEnd;
      const token = scanShellArgEnd(text, i, lineEnd, outerQuote, tokenStartQuoteIndex, substCache, openMarkdownTicks);
      lineEnd = token.lineEnd;
      quoteIndex = token.quoteIndex;
      if (token.end <= i) {
        i += 1;
        continue;
      }
      const word = decodeShellWord(text, i, token.end, outerQuote, tokenStartQuoteIndex, tokenStartLineEnd, true);
      const matched = matchCurlAuthFlag(word.decoded, word.rawOffsets);
      if (matched !== null) {
        if (matched.kind === 'inline') {
          i = token.end;
          if (matched.decodedValue.length > 0 && !ABSENT_ASSIGNMENT_VALUE.test(matched.decodedValue)) {
            spans.push([matched.valueStart, token.end]);
          }
          continue;
        }
        const nextVal = advanceCurlValueStart(text, token.end, lineEnd);
        if (nextVal.lineEnd !== lineEnd) {
          lineEnd = nextVal.lineEnd;
          quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote);
        }
        if (nextVal.valueStart < lineEnd) {
          const valCh = text[nextVal.valueStart]!;
          if (
            valCh === ';' || valCh === '|' || valCh === '&' || valCh === ')'
            || isOuterQuoteTerminator(text, nextVal.valueStart, lineEnd, outerQuote)
            || (valCh === '`' && scanBalancedBacktickSubst(text, nextVal.valueStart, lineEnd, outerQuote, openMarkdownTicks) === null)
          ) {
            i = nextVal.valueStart;
            continue;
          }
          if (nextVal.valueStart >= quoteIndex.scopeEnd) {
            quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote);
          }
          const valStartQuoteIndex = quoteIndex;
          const valStartLineEnd = lineEnd;
          const val = scanShellArgEnd(text, nextVal.valueStart, lineEnd, outerQuote, valStartQuoteIndex, substCache, openMarkdownTicks);
          lineEnd = val.lineEnd;
          quoteIndex = val.quoteIndex;
          i = val.end;
          if (val.end > nextVal.valueStart) {
            const isSubstVal = val.sawSubst
              && (
                (text[nextVal.valueStart] === '$' && text[nextVal.valueStart + 1] === '(')
                || text[nextVal.valueStart] === '`'
              );
            if (isSubstVal) {
              spans.push([nextVal.valueStart, val.end]);
            } else {
              const decodedVal = decodeShellWord(text, nextVal.valueStart, val.end, outerQuote, valStartQuoteIndex, valStartLineEnd).decoded;
              if (decodedVal.length > 0 && !ABSENT_ASSIGNMENT_VALUE.test(decodedVal)) {
                spans.push([nextVal.valueStart, val.end]);
              }
            }
          }
          continue;
        }
        i = nextVal.valueStart;
        continue;
      }
      if (token.sawSubst) sawUnmaskedSubst = true;
      i = token.end;
    }
    // When an unmasked argument contained a command substitution, resume immediately after the
    // outer `curl` keyword so nested `curl $(curl --user ...)` invocations are visited in O(N).
    curl.lastIndex = sawUnmaskedSubst ? match.index + match[0].length : Math.max(i, match.index + match[0].length);
  }
  if (spans.length === 0) return;
  if (spans.length > 1) {
    spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  }
  let curStart = spans[0]![0];
  let curEnd = spans[0]![1];
  for (let k = 1; k < spans.length; k += 1) {
    const [nextStart, nextEnd] = spans[k]!;
    if (nextStart <= curEnd) {
      if (nextEnd > curEnd) curEnd = nextEnd;
    } else {
      if (onSecret(curStart, curEnd) === false) return;
      curStart = nextStart;
      curEnd = nextEnd;
    }
  }
  onSecret(curStart, curEnd);
}

function redactCurlBasicAuth(text: string): string {
  let out = '';
  let cursor = 0;
  visitCurlBasicAuth(text, (valueStart, valueEnd) => {
    out += text.slice(cursor, valueStart);
    out += '[REDACTED]';
    cursor = valueEnd;
  });
  if (cursor === 0) return text;
  return out + text.slice(cursor);
}

function visitSecretAssignments(
  text: string,
  header: RegExp,
  options: { readonly caseInsensitiveKeys: boolean; readonly allowQuotedKeys: boolean; readonly notificationProse: boolean },
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  const splitMatches = findSplitContinuationAssignments(text, options.caseInsensitiveKeys, options.allowQuotedKeys);
  const state = createAssignmentScanState();
  let splitIdx = 0, lineStart = 0, lineEnd = -1, cursor = 0;
  let regexMatch: RegExpExecArray | null = header.exec(text);
  while (regexMatch !== null || splitIdx < splitMatches.length) {
    while (splitIdx < splitMatches.length && splitMatches[splitIdx]!.index < cursor) splitIdx += 1;
    const split = splitIdx < splitMatches.length ? splitMatches[splitIdx]! : null;
    let matchIndex: number, valueStart: number, pickedRegex = false;
    if (split !== null && (regexMatch === null || split.index < regexMatch.index)) {
      matchIndex = split.index; valueStart = split.valueStart; splitIdx += 1;
    } else if (regexMatch !== null) {
      matchIndex = regexMatch.index; valueStart = regexMatch.index + regexMatch[0].length; pickedRegex = true;
    } else break;
    if (valueStart > lineEnd) {
      lineStart = lineStartAt(text, valueStart);
      lineEnd = lineEndAt(text, valueStart);
    }
    const headerLineStart = matchIndex >= lineStart ? lineStart : lineStartAt(text, matchIndex);
    const scanned = scanAssignmentValue(text, valueStart, headerLineStart, lineEnd, options.notificationProse, options.allowQuotedKeys, state);
    cursor = Math.max(scanned.end, valueStart);
    if (pickedRegex || (regexMatch !== null && regexMatch.index < cursor)) {
      header.lastIndex = cursor;
      regexMatch = header.exec(text);
    }
    if (scanned.value.length === 0 || ABSENT_ASSIGNMENT_VALUE.test(scanned.value)) continue;
    if (onSecret(scanned.start, scanned.end) === false) return;
  }
}

/**
 * Redact complete credential assignment values (`KEY=value`, `KEY: "my secret pass"`,
 * `PASSWORD=none#S3cret!`, `PASSWORD=foo\ #bar`, `PASSWORD='my #secret pass'`, and optionally
 * lowercase/quoted YAML/JSON/Authorization/markdown keys and multiline prose values) while
 * preserving empty/absent placeholder values (`""`, `''`, `` `` ``, `null`, `none`, `<unset>`,
 * `redacted`, `[REDACTED]`, `sha256:<64hex>`).
 */
export function redactSecretAssignments(text: string, options: RedactSecretAssignmentsOptions = {}): string {
  let out = '';
  let cursor = 0;
  visitSecretAssignments(
    text,
    buildAssignmentHeaderRegex(options),
    {
      caseInsensitiveKeys: options.caseInsensitiveKeys === true,
      allowQuotedKeys: options.allowQuotedKeys === true,
      notificationProse: options.notificationProse === true,
    },
    (valueStart, valueEnd) => {
      out += text.slice(cursor, valueStart);
      out += '[REDACTED]';
      cursor = valueEnd;
    },
  );
  if (cursor === 0) return text;
  return out + text.slice(cursor);
}

/** Assignment detection is case-sensitive. Empty and explicit absent values are safe. */
export function containsSecret(text: string): boolean {
  for (const { type, pattern } of SECRET_TOKEN_PATTERNS) {
    for (const match of text.matchAll(new RegExp(pattern.source, pattern.flags))) {
      // The sk- prefix starts a token. It cannot start inside another identifier.
      // MCP still uses the broad shared pattern for replacement.
      if (type === 'openai_key' && match.index > 0 && /[A-Za-z0-9_]/.test(text[match.index - 1])) continue;
      return true;
    }
  }
  let found = false;
  visitCurlBasicAuth(text, () => {
    found = true;
    return false;
  });
  if (found) return true;
  visitSecretAssignments(
    text,
    new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g'),
    { caseInsensitiveKeys: false, allowQuotedKeys: false, notificationProse: false },
    () => {
      found = true;
      return false;
    },
  );
  return found;
}

/** Replace each token rule match with the rule's replacement. */
export function replaceSecrets(text: string): string {
  let out = text;
  for (const { pattern, replacement } of SECRET_TOKEN_PATTERNS) out = out.replace(new RegExp(pattern.source, pattern.flags), replacement);
  return redactCurlBasicAuth(out);
}

// Some replacements still match their own rule (`Authorization: Bearer [REDACTED]`),
// so the check runs on the text with the replacement strings taken out.
export function hasUnredactedSecret(text: string): boolean {
  let rest = text;
  for (const { replacement } of SECRET_TOKEN_PATTERNS) rest = rest.split(replacement).join('');
  return containsSecret(rest);
}
