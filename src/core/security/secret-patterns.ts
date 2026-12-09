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
  `\\[[ \\t]*(?:"${keyPattern}"|'${keyPattern}'|\`${keyPattern}\`)[ \\t]*\\]\\s*=(?!=)`;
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
  return text[pos] !== '\\' || pos + 1 >= text.length ? 0 : (text[pos + 1] === '\n' ? 2 : (text[pos + 1] === '\r' && text[pos + 2] === '\n' ? 3 : 0));
}
function isAssignmentKeyChar(code: number, caseInsensitive: boolean): boolean {
  return (code >= 65 && code <= 90) || (code >= 48 && code <= 57) || code === 95 || (caseInsensitive && ((code >= 97 && code <= 122) || code === 45));
}
function isWordCharCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 95;
}
const isAssignmentWrapperChar = (ch: string): boolean => ch === '*' || ch === '`' || ch === '~' || ch === '_' || ch === '"' || ch === "'";

interface AssignmentHeaderMatch { readonly index: number; readonly valueStart: number; }

/** Single O(N) scan for assignment keys split by shell line continuations (`\\\n` / `\\\r\n`). */
function findSplitContinuationAssignments(text: string, caseInsensitive: boolean, allowQuoted: boolean): readonly AssignmentHeaderMatch[] {
  if (!text.includes('\\\n') && !text.includes('\\\r\n')) return [];
  const matches: AssignmentHeaderMatch[] = [];
  for (let i = 0; i < text.length;) {
    if (!isAssignmentKeyChar(text.charCodeAt(i), caseInsensitive)) { i += 1; continue; }
    if (i > 0 && (caseInsensitive ? isAssignmentKeyChar(text.charCodeAt(i - 1), true) : isWordCharCode(text.charCodeAt(i - 1)))) { i += 1; continue; }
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
      matches.push({ index: keyStart, valueStart: j }); i = j; continue;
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

function isStandaloneClosingPunct(text: string, pos: number, lineEnd: number): boolean {
  let k = pos;
  while (k < lineEnd && '*~_'.includes(text[k]!)) k += 1;
  while (k < lineEnd && '.,)]}?!'.includes(text[k]!)) k += 1;
  return k > pos && (k >= lineEnd || text[k] === ' ' || text[k] === '\t' || text[k] === ';');
}

/**
 * True only when a closed quoted/parenthesized assignment value terminates at a structural boundary
 * (end of line, `;`, a contiguous run of `, ) ] }` followed by end of line / horizontal whitespace / `;`,
 * a matching closing Markdown inline-code backtick run followed by EOL, standalone closing punctuation,
 * or separated non-quoted/non-concat prose, or in non-prose mode a whitespace-preceded `#` comment).
 * Any directly attached value text or other trailing token on the same line fails closed.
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
      const afterTicks = skipHorizontalSpaces(text, runEnd, lineEnd);
      if (afterTicks >= lineEnd) return true;
      if (afterTicks === runEnd) {
        if (isStandaloneClosingPunct(text, runEnd, lineEnd)) return true;
        if (text[runEnd] === ';') {
          const afterSemi = skipHorizontalSpaces(text, runEnd + 1, lineEnd);
          if (afterSemi >= lineEnd) return true;
          if (afterSemi > runEnd + 1) {
            const st = text[afterSemi]!;
            return st !== '`' && st !== '"' && st !== "'" && !text.startsWith('<!--', afterSemi);
          }
        }
        return false;
      }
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

interface CommandSubstCache { readonly substEnd: Map<number, number>; unclosedSubstFrom: number; lastLineStart: number; lastLineEnd: number; }
interface InlineCodeLineState { backtickLineStart: number; backtickPos: number; openInlineCodeTicks: number; }
interface CodeLinePos { readonly pos: number; readonly lineStart: number; readonly lineEnd: number; readonly unclosedComment: boolean; readonly skippedComment: boolean; }
interface AssignmentScanState extends CommandSubstCache, InlineCodeLineState {
  unclosedDoubleFrom: number; unclosedSingleFrom: number; unclosedBacktickFrom: number;
  unclosedTripleDoubleFrom: number; unclosedTripleSingleFrom: number; unclosedParenFrom: number;
  unclosedBracketFrom: number; unclosedBlockCommentFrom: number; unclosedHtmlCommentFrom: number; blockedHtmlCommentUntil: number;
  failedContNextStart: number; failedContHeaderIndent: number; failedContCode: boolean;
  skipCacheFrom: number; skipCacheUntil: number; skipCacheBlank: boolean; skipCacheResult: CodeLinePos | null;
  readonly hasFences: boolean; fenceScanPos: number; fenceChar: '' | '`' | '~'; fenceLen: number;
}

const createAssignmentScanState = (text: string): AssignmentScanState => ({
  unclosedDoubleFrom: Infinity, unclosedSingleFrom: Infinity, unclosedBacktickFrom: Infinity,
  unclosedTripleDoubleFrom: Infinity, unclosedTripleSingleFrom: Infinity, unclosedParenFrom: Infinity,
  unclosedBracketFrom: Infinity, unclosedBlockCommentFrom: Infinity, unclosedHtmlCommentFrom: Infinity, blockedHtmlCommentUntil: -1,
  failedContNextStart: -1, failedContHeaderIndent: -1, failedContCode: false,
  skipCacheFrom: -1, skipCacheUntil: -1, skipCacheBlank: false, skipCacheResult: null,
  hasFences: text.includes('```') || text.includes('~~~'), fenceScanPos: 0, fenceChar: '', fenceLen: 0,
  unclosedSubstFrom: Infinity, substEnd: new Map<number, number>(), lastLineStart: -1, lastLineEnd: -1,
  backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0,
});

const CODE_ASSIGNMENT_HEADER_PATTERN = /^[ \t]*(?:(?:export[ \t]+)?(?:const|let|var|local|readonly|final|static|public|private|protected|return)[ \t]|[A-Za-z_$][A-Za-z0-9_$.]*(?:\[[^\r\n\]]+\]|\.[A-Za-z_$][A-Za-z0-9_$]*)[ \t]*=(?!=))/;

function isInsideCodeFenceAt(text: string, targetLineStart: number, state?: AssignmentScanState): boolean {
  if (state === undefined || !state.hasFences) return false;
  let pos = state.fenceScanPos;
  while (pos < targetLineStart) {
    const le = lineEndAt(text, pos), i = skipHorizontalSpaces(text, pos, le), ch = i < le ? text[i]! : '';
    if (ch === '`' || ch === '~') {
      let runEnd = i + 1;
      while (runEnd < le && text[runEnd] === ch) runEnd += 1;
      const runLen = runEnd - i;
      if (runLen >= 3) {
        if (state.fenceChar === '' && (ch === '~' || !text.slice(runEnd, le).includes('`'))) { state.fenceChar = ch; state.fenceLen = runLen; }
        else if (ch === state.fenceChar && runLen >= state.fenceLen && skipHorizontalSpaces(text, runEnd, le) === le) { state.fenceChar = ''; state.fenceLen = 0; }
      }
    }
    pos = nextLineStartAt(text, le);
  }
  state.fenceScanPos = pos;
  return state.fenceChar !== '';
}

function getUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`'): number {
  return quote === '"' ? state.unclosedDoubleFrom : quote === "'" ? state.unclosedSingleFrom : state.unclosedBacktickFrom;
}

function setUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`', pos: number): void {
  if (quote === '"') state.unclosedDoubleFrom = Math.min(state.unclosedDoubleFrom, pos);
  else if (quote === "'") state.unclosedSingleFrom = Math.min(state.unclosedSingleFrom, pos);
  else state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, pos);
}

function openInlineCodeTicksAt(text: string, lineStart: number, pos: number, state?: InlineCodeLineState): number {
  let i = state !== undefined && state.backtickLineStart === lineStart && pos >= state.backtickPos ? state.backtickPos : lineStart;
  let open = i > lineStart && state !== undefined ? state.openInlineCodeTicks : 0;
  while (i < pos) {
    if (open === 0 && text[i] === '\\' && i + 1 < pos && text[i + 1] === '`') { i += 2; continue; }
    if (text[i] === '`') {
      let runEnd = i + 1;
      while (runEnd < pos && text[runEnd] === '`') runEnd += 1;
      const runLen = runEnd - i;
      if (open === 0) open = runLen; else if (runLen === open) open = 0;
      i = runEnd; continue;
    }
    i += 1;
  }
  if (state !== undefined) { state.backtickLineStart = lineStart; state.backtickPos = pos; state.openInlineCodeTicks = open; }
  return open;
}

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
  let i = pos; while (i < limit && (text[i] === ' ' || text[i] === '\t')) i += 1; return i;
}

function pythonStringPrefixLength(text: string, pos: number, lineEnd: number): number {
  if (pos + 1 >= lineEnd) return 0;
  const c0 = text[pos]!.toLowerCase(), c1 = text[pos + 1]!;
  if (c0 !== 'r' && c0 !== 'b' && c0 !== 'u' && c0 !== 'f') return 0;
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
function scanBalancedCommandSubst(
  text: string, start: number, outerQuote: '"' | "'" | null, cache: CommandSubstCache, knownLineStart?: number, knownLineEnd?: number,
): number {
  const cached = cache.substEnd.get(start);
  if (cached !== undefined) return cached;
  if (start >= cache.unclosedSubstFrom) return -1;
  const stack: Array<{ readonly openPos: number; readonly isCommandSubst: boolean; readonly outerQuoteMode: '"' | "'" | null }> = [
    { openPos: start, isCommandSubst: true, outerQuoteMode: null },
  ];
  let quote: '"' | "'" | null = null, escapedQuote: '"' | "'" | null = null, pendingHeredocs: PendingHeredoc[] = [];
  let i = start + 2, curLineStart = knownLineStart ?? lineStartAt(text, start), curLineEnd = knownLineEnd ?? lineEndAt(text, i), stoppedEarly = false;
  const advanceToNextLine = (consumeHeredocs: boolean): boolean => {
    const nextStart = nextLineStartAt(text, curLineEnd);
    if (nextStart >= text.length) { i = text.length; return false; }
    const nextEnd = lineEndAt(text, nextStart);
    if (isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedEarly = true; return false; }
    if (consumeHeredocs && pendingHeredocs.length > 0) {
      const consumed = consumePendingHeredocs(text, nextStart, pendingHeredocs);
      pendingHeredocs = [];
      if (consumed.hitBoundary) { stoppedEarly = true; return false; }
      i = curLineStart = consumed.nextPos; curLineEnd = lineEndAt(text, i); return true;
    }
    i = curLineStart = nextStart; curLineEnd = nextEnd; return true;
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
        if (ch === '\\') { if (i + 1 < curLineEnd) { i += 2; continue; } if (!advanceToNextLine(false)) break; continue; }
        if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') { stack.push({ openPos: i, isCommandSubst: true, outerQuoteMode: '"' }); quote = null; i += 2; continue; }
      }
      if (ch === quote) { quote = null; i += 1; continue; }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) { stoppedEarly = true; break; }
      i += 1; continue;
    }
    if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) { stoppedEarly = true; break; }
    if (outerQuote !== null && ch === '\\' && i + 1 < curLineEnd && text[i + 1] === outerQuote) { escapedQuote = outerQuote; i += 2; continue; }
    if (ch === '\\') { if (i + 1 < curLineEnd) { i += 2; continue; } if (!advanceToNextLine(false)) break; continue; }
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
    if (ch === ')') { const frame = stack.pop()!; if (frame.isCommandSubst) cache.substEnd.set(frame.openPos, i + 1); quote = frame.outerQuoteMode; i += 1; continue; }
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

const REGEX_BEFORE_KEYWORDS = new Set(['return', 'throw', 'case', 'delete', 'void', 'typeof', 'in', 'instanceof', 'new', 'of', 'await', 'yield', 'else', 'do']);

const isIdentStartChar = (ch: string): boolean => {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
};
const isIdentPartChar = (ch: string): boolean => isWordCharCode(ch.charCodeAt(0)) || ch === '$';
const isTrailingCommentAt = (text: string, pos: number, limit: number, notificationProse: boolean): boolean =>
  pos < limit && ((text[pos] === '/' && text[pos + 1] === '/') || (!notificationProse && text[pos] === '#'));

function scanJsBlockComment(
  text: string, pos: number, curLineStart: number, curLineEnd: number, notificationProse: boolean, state?: AssignmentScanState, searchLimit = text.length,
): RawLiteralScan & { readonly lineStart: number } {
  if (state !== undefined && pos >= state.unclosedBlockCommentFrom) {
    return { closed: false, end: curLineEnd, lineStart: curLineStart, closeLineEnd: curLineEnd, stoppedAtDigestBoundary: -1 };
  }
  let i = pos + 2, ls = curLineStart, le = curLineEnd, stoppedAtDigestBoundary = -1;
  while (i < searchLimit) {
    if (i >= le) {
      const nextStart = nextLineStartAt(text, le);
      if (nextStart >= searchLimit) break;
      const nextEnd = Math.min(searchLimit, lineEndAt(text, nextStart));
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = le; break; }
      i = nextStart; ls = nextStart; le = nextEnd; continue;
    }
    if (text[i] === '*' && i + 1 < le && text[i + 1] === '/') return { closed: true, end: i + 2, lineStart: ls, closeLineEnd: le, stoppedAtDigestBoundary: -1 };
    i += 1;
  }
  if (stoppedAtDigestBoundary === -1 && searchLimit === text.length && state !== undefined) {
    state.unclosedBlockCommentFrom = Math.min(state.unclosedBlockCommentFrom, pos);
  }
  return { closed: false, end: stoppedAtDigestBoundary !== -1 ? stoppedAtDigestBoundary : curLineEnd, lineStart: stoppedAtDigestBoundary !== -1 ? ls : curLineStart, closeLineEnd: stoppedAtDigestBoundary !== -1 ? le : curLineEnd, stoppedAtDigestBoundary };
}

/** Scan a single-line JS regex literal `/.../flags`; returns `end > 0`, `-1` for unclosed `[`, or `-2` for no closing `/`. */
function scanJsRegexLiteralEnd(text: string, slashPos: number, lineEnd: number, noRightBracket: boolean): number {
  let inClass = false;
  for (let i = slashPos + 1; i < lineEnd; i += 1) {
    const c = text[i]!;
    if (c === '\\') { i += 1; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') { if (noRightBracket) return -1; inClass = true; continue; }
    if (c === '/') {
      let end = i + 1;
      while (end < lineEnd && ((text.charCodeAt(end) >= 65 && text.charCodeAt(end) <= 90) || (text.charCodeAt(end) >= 97 && text.charCodeAt(end) <= 122))) end += 1;
      return end;
    }
  }
  return inClass ? -1 : -2;
}

interface JsLexState { regexAllowed: boolean; afterDot: boolean; noSlashLineEnd: number; noRBracketLineEnd: number; }

const isJsSpaceChar = (ch: string): boolean => ch === ' ' || ch === '\t' || (ch.charCodeAt(0) >= 128 && /\s/.test(ch));
const isJsIdentStartChar = (ch: string): boolean => isIdentStartChar(ch) || (ch.charCodeAt(0) >= 128 && !/\s/.test(ch));
const isJsIdentPartChar = (ch: string): boolean => isIdentPartChar(ch) || (ch.charCodeAt(0) >= 128 && !/\s/.test(ch));

function stepJsExprToken(
  text: string, i: number, ls: number, le: number, searchLimit: number, notificationProse: boolean,
  lex: JsLexState, inTemplateExpr: boolean, state?: AssignmentScanState,
): { readonly next: number; readonly ls: number; readonly le: number; readonly stop: number; readonly broken: boolean } {
  const ch = text[i]!, lineLimit = Math.min(searchLimit, le);
  const ok = (next: number, nls = ls, nle = le) => ({ next, ls: nls, le: nle, stop: -1, broken: false });
  if (ch === '/') {
    if (i + 1 < lineLimit && text[i + 1] === '/' && (inTemplateExpr || i === ls || text[i - 1] !== ':' || (i >= ls + 2 && !isIdentPartChar(text[i - 2]!)))) return ok(lineLimit);
    if (i + 1 < lineLimit && text[i + 1] === '*') {
      const bc = scanJsBlockComment(text, i, ls, lineLimit, notificationProse, state, searchLimit);
      return bc.closed ? ok(bc.end, bc.lineStart, bc.closeLineEnd) : { next: i, ls: bc.lineStart, le: bc.closeLineEnd, stop: bc.stoppedAtDigestBoundary, broken: true };
    }
    lex.afterDot = false;
    if (lex.regexAllowed && lex.noSlashLineEnd !== le) {
      const rEnd = scanJsRegexLiteralEnd(text, i, lineLimit, lex.noRBracketLineEnd === le);
      if (rEnd > 0) { lex.regexAllowed = false; return ok(rEnd); }
      if (rEnd === -1) lex.noRBracketLineEnd = le; else lex.noSlashLineEnd = le;
    }
    lex.regexAllowed = true; return ok(i + 1);
  }
  if (ch === '.') { lex.afterDot = text[i + 1] !== '.'; lex.regexAllowed = !lex.afterDot; return ok(i + 1); }
  if (ch === '#' && i + 1 < lineLimit && isJsIdentStartChar(text[i + 1]!)) {
    let j = i + 2; while (j < lineLimit && isJsIdentPartChar(text[j]!)) j += 1;
    lex.regexAllowed = false; lex.afterDot = false; return ok(j);
  }
  if (isJsIdentStartChar(ch)) {
    let j = i + 1; while (j < lineLimit && isJsIdentPartChar(text[j]!)) j += 1;
    lex.regexAllowed = !lex.afterDot && REGEX_BEFORE_KEYWORDS.has(text.slice(i, j)); lex.afterDot = false; return ok(j);
  }
  if (ch >= '0' && ch <= '9') {
    let j = i + 1; while (j < lineLimit && (isIdentPartChar(text[j]!) || text[j] === '.')) j += 1;
    lex.regexAllowed = false; lex.afterDot = false; return ok(j);
  }
  lex.afterDot = false;
  if (ch === ')' || ch === ']' || ch === '}') { lex.regexAllowed = false; return ok(i + 1); }
  if ((ch === '+' && text[i + 1] === '+') || (ch === '-' && text[i + 1] === '-')) return ok(i + 2);
  lex.regexAllowed = true; return ok(i + 1);
}

function scanTemplateLiteralSpan(
  text: string, quoteStart: number, headerLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan & { readonly sawExpr: boolean } {
  const searchLimit = state !== undefined && quoteStart >= state.unclosedBacktickFrom ? lineEnd : text.length;
  let closeLineStart = headerLineStart, closeLineEnd = lineEnd, stoppedAtDigestBoundary = -1, exprQuote: '"' | "'" | null = null, i = quoteStart + 1, sawExpr = false;
  const lex: JsLexState = { regexAllowed: true, afterDot: false, noSlashLineEnd: -1, noRBracketLineEnd: -1 }, exprBraces: number[] = [];
  while (i < searchLimit) {
    const ch = text[i]!;
    if (ch === '\n' || ch === '\r') {
      exprQuote = null;
      const nextStart = ch === '\r' && text[i + 1] === '\n' ? i + 2 : i + 1, nextEnd = lineEndAt(text, nextStart);
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = i; break; }
      closeLineStart = nextStart; closeLineEnd = nextEnd; i = nextStart; continue;
    }
    if (exprBraces.length > 0) {
      if (exprQuote !== null) {
        if (ch === '\\' && i + 1 < searchLimit) {
          if (text[i + 1] === '\n' || text[i + 1] === '\r') {
            const nextStart = text[i + 1] === '\r' && text[i + 2] === '\n' ? i + 3 : i + 2, nextEnd = lineEndAt(text, nextStart);
            if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = i + 1; break; }
            closeLineStart = nextStart; closeLineEnd = nextEnd; i = nextStart; continue;
          }
          i += 2; continue;
        }
        if (ch === exprQuote) { exprQuote = null; lex.regexAllowed = false; lex.afterDot = false; }
        i += 1; continue;
      }
      if (exprBraces[exprBraces.length - 1] === -1) {
        if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 2; continue; }
        if (ch === '$' && text[i + 1] === '{') { exprBraces.push(1); lex.regexAllowed = true; lex.afterDot = false; i += 2; continue; }
        if (ch === '`') { exprBraces.pop(); lex.regexAllowed = false; lex.afterDot = false; }
        i += 1; continue;
      }
      if (isJsSpaceChar(ch)) { i += 1; continue; }
      if (ch === '"' || ch === "'") { exprQuote = ch; lex.afterDot = false; i += 1; continue; }
      if (ch === '`') { exprBraces.push(-1); lex.afterDot = false; i += 1; continue; }
      if (ch === '{') { exprBraces[exprBraces.length - 1] = exprBraces[exprBraces.length - 1]! + 1; lex.regexAllowed = true; lex.afterDot = false; i += 1; continue; }
      if (ch === '}') {
        const d = exprBraces[exprBraces.length - 1]! - 1;
        if (d === 0) exprBraces.pop(); else { exprBraces[exprBraces.length - 1] = d; lex.regexAllowed = false; }
        lex.afterDot = false; i += 1; continue;
      }
      const step = stepJsExprToken(text, i, closeLineStart, closeLineEnd, searchLimit, notificationProse, lex, true, state);
      closeLineStart = step.ls; closeLineEnd = step.le;
      if (step.broken) { stoppedAtDigestBoundary = step.stop; break; }
      i = step.next; continue;
    }
    if (ch === '\\' && i + 1 < searchLimit && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 2; continue; }
    if (ch === '$' && text[i + 1] === '{') { sawExpr = true; exprBraces.push(1); lex.regexAllowed = true; lex.afterDot = false; i += 2; continue; }
    if (ch === '`') return { closed: true, end: i + 1, closeLineEnd, stoppedAtDigestBoundary: -1, sawExpr };
    i += 1;
  }
  if (!sawExpr && stoppedAtDigestBoundary === -1 && searchLimit === text.length && state !== undefined) state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, quoteStart + 1);
  return { closed: false, end: stoppedAtDigestBoundary !== -1 ? stoppedAtDigestBoundary : lineEnd, closeLineEnd: stoppedAtDigestBoundary !== -1 ? closeLineEnd : lineEnd, stoppedAtDigestBoundary, sawExpr };
}

function scanSingleOrDoubleQuotedSpan(
  text: string, quoteStart: number, quote: '"' | "'" | '`', lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan {
  const isTriple = quote !== '`' && text[quoteStart + 1] === quote && text[quoteStart + 2] === quote;
  let closeLineEnd = lineEnd, stoppedAtDigestBoundary = -1;
  if (!isTriple && !notificationProse && quote !== '`') {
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

function scanBacktickLiteralSpan(
  text: string, quoteStart: number, headerLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan {
  const scanned = scanTemplateLiteralSpan(text, quoteStart, headerLineStart, lineEnd, notificationProse, state);
  return !scanned.closed && scanned.stoppedAtDigestBoundary === -1 && scanned.sawExpr
    ? scanSingleOrDoubleQuotedSpan(text, quoteStart, '`', lineEnd, notificationProse, state)
    : scanned;
}

function scanBalancedGroupSpan(
  text: string, start: number, openCh: '(' | '[', headerLineStart: number, lineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): RawLiteralScan {
  const closeCh = openCh === '(' ? ')' : ']';
  const unclosedFrom = state === undefined ? Infinity : (openCh === '(' ? state.unclosedParenFrom : state.unclosedBracketFrom);
  if (start >= unclosedFrom) return { closed: false, end: lineEnd, closeLineEnd: lineEnd, stoppedAtDigestBoundary: -1 };
  let depth = 1, i = start + 1, curLineStart = headerLineStart, curLineEnd = lineEnd, stoppedAtDigestBoundary = -1;
  const lex: JsLexState = { regexAllowed: true, afterDot: false, noSlashLineEnd: -1, noRBracketLineEnd: -1 };
  while (i < text.length && depth > 0) {
    if (i >= curLineEnd) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      if (nextStart >= text.length) break;
      const nextEnd = lineEndAt(text, nextStart);
      if (notificationProse && isDigestBoundaryLine(text, nextStart, nextEnd)) { stoppedAtDigestBoundary = curLineEnd; break; }
      i = nextStart; curLineStart = nextStart; curLineEnd = nextEnd; continue;
    }
    const ch = text[i]!;
    if (isJsSpaceChar(ch)) { i += 1; continue; }
    if (ch === '"' || ch === "'" || ch === '`') {
      const lit = ch === '`'
        ? scanBacktickLiteralSpan(text, i, curLineStart, curLineEnd, notificationProse, state)
        : scanSingleOrDoubleQuotedSpan(text, i, ch, curLineEnd, notificationProse, state);
      if (lit.stoppedAtDigestBoundary !== -1) { stoppedAtDigestBoundary = lit.stoppedAtDigestBoundary; break; }
      i = lit.closed ? lit.end : Math.max(lit.end, i + 1);
      if (lit.closeLineEnd !== curLineEnd) { curLineEnd = lit.closed ? lit.closeLineEnd : lineEndAt(text, i); curLineStart = lineStartAt(text, i); }
      lex.regexAllowed = false; lex.afterDot = false; continue;
    }
    if (ch === '#' && (i === curLineStart || text[i - 1] === ' ' || text[i - 1] === '\t')) { i = curLineEnd; continue; }
    if (ch === openCh) { depth += 1; lex.regexAllowed = true; lex.afterDot = false; i += 1; continue; }
    if (ch === closeCh) {
      depth -= 1; i += 1;
      if (depth === 0) return { closed: true, end: i, closeLineEnd: curLineEnd, stoppedAtDigestBoundary: -1 };
      lex.regexAllowed = false; lex.afterDot = false; continue;
    }
    const step = stepJsExprToken(text, i, curLineStart, curLineEnd, text.length, notificationProse, lex, false, state);
    curLineStart = step.ls; curLineEnd = step.le;
    if (step.broken) { stoppedAtDigestBoundary = step.stop; break; }
    i = step.next;
  }
  if (stoppedAtDigestBoundary === -1 && state !== undefined) {
    if (openCh === '(') state.unclosedParenFrom = Math.min(state.unclosedParenFrom, start + 1);
    else state.unclosedBracketFrom = Math.min(state.unclosedBracketFrom, start + 1);
  }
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

function skipInlineSpacesAndComments(
  text: string, pos: number, curLineStart: number, curLineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): CodeLinePos {
  let i = pos, ls = curLineStart, le = curLineEnd, skippedComment = false;
  for (;;) {
    i = skipHorizontalSpaces(text, i, le);
    if (i + 1 < le && text[i] === '/' && text[i + 1] === '*') {
      const bc = scanJsBlockComment(text, i, ls, le, notificationProse, state);
      if (!bc.closed) return { pos: i, lineStart: bc.lineStart, lineEnd: bc.closeLineEnd, unclosedComment: true, skippedComment: true };
      i = bc.end; ls = bc.lineStart; le = bc.closeLineEnd; skippedComment = true;
      continue;
    }
    return { pos: i, lineStart: ls, lineEnd: le, unclosedComment: false, skippedComment };
  }
}

function advanceToNextCodeLine(
  text: string, fromLineEnd: number, skipBlank: boolean, notificationProse: boolean, state?: AssignmentScanState,
): CodeLinePos | null {
  const firstStart = nextLineStartAt(text, fromLineEnd);
  if (firstStart >= text.length) return null;
  if (state !== undefined && state.skipCacheBlank === skipBlank && firstStart >= state.skipCacheFrom && firstStart < state.skipCacheUntil) return state.skipCacheResult;
  const cache = (from: number, until: number, res: CodeLinePos | null): CodeLinePos | null => {
    if (state !== undefined && from < until) { state.skipCacheFrom = from; state.skipCacheUntil = until; state.skipCacheBlank = skipBlank; state.skipCacheResult = res; }
    return res;
  };
  let le = fromLineEnd, cacheFrom = firstStart;
  while (le < text.length) {
    const ls = nextLineStartAt(text, le);
    if (ls >= text.length) break;
    const nextLe = lineEndAt(text, ls);
    if (notificationProse && isDigestBoundaryLine(text, ls, nextLe)) return cache(cacheFrom, ls, null);
    const skipped = skipInlineSpacesAndComments(text, ls, ls, nextLe, notificationProse, state);
    if (skipped.unclosedComment) return skipped;
    if (skipped.pos >= skipped.lineEnd) {
      if (!skipBlank && !skipped.skippedComment) return null;
      if (skipped.lineStart > ls) cacheFrom = nextLineStartAt(text, skipped.lineEnd);
      le = skipped.lineEnd; continue;
    }
    if (isTrailingCommentAt(text, skipped.pos, skipped.lineEnd, notificationProse)) {
      if (skipped.lineStart > ls) cacheFrom = nextLineStartAt(text, skipped.lineEnd);
      le = skipped.lineEnd; continue;
    }
    return cache(cacheFrom, ls, skipped);
  }
  return cache(cacheFrom, text.length, null);
}

function scanPostfixAccess(
  text: string, pos: number, curLineStart: number, curLineEnd: number, notificationProse: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly lineStart: number; readonly lineEnd: number; readonly isMethodCall: boolean } | null {
  if (pos >= curLineEnd) return null;
  const opt = text[pos] === '?' && pos + 1 < curLineEnd && text[pos + 1] === '.';
  const p = opt ? pos + 2 : pos;
  if (opt ? (p < curLineEnd && isJsIdentStartChar(text[p]!)) : (text[p] === '.' && p + 1 < curLineEnd && isJsIdentStartChar(text[p + 1]!))) {
    let mEnd = opt ? p + 1 : p + 2;
    while (mEnd < curLineEnd && isJsIdentPartChar(text[mEnd]!)) mEnd += 1;
    if (mEnd < curLineEnd && text[mEnd] === '(') {
      const call = scanBalancedGroupSpan(text, mEnd, '(', curLineStart, curLineEnd, notificationProse, state);
      return call.closed ? { end: call.end, lineStart: call.closeLineEnd === curLineEnd ? curLineStart : lineStartAt(text, call.end), lineEnd: call.closeLineEnd, isMethodCall: true } : null;
    }
    return { end: mEnd, lineStart: curLineStart, lineEnd: curLineEnd, isMethodCall: false };
  }
  if (p < curLineEnd && (text[p] === '[' || (opt && text[p] === '('))) {
    const open = text[p] as '(' | '[';
    const sub = scanBalancedGroupSpan(text, p, open, curLineStart, curLineEnd, notificationProse, state);
    if (!sub.closed) return null;
    let end = sub.end, le = sub.closeLineEnd, ls = le === curLineEnd ? curLineStart : lineStartAt(text, end);
    if (open === '[' && end < le && text[end] === '(') {
      const call = scanBalancedGroupSpan(text, end, '(', ls, le, notificationProse, state);
      if (call.closed) { end = call.end; if (call.closeLineEnd !== le) { le = call.closeLineEnd; ls = lineStartAt(text, end); } }
    }
    return { end, lineStart: ls, lineEnd: le, isMethodCall: open === '(' };
  }
  return null;
}

const isAdjacentQuotedLiteralStart = (text: string, pos: number, lineEnd: number): boolean =>
  pos < lineEnd && (text[pos] === '"' || text[pos] === "'" || pythonStringPrefixLength(text, pos, lineEnd) > 0);

const isStringOrGroupStartAt = (text: string, pos: number, lineEnd: number): boolean =>
  pos < lineEnd && (text[pos] === '`' || text[pos] === '(' || (text[pos] === '$' && pos + 1 < lineEnd && text[pos + 1] === '(') || isAdjacentQuotedLiteralStart(text, pos, lineEnd));

const isValidCodeOperandDelimiter = (text: string, i: number, lineEnd: number): boolean => {
  const c = text[i]!;
  return ' \t;,)]}+%#'.includes(c) || (c === '\\' && i + 1 === lineEnd)
    || (c === '/' && (text[i + 1] === '/' || text[i + 1] === '*'))
    || (c === '?' && text[i + 1] === '?') || (c === '|' && text[i + 1] === '|') || (c === '&' && text[i + 1] === '&');
};

function scanConcatOperand(
  text: string, pos: number, curLineStart: number, lineEnd: number, notificationProse: boolean, strict: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number; readonly hasCodeSignal: boolean } | null {
  if (pos >= lineEnd) return null;
  let pPos = pos, unary = false;
  if (strict && '!~+-'.includes(text[pPos]!) && text[pPos + 1] !== text[pPos]) {
    const nextP = skipHorizontalSpaces(text, pPos + 1, lineEnd);
    if (nextP < lineEnd) { pPos = nextP; unary = true; }
  }
  const ch = text[pPos]!;
  if (ch === '/' && (text[pPos + 1] === '/' || text[pPos + 1] === '*')) return null;
  if (ch === '$' && pPos + 1 < lineEnd && text[pPos + 1] === '(' && state !== undefined) {
    const substEnd = scanBalancedCommandSubst(text, pPos, null, state, curLineStart, lineEnd);
    if (substEnd !== -1) return { end: substEnd, closeLineEnd: substEnd <= lineEnd ? lineEnd : lineEndAt(text, substEnd), hasCodeSignal: true };
    if (strict) return null;
  }
  if (ch === '(') {
    const p = scanBalancedGroupSpan(text, pPos, '(', curLineStart, lineEnd, notificationProse, state);
    return !strict || p.closed ? { end: p.end, closeLineEnd: p.closeLineEnd, hasCodeSignal: true } : null;
  }
  const pyPrefix = pythonStringPrefixLength(text, pPos, lineEnd);
  const qCh = text[pPos + pyPrefix];
  if (qCh === '"' || qCh === "'") {
    const lit = scanSingleOrDoubleQuotedSpan(text, pPos + pyPrefix, qCh, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd, hasCodeSignal: true };
  }
  if (pyPrefix === 0 && ch === '`') {
    const lit = scanBacktickLiteralSpan(text, pPos, curLineStart, lineEnd, notificationProse, state);
    return { end: lit.end, closeLineEnd: lit.closeLineEnd, hasCodeSignal: true };
  }
  if (!strict) {
    let i = pPos, curEnd = lineEnd, curStart = curLineStart;
    while (i < curEnd) {
      const c = text[i]!;
      if (c === '(' || c === '[') {
        const p = scanBalancedGroupSpan(text, i, c, curStart, curEnd, notificationProse, state);
        if (p.closed || c === '(') { i = p.end; if (p.closeLineEnd !== curEnd) { curEnd = p.closeLineEnd; curStart = lineStartAt(text, i); } continue; }
      }
      if (isValidCodeOperandDelimiter(text, i, curEnd)) break;
      i += 1;
    }
    return i > pPos ? { end: i, closeLineEnd: curEnd, hasCodeSignal: true } : null;
  }
  if (ch >= '0' && ch <= '9') {
    let i = pPos + 1;
    while (i < lineEnd && (isIdentPartChar(text[i]!) || (text[i] === '.' && i + 1 < lineEnd && text[i + 1]! >= '0' && text[i + 1]! <= '9'))) i += 1;
    return i < lineEnd && !isValidCodeOperandDelimiter(text, i, lineEnd) ? null : { end: i, closeLineEnd: lineEnd, hasCodeSignal: unary };
  }
  if (!isIdentStartChar(ch)) return null;
  let i = pPos + 1, curEnd = lineEnd, curStart = curLineStart, hasCodeSignal = unary;
  while (i < curEnd && isIdentPartChar(text[i]!)) i += 1;
  while (i < curEnd) {
    const c = text[i]!;
    if (c === '.') {
      if (i + 1 >= curEnd || !isIdentStartChar(text[i + 1]!)) return null;
      i += 2;
      while (i < curEnd && isIdentPartChar(text[i]!)) i += 1;
      continue;
    }
    if (c === '(' || c === '[') {
      const p = scanBalancedGroupSpan(text, i, c, curStart, curEnd, notificationProse, state);
      if (!p.closed) return null;
      i = p.end; if (p.closeLineEnd !== curEnd) { curEnd = p.closeLineEnd; curStart = lineStartAt(text, i); } hasCodeSignal = true;
      continue;
    }
    break;
  }
  return i < curEnd && !isValidCodeOperandDelimiter(text, i, curEnd) ? null : { end: i, closeLineEnd: curEnd, hasCodeSignal };
}

interface ConcatChainResult { readonly end: number; readonly closeLineEnd: number; readonly crossedLine: boolean; readonly endedAtBoundary: boolean; }

function isStrictContinuationBoundary(text: string, pos: number, lineEnd: number, notificationProse: boolean, isMarkdownPlus: boolean): boolean {
  if (!isQuotedValueBoundary(text, pos, lineEnd, notificationProse, 0)) return false;
  if (!isMarkdownPlus) return true;
  let k = skipHorizontalSpaces(text, pos, lineEnd);
  if (k >= lineEnd || text[k] === ';') return true;
  while (k < lineEnd && ',)]}'.includes(text[k]!)) k += 1;
  const tail = skipHorizontalSpaces(text, k, lineEnd);
  return tail >= lineEnd || text[tail] === ';' || isTrailingCommentAt(text, tail, lineEnd, notificationProse);
}

/** Validate a speculative next-line continuation cleanly before committing so prose `+` list items never widen into digest scans. */
function validateContinuationLineTail(
  text: string, startEnd: number, startLineStart: number, startLineEnd: number, initialHasCodeSignal: boolean,
  isMarkdownPlus: boolean, headerIndent: number, notificationProse: boolean, established: boolean, allowLookahead: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number } | null {
  let curEnd = startEnd, curLineStart = startLineStart, curLineEnd = startLineEnd, hasCodeSignal = initialHasCodeSignal;
  for (;;) {
    const sp = skipInlineSpacesAndComments(text, curEnd, curLineStart, curLineEnd, notificationProse, state);
    if (sp.unclosedComment) return null;
    const after = sp.pos;
    if (sp.skippedComment) { curEnd = after; curLineStart = sp.lineStart; curLineEnd = sp.lineEnd; hasCodeSignal = true; }
    const endsWithBackslash = after + 1 === curLineEnd && text[after] === '\\';
    if (after >= curLineEnd || isTrailingCommentAt(text, after, curLineEnd, notificationProse) || endsWithBackslash) {
      if (endsWithBackslash) {
        const nl = advanceToNextCodeLine(text, curLineEnd, true, notificationProse, state);
        if (nl === null || nl.unclosedComment) return null;
        const nOpLen = matchConcatOperatorAt(text, nl.pos, nl.lineEnd, !notificationProse);
        const nPos = nOpLen > 0 ? skipHorizontalSpaces(text, nl.pos + nOpLen, nl.lineEnd) : nl.pos;
        if (!allowLookahead) return hasCodeSignal && isStringOrGroupStartAt(text, nPos, nl.lineEnd) ? { end: curEnd, closeLineEnd: curLineEnd } : null;
        const nOp = scanConcatOperand(text, nPos, nl.lineStart, nl.lineEnd, notificationProse, true, state);
        if (nOp === null) return null;
        return validateContinuationLineTail(text, nOp.end, nOp.closeLineEnd === nl.lineEnd ? nl.lineStart : lineStartAt(text, nOp.end), nOp.closeLineEnd, hasCodeSignal || nOp.hasCodeSignal, isMarkdownPlus && !hasCodeSignal && nOpLen === 0, headerIndent, notificationProse, established, false, state);
      }
      if (!isMarkdownPlus || hasCodeSignal) return { end: curEnd, closeLineEnd: curLineEnd };
      if (!allowLookahead || curLineEnd >= text.length) return null;
      const nl = advanceToNextCodeLine(text, curLineEnd, established, notificationProse, state);
      return nl === null || nl.unclosedComment ? null : scanNextLineLeadingContinuation(text, nl.pos, nl.lineStart, nl.lineEnd, headerIndent, notificationProse, established, true, false, state);
    }
    if ((!isMarkdownPlus || hasCodeSignal) && isStrictContinuationBoundary(text, curEnd, curLineEnd, notificationProse, isMarkdownPlus)) return { end: curEnd, closeLineEnd: curLineEnd };
    const post = scanPostfixAccess(text, after, curLineStart, curLineEnd, notificationProse, state);
    if (post !== null) { curEnd = post.end; curLineStart = post.lineStart; curLineEnd = post.lineEnd; hasCodeSignal = true; continue; }
    if (isAdjacentQuotedLiteralStart(text, after, curLineEnd)) {
      const op = scanConcatOperand(text, after, curLineStart, curLineEnd, notificationProse, true, state);
      if (op === null) return null;
      curEnd = op.end; if (op.closeLineEnd !== curLineEnd) { curLineEnd = op.closeLineEnd; curLineStart = lineStartAt(text, curEnd); } hasCodeSignal = true; continue;
    }
    const opLen = matchConcatOperatorAt(text, after, curLineEnd, !notificationProse);
    if (opLen > 0) {
      const rhsSp = skipInlineSpacesAndComments(text, after + opLen, curLineStart, curLineEnd, notificationProse, state);
      if (rhsSp.unclosedComment) return null;
      const rhsPos = rhsSp.pos, rhsStart = rhsSp.lineStart, rhsEnd = rhsSp.lineEnd;
      if (rhsPos >= rhsEnd || isTrailingCommentAt(text, rhsPos, rhsEnd, notificationProse) || (rhsPos + 1 === rhsEnd && text[rhsPos] === '\\')) {
        const nl = advanceToNextCodeLine(text, rhsEnd, true, notificationProse, state);
        if (nl === null || nl.unclosedComment) return null;
        if (!allowLookahead) return hasCodeSignal && isStringOrGroupStartAt(text, nl.pos, nl.lineEnd) ? { end: curEnd, closeLineEnd: curLineEnd } : null;
        const nOp = scanConcatOperand(text, nl.pos, nl.lineStart, nl.lineEnd, notificationProse, true, state);
        if (nOp === null) return null;
        return validateContinuationLineTail(text, nOp.end, nOp.closeLineEnd === nl.lineEnd ? nl.lineStart : lineStartAt(text, nOp.end), nOp.closeLineEnd, hasCodeSignal || nOp.hasCodeSignal, false, headerIndent, notificationProse, true, false, state);
      }
      const op = scanConcatOperand(text, rhsPos, rhsStart, rhsEnd, notificationProse, true, state);
      if (op === null) return null;
      curEnd = op.end; curLineStart = op.closeLineEnd === rhsEnd ? rhsStart : lineStartAt(text, curEnd); curLineEnd = op.closeLineEnd; hasCodeSignal = true; continue;
    }
    return null;
  }
}

function scanNextLineLeadingContinuation(
  text: string, leadPos: number, ls: number, le: number, headerIndent: number,
  notificationProse: boolean, established: boolean, hasCodeEvidence: boolean, allowLookahead: boolean, state?: AssignmentScanState,
): { readonly end: number; readonly closeLineEnd: number } | null {
  if (!established && allowLookahead && state !== undefined && state.failedContNextStart === leadPos && state.failedContHeaderIndent === headerIndent && state.failedContCode === hasCodeEvidence) return null;
  let result: { readonly end: number; readonly closeLineEnd: number } | null = null;
  const leadOpLen = matchConcatOperatorAt(text, leadPos, le, false), requireHeader = !established && !hasCodeEvidence;
  if (leadOpLen > 0) {
    if (!(requireHeader && text[leadPos] === '+' && leadPos + 1 < le && (text[leadPos + 1] === ' ' || text[leadPos + 1] === '\t'))) {
      const rhsSp = skipInlineSpacesAndComments(text, leadPos + leadOpLen, ls, le, notificationProse, state);
      const op = rhsSp.unclosedComment ? null : scanConcatOperand(text, rhsSp.pos, rhsSp.lineStart, rhsSp.lineEnd, notificationProse, true, state);
      if (op !== null) {
        const isMarkdownPlus = !established && notificationProse && text[leadPos] === '+';
        result = validateContinuationLineTail(text, op.end, op.closeLineEnd === rhsSp.lineEnd ? rhsSp.lineStart : lineStartAt(text, op.end), op.closeLineEnd, op.hasCodeSignal || rhsSp.skippedComment, isMarkdownPlus, headerIndent, notificationProse, established, allowLookahead, state);
      }
    }
  } else if (leadPos < le && (text[leadPos] === '.' || text[leadPos] === '[' || (text[leadPos] === '?' && text[leadPos + 1] === '.')) && !(requireHeader && text[leadPos] === '[')) {
    const post = scanPostfixAccess(text, leadPos, ls, le, notificationProse, state);
    if (post !== null && (!requireHeader || post.isMethodCall)) {
      const requireCode = !established && notificationProse && !post.isMethodCall;
      result = validateContinuationLineTail(text, post.end, post.lineStart, post.lineEnd, !requireCode, requireCode, headerIndent, notificationProse, established, allowLookahead, state);
    }
  }
  if (result === null && !established && allowLookahead && state !== undefined) {
    state.failedContNextStart = leadPos; state.failedContHeaderIndent = headerIndent; state.failedContCode = hasCodeEvidence;
  }
  return result;
}

function isProseListBulletLine(text: string, leadPos: number, lineEnd: number): boolean {
  const ch = text[leadPos];
  if (leadPos + 1 >= lineEnd || !'+-*>'.includes(ch!) || (text[leadPos + 1] !== ' ' && text[leadPos + 1] !== '\t')) return false;
  const wordStart = skipHorizontalSpaces(text, leadPos + 1, lineEnd);
  if (wordStart >= lineEnd || !isIdentStartChar(text[wordStart]!)) return false;
  let i = wordStart + 1; while (i < lineEnd && isIdentPartChar(text[i]!)) i += 1;
  const afterWord = skipHorizontalSpaces(text, i, lineEnd);
  if (afterWord === i || afterWord >= lineEnd || !isIdentStartChar(text[afterWord]!)) return false;
  let trimmedEnd = lineEnd;
  while (trimmedEnd > wordStart && (text[trimmedEnd - 1] === ' ' || text[trimmedEnd - 1] === '\t')) trimmedEnd -= 1;
  if (trimmedEnd > wordStart && text[trimmedEnd - 1] === ';') return false;
  for (let k = wordStart; k < trimmedEnd; k += 1) if ('"\'`([?:=+|&%<>*/\\'.includes(text[k]!)) return false;
  return true;
}

function isNextLineJsContinuationStart(text: string, pos: number, lineEnd: number, notificationProse: boolean, inCodeFence: boolean): boolean {
  if (pos >= lineEnd || (notificationProse && !inCodeFence && isProseListBulletLine(text, pos, lineEnd))) return false;
  if (matchConcatOperatorAt(text, pos, lineEnd, false) > 0) return true;
  const ch = text[pos]!, next = pos + 1 < lineEnd ? text[pos + 1]! : '';
  if ((ch === '.' && next !== '' && isJsIdentStartChar(next)) || (ch === '?' && next === '.')) return true;
  if (ch === '[' || ch === '(' || ch === '?' || (ch === '`' && !(next === '`' && text[pos + 2] === '`'))) return true;
  if (ch === '-' && next !== '-') return true;
  if (ch === '*') {
    if (next === '*' && notificationProse && !inCodeFence) {
      const rest = text.slice(pos + 2, lineEnd);
      if (text[pos + 2] === '*' || (rest.includes('**') && !/[?"'`(;]/.test(rest))) return false;
    }
    return true;
  }
  if ((ch === '/' && next !== '/' && next !== '*') || (ch === '<' && !text.startsWith('<!--', pos)) || ch === '>' || ch === '^' || ch === '|' || ch === '&' || ((ch === '=' || ch === '!') && next === '=')) return true;
  return (text.startsWith('in', pos) && (pos + 2 >= lineEnd || ' \t('.includes(text[pos + 2]!)))
    || (text.startsWith('instanceof', pos) && (pos + 10 >= lineEnd || ' \t('.includes(text[pos + 10]!)));
}

/** Extend a structured expression across Python/JS adjacent strings, `+`/`??`/`||`/`%`/`or`, `\\\r?\n`, and `.prop`/`.method(...)`/`[...]` in O(N). */
function extendConcatenationChain(
  text: string, initialEnd: number, headerLineStart: number, headerLineEnd: number, initialLineEnd: number,
  notificationProse: boolean, openInlineCodeTicks: number, state?: AssignmentScanState,
): ConcatChainResult | null {
  let end = initialEnd, curLineEnd = initialLineEnd, curLineStart = initialLineEnd === headerLineEnd ? headerLineStart : lineStartAt(text, initialEnd);
  let extended = false, forceUnbounded = false, cachedHeaderIndent = -1;
  const inCodeFence = isInsideCodeFenceAt(text, headerLineStart, state);
  const hasCodeEvidence = inCodeFence || CODE_ASSIGNMENT_HEADER_PATTERN.test(text.slice(headerLineStart, headerLineEnd));
  const getHeaderIndent = (): number => {
    if (cachedHeaderIndent < 0) cachedHeaderIndent = headerIndentWidth(text, headerLineStart, headerLineEnd, notificationProse);
    return cachedHeaderIndent;
  };
  for (;;) {
    const sp = skipInlineSpacesAndComments(text, end, curLineStart, curLineEnd, notificationProse, state);
    if (sp.unclosedComment) {
      if (extended || sp.pos > end) { forceUnbounded = true; curLineEnd = sp.lineEnd; extended = true; }
      break;
    }
    const next = sp.pos, nextLs = sp.lineStart, nextLe = sp.lineEnd;
    // 1. Postfix property/method/subscript access (`.format(...)`, `?.concat(...)`, `.length`, `[0]`)
    const post = scanPostfixAccess(text, next, nextLs, nextLe, notificationProse, state);
    if (post !== null) { end = post.end; curLineStart = post.lineStart; curLineEnd = post.lineEnd; extended = true; continue; }
    // 2. Same-line trailing backslash continuation (`'a' \\\n  'b'` or `'a' \\\n  + 'b'`)
    if (next + 1 === nextLe && text[next] === '\\' && nextLe < text.length) {
      const nl = advanceToNextCodeLine(text, nextLe, true, notificationProse, state);
      if (nl !== null) {
        if (nl.unclosedComment) { forceUnbounded = true; end = Math.max(end, nl.pos); curLineEnd = nl.lineEnd; extended = true; break; }
        let opPos = nl.pos, opLs = nl.lineStart, opLe = nl.lineEnd;
        const opLen = matchConcatOperatorAt(text, opPos, opLe);
        if (opLen > 0) {
          const afterOp = skipInlineSpacesAndComments(text, opPos + opLen, opLs, opLe, notificationProse, state);
          if (afterOp.unclosedComment) { forceUnbounded = true; end = Math.max(end, afterOp.pos); curLineEnd = afterOp.lineEnd; extended = true; break; }
          opPos = afterOp.pos; opLs = afterOp.lineStart; opLe = afterOp.lineEnd;
        }
        const op = scanConcatOperand(text, opPos, opLs, opLe, notificationProse, false, state);
        if (op !== null) { end = op.end; curLineStart = op.closeLineEnd === opLe ? opLs : lineStartAt(text, end); curLineEnd = op.closeLineEnd; extended = true; continue; }
      }
    }
    // 3. Same-line adjacent Python quoted string literal (`'prefix' 'value'`; never backtick)
    if (next < nextLe && isAdjacentQuotedLiteralStart(text, next, nextLe)) {
      const op = scanConcatOperand(text, next, nextLs, nextLe, notificationProse, false, state);
      if (op !== null) { end = op.end; curLineStart = op.closeLineEnd === nextLe ? nextLs : lineStartAt(text, end); curLineEnd = op.closeLineEnd; extended = true; continue; }
    }
    // 4. Same-line binary operator (`+`, `??`, `||`, `%`, `&&`, `or`), with operand on same or next code line
    const opLen = matchConcatOperatorAt(text, next, nextLe);
    if (opLen > 0) {
      const afterOp = skipInlineSpacesAndComments(text, next + opLen, nextLs, nextLe, notificationProse, state);
      if (afterOp.unclosedComment) { forceUnbounded = true; end = Math.max(end, afterOp.pos); curLineEnd = afterOp.lineEnd; extended = true; break; }
      let rhsPos = afterOp.pos, rhsStart = afterOp.lineStart, rhsEnd = afterOp.lineEnd;
      if ((rhsPos >= rhsEnd || isTrailingCommentAt(text, rhsPos, rhsEnd, notificationProse) || (rhsPos + 1 === rhsEnd && text[rhsPos] === '\\')) && rhsEnd < text.length) {
        const nl = advanceToNextCodeLine(text, rhsEnd, true, notificationProse, state);
        if (nl === null) break;
        if (nl.unclosedComment) { forceUnbounded = true; end = Math.max(end, nl.pos); curLineEnd = nl.lineEnd; extended = true; break; }
        rhsPos = nl.pos; rhsStart = nl.lineStart; rhsEnd = nl.lineEnd;
      }
      const op = scanConcatOperand(text, rhsPos, rhsStart, rhsEnd, notificationProse, false, state);
      if (op !== null) { end = op.end; curLineStart = op.closeLineEnd === rhsEnd ? rhsStart : lineStartAt(text, end); curLineEnd = op.closeLineEnd; extended = true; continue; }
      forceUnbounded = true; end = Math.max(end, rhsPos); curLineEnd = rhsEnd; extended = true; break;
    }
    // 5. Next-line leading binary operator or postfix continuation (`'prefix'\n  + 'value'`), skipping blank/comment lines once established
    if ((next >= nextLe || isTrailingCommentAt(text, next, nextLe, notificationProse)) && nextLe < text.length) {
      let nl: CodeLinePos | null;
      if (extended) {
        nl = advanceToNextCodeLine(text, nextLe, true, notificationProse, state);
      } else {
        const nStart = nextLineStartAt(text, nextLe), nEnd = lineEndAt(text, nStart);
        nl = notificationProse && isDigestBoundaryLine(text, nStart, nEnd) ? null : skipInlineSpacesAndComments(text, nStart, nStart, nEnd, notificationProse, state);
      }
      if (nl !== null) {
        if (nl.unclosedComment) { if (extended) { forceUnbounded = true; end = Math.max(end, nl.pos); curLineEnd = nl.lineEnd; } break; }
        const cont = scanNextLineLeadingContinuation(text, nl.pos, nl.lineStart, nl.lineEnd, getHeaderIndent(), notificationProse, extended, hasCodeEvidence, true, state);
        if (cont !== null) { end = cont.end; curLineStart = cont.closeLineEnd === nl.lineEnd ? nl.lineStart : lineStartAt(text, end); curLineEnd = cont.closeLineEnd; extended = true; continue; }
        if (extended && nl.pos < nl.lineEnd && isNextLineJsContinuationStart(text, nl.pos, nl.lineEnd, notificationProse, inCodeFence)) {
          forceUnbounded = true; end = Math.max(end, nl.pos); curLineEnd = nl.lineEnd; break;
        }
      }
    }
    break;
  }
  if (!extended) return null;
  const crossedLine = curLineEnd > initialLineEnd;
  if (forceUnbounded) return { end, closeLineEnd: curLineEnd, crossedLine, endedAtBoundary: false };
  const endSp = skipInlineSpacesAndComments(text, end, curLineStart, curLineEnd, notificationProse, state);
  if (endSp.unclosedComment) return { end, closeLineEnd: endSp.lineEnd, crossedLine: true, endedAtBoundary: false };
  if (endSp.skippedComment) { end = endSp.pos; curLineEnd = endSp.lineEnd; }
  if (crossedLine && endSp.pos < endSp.lineEnd && text[endSp.pos] === '/' && text[endSp.pos + 1] === '/') {
    end = endSp.lineEnd; curLineEnd = endSp.lineEnd;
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
    ? scanBacktickLiteralSpan(text, quoteStart, headerLineStart, headerLineEnd, notificationProse, state)
    : scanSingleOrDoubleQuotedSpan(text, quoteStart, quote, headerLineEnd, notificationProse, state);
  if (!scanned.closed) {
    let end = scanned.end;
    while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
    return { start, end, value: text.slice(start, end) };
  }
  return finalizeStructuredValue(text, start, scanned.end, headerLineStart, headerLineEnd, scanned.closeLineEnd, notificationProse, openInlineCodeTicks, state, true);
}

function scanClosingInlineCodeAssignment(
  text: string, start: number, afterClose: number, lineEnd: number, notificationProse: boolean, allowQuotedKeys: boolean, state?: AssignmentScanState,
): { readonly start: number; readonly end: number; readonly value: string } {
  const nextPos = skipHorizontalSpaces(text, afterClose, lineEnd);
  if (nextPos >= lineEnd) return { start, end: afterClose, value: '' };
  const scanFrom = (pos: number, lim: number) => { const end = scanUnquotedAssignmentEnd(text, pos, lim, notificationProse); return { start: pos, end, value: text.slice(pos, end) }; };
  if (text.startsWith('<!--', nextPos)) {
    if (state !== undefined && nextPos < state.blockedHtmlCommentUntil) return { start, end: afterClose, value: '' };
    const idx = state !== undefined && nextPos >= state.unclosedHtmlCommentFrom ? -1 : text.indexOf('-->', nextPos + 4);
    if (idx === -1) {
      if (state !== undefined) state.unclosedHtmlCommentFrom = Math.min(state.unclosedHtmlCommentFrom, nextPos);
    } else {
      let hitBoundary = false;
      for (let lc = nextLineStartAt(text, lineEnd); lc <= idx && lc < text.length;) {
        const le = lineEndAt(text, lc);
        if (notificationProse && isDigestBoundaryLine(text, lc, le)) {
          hitBoundary = true;
          if (state !== undefined) state.blockedHtmlCommentUntil = Math.max(state.blockedHtmlCommentUntil, lc);
          break;
        }
        lc = nextLineStartAt(text, le);
      }
      if (!hitBoundary) {
        const afterComment = idx + 3, commentLineEnd = lineEndAt(text, afterComment), valStart = skipHorizontalSpaces(text, afterComment, commentLineEnd);
        return valStart < commentLineEnd ? scanFrom(valStart, commentLineEnd) : { start, end: afterComment, value: '' };
      }
    }
  }
  if (text[nextPos] === ';') {
    const afterSemi = skipHorizontalSpaces(text, nextPos + 1, lineEnd);
    return afterSemi < lineEnd && (text[afterSemi] === '`' || text[afterSemi] === '"' || text[afterSemi] === "'" || (nextPos === afterClose && afterSemi === nextPos + 1))
      ? scanFrom(afterSemi, lineEnd) : { start, end: afterClose, value: '' };
  }
  if (text[nextPos] === '`' || text[nextPos] === '"' || text[nextPos] === "'") return scanFrom(nextPos, lineEnd);
  if (nextPos === afterClose) return isStandaloneClosingPunct(text, nextPos, lineEnd) ? { start, end: afterClose, value: '' } : scanFrom(nextPos, lineEnd);
  return allowQuotedKeys && nextPos > afterClose ? scanFrom(nextPos, lineEnd) : { start, end: afterClose, value: '' };
}

function trailingConcatOpIndex(text: string, start: number, end: number): number {
  let limit = end, quote: '"' | "'" | '`' | null = null;
  while (limit > start && (text[limit - 1] === ' ' || text[limit - 1] === '\t')) limit -= 1;
  for (let i = start; i < limit; i += 1) {
    const c = text[i]!;
    if (quote !== null) { if (c === '\\' && i + 1 < limit) i += 1; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '/' && i + 1 < limit && text[i + 1] === '/' && (i === start || text[i - 1] !== ':')) { limit = i; break; }
    if (c === '/' && i + 1 < limit && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      if (close === -1 || close + 2 > limit) break;
      if (close + 2 === limit) { limit = i; break; }
      i = close + 1;
    }
  }
  while (limit > start && (text[limit - 1] === ' ' || text[limit - 1] === '\t')) limit -= 1;
  if (limit <= start) return -1;
  const last = text[limit - 1]!, prev = limit - start >= 2 ? text[limit - 2]! : '';
  if ((last === '?' && prev === '?') || (last === '|' && prev === '|') || (last === '&' && prev === '&')) return limit - 2;
  return ((last === '+' && prev !== '+') || last === '%') ? limit - 1 : -1;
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
      return scanClosingInlineCodeAssignment(text, start, closeEnd, lineEnd, notificationProse, allowQuotedKeys, state);
    }
  }
  const openTicks = openInlineCodeTicksAt(text, headerLineStart, start, state);
  if (first === '$' && start + 1 < lineEnd && text[start + 1] === '(' && state !== undefined) {
    const substEnd = scanBalancedCommandSubst(text, start, null, state, headerLineStart, lineEnd);
    if (substEnd !== -1) {
      return finalizeStructuredValue(text, start, substEnd, headerLineStart, lineEnd, substEnd <= lineEnd ? lineEnd : lineEndAt(text, substEnd), notificationProse, openTicks, state, false);
    }
  }
  if (first === '(') {
    const paren = scanBalancedGroupSpan(text, start, '(', headerLineStart, lineEnd, notificationProse, state);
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
      const trailingOpIdx = trailingConcatOpIndex(text, start, end);
      if (trailingOpIdx !== -1 || end >= endLineEnd) {
        const tailAnchor = trailingOpIdx !== -1 ? trailingOpIdx : end;
        const chain = extendConcatenationChain(text, tailAnchor, headerLineStart, lineEnd, endLineEnd, notificationProse, openTicks, state);
        if (chain !== null && chain.crossedLine) {
          end = chain.endedAtBoundary
            ? chain.end
            : (notificationProse ? scanUntilDigestBoundaryEnd(text, start, chain.closeLineEnd) : scanUnquotedAssignmentEnd(text, chain.end, chain.closeLineEnd, false));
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
  lineStart: number,
  lineEnd: number,
  outerQuote: '"' | "'" | null,
  quoteIndex: CurlQuoteIndex,
  substCache: CommandSubstCache,
  openMarkdownTicks: number,
  scopeLimit = text.length,
  consumeUnquotedSubst = true,
  getQuoteIndexFn?: (pos: number, curLineEnd: number, outerQuote: '"' | "'" | null) => CurlQuoteIndex,
): { readonly end: number; readonly lineStart: number; readonly lineEnd: number; readonly quoteIndex: CurlQuoteIndex; readonly sawSubst: boolean; readonly sawQuote: boolean } {
  let quote: '"' | "'" | null = null;
  let escapedQuote: '"' | "'" | null = null;
  let curLineStart = lineStart;
  let curLineEnd = Math.min(lineEnd, scopeLimit);
  let curQuoteIndex = quoteIndex;
  let sawSubst = false;
  let sawQuote = false;
  let i = start;
  const syncLineAt = (pos: number): void => {
    if (pos <= curLineEnd) return;
    if (pos >= substCache.lastLineStart && pos <= substCache.lastLineEnd) {
      curLineStart = substCache.lastLineStart;
      curLineEnd = Math.min(substCache.lastLineEnd, scopeLimit);
    } else {
      curLineStart = lineStartAt(text, pos);
      const fullEnd = lineEndAt(text, pos);
      substCache.lastLineStart = curLineStart; substCache.lastLineEnd = fullEnd;
      curLineEnd = Math.min(fullEnd, scopeLimit);
    }
    curQuoteIndex = getQuoteIndexFn !== undefined ? getQuoteIndexFn(pos, curLineEnd, outerQuote) : buildCurlQuoteIndex(text, pos, curLineEnd, outerQuote);
  };
  const tryContinueLine = (): 'continued' | 'boundary' | 'none' => {
    if (i + 1 !== curLineEnd || curLineEnd >= scopeLimit) return 'none';
    const nextStart = nextLineStartAt(text, curLineEnd);
    if (nextStart >= scopeLimit) return 'none';
    const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
    if (isDigestBoundaryLine(text, nextStart, nextEnd)) return 'boundary';
    curLineStart = nextStart;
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
          const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd);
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
            const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd);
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
        sawQuote = true;
        i += 2;
        continue;
      }
      if (ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
        if (!consumeUnquotedSubst) break;
        sawSubst = true;
        const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd);
        if (substEnd !== -1) { i = substEnd; syncLineAt(i); continue; }
        while (i < curLineEnd && !isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) i += 1;
        break;
      }
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, curLineEnd, outerQuote, openMarkdownTicks);
        if (bt === null) break;
        sawSubst = true; i = bt.end;
        if (bt.lineEnd !== curLineEnd) { curLineStart = lineStartAt(text, i); curLineEnd = bt.lineEnd; curQuoteIndex = buildCurlQuoteIndex(text, i, curLineEnd, outerQuote); }
        continue;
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
        sawQuote = true;
        i += 1;
        continue;
      }
      if (ch === ' ' || ch === '\t' || ch === ';' || ch === '|' || ch === '&' || ch === ')') {
        break;
      }
      i += 1;
    }
    if (quote === "'" && i === curLineEnd && curLineEnd < scopeLimit) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      if (nextStart >= scopeLimit) break;
      const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
      if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
      curLineStart = nextStart;
      curLineEnd = nextEnd;
      curQuoteIndex = buildCurlQuoteIndex(text, nextStart, curLineEnd, outerQuote);
      i = nextStart;
      continue;
    }
    break;
  }
  return { end: i, lineStart: curLineStart, lineEnd: curLineEnd, quoteIndex: curQuoteIndex, sawSubst, sawQuote };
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
  let shortScanIdx = 1;
  let shortAuthFlagIdx = -1;
  const shouldStopEarly = (): boolean => {
    if (!forCurlFlagOnly || decoded.length === 0) return false;
    if (decoded[0] !== '-') return true;
    if (decoded.length >= 2 && decoded[1] === '-') {
      if (decoded.length > CURL_MAX_LONG_FLAG_PREFIX && !CURL_VALUE_LONG_FLAGS.some(flag => decoded.startsWith(`${flag}=`))) {
        return true;
      }
      // Once we have enough decoded value characters to rule out absent placeholders, stop.
      return decoded.length > 128;
    }
    // Keep scanning no-arg short flags past 128 chars; enforce the value cutoff only after an auth flag.
    while (shortAuthFlagIdx === -1 && shortScanIdx < decoded.length) {
      const c = decoded[shortScanIdx]!;
      if (c === 'u' || c === 'U' || c === 'b') shortAuthFlagIdx = shortScanIdx;
      else if (!CURL_NOARG_SHORT_FLAG_CHAR.test(c)) return true;
      shortScanIdx += 1;
    }
    return shortAuthFlagIdx !== -1 && decoded.length - (shortAuthFlagIdx + 1) > 128;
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
  const substCache: CommandSubstCache = { substEnd: new Map<number, number>(), unclosedSubstFrom: Infinity, lastLineStart: -1, lastLineEnd: -1 };
  const inlineCodeState: InlineCodeLineState = { backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0 };
  const spans: Array<readonly [number, number]> = [];
  let quoteLineStart = 0;
  let quoteLineEnd = -1;
  let quotePos = 0;
  let activeQuote: '"' | "'" | null = null;
  let cachedLineEnd = -1, cachedNullIndex: CurlQuoteIndex | null = null, cachedDoubleIndex: CurlQuoteIndex | null = null, cachedSingleIndex: CurlQuoteIndex | null = null;
  const getQuoteIndex = (pos: number, curLineEnd: number, outerQuote: '"' | "'" | null): CurlQuoteIndex => {
    if (curLineEnd !== cachedLineEnd) { cachedLineEnd = curLineEnd; cachedNullIndex = cachedDoubleIndex = cachedSingleIndex = null; }
    const existing = outerQuote === null ? cachedNullIndex : (outerQuote === '"' ? cachedDoubleIndex : cachedSingleIndex);
    if (existing !== null && pos < existing.scopeEnd) return existing;
    const built = buildCurlQuoteIndex(text, pos, curLineEnd, outerQuote);
    if (outerQuote === null) cachedNullIndex = built; else if (outerQuote === '"') cachedDoubleIndex = built; else cachedSingleIndex = built;
    return built;
  };
  const curlPositions: Array<readonly [number, number]> = [];
  let match: RegExpExecArray | null;
  while ((match = curl.exec(text)) !== null) curlPositions.push([match.index, match[0].length]);
  if (curlPositions.length === 0) return;
  let outerEnd = 0;
  const substStack: Array<readonly [number, number, boolean]> = [];
  for (const [matchIndex, matchLen] of curlPositions) {
    while (substStack.length > 0 && substStack[substStack.length - 1]![1] <= matchIndex) substStack.pop();
    const topSubst = substStack.length > 0 && substStack[substStack.length - 1]![0] <= matchIndex ? substStack[substStack.length - 1]! : null;
    const inSubst = topSubst !== null;
    if (!inSubst && matchIndex < outerEnd) continue;
    const scopeLimit = topSubst !== null && topSubst[2] ? topSubst[1] : text.length;
    let i = matchIndex + matchLen;
    if (matchIndex > quoteLineEnd || matchIndex < quoteLineStart) {
      quoteLineStart = lineStartAt(text, matchIndex);
      quoteLineEnd = lineEndAt(text, matchIndex);
      quotePos = quoteLineStart;
      activeQuote = null;
    }
    let lineStart = quoteLineStart;
    let lineEnd = Math.min(quoteLineEnd, scopeLimit);
    while (quotePos < matchIndex) {
      const qch = text[quotePos]!;
      if (qch === '\\' && quotePos + 1 < matchIndex && activeQuote !== "'") {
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
    const openMarkdownTicks = openInlineCodeTicksAt(text, quoteLineStart, matchIndex, inlineCodeState);
    let quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
    const foundSubsts: Array<readonly [number, number, boolean]> = [];
    const openSubstEnds: number[] = [];
    while (i < lineEnd || (openSubstEnds.length > 0 && lineEnd < openSubstEnds[openSubstEnds.length - 1]!)) {
      while (openSubstEnds.length > 0 && i >= openSubstEnds[openSubstEnds.length - 1]!) openSubstEnds.pop();
      if (i >= lineEnd) {
        if (openSubstEnds.length === 0 || lineEnd >= scopeLimit) break;
        const nextStart = nextLineStartAt(text, lineEnd);
        if (nextStart >= scopeLimit || nextStart >= openSubstEnds[openSubstEnds.length - 1]!) { openSubstEnds.length = 0; break; }
        const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
        if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
        i = nextStart; lineStart = nextStart; lineEnd = nextEnd; quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
        continue;
      }
      while (i < lineEnd && (text[i] === ' ' || text[i] === '\t')) i += 1;
      if (i >= lineEnd) continue;
      const ch = text[i]!;
      if (ch === '\\' && i + 1 === lineEnd && lineEnd < scopeLimit) {
        const nextStart = nextLineStartAt(text, lineEnd);
        if (nextStart >= scopeLimit) break;
        const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
        if (isDigestBoundaryLine(text, nextStart, nextEnd)) break;
        i = nextStart; lineStart = nextStart; lineEnd = nextEnd; quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
        continue;
      }
      if (ch === '$' && i + 1 < lineEnd && text[i + 1] === '(') {
        const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, lineStart, lineEnd);
        if (substEnd !== -1) openSubstEnds.push(Math.min(substEnd, scopeLimit));
        i += 2;
        continue;
      }
      if (ch === ')' || ch === ';' || ch === '|' || ch === '&') {
        if (openSubstEnds.length === 0) break;
        if (ch === ')' && i + 1 === openSubstEnds[openSubstEnds.length - 1]!) openSubstEnds.pop();
        i += 1; continue;
      }
      if (ch === '#' && openSubstEnds.length > 0) { i = lineEnd; continue; }
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, lineEnd, outerQuote, openMarkdownTicks);
        if (bt === null) break;
        foundSubsts.push([i, bt.end, false]); i = bt.end;
        if (bt.lineEnd !== lineEnd) { lineStart = lineStartAt(text, i); lineEnd = Math.min(bt.lineEnd, scopeLimit); quoteIndex = getQuoteIndex(i, lineEnd, outerQuote); }
        continue;
      }
      if (isOuterQuoteTerminator(text, i, lineEnd, outerQuote)) break;
      if (outerQuote === null && (ch === '"' || ch === "'") && isUncapturedEnclosingQuote(text, i, lineEnd, ch, quoteIndex)) break;
      if (i >= quoteIndex.scopeEnd) quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
      const tokenStartQuoteIndex = quoteIndex, tokenStartLineEnd = lineEnd;
      const token = scanShellArgEnd(text, i, lineStart, lineEnd, outerQuote, tokenStartQuoteIndex, substCache, openMarkdownTicks, scopeLimit, false, getQuoteIndex);
      lineStart = token.lineStart; lineEnd = token.lineEnd; quoteIndex = token.quoteIndex;
      if (token.end <= i) { i += 1; continue; }
      const word = decodeShellWord(text, i, token.end, outerQuote, tokenStartQuoteIndex, tokenStartLineEnd, true);
      const matched = matchCurlAuthFlag(word.decoded, word.rawOffsets);
      const atInlineSubst = token.end + 1 < lineEnd && text[token.end] === '$' && text[token.end + 1] === '(';
      const inlineSubstStart = atInlineSubst
        ? (matched?.kind === 'inline' ? matched.valueStart : (matched === null && CURL_VALUE_LONG_FLAGS.some(flag => word.decoded === `${flag}=`) ? token.end : -1))
        : -1;
      if (inlineSubstStart !== -1) {
        const ext = scanShellArgEnd(text, token.end, lineStart, lineEnd, outerQuote, quoteIndex, substCache, openMarkdownTicks, scopeLimit, true, getQuoteIndex);
        lineStart = ext.lineStart; lineEnd = ext.lineEnd; quoteIndex = ext.quoteIndex; i = ext.end;
        if (ext.end > inlineSubstStart) spans.push([inlineSubstStart, ext.end]);
        continue;
      }
      if (matched !== null) {
        if (matched.kind === 'inline') {
          i = token.end;
          if (matched.decodedValue.length > 0 && !ABSENT_ASSIGNMENT_VALUE.test(matched.decodedValue)) spans.push([matched.valueStart, token.end]);
          continue;
        }
        const nextVal = advanceCurlValueStart(text, token.end, lineEnd);
        if (nextVal.lineEnd !== lineEnd) { lineStart = lineStartAt(text, nextVal.valueStart); lineEnd = Math.min(nextVal.lineEnd, scopeLimit); quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote); }
        if (nextVal.valueStart < lineEnd) {
          const valCh = text[nextVal.valueStart]!;
          if (
            valCh === ';' || valCh === '|' || valCh === '&' || valCh === ')'
            || isOuterQuoteTerminator(text, nextVal.valueStart, lineEnd, outerQuote)
            || (valCh === '`' && scanBalancedBacktickSubst(text, nextVal.valueStart, lineEnd, outerQuote, openMarkdownTicks) === null)
          ) {
            i = nextVal.valueStart; continue;
          }
          if (nextVal.valueStart >= quoteIndex.scopeEnd) quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote);
          const valStartQuoteIndex = quoteIndex, valStartLineEnd = lineEnd;
          const val = scanShellArgEnd(text, nextVal.valueStart, lineStart, lineEnd, outerQuote, valStartQuoteIndex, substCache, openMarkdownTicks, scopeLimit, true, getQuoteIndex);
          lineStart = val.lineStart; lineEnd = val.lineEnd; quoteIndex = val.quoteIndex; i = val.end;
          if (val.end > nextVal.valueStart) {
            const isSubstVal = val.sawSubst && ((text[nextVal.valueStart] === '$' && text[nextVal.valueStart + 1] === '(') || text[nextVal.valueStart] === '`');
            if (isSubstVal) spans.push([nextVal.valueStart, val.end]);
            else {
              const decodedVal = decodeShellWord(text, nextVal.valueStart, val.end, outerQuote, valStartQuoteIndex, valStartLineEnd).decoded;
              if (decodedVal.length > 0 && !ABSENT_ASSIGNMENT_VALUE.test(decodedVal)) spans.push([nextVal.valueStart, val.end]);
            }
          }
          continue;
        }
        i = nextVal.valueStart;
        continue;
      }
      if (token.sawSubst || token.sawQuote) {
        const firstCh = text[i]!, lastCh = text[token.end - 1]!;
        let subStart = i, subEnd = token.end;
        if ((firstCh === '"' || firstCh === "'") && lastCh === firstCh && token.end - i >= 2) { subStart = i + 1; subEnd = token.end - 1; }
        else if (firstCh === '\\' && (text[i + 1] === '"' || text[i + 1] === "'") && token.end - i >= 4 && text[token.end - 2] === '\\' && lastCh === text[i + 1]) { subStart = i + 2; subEnd = token.end - 2; }
        else if (token.sawQuote && (lastCh === '"' || lastCh === "'")) subEnd = token.end - 1;
        foundSubsts.push([subStart, subEnd, !token.sawSubst]);
      }
      i = token.end;
    }
    if (!inSubst && i > outerEnd) outerEnd = i;
    const parentEnd = topSubst !== null ? topSubst[1] : text.length;
    for (let k = foundSubsts.length - 1; k >= 0; k -= 1) {
      const [s, e, bounded] = foundSubsts[k]!;
      const clampedE = Math.min(e, parentEnd);
      if (clampedE - s >= 5) substStack.push([s, clampedE, bounded]);
    }
  }
  if (spans.length === 0) return;
  if (spans.length > 1) spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let [curStart, curEnd] = spans[0]!;
  for (let k = 1; k < spans.length; k += 1) {
    const [nextStart, nextEnd] = spans[k]!;
    if (nextStart <= curEnd) { if (nextEnd > curEnd) curEnd = nextEnd; }
    else { if (onSecret(curStart, curEnd) === false) return; curStart = nextStart; curEnd = nextEnd; }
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
  const state = createAssignmentScanState(text);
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
  visitSecretAssignments(text, buildAssignmentHeaderRegex(options), { caseInsensitiveKeys: options.caseInsensitiveKeys === true, allowQuotedKeys: options.allowQuotedKeys === true, notificationProse: options.notificationProse === true }, (valueStart, valueEnd) => {
    out += text.slice(cursor, valueStart);
    out += '[REDACTED]';
    cursor = valueEnd;
  });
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
  visitSecretAssignments(text, new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g'), { caseInsensitiveKeys: false, allowQuotedKeys: false, notificationProse: false }, () => {
    found = true;
    return false;
  });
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
