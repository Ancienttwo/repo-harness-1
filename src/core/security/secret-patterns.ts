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
const buildSubscriptAssignPattern = (k: string): string => `\\[[ \\t]*(?:"${k}"|'${k}'|\`${k}\`)[ \\t]*\\]\\s*=(?!=)`;
const SECRET_ASSIGNMENT_HEADER = new RegExp(`(?:(?<!\\w)${SECRET_ASSIGNMENT_BARE_DEFAULT}\\s*[:=]|${buildSubscriptAssignPattern(SECRET_ASSIGNMENT_BARE_DEFAULT)})[ \\t]*`, 'g');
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
const CURL_VALUE_LONG_FLAG_EQ = CURL_VALUE_LONG_FLAGS.map(f => `${f}=`);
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
    compiled = new RegExp(`(?:${emphasisAfterColon}|${backtickAfterColon}|${wrappedBeforeColon}|${subscriptAssign}|${bareAssign})[ \\t]*`, caseInsensitive ? 'gi' : 'g');
  }
  ASSIGNMENT_HEADER_CACHE.set(cacheKey, compiled);
  return new RegExp(compiled.source, compiled.flags);
}

const isWordCharCode = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
const isAssignmentKeyChar = (c: number, ci: boolean): boolean => (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || (ci && ((c >= 97 && c <= 122) || c === 45));

/** Single O(N) scan for assignment keys split by odd-backslash shell line continuations (`PASS\\\nWORD=...`), rejecting even `\\`, blank lines, and digest boundaries. */
function findSplitContinuationAssignments(text: string, ci: boolean, allowQuoted: boolean, prose: boolean): readonly { readonly index: number; readonly valueStart: number }[] {
  if (!text.includes('\\\n') && !text.includes('\\\r\n')) return [];
  const contAt = (p: number): number => {
    if (text[p] !== '\\') return 0;
    let b = p + 1; while (b < text.length && text[b] === '\\') b += 1;
    const nl = (b - p) % 2 === 1 ? (text[b] === '\n' ? 1 : (text[b] === '\r' && text[b + 1] === '\n' ? 2 : 0)) : 0;
    if (nl === 0) return 0;
    const ns = b + nl, ne = lineEndAt(text, ns);
    return ns === ne || (prose && isDigestBoundaryLine(text, ns, ne)) ? 0 : (b - p) + nl;
  };
  const matches: Array<{ readonly index: number; readonly valueStart: number }> = [];
  for (let i = 0; i < text.length;) {
    if (!isAssignmentKeyChar(text.charCodeAt(i), ci) || (i > 0 && (ci ? isAssignmentKeyChar(text.charCodeAt(i - 1), true) : isWordCharCode(text.charCodeAt(i - 1))))) { i += 1; continue; }
    let j = i, decoded = '', sawCont = false;
    while (j < text.length) {
      if (isAssignmentKeyChar(text.charCodeAt(j), ci)) { decoded += text[j]!; j += 1; continue; }
      const c = contAt(j); if (c > 0) { sawCont = true; j += c; continue; } break;
    }
    const keyEnd = j;
    if (allowQuoted && i > 0 && '*`~_"\''.includes(text[i - 1]!)) for (let w = 0; w < 8 && j < text.length && '*`~_"\''.includes(text[j]!); w += 1) j += 1;
    while (j < text.length) {
      if (text[j] === ' ' || text[j] === '\t') { j += 1; continue; }
      const c = contAt(j); if (c > 0) { sawCont = true; j += c; continue; } break;
    }
    if (sawCont && (text[j] === '=' || text[j] === ':') && isSecretAssignmentKey(decoded, ci)) {
      j = skipHorizontalSpaces(text, j + 1, text.length); matches.push({ index: i, valueStart: j }); i = j; continue;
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

function scanUnquotedAssignmentEnd(text: string, start: number, lineEnd: number, notificationProse = false, fenceLimit = text.length): number {
  let limit = Math.min(lineEnd, fenceLimit);
  if (!notificationProse) {
    let prevUnescapedSpace = false;
    let quote: '"' | "'" | '`' | null = null;
    for (let i = start; i < limit; i += 1) {
      const ch = text[i];
      if (ch === '\\' && i + 1 < limit) {
        i += 1;
        prevUnescapedSpace = false;
        continue;
      }
      if (ch === '\\' && i + 1 === limit && quote !== "'" && limit < fenceLimit) {
        const nextStart = nextLineStartAt(text, limit);
        if (nextStart >= fenceLimit) break;
        i = nextStart - 1;
        limit = Math.min(lineEndAt(text, nextStart), fenceLimit);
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
        break;
      }
      prevUnescapedSpace = ch === ' ' || ch === '\t';
    }
  } else {
    let curStart = start;
    let curLineEnd = limit;
    while (curLineEnd < fenceLimit && endsWithUnescapedBackslash(text, curStart, curLineEnd)) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      if (nextStart >= fenceLimit) break;
      const nextEnd = Math.min(lineEndAt(text, nextStart), fenceLimit);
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

const isStandaloneClosingPunct = (text: string, pos: number, le: number): boolean => {
  let k = pos; while (k < le && '*~_'.includes(text[k]!)) k += 1; while (k < le && '.,)]}?!'.includes(text[k]!)) k += 1;
  return k > pos && (k >= le || text[k] === ' ' || text[k] === '\t' || text[k] === ';');
};

/**
 * True only when a closed quoted assignment value terminates at a structural boundary
 * (end of line, `;`, a contiguous run of `, ) ] }` followed by end of line / horizontal whitespace / `;`,
 * a matching closing Markdown inline-code backtick run followed by EOL, standalone closing punctuation,
 * or separated non-quoted/non-concat prose, or in non-prose mode a whitespace-preceded `#` comment).
 */
function isQuotedValueBoundary(text: string, afterQuote: number, lineEnd: number, notificationProse = false, openInlineCodeTicks = 0): boolean {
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
  if (notificationProse && openInlineCodeTicks > 0 && ch === '`') {
    let runEnd = next; while (runEnd < lineEnd && text[runEnd] === '`') runEnd += 1;
    if (runEnd - next === openInlineCodeTicks) {
      const afterTicks = skipHorizontalSpaces(text, runEnd, lineEnd);
      if (afterTicks >= lineEnd) return true;
      if (afterTicks === runEnd) {
        if (isStandaloneClosingPunct(text, runEnd, lineEnd)) return true;
        if (text[runEnd] === ';') { const a = skipHorizontalSpaces(text, runEnd + 1, lineEnd); return a >= lineEnd || (a > runEnd + 1 && !'`"\''.includes(text[a]!) && !text.startsWith('<!--', a)); }
        return false;
      }
      return !'`"\'+'.includes(text[afterTicks]!) && !text.startsWith('<!--', afterTicks);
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

function headerIndentWidth(
  text: string,
  lineStart: number,
  lineEnd: number,
  notificationProse: boolean,
): number {
  if (notificationProse) {
    const prefix = DIGEST_FIELD_PREFIX.exec(text.slice(lineStart, lineEnd));
    if (prefix !== null) {
      return lineIndentWidth(text, lineStart + prefix[0].length, lineEnd);
    }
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

interface FenceTrackState {
  readonly hasFences: boolean;
  fenceScanPos: number;
  fenceChar: '' | '`' | '~';
  fenceLen: number;
  fenceContainerIndent: number;
  fenceInfo: string;
  fenceCloseLineStart: number;
  readonly listIndents: number[];
}
interface CommandSubstCache { readonly substEnd: Map<number, number>; unclosedSubstFrom: number; lastLineStart: number; lastLineEnd: number; }
interface InlineCodeLineState { readonly hasBackticks: boolean; backtickLineStart: number; backtickPos: number; openInlineCodeTicks: number; }
interface AssignmentScanState extends CommandSubstCache, InlineCodeLineState, FenceTrackState {
  unclosedDoubleFrom: number; unclosedSingleFrom: number; unclosedBacktickFrom: number;
  unclosedTripleDoubleFrom: number; unclosedTripleSingleFrom: number; unclosedParenFrom: number;
  unclosedBlockCommentFrom: number; unclosedHtmlCommentFrom: number; blockedHtmlCommentUntil: number; htmlCommentCloseIdx: number;
  codeHeaderLineStart: number; codeHeaderResult: boolean;
}
const createFenceTrackState = (text: string): FenceTrackState => ({
  hasFences: text.includes('```') || text.includes('~~~'), fenceScanPos: 0, fenceChar: '', fenceLen: 0, fenceContainerIndent: 0, fenceInfo: '', fenceCloseLineStart: -1, listIndents: [],
});
const createAssignmentScanState = (text: string): AssignmentScanState => ({
  ...createFenceTrackState(text),
  unclosedDoubleFrom: Infinity, unclosedSingleFrom: Infinity, unclosedBacktickFrom: Infinity,
  unclosedTripleDoubleFrom: Infinity, unclosedTripleSingleFrom: Infinity, unclosedParenFrom: Infinity,
  unclosedBlockCommentFrom: Infinity, unclosedHtmlCommentFrom: Infinity, blockedHtmlCommentUntil: -1, htmlCommentCloseIdx: -1,
  codeHeaderLineStart: -1, codeHeaderResult: false,
  substEnd: new Map<number, number>(), unclosedSubstFrom: Infinity, lastLineStart: -1, lastLineEnd: -1, hasBackticks: text.includes('`'), backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0,
});
const CODE_ASSIGNMENT_HEADER_PATTERN = /^[ \t]*(?:(?:export[ \t]+)?(?:const|let|var|local|readonly|final|static|public|private|protected|return)[ \t]|[A-Za-z_$][A-Za-z0-9_$.]*(?:\[[^\r\n\]]+\]|\.[A-Za-z_$][A-Za-z0-9_$]*)[ \t]*=(?!=))/;
const JS_ASSIGNMENT_HEADER_PATTERN = /^[ \t]*(?:(?:export[ \t]+)?(?:const|let|var)[ \t]|process\.env[ \t]*\[)/;
const JS_FENCE_LANGS = new Set(['js', 'ts', 'jsx', 'tsx', 'javascript', 'typescript', 'mjs', 'cjs']);
const SHELL_FENCE_LANGS = new Set(['sh', 'bash', 'zsh', 'shell', 'fish', 'ksh', 'ash', 'dash', 'console', 'terminal', 'shellsession']);
const skipHorizontalSpaces = (text: string, pos: number, limit: number): number => { let i = pos; while (i < limit && (text[i] === ' ' || text[i] === '\t')) i += 1; return i; };
const skipSpacesOnly = (text: string, pos: number, limit: number): number => { let i = pos; while (i < limit && text[i] === ' ') i += 1; return i; };
const isAsciiLetter = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isEnglishContractionAt = (text: string, p: number, ls: number, le: number): boolean =>
  p > ls && p + 1 < le && isAsciiLetter(text.charCodeAt(p - 1)) && /^(?:s|t|m|d|re|ve|ll)(?![A-Za-z])/i.test(text.slice(p + 1, Math.min(le, p + 4)));
const isMarkdownHeadingLine = (text: string, ls: number, le: number): boolean => { let i = skipHorizontalSpaces(text, ls, le), h = 0; while (i < le && text[i] === '#' && h < 7) { i += 1; h += 1; } return h >= 1 && h <= 6 && (i >= le || text[i] === ' ' || text[i] === '\t'); };
const pyPrefixLen = (text: string, p: number, le: number): number => /^(?:[rbuf]|r[bf]|[bf]r)(?=["'])/i.exec(text.slice(p, Math.min(le, p + 3)))?.[0].length ?? 0;

const isJsIdentStart = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
const JS_CALL_OR_MEMBER_PATTERN = /^(?:(?:new|await|typeof|void)[ \t]+)?[A-Za-z_$][A-Za-z0-9_$]*(?:(?:(?:\?\.|\.)[A-Za-z_$][A-Za-z0-9_$]*)+(?:[ \t]*\()?|(?:\?\.)?[ \t]*\(|[ \t]*;)|^\d+(?:\.\d+)?[ \t]*(?:;|\/\/|\/\*|$)/;
const MD_LINK_OR_CHECKBOX_PATTERN = /^\[(?:[ xX]\](?:[ \t]|$)|[^\]\r\n"'`][^\]\r\n]*\]\()/;

function listItemContentIndent(text: string, i: number, lEnd: number, ls: number): number {
  let mEnd = -1;
  const ch = text[i]!;
  if ((ch === '-' || ch === '*' || ch === '+') && (i + 1 >= lEnd || text[i + 1] === ' ' || text[i + 1] === '\t')) {
    mEnd = i + 1;
  } else if (ch >= '0' && ch <= '9') {
    let d = i + 1; while (d < lEnd && d - i < 9 && text[d]! >= '0' && text[d]! <= '9') d += 1;
    if (d < lEnd && (text[d] === '.' || text[d] === ')') && (d + 1 >= lEnd || text[d + 1] === ' ' || text[d + 1] === '\t')) mEnd = d + 1;
  }
  if (mEnd === -1) return -1;
  if (mEnd < lEnd && text[mEnd] === '\t') {
    const rest = skipHorizontalSpaces(text, mEnd + 1, lEnd);
    const col = mEnd - ls;
    return rest >= lEnd ? col + 1 : col + (4 - (col % 4));
  }
  const spEnd = skipSpacesOnly(text, mEnd, lEnd), spaces = spEnd - mEnd;
  return spEnd >= lEnd || spaces >= 5 ? (mEnd - ls) + 1 : spEnd - ls;
}

function tryOpenCodeFence(text: string, i: number, lEnd: number, containerIndent: number, state: FenceTrackState): boolean {
  const ch = i < lEnd ? text[i]! : '';
  if (ch !== '`' && ch !== '~') return false;
  let r = i + 1; while (r < lEnd && text[r] === ch) r += 1;
  if (r - i < 3 || (ch === '`' && text.slice(r, lEnd).includes('`'))) return false;
  state.fenceChar = ch; state.fenceLen = r - i; state.fenceContainerIndent = containerIndent;
  const infoStart = skipHorizontalSpaces(text, r, lEnd);
  let infoEnd = infoStart;
  while (infoEnd < lEnd && text[infoEnd] !== ' ' && text[infoEnd] !== '\t') infoEnd += 1;
  state.fenceInfo = text.slice(infoStart, infoEnd).toLowerCase();
  state.fenceCloseLineStart = -1;
  return true;
}

function isInsideCodeFenceAt(text: string, ls: number, state?: FenceTrackState): boolean {
  if (state === undefined || !state.hasFences) return false;
  let pos = state.fenceScanPos;
  while (pos < ls) {
    const lEnd = lineEndAt(text, pos);
    if (state.fenceChar === '') {
      const i = skipSpacesOnly(text, pos, lEnd);
      if (i < lEnd) {
        const isTab = text[i] === '\t', indent = i - pos;
        const visualIndent = isTab ? indent + (4 - (indent % 4)) : indent;
        while (state.listIndents.length > 0 && state.listIndents[state.listIndents.length - 1]! > visualIndent) state.listIndents.pop();
        const containerIndent = state.listIndents.length > 0 ? state.listIndents[state.listIndents.length - 1]! : 0;
        if (!isTab && indent <= containerIndent + 3 && !tryOpenCodeFence(text, i, lEnd, containerIndent, state)) {
          const nextListIndent = listItemContentIndent(text, i, lEnd, pos);
          if (nextListIndent !== -1) {
            state.listIndents.push(nextListIndent);
            const afterItem = pos + nextListIndent;
            if (afterItem < lEnd && text[afterItem] !== '\t') {
              const fi = skipSpacesOnly(text, afterItem, lEnd);
              if (fi - afterItem <= 3) tryOpenCodeFence(text, fi, lEnd, nextListIndent, state);
            }
          }
        }
      }
    } else if (isClosingFenceLine(text, pos, lEnd, state)) {
      state.fenceChar = ''; state.fenceLen = 0; state.fenceContainerIndent = 0; state.fenceInfo = ''; state.fenceCloseLineStart = -1;
    }
    pos = nextLineStartAt(text, lEnd);
  }
  state.fenceScanPos = pos;
  return state.fenceChar !== '';
}

function isClosingFenceLine(text: string, ls: number, le: number, state?: FenceTrackState): boolean {
  if (state === undefined || state.fenceChar === '') return false;
  const i = skipSpacesOnly(text, ls, le);
  if (i >= le || i - ls > state.fenceContainerIndent + 3 || text[i] !== state.fenceChar) return false;
  let r = i + 1; while (r < le && text[r] === state.fenceChar) r += 1;
  return r - i >= state.fenceLen && skipHorizontalSpaces(text, r, le) === le;
}

/** Return the start offset of the active Markdown fence's closing delimiter line (cached O(N)), or `text.length` if outside/unclosed. */
function activeFenceCloseLineStart(text: string, ls: number, state?: FenceTrackState): number {
  if (state === undefined || !state.hasFences || !isInsideCodeFenceAt(text, ls, state)) return text.length;
  if (state.fenceCloseLineStart !== -1) return state.fenceCloseLineStart;
  let pos = ls;
  while (pos < text.length) {
    const lEnd = lineEndAt(text, pos);
    if (isClosingFenceLine(text, pos, lEnd, state)) { state.fenceCloseLineStart = pos; return pos; }
    pos = nextLineStartAt(text, lEnd);
  }
  state.fenceCloseLineStart = text.length;
  return text.length;
}

function fenceContentEnd(text: string, closeLineStart: number): number {
  if (closeLineStart <= 0 || closeLineStart >= text.length) return closeLineStart;
  if (text[closeLineStart - 1] === '\n') return closeLineStart > 1 && text[closeLineStart - 2] === '\r' ? closeLineStart - 2 : closeLineStart - 1;
  return text[closeLineStart - 1] === '\r' ? closeLineStart - 1 : closeLineStart;
}

function boundedFenceEnd(text: string, start: number, curLineEnd: number, closeLineStart: number, prose: boolean): number {
  const limit = fenceContentEnd(text, closeLineStart);
  let end = Math.min(curLineEnd, limit), pos = nextLineStartAt(text, end);
  while (pos < limit) {
    const ne = Math.min(lineEndAt(text, pos), limit);
    if (prose && isDigestBoundaryLine(text, pos, ne)) break;
    end = ne; pos = nextLineStartAt(text, ne);
  }
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
  return end;
}

function hasHeaderCodeEvidence(text: string, ls: number, le: number, state?: AssignmentScanState): boolean {
  if (isInsideCodeFenceAt(text, ls, state)) return true;
  if (state !== undefined && state.codeHeaderLineStart === ls) return state.codeHeaderResult;
  const matched = CODE_ASSIGNMENT_HEADER_PATTERN.test(text.slice(ls, le));
  if (state !== undefined) { state.codeHeaderLineStart = ls; state.codeHeaderResult = matched; }
  return matched;
}

function openInlineCodeTicksAt(text: string, lineStart: number, pos: number, lineEnd: number, state?: InlineCodeLineState, fenceState?: FenceTrackState): number {
  if (state !== undefined && !state.hasBackticks) return 0;
  const fs = fenceState ?? (state !== undefined && 'hasFences' in state ? (state as unknown as FenceTrackState) : undefined);
  if (fs !== undefined && isInsideCodeFenceAt(text, lineStart, fs)) return 0;
  let i = state !== undefined && state.backtickLineStart === lineStart && pos >= state.backtickPos ? state.backtickPos : lineStart;
  let open = i > lineStart && state !== undefined ? state.openInlineCodeTicks : 0;
  while (i < pos) {
    if (open === 0 && text[i] === '\\' && i + 1 < pos && '`"\'\\'.includes(text[i + 1]!)) { i += 2; continue; }
    if (open === 0 && (text[i] === '"' || text[i] === "'")) {
      const q = text[i]!, allowEsc = q === '"' || (i > lineStart && text[i - 1] === '$');
      let k = i + 1;
      while (k < lineEnd) {
        if (allowEsc && text[k] === '\\' && k + 1 < lineEnd) { k += 2; continue; }
        if (text[k] === q) break;
        k += 1;
      }
      if (k < pos && (q === '"' || i === lineStart || !isWordCharCode(text.charCodeAt(i - 1)) || !(isEnglishContractionAt(text, i, lineStart, lineEnd) && isEnglishContractionAt(text, k, lineStart, lineEnd)))) {
        i = k + 1; continue;
      }
    }
    if (text[i] === '`') { let r = i + 1; while (r < pos && text[r] === '`') r += 1; open = open === 0 ? r - i : (r - i === open ? 0 : open); i = r; continue; }
    i += 1;
  }
  if (state !== undefined) { state.backtickLineStart = lineStart; state.backtickPos = pos; state.openInlineCodeTicks = open; }
  return open;
}

function closingInlineCodeSpanEnd(text: string, ls: number, pos: number, le: number, state?: InlineCodeLineState): number {
  if (pos >= le || text[pos] !== '`') return -1;
  let r = pos + 1; while (r < le && text[r] === '`') r += 1;
  const open = openInlineCodeTicksAt(text, ls, pos, le, state);
  if (open <= 0) return -1;
  if (r - pos === open) return r;
  if (r - pos < open) {
    const j = skipHorizontalSpaces(text, r, le);
    if (j < le && text[j] === '`') { let k = j + 1; while (k < le && text[k] === '`') k += 1; if (k - j === open) return k; }
  }
  return -1;
}

function getUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`'): number {
  if (quote === '"') return state.unclosedDoubleFrom;
  if (quote === "'") return state.unclosedSingleFrom;
  return state.unclosedBacktickFrom;
}

function setUnclosedQuoteFrom(state: AssignmentScanState, quote: '"' | "'" | '`', pos: number): void {
  if (quote === '"') state.unclosedDoubleFrom = Math.min(state.unclosedDoubleFrom, pos);
  else if (quote === "'") state.unclosedSingleFrom = Math.min(state.unclosedSingleFrom, pos);
  else state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, pos);
}

function scanNextLineContinuation(
  text: string,
  start: number,
  headerLineStart: number,
  lineEnd: number,
  state?: AssignmentScanState,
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
  const nextTrimmed = text.slice(nextContentStart, nextEnd);
  if (nextIndent <= headerIndent && SIBLING_KEY_LINE_PATTERN.test(nextTrimmed)) {
    return { start, end: start, value: '' };
  }
  const firstLine = scanAssignmentValue(text, nextContentStart, nextStart, nextEnd, true, state);
  const firstChar = text[firstLine.start];
  const closedQuoteOnNextLine = (firstChar === '"' || firstChar === "'" || firstChar === '`')
    && firstLine.value.length >= 2
    && firstLine.value[firstLine.value.length - 1] === firstChar;
  if (
    firstLine.end > nextEnd
    || closedQuoteOnNextLine
    || ABSENT_ASSIGNMENT_VALUE.test(firstLine.value)
    || nextIndent <= headerIndent
  ) {
    return firstLine;
  }
  let end = firstLine.end;
  let pos = nextLineStartAt(text, nextEnd);
  while (pos < text.length) {
    const curEnd = lineEndAt(text, pos);
    if (isDigestBoundaryLine(text, pos, curEnd)) break;
    const curIndent = lineIndentWidth(text, pos, curEnd);
    if (pos + curIndent === curEnd || curIndent <= headerIndent) break;
    if (curIndent <= nextIndent && SIBLING_KEY_LINE_PATTERN.test(text.slice(pos + curIndent, curEnd))) break;
    end = curEnd;
    pos = nextLineStartAt(text, curEnd);
  }
  return end === firstLine.end ? firstLine : { start: firstLine.start, end, value: text.slice(firstLine.start, end) };
}

function scanUntilDigestBoundaryEnd(text: string, start: number, curLineEnd: number, fenceLimit = text.length): number {
  let end = Math.min(curLineEnd, fenceLimit);
  let pos = nextLineStartAt(text, curLineEnd);
  while (pos < fenceLimit) {
    const nextEnd = Math.min(lineEndAt(text, pos), fenceLimit);
    if (isDigestBoundaryLine(text, pos, nextEnd)) break;
    end = nextEnd;
    pos = nextLineStartAt(text, nextEnd);
  }
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
  return end;
}

interface RawLiteralScan { readonly closed: boolean; readonly end: number; readonly closeLineEnd: number; readonly stoppedAtDigestBoundary: number; }

function scanQuotedLiteralSpan(text: string, qs: number, quote: '"' | "'" | '`', le: number, prose: boolean, state?: AssignmentScanState, fenceLimit = text.length, fallbackFenceLimit = fenceLimit): RawLiteralScan {
  const isTriple = quote !== '`' && text[qs + 1] === quote && text[qs + 2] === quote;
  const scanLimit = isTriple || !prose ? fallbackFenceLimit : fenceLimit;
  const openLe = Math.min(le, scanLimit);
  let cle = openLe, stop = -1;
  if (!isTriple && !prose) {
    for (let i = qs + 1; i < cle;) {
      const ch = text[i]!;
      if (ch === '\\') {
        if (i + 1 < cle) { i += 2; continue; }
        if (quote !== "'" && cle < scanLimit) {
          const ns = nextLineStartAt(text, cle);
          if (ns >= scanLimit) { if (scanLimit < text.length) stop = cle; break; }
          i = ns; cle = Math.min(lineEndAt(text, i), scanLimit); continue;
        }
      }
      if (ch === quote) return { closed: true, end: i + 1, closeLineEnd: cle, stoppedAtDigestBoundary: -1 };
      i += 1;
    }
    return { closed: false, end: stop !== -1 ? stop : cle, closeLineEnd: cle, stoppedAtDigestBoundary: stop };
  }
  const uf = scanLimit < text.length || state === undefined ? Infinity : isTriple ? (quote === '"' ? state.unclosedTripleDoubleFrom : state.unclosedTripleSingleFrom) : getUnclosedQuoteFrom(state, quote);
  const lim = qs >= uf ? openLe : Math.min(text.length, scanLimit), ol = isTriple ? 3 : 1;
  let lastLineEnd = openLe;
  for (let i = qs + ol; i < lim; i += 1) {
    const ch = text[i]!;
    if (ch === '\\' && i + 1 < lim && text[i + 1] !== '\n' && text[i + 1] !== '\r') { i += 1; continue; }
    if (ch === quote && (!isTriple || (text[i + 1] === quote && text[i + 2] === quote))) return { closed: true, end: i + ol, closeLineEnd: cle, stoppedAtDigestBoundary: -1 };
    if (ch === '\n' || ch === '\r') {
      const ns = ch === '\r' && text[i + 1] === '\n' ? i + 2 : i + 1;
      if (scanLimit < text.length && ns >= scanLimit) { stop = i; break; }
      const ne = Math.min(lineEndAt(text, ns), scanLimit);
      if (prose && isDigestBoundaryLine(text, ns, ne)) { stop = i; break; }
      cle = ne; if (ns < lim) lastLineEnd = ne; if (ch === '\r' && text[i + 1] === '\n') i += 1;
    }
  }
  if (stop === -1 && lim === text.length && scanLimit === text.length && state !== undefined) {
    if (isTriple) { if (quote === '"') state.unclosedTripleDoubleFrom = Math.min(state.unclosedTripleDoubleFrom, qs + 3); else state.unclosedTripleSingleFrom = Math.min(state.unclosedTripleSingleFrom, qs + 3); }
    else setUnclosedQuoteFrom(state, quote, qs + 1);
  }
  const eofEnd = text.endsWith('\r\n') ? text.length - 2 : (text.endsWith('\n') || text.endsWith('\r') ? text.length - 1 : text.length);
  const fbCap = fallbackFenceLimit < text.length ? fenceContentEnd(text, fallbackFenceLimit) : text.length;
  const fallbackEnd = stop !== -1 ? stop : isTriple ? Math.min(lim < text.length ? eofEnd : lastLineEnd, fbCap) : (quote !== "'" && endsWithUnescapedBackslash(text, qs, openLe) ? Math.min(scanUnquotedAssignmentEnd(text, qs, openLe, prose, fallbackFenceLimit), fbCap) : openLe);
  return { closed: false, end: fallbackEnd, closeLineEnd: stop !== -1 ? cle : isTriple ? fallbackEnd : (fallbackEnd <= openLe ? openLe : lineEndAt(text, fallbackEnd)), stoppedAtDigestBoundary: stop };
}

function scanBalancedParenSpan(text: string, start: number, ls: number, le: number, prose: boolean, state?: AssignmentScanState, fenceLimit = text.length): RawLiteralScan {
  if (fenceLimit === text.length && state !== undefined && start >= state.unclosedParenFrom) return { closed: false, end: le, closeLineEnd: le, stoppedAtDigestBoundary: -1 };
  let depth = 1, i = start + 1, curLs = ls, curLe = Math.min(le, fenceLimit), stop = -1;
  while (i < fenceLimit && depth > 0) {
    if (i >= curLe) {
      const ns = nextLineStartAt(text, curLe);
      if (ns >= fenceLimit) { if (fenceLimit < text.length) stop = curLe; break; }
      const ne = Math.min(lineEndAt(text, ns), fenceLimit); if (prose && isDigestBoundaryLine(text, ns, ne)) { stop = curLe; break; }
      i = curLs = ns; curLe = ne; continue;
    }
    const ch = text[i]!;
    if (ch === '"' || ch === "'" || ch === '`') {
      const lit = scanQuotedLiteralSpan(text, i, ch, curLe, prose, state, fenceLimit);
      if (lit.stoppedAtDigestBoundary !== -1) { stop = lit.stoppedAtDigestBoundary; break; }
      i = lit.closed ? lit.end : Math.max(lit.end, i + 1);
      if (lit.closeLineEnd !== curLe) { curLe = lit.closed ? lit.closeLineEnd : Math.min(lineEndAt(text, i), fenceLimit); curLs = lineStartAt(text, i); }
      continue;
    }
    if ((ch === '#' && (i === curLs || text[i - 1] === ' ' || text[i - 1] === '\t')) || (ch === '/' && text[i + 1] === '/' && (i === curLs || text[i - 1] !== ':'))) { i = curLe; continue; }
    if (ch === '/' && i + 1 < curLe && text[i + 1] === '*') {
      const close = state !== undefined && i >= state.unclosedBlockCommentFrom ? -1 : text.indexOf('*/', i + 2);
      if (close === -1 || close + 2 > fenceLimit) {
        if (close === -1 && state !== undefined) state.unclosedBlockCommentFrom = Math.min(state.unclosedBlockCommentFrom, i);
        if (fenceLimit < text.length) stop = boundedFenceEnd(text, start, curLe, fenceLimit, prose);
        break;
      }
      for (let lc = nextLineStartAt(text, curLe); lc <= close && lc < fenceLimit;) {
        const lEnd = Math.min(lineEndAt(text, lc), fenceLimit); if (prose && isDigestBoundaryLine(text, lc, lEnd)) { stop = lc - (text[lc - 2] === '\r' ? 2 : 1); break; }
        curLs = lc; curLe = lEnd; lc = nextLineStartAt(text, lEnd);
      }
      if (stop !== -1) break; i = close + 2; continue;
    }
    if (ch === '(') depth += 1; else if (ch === ')' && --depth === 0) return { closed: true, end: i + 1, closeLineEnd: curLe, stoppedAtDigestBoundary: -1 };
    i += 1;
  }
  if (stop === -1 && fenceLimit === text.length && state !== undefined) state.unclosedParenFrom = Math.min(state.unclosedParenFrom, start + 1);
  return { closed: false, end: stop !== -1 ? stop : le, closeLineEnd: stop !== -1 ? curLe : le, stoppedAtDigestBoundary: stop };
}

const matchSameLineConcatOp = (text: string, p: number, le: number): number => p >= le ? 0 : ((text[p] === '+' && text[p + 1] !== '+' && text[p + 1] !== '=') || (text[p] === '%' && text[p + 1] !== '=') ? 1 : ((text[p] === '?' && text[p + 1] === '?') || (text[p] === '|' && text[p + 1] === '|') || (text[p] === '&' && text[p + 1] === '&') ? 2 : 0));
const isTrailingCodeComment = (text: string, afterEnd: number, p: number, le: number, prose: boolean): boolean => p < le && (afterEnd < 0 || p > afterEnd) && ((text[p] === '/' && text[p + 1] === '/') || (!prose && text[p] === '#'));

function scanStructuredOperand(text: string, p: number, ls: number, le: number, prose: boolean, allowBt: boolean, state?: AssignmentScanState, fenceLimit = text.length): { readonly end: number; readonly closeLineEnd: number; readonly stoppedAtFence?: boolean } | null {
  if (p >= le) return null;
  if (text[p] === '(') {
    const r = scanBalancedParenSpan(text, p, ls, le, prose, state, fenceLimit);
    return r.closed ? r : (r.stoppedAtDigestBoundary !== -1 ? { end: r.stoppedAtDigestBoundary, closeLineEnd: r.closeLineEnd, stoppedAtFence: true } : null);
  }
  const py = pyPrefixLen(text, p, le), q = text[p + py];
  if (q === '"' || q === "'" || (py === 0 && allowBt && q === '`')) {
    const r = scanQuotedLiteralSpan(text, p + py, q, le, prose, state, fenceLimit);
    return r.closed ? r : (r.stoppedAtDigestBoundary !== -1 ? { end: r.stoppedAtDigestBoundary, closeLineEnd: r.closeLineEnd, stoppedAtFence: true } : null);
  }
  return null;
}

function skipInlineBlockComments(text: string, p: number, ls: number, le: number, prose: boolean, inFence: boolean, state?: AssignmentScanState): { readonly pos: number; readonly ls: number; readonly le: number; readonly skipped: boolean } | null {
  let cur = p, curLs = ls, curLe = le, skipped = false;
  while (cur + 1 < curLe && text[cur] === '/' && text[cur + 1] === '*') {
    const close = state !== undefined && cur >= state.unclosedBlockCommentFrom ? -1 : text.indexOf('*/', cur + 2);
    if (close === -1) { if (state !== undefined) state.unclosedBlockCommentFrom = Math.min(state.unclosedBlockCommentFrom, cur); return null; }
    for (let lc = nextLineStartAt(text, curLe); lc <= close && lc < text.length;) {
      const lEnd = lineEndAt(text, lc);
      if ((prose && isDigestBoundaryLine(text, lc, lEnd)) || isClosingFenceLine(text, lc, lEnd, state) || (!inFence && isMarkdownHeadingLine(text, lc, lEnd))) return null;
      curLs = lc; curLe = lEnd; lc = nextLineStartAt(text, lEnd);
    }
    cur = skipHorizontalSpaces(text, close + 2, curLe); skipped = true;
  }
  return { pos: cur, ls: curLs, le: curLe, skipped };
}

function advanceSameLineOperands(text: string, startEnd: number, startLs: number, startLe: number, prose: boolean, inFence: boolean, state?: AssignmentScanState, fenceLimit = text.length) {
  let end = startEnd, ls = startLs, le = startLe, advanced = false;
  for (;;) {
    const sp = skipHorizontalSpaces(text, end, le);
    const bc = sp + 1 < le && text[sp] === '/' && text[sp + 1] === '*' ? skipInlineBlockComments(text, sp, ls, le, prose, inFence, state) : null;
    const next = bc !== null ? bc.pos : sp, nextLs = bc !== null ? bc.ls : ls, nextLe = bc !== null ? bc.le : le;
    const hadSpace = next > end;
    if (next < nextLe) {
      const nc = text[next]!;
      const adjBt = nc === '`' && (inFence || openInlineCodeTicksAt(text, nextLs, next, nextLe, state) === 0);
      if (nc === '"' || nc === "'" || adjBt || (nc !== '+' && nc !== '\\' && nc !== ';' && nc !== ',' && pyPrefixLen(text, next, nextLe) > 0)) {
        const op = scanStructuredOperand(text, next, nextLs, nextLe, prose, adjBt, state, fenceLimit);
        if (op !== null) {
          end = op.end; if (op.closeLineEnd !== nextLe) { le = op.closeLineEnd; ls = lineStartAt(text, end); } else { ls = nextLs; le = nextLe; } advanced = true;
          if (op.stoppedAtFence) return { end, ls, le, advanced, trailingOp: false, trailingBs: false, stoppedAtFence: true };
          continue;
        }
      }
    }
    if (next + 1 === nextLe && text[next] === '\\') return { end, ls, le, advanced, trailingOp: false, trailingBs: true, stoppedAtFence: false };
    const opLen = matchSameLineConcatOp(text, next, nextLe);
    if (opLen > 0) {
      const rhsSp = skipHorizontalSpaces(text, next + opLen, nextLe);
      const rhsBc = rhsSp + 1 < nextLe && text[rhsSp] === '/' && text[rhsSp + 1] === '*' ? skipInlineBlockComments(text, rhsSp, nextLs, nextLe, prose, inFence, state) : null;
      const rhs = rhsBc !== null ? rhsBc.pos : rhsSp, rhsLs = rhsBc !== null ? rhsBc.ls : nextLs, rhsLe = rhsBc !== null ? rhsBc.le : nextLe;
      if (rhs >= rhsLe || isTrailingCodeComment(text, -1, rhs, rhsLe, prose) || (rhs + 1 === rhsLe && text[rhs] === '\\')) return { end, ls: rhsLs, le: rhsLe, advanced, trailingOp: true, trailingBs: false, stoppedAtFence: false };
      const op = scanStructuredOperand(text, rhs, rhsLs, rhsLe, prose, true, state, fenceLimit);
      if (op !== null) {
        end = op.end; if (op.closeLineEnd !== rhsLe) { le = op.closeLineEnd; ls = lineStartAt(text, end); } else { ls = rhsLs; le = rhsLe; } advanced = true;
        if (op.stoppedAtFence) return { end, ls, le, advanced, trailingOp: false, trailingBs: false, stoppedAtFence: true };
        continue;
      }
    }
    if (bc !== null && bc.skipped && hadSpace && next >= nextLe) { ls = nextLs; le = nextLe; }
    return { end, ls, le, advanced, trailingOp: false, trailingBs: false, stoppedAtFence: false };
  }
}

function scanJsRhsExpression(text: string, startPos: number, startLs: number, startLe: number, prose: boolean, inFence: boolean, state?: AssignmentScanState, fenceLimit = text.length): { readonly end: number; readonly ls: number; readonly le: number; readonly hitSemicolon: boolean; readonly stoppedAtFence?: boolean } {
  let i = startPos, curLs = startLs, curLe = Math.min(startLe, fenceLimit), lastEnd = startPos, lastLs = startLs, lastLe = curLe;
  let pDepth = 0, bDepth = 0, cDepth = 0, qDepth = 0, viaBackslash = false;
  const isLineStopped = (ns: number, ne: number): boolean => ns >= fenceLimit || (prose && isDigestBoundaryLine(text, ns, ne)) || isClosingFenceLine(text, ns, ne, state) || (!inFence && isMarkdownHeadingLine(text, ns, ne));
  for (;;) {
    let lineExprEnd = curLs;
    while (i < curLe) {
      const ch = text[i]!;
      if (ch === '"' || ch === "'" || ch === '`') {
        const lit = scanQuotedLiteralSpan(text, i, ch, curLe, prose, state, fenceLimit);
        if (lit.stoppedAtDigestBoundary !== -1) return { end: lit.stoppedAtDigestBoundary, ls: curLs, le: lit.closeLineEnd, hitSemicolon: false, stoppedAtFence: true };
        i = lit.closed ? lit.end : Math.max(lit.end, i + 1);
        if (lit.closeLineEnd !== curLe) { curLe = lit.closed ? lit.closeLineEnd : Math.min(lineEndAt(text, i), fenceLimit); curLs = lineStartAt(text, i); }
        lineExprEnd = i; continue;
      }
      if (ch === '/' && i + 1 < curLe && text[i + 1] === '/' && !viaBackslash && (i === curLs || ' \t;,)]}+'.includes(text[i - 1]!))) break;
      if (ch === '/' && i + 1 < curLe && text[i + 1] === '*') {
        const bc = skipInlineBlockComments(text, i, curLs, curLe, prose, inFence, state);
        if (bc === null) return { end: Math.max(lastEnd, lineExprEnd), ls: curLs, le: curLe, hitSemicolon: false, stoppedAtFence: fenceLimit < text.length };
        i = bc.pos; curLs = bc.ls; curLe = bc.le; continue;
      }
      if (ch === '(') pDepth += 1;
      else if (ch === ')' && pDepth > 0) pDepth -= 1;
      else if (ch === '[') bDepth += 1;
      else if (ch === ']' && bDepth > 0) bDepth -= 1;
      else if (ch === '{') cDepth += 1;
      else if (ch === '}' && cDepth > 0) cDepth -= 1;
      else if (pDepth === 0 && bDepth === 0 && cDepth === 0) {
        if (ch === ';') return { end: lineExprEnd > startPos ? lineExprEnd : i, ls: curLs, le: curLe, hitSemicolon: true };
        if (ch === '?' && (text[i + 1] === '?' || text[i + 1] === '.')) { lineExprEnd = i + 2; i += 2; continue; }
        if (ch === '?') qDepth += 1;
        else if (ch === ':' && qDepth > 0) qDepth -= 1;
      }
      if (ch !== ' ' && ch !== '\t') lineExprEnd = i + 1;
      i += 1;
    }
    if (lineExprEnd > curLs) { lastEnd = lineExprEnd; lastLs = curLs; lastLe = curLe; }
    const lastCh = lastEnd > curLs ? text[lastEnd - 1]! : '';
    const oddBs = lastEnd > curLs && lastCh === '\\' && endsWithUnescapedBackslash(text, curLs, lastEnd);
    const trailingCont = lastEnd > curLs && (
      oddBs || lastCh === ',' || lastCh === '.' || lastCh === '?' || lastCh === ':'
      || (lastCh === '+' && text[lastEnd - 2] !== '+')
      || (lastEnd - curLs >= 2 && ((lastCh === '|' && text[lastEnd - 2] === '|') || (lastCh === '&' && text[lastEnd - 2] === '&')))
    );
    if (pDepth === 0 && bDepth === 0 && cDepth === 0 && qDepth === 0 && !trailingCont) return { end: lastEnd, ls: lastLs, le: lastLe, hitSemicolon: false };
    let ns = nextLineStartAt(text, curLe);
    if (ns >= fenceLimit) return { end: lastEnd, ls: lastLs, le: lastLe, hitSemicolon: false, stoppedAtFence: fenceLimit < text.length };
    let ne = Math.min(lineEndAt(text, ns), fenceLimit);
    if (isLineStopped(ns, ne)) return { end: lastEnd, ls: lastLs, le: lastLe, hitSemicolon: false, stoppedAtFence: true };
    viaBackslash = oddBs; curLs = i = ns; curLe = ne;
  }
}

/** Extend a closed string/`(...)` across same-line operands, explicit trailing `+`/`\`, and indented/code-evidenced next-line continuations. */
function extendStructuredConcat(text: string, initialEnd: number, hLs: number, hLe: number, initialLe: number, prose: boolean, state?: AssignmentScanState) {
  const ch0 = initialEnd < initialLe ? text[initialEnd] : '';
  if (ch0 === ';' || ch0 === ',' || ch0 === ')' || ch0 === ']' || ch0 === '}') return null;
  let end = initialEnd, curLe = initialLe, curLs = initialLe === hLe ? hLs : lineStartAt(text, initialEnd), extended = false, cachedIndent = -1;
  const fenceLimit = activeFenceCloseLineStart(text, hLs, state);
  const inFence = isInsideCodeFenceAt(text, hLs, state), codeEv = inFence || hasHeaderCodeEvidence(text, hLs, hLe, state);
  const isShellFence = inFence && state !== undefined && SHELL_FENCE_LANGS.has(state.fenceInfo);
  const jsContext = (inFence && state !== undefined && JS_FENCE_LANGS.has(state.fenceInfo)) || (!isShellFence && JS_ASSIGNMENT_HEADER_PATTERN.test(text.slice(hLs, hLe)));
  const getHeaderIndent = () => cachedIndent >= 0 ? cachedIndent : (cachedIndent = headerIndentWidth(text, hLs, hLe, prose));
  const isStopLine = (ns: number, ne: number): boolean => ns >= fenceLimit || (prose && isDigestBoundaryLine(text, ns, ne)) || isClosingFenceLine(text, ns, ne, state) || (!inFence && isMarkdownHeadingLine(text, ns, ne));
  for (;;) {
    const same = advanceSameLineOperands(text, end, curLs, curLe, prose, inFence, state, fenceLimit);
    if (same.advanced) { end = same.end; curLs = same.ls; curLe = same.le; extended = true; }
    if (same.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
    if ((extended || codeEv) && !same.trailingOp && !same.trailingBs) {
      const ap = skipHorizontalSpaces(text, end, curLe);
      if (jsContext && !endsWithUnescapedBackslash(text, curLs, curLe) && ap === end && ap < curLe && ((text[ap] === '.' && ap + 1 < curLe && isJsIdentStart(text.charCodeAt(ap + 1))) || (text[ap] === '?' && text[ap + 1] === '.') || (text[ap] === '[' && !MD_LINK_OR_CHECKBOX_PATTERN.test(text.slice(ap, curLe))))) {
        const rhs = scanJsRhsExpression(text, ap, curLs, curLe, prose, inFence, state, fenceLimit);
        end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
        if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
        if (rhs.hitSemicolon) break;
        continue;
      }
      if ((jsContext || (inFence && !isShellFence)) && ap < curLe) {
        const opLen = matchSameLineConcatOp(text, ap, curLe);
        if (opLen > 0) {
          const rSp = skipHorizontalSpaces(text, ap + opLen, curLe);
          const rBc = skipInlineBlockComments(text, rSp, curLs, curLe, prose, inFence, state);
          const rPos = rBc !== null ? rBc.pos : rSp, rLs = rBc !== null ? rBc.ls : curLs, rLe = rBc !== null ? rBc.le : curLe;
          const rSlice = text.slice(rPos, rLe);
          if (rPos < rLe && (JS_CALL_OR_MEMBER_PATTERN.test(rSlice) || (text[rPos] === '[' && !MD_LINK_OR_CHECKBOX_PATTERN.test(rSlice)))) {
            const rhs = scanJsRhsExpression(text, rPos, rLs, rLe, prose, inFence, state, fenceLimit);
            end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
            if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
            if (rhs.hitSemicolon) break;
            continue;
          }
        }
      }
    }
    if ((same.trailingOp || same.trailingBs) && curLe < fenceLimit) {
      let ns = nextLineStartAt(text, curLe), ne = Math.min(lineEndAt(text, ns), fenceLimit), np = skipHorizontalSpaces(text, ns, ne);
      if (same.trailingOp) {
        while (ns < fenceLimit && !isStopLine(ns, ne) && isTrailingCodeComment(text, -1, np, ne, prose)) {
          ns = nextLineStartAt(text, ne); ne = Math.min(lineEndAt(text, ns), fenceLimit); np = skipHorizontalSpaces(text, ns, ne);
        }
      }
      if (ns >= fenceLimit || isStopLine(ns, ne)) return { end: curLe, closeLineEnd: curLe, trailingComment: true };
      if (ns < fenceLimit) {
        if (same.trailingBs) { const lo = matchSameLineConcatOp(text, np, ne); if (lo > 0) np = skipHorizontalSpaces(text, np + lo, ne); }
        const bc = skipInlineBlockComments(text, np, ns, ne, prose, inFence, state);
        if (bc !== null) { np = bc.pos; ns = bc.ls; ne = bc.le; }
        const op = scanStructuredOperand(text, np, ns, ne, prose, true, state, fenceLimit);
        if (op !== null) {
          end = op.end; curLs = op.closeLineEnd === ne ? ns : lineStartAt(text, end); curLe = op.closeLineEnd; extended = true;
          if (op.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
          continue;
        }
      }
      break;
    }
    const next = skipHorizontalSpaces(text, end, curLe);
    const tailBc = next > end && next + 1 < curLe && text[next] === '/' && text[next + 1] === '*' ? skipInlineBlockComments(text, next, curLs, curLe, prose, inFence, state) : null;
    const atCleanLineEnd = next >= curLe || isTrailingCodeComment(text, end, next, curLe, prose) || (tailBc !== null && (tailBc.pos >= tailBc.le || isTrailingCodeComment(text, -1, tailBc.pos, tailBc.le, prose)));
    if (atCleanLineEnd && curLe < fenceLimit) {
      let ns = nextLineStartAt(text, tailBc !== null ? tailBc.le : curLe), ne = Math.min(lineEndAt(text, ns), fenceLimit), nextIndent = lineIndentWidth(text, ns, ne), leadPos = ns + nextIndent, sawBlank = false;
      if (extended || codeEv) {
        while (ns < fenceLimit && !isStopLine(ns, ne)) {
          if (leadPos >= ne) { sawBlank = true; ns = nextLineStartAt(text, ne); ne = Math.min(lineEndAt(text, ns), fenceLimit); nextIndent = lineIndentWidth(text, ns, ne); leadPos = ns + nextIndent; continue; }
          if (isTrailingCodeComment(text, -1, leadPos, ne, prose)) {
            ns = nextLineStartAt(text, ne); ne = Math.min(lineEndAt(text, ns), fenceLimit); nextIndent = lineIndentWidth(text, ns, ne); leadPos = ns + nextIndent; continue;
          }
          if (leadPos + 1 < ne && text[leadPos] === '/' && text[leadPos + 1] === '*') {
            const bc = skipInlineBlockComments(text, leadPos, ns, ne, prose, inFence, state);
            if (bc === null) { ns = fenceLimit; break; }
            if (bc.pos >= bc.le || isTrailingCodeComment(text, -1, bc.pos, bc.le, prose)) {
              ns = nextLineStartAt(text, bc.le); ne = Math.min(lineEndAt(text, ns), fenceLimit); nextIndent = lineIndentWidth(text, ns, ne); leadPos = ns + nextIndent; continue;
            }
            ns = bc.ls; ne = bc.le; leadPos = bc.pos; nextIndent = lineIndentWidth(text, ns, ne);
          }
          break;
        }
      }
      if (ns < fenceLimit && !isStopLine(ns, ne) && leadPos < ne) {
        const lch = text[leadPos]!;
        if ((extended || codeEv) && (
          (lch === '.' && leadPos + 1 < ne && isJsIdentStart(text.charCodeAt(leadPos + 1)))
          || (lch === '?' && text[leadPos + 1] === '.')
          || (lch === '|' && text[leadPos + 1] === '|')
          || (lch === '&' && text[leadPos + 1] === '&')
          || (lch === '?' && text[leadPos + 1] === '?')
          || (lch === '?' && (leadPos + 1 >= ne || ' \t"\'`('.includes(text[leadPos + 1]!) || isJsIdentStart(text.charCodeAt(leadPos + 1))))
          || (lch === '[' && !MD_LINK_OR_CHECKBOX_PATTERN.test(text.slice(leadPos, ne)) && (inFence || /^\[(?:["'`][^\]\r\n]+["'`]|\d+)\]/.test(text.slice(leadPos, ne))))
        )) {
          const rhs = scanJsRhsExpression(text, leadPos, ns, ne, prose, inFence, state, fenceLimit);
          end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
          if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
          if (rhs.hitSemicolon) break;
          continue;
        }
        if (lch === '+' && text[leadPos + 1] !== '+' && text[leadPos + 1] !== '=' && (inFence || nextIndent >= getHeaderIndent()) && (!sawBlank || inFence || extended || codeEv)) {
          const apSp = skipHorizontalSpaces(text, leadPos + 1, ne);
          const apBc = skipInlineBlockComments(text, apSp, ns, ne, prose, inFence, state);
          const ap = apBc !== null ? apBc.pos : apSp, apLs = apBc !== null ? apBc.ls : ns, apLe = apBc !== null ? apBc.le : ne;
          if ((extended || codeEv) && (ap >= apLe || isTrailingCodeComment(text, -1, ap, apLe, prose))) {
            const rhs = scanJsRhsExpression(text, leadPos, ns, ne, prose, inFence, state, fenceLimit);
            end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
            if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
            if (rhs.hitSemicolon) break;
            continue;
          }
          const firstOp = nextIndent > getHeaderIndent() || codeEv || extended ? scanStructuredOperand(text, ap, apLs, apLe, prose, codeEv || extended, state, fenceLimit) : null;
          if (firstOp !== null) {
            if (firstOp.stoppedAtFence) return { end: firstOp.end, closeLineEnd: firstOp.closeLineEnd, trailingComment: true };
            const tail = advanceSameLineOperands(text, firstOp.end, firstOp.closeLineEnd === apLe ? apLs : lineStartAt(text, firstOp.end), firstOp.closeLineEnd, prose, inFence, state, fenceLimit);
            if (tail.stoppedAtFence) return { end: tail.end, closeLineEnd: tail.le, trailingComment: true };
            const tp = skipHorizontalSpaces(text, tail.end, tail.le);
            if (jsContext && !endsWithUnescapedBackslash(text, tail.ls, tail.le) && tp === tail.end && tp < tail.le && ((text[tp] === '.' && tp + 1 < tail.le && isJsIdentStart(text.charCodeAt(tp + 1))) || (text[tp] === '?' && text[tp + 1] === '.') || text[tp] === '[' || text[tp] === '(')) {
              const rhs = scanJsRhsExpression(text, tp, tail.ls, tail.le, prose, inFence, state, fenceLimit);
              end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
              if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
              if (rhs.hitSemicolon) break;
              continue;
            }
            if (tail.trailingOp || tail.trailingBs || tp >= tail.le || matchSameLineConcatOp(text, tp, tail.le) > 0 || isTrailingCodeComment(text, tail.end, tp, tail.le, prose) || isQuotedValueBoundary(text, tail.end, tail.le, prose, 0)) { end = tail.end; curLs = tail.ls; curLe = tail.le; extended = true; continue; }
          } else if (!isShellFence && (extended || codeEv)) {
            const apSlice = text.slice(ap, apLe);
            if (JS_CALL_OR_MEMBER_PATTERN.test(apSlice) || text[ap] === '{' || (text[ap] === '[' && !MD_LINK_OR_CHECKBOX_PATTERN.test(apSlice)) || (inFence && isJsIdentStart(text.charCodeAt(ap)))) {
              const rhs = scanJsRhsExpression(text, leadPos, ns, ne, prose, inFence, state, fenceLimit);
              end = rhs.end; curLs = rhs.ls; curLe = rhs.le; extended = true;
              if (rhs.stoppedAtFence) return { end, closeLineEnd: curLe, trailingComment: true };
              if (rhs.hitSemicolon) break;
              continue;
            }
          }
        }
      }
    }
    break;
  }
  const trailPos = skipHorizontalSpaces(text, end, curLe);
  const trailBc = trailPos > end && trailPos + 1 < curLe && text[trailPos] === '/' && text[trailPos + 1] === '*' ? skipInlineBlockComments(text, trailPos, curLs, curLe, prose, inFence, state) : null;
  const trailingComment = isTrailingCodeComment(text, end, trailPos, curLe, prose) || (trailBc !== null && (trailBc.pos >= trailBc.le || isTrailingCodeComment(text, -1, trailBc.pos, trailBc.le, prose)));
  return extended ? { end, closeLineEnd: curLe, trailingComment } : null;
}

function scanQuotedAssignment(text: string, start: number, qs: number, hLs: number, le: number, prose: boolean, openTicks: number, state?: AssignmentScanState, fenceLimit = text.length, nextBoundary?: (from: number, lim: number) => number): { readonly start: number; readonly end: number; readonly value: string } {
  const scanned = scanQuotedLiteralSpan(text, qs, text[qs] as '"' | "'" | '`', le, prose, state, text.length, fenceLimit);
  if (!scanned.closed) { let end = scanned.end; while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1; return { start, end, value: text.slice(start, end) }; }
  const ext = extendStructuredConcat(text, scanned.end, hLs, le, scanned.closeLineEnd, prose, state);
  const ve = ext !== null ? ext.end : scanned.end, vle = ext !== null ? ext.closeLineEnd : scanned.closeLineEnd;
  if ((ext !== null && ext.trailingComment) || ((prose || ext === null || vle > le) && isQuotedValueBoundary(text, ve, vle, prose, vle === le ? openTicks : 0))) return { start, end: ve, value: text.slice(start, ve) };
  if (prose && vle === le && openTicks > 0) {
    const tickStart = skipHorizontalSpaces(text, ve, vle);
    if (tickStart < vle && text[tickStart] === '`') {
      let tickEnd = tickStart + 1; while (tickEnd < vle && text[tickEnd] === '`') tickEnd += 1;
      if (tickEnd - tickStart === openTicks) {
        const tail = scanClosingInlineCodeAssignment(text, ve, tickEnd, vle, prose, state, nextBoundary);
        const end = tail.value.length > 0 ? tail.end : ve;
        return { start, end, value: text.slice(start, end) };
      }
    }
  }
  const end = prose ? scanUntilDigestBoundaryEnd(text, start, vle, fenceLimit) : scanTrailingPlusEnd(text, start, ve, hLs, le, vle, false, state);
  return { start, end, value: text.slice(start, end) };
}

function scanTrailingPlusEnd(text: string, valueStart: number, segStart: number, hLs: number, hLe: number, segLe: number, prose: boolean, state?: AssignmentScanState): number {
  const fenceLimit = activeFenceCloseLineStart(text, hLs, state);
  let end = scanUnquotedAssignmentEnd(text, segStart, segLe, prose, fenceLimit), curLe = end <= segLe ? segLe : lineEndAt(text, end), curSeg = segStart;
  while (end > curSeg && curLe < fenceLimit && !ABSENT_ASSIGNMENT_VALUE.test(text.slice(valueStart, end)) && endsWithTrailingPlus(text, curSeg, end)) {
    const ns = nextLineStartAt(text, curLe);
    if (ns >= fenceLimit) break;
    const ne = Math.min(lineEndAt(text, ns), fenceLimit), np = skipHorizontalSpaces(text, ns, ne);
    if (np >= ne || (prose && isDigestBoundaryLine(text, ns, ne)) || (fenceLimit === text.length && isMarkdownHeadingLine(text, ns, ne))) break;
    const op = scanStructuredOperand(text, np, ns, ne, prose, true, state, fenceLimit);
    if (op !== null) {
      if (op.stoppedAtFence) return op.end;
      const ext = extendStructuredConcat(text, op.end, hLs, hLe, op.closeLineEnd, prose, state);
      return ext !== null ? ext.end : op.end;
    }
    curSeg = np; end = scanUnquotedAssignmentEnd(text, np, ne, prose, fenceLimit); curLe = end <= ne ? ne : lineEndAt(text, end);
  }
  return end;
}

function scanClosingInlineCodeAssignment(text: string, start: number, afterClose: number, le: number, prose: boolean, state?: AssignmentScanState, nextBoundary?: (from: number, lim: number) => number): { readonly start: number; readonly end: number; readonly value: string } {
  const np = skipHorizontalSpaces(text, afterClose, le);
  if (np >= le) return { start, end: afterClose, value: '' };
  const scanFrom = (p: number, lim: number, spanStart = p, fallbackEnd = afterClose) => {
    let cap = nextBoundary !== undefined ? nextBoundary(p, lim) : lim;
    while (cap > p && (text[cap - 1] === ' ' || text[cap - 1] === '\t')) cap -= 1;
    if (cap <= p) return spanStart < p ? { start: spanStart, end: fallbackEnd, value: text.slice(spanStart, fallbackEnd) } : { start, end: afterClose, value: '' };
    const e = scanUnquotedAssignmentEnd(text, p, cap, prose, cap);
    return e > p ? { start: spanStart, end: e, value: text.slice(spanStart, e) } : (spanStart < p ? { start: spanStart, end: fallbackEnd, value: text.slice(spanStart, fallbackEnd) } : { start, end: afterClose, value: '' });
  };
  if (text.startsWith('<!--', np)) {
    if (state !== undefined && np < state.blockedHtmlCommentUntil) return { start, end: afterClose, value: '' };
    const cachedClose = state !== undefined && np + 4 <= state.htmlCommentCloseIdx ? state.htmlCommentCloseIdx : -1;
    const idx = cachedClose !== -1 ? cachedClose : (state !== undefined && np >= state.unclosedHtmlCommentFrom ? -1 : text.indexOf('-->', np + 4));
    if (idx === -1) { if (state !== undefined) state.unclosedHtmlCommentFrom = Math.min(state.unclosedHtmlCommentFrom, np); }
    else {
      let hit = false;
      if (cachedClose === -1) {
        for (let lc = nextLineStartAt(text, le); lc <= idx && lc < text.length;) {
          const lEnd = lineEndAt(text, lc);
          if (prose && isDigestBoundaryLine(text, lc, lEnd)) { hit = true; if (state !== undefined) state.blockedHtmlCommentUntil = Math.max(state.blockedHtmlCommentUntil, lc); break; }
          lc = nextLineStartAt(text, lEnd);
        }
        if (!hit && state !== undefined) state.htmlCommentCloseIdx = idx;
      }
      if (!hit) {
        const ac = idx + 3, cle = lineEndAt(text, ac), vs = skipHorizontalSpaces(text, ac, cle);
        if (vs < cle) return scanFrom(vs, cle, np, ac);
        return { start, end: afterClose, value: '' };
      }
    }
  }
  if (text[np] === ';') { const a = skipHorizontalSpaces(text, np + 1, le); return a < le && ('`"\''.includes(text[a]!) || (np === afterClose && a === np + 1)) ? scanFrom(a, le) : { start, end: afterClose, value: '' }; }
  if ('`"\''.includes(text[np]!)) return scanFrom(np, le);
  return !isStandaloneClosingPunct(text, np, le) ? scanFrom(np, le) : { start, end: afterClose, value: '' };
}

function endsWithTrailingPlus(text: string, start: number, end: number): boolean {
  let lim = end, q: '"' | "'" | '`' | null = null;
  for (let i = start; i < lim; i += 1) {
    const c = text[i]!;
    if (q !== null) { if (c === '\\' && i + 1 < lim) i += 1; else if (c === q) q = null; }
    else if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '/' && i + 1 < lim && text[i + 1] === '/' && (i === start || text[i - 1] !== ':')) { lim = i; break; }
  }
  while (lim > start && (text[lim - 1] === ' ' || text[lim - 1] === '\t')) lim -= 1;
  return lim > start && text[lim - 1] === '+' && (lim - start < 2 || text[lim - 2] !== '+');
}

/**
 * Scan one assignment value starting at `start` up to `lineEnd` in linear time.
 * Captures quoted/triple-quoted literals, balanced parenthesized multiline expressions, shell
 * substitutions, backslash continuations, YAML block scalars, and next-line prose values while
 * keeping Markdown inline-code closing backticks from consuming subsequent spans.
 */
function scanAssignmentValue(
  text: string,
  start: number,
  headerLineStart: number,
  lineEnd: number,
  notificationProse = false,
  state?: AssignmentScanState,
  nextBoundary?: (from: number, lim: number) => number,
): { readonly start: number; readonly end: number; readonly value: string } {
  if (start >= lineEnd) {
    if (!notificationProse) return { start, end: start, value: '' };
    return scanNextLineContinuation(text, start, headerLineStart, lineEnd, state);
  }
  const first = text[start];
  if (!notificationProse && first === '#' && start > 0 && (text[start - 1] === ' ' || text[start - 1] === '\t')) {
    return { start, end: start, value: '' };
  }
  if (notificationProse && (first === '|' || first === '>' || first === '&' || first === '!')) {
    const restOfLine = text.slice(start, lineEnd);
    if (YAML_BLOCK_SCALAR_HEADER.test(restOfLine)) {
      const blockEnd = scanYamlBlockScalarEnd(text, headerLineStart, lineEnd, notificationProse);
      if (blockEnd > lineEnd) {
        return { start, end: blockEnd, value: text.slice(start, blockEnd) };
      }
    } else if (YAML_NODE_PROPERTIES_ONLY_LINE.test(restOfLine)) {
      const cont = scanNextLineContinuation(text, lineEnd, headerLineStart, lineEnd, state);
      if (cont.end > lineEnd) {
        return { start, end: cont.end, value: text.slice(start, cont.end) };
      }
    } else if (first === '&' || first === '!') {
      const quotedPrefix = YAML_NODE_PROPERTIES_QUOTED_PREFIX.exec(restOfLine);
      if (quotedPrefix !== null) {
        const qPos = start + quotedPrefix[0].length;
        const quoted = scanQuotedAssignment(text, qPos, qPos, headerLineStart, lineEnd, notificationProse, 0, state, activeFenceCloseLineStart(text, headerLineStart, state));
        return { start, end: quoted.end, value: text.slice(start, quoted.end) };
      }
    }
  }
  if (notificationProse && first === '`') { const ce = closingInlineCodeSpanEnd(text, headerLineStart, start, lineEnd, state); if (ce > start) return scanClosingInlineCodeAssignment(text, start, ce, lineEnd, notificationProse, state, nextBoundary); }
  const openTicks = openInlineCodeTicksAt(text, headerLineStart, start, lineEnd, state);
  const fenceLimit = activeFenceCloseLineStart(text, headerLineStart, state);
  const closeEndOrUnquoted = (ve: number, vle: number, trailingCmt = false) => {
    const e = trailingCmt || isQuotedValueBoundary(text, ve, vle, notificationProse, vle === lineEnd ? openTicks : 0) ? ve : scanUnquotedAssignmentEnd(text, ve, vle, notificationProse, fenceLimit);
    return { start, end: e, value: text.slice(start, e) };
  };
  if (first === '$' && start + 1 < lineEnd && text[start + 1] === '(' && state !== undefined) {
    const substLimit = fenceLimit < text.length ? fenceContentEnd(text, fenceLimit) : text.length;
    const se = scanBalancedCommandSubst(text, start, null, state, headerLineStart, lineEnd, substLimit);
    if (se !== -1) return closeEndOrUnquoted(se, se <= lineEnd ? lineEnd : lineEndAt(text, se));
    if (fenceLimit < text.length) {
      const end = boundedFenceEnd(text, start, lineEnd, fenceLimit, notificationProse);
      return { start, end, value: text.slice(start, end) };
    }
  }
  if (first === '(') {
    const p = scanBalancedParenSpan(text, start, headerLineStart, lineEnd, notificationProse, state, fenceLimit);
    if (p.closed) {
      const ext = extendStructuredConcat(text, p.end, headerLineStart, lineEnd, p.closeLineEnd, notificationProse, state);
      return closeEndOrUnquoted(ext !== null ? ext.end : p.end, ext !== null ? ext.closeLineEnd : p.closeLineEnd, ext !== null && ext.trailingComment);
    }
    if (p.stoppedAtDigestBoundary !== -1) { let end = p.stoppedAtDigestBoundary; while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1; return { start, end, value: text.slice(start, end) }; }
  }
  const py = first === '"' || first === "'" || first === '`' ? 0 : pyPrefixLen(text, start, lineEnd);
  if (first === '"' || first === "'" || first === '`' || py > 0) {
    return scanQuotedAssignment(text, start, start + py, headerLineStart, lineEnd, notificationProse, openTicks, state, fenceLimit, nextBoundary);
  }
  const end = scanTrailingPlusEnd(text, start, start, headerLineStart, lineEnd, lineEnd, notificationProse, state);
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

/** Scan balanced shell `$(...)` with an explicit stack, heredocs, and memoized `cache.substEnd` in strict O(N). */
function scanBalancedCommandSubst(text: string, start: number, outerQ: '"' | "'" | null, cache: CommandSubstCache, knownLs?: number, knownLe?: number, scopeLimit = text.length): number {
  const cached = cache.substEnd.get(start);
  if (cached !== undefined && (cached === -1 || cached <= scopeLimit)) return cached;
  if (scopeLimit === text.length && start >= cache.unclosedSubstFrom) return -1;
  const stack: Array<{ readonly openPos: number; readonly isCmd: boolean; readonly outerQ: '"' | "'" | null }> = [{ openPos: start, isCmd: true, outerQ: null }];
  let quote: '"' | "'" | null = null, escQ: '"' | "'" | null = null, heredocs: Array<{ readonly delim: string; readonly quoted: boolean; readonly stripTabs: boolean }> = [];
  let i = start + 2, curLs = knownLs ?? lineStartAt(text, start), curLe = Math.min(knownLe ?? lineEndAt(text, i), scopeLimit), stoppedEarly = false;
  const nextLine = (consumeHd: boolean): boolean => {
    const ns = nextLineStartAt(text, curLe);
    if (ns >= scopeLimit) { if (scopeLimit < text.length) stoppedEarly = true; else i = text.length; return false; }
    const ne = Math.min(lineEndAt(text, ns), scopeLimit); if (isDigestBoundaryLine(text, ns, ne)) { stoppedEarly = true; return false; }
    if (!consumeHd || heredocs.length === 0) { i = curLs = ns; curLe = ne; return true; }
    let pos = ns;
    for (const hd of heredocs) while (pos < scopeLimit) {
      let ss = pos, se = Math.min(lineEndAt(text, ss), scopeLimit), acc = '';
      if (isDigestBoundaryLine(text, ss, se)) { stoppedEarly = true; heredocs = []; return false; }
      if (!hd.quoted) while (se < scopeLimit && endsWithUnescapedBackslash(text, ss, se)) {
        acc += text.slice(ss, se - 1); const nss = nextLineStartAt(text, se);
        if (nss >= scopeLimit) { stoppedEarly = true; heredocs = []; return false; }
        const nse = Math.min(lineEndAt(text, nss), scopeLimit);
        if (isDigestBoundaryLine(text, nss, nse)) { stoppedEarly = true; heredocs = []; return false; }
        ss = nss; se = nse;
      }
      const raw = acc.length === 0 ? text.slice(ss, se) : acc + text.slice(ss, se);
      pos = nextLineStartAt(text, se);
      if ((hd.stripTabs ? raw.replace(/^\t+/, '') : raw) === hd.delim) break;
    }
    if (pos >= scopeLimit) { stoppedEarly = true; heredocs = []; return false; }
    heredocs = []; i = curLs = pos; curLe = Math.min(lineEndAt(text, i), scopeLimit); return true;
  };
  while (i < scopeLimit && stack.length > 0) {
    if (i >= curLe) { if (!nextLine(true)) break; continue; }
    const ch = text[i]!;
    if (escQ !== null || quote !== null) {
      if (ch === '\\' && (escQ !== null || quote === '"')) {
        if (i + 1 < curLe) { if (escQ !== null && text[i + 1] === escQ) escQ = null; i += 2; continue; }
        if ((escQ ?? quote) === '"' && !nextLine(false)) break;
        if ((escQ ?? quote) === '"') continue;
      }
      if (quote === '"' && ch === '$' && i + 1 < curLe && text[i + 1] === '(') { stack.push({ openPos: i, isCmd: true, outerQ: '"' }); quote = null; i += 2; continue; }
      if (quote !== null && ch === quote) { quote = null; i += 1; continue; }
      if (isOuterQuoteTerminator(text, i, curLe, outerQ)) { stoppedEarly = true; break; }
      i += 1; continue;
    }
    if (isOuterQuoteTerminator(text, i, curLe, outerQ)) { stoppedEarly = true; break; }
    if (outerQ !== null && ch === '\\' && i + 1 < curLe && text[i + 1] === outerQ) { escQ = outerQ; i += 2; continue; }
    if (ch === '\\') { if (i + 1 < curLe) { i += 2; continue; } if (!nextLine(false)) break; continue; }
    if (ch === '"' || ch === "'") { quote = ch; i += 1; continue; }
    if (ch === '`') {
      let bt = i + 1, ok = false;
      while (bt < curLe) { if (text[bt] === '\\' && bt + 1 < curLe) bt += 2; else if (text[bt] === '`') { ok = true; bt += 1; break; } else if (isOuterQuoteTerminator(text, bt, curLe, outerQ)) break; else bt += 1; }
      i = ok ? bt : i + 1; continue;
    }
    if (ch === '#' && (i === curLs || ' \t;'.includes(text[i - 1]!))) { i = curLe; continue; }
    if (ch === '<' && i + 1 < curLe && text[i + 1] === '<' && text[i + 2] !== '<') {
      const m = /^(-?)[ \t]*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|\\([^\s;|&)<>#]+)|([^\s;|&)<>#"']+))/.exec(text.slice(i + 2, curLe));
      if (m !== null) { heredocs.push({ delim: (m[2] ?? m[3] ?? m[4] ?? m[5])!, quoted: m[5] === undefined, stripTabs: m[1] === '-' }); i += 2 + m[0].length; continue; }
    }
    if (ch === '$' && i + 1 < curLe && text[i + 1] === '(') { stack.push({ openPos: i, isCmd: true, outerQ: null }); i += 2; continue; }
    if (ch === '(') { stack.push({ openPos: i, isCmd: false, outerQ: null }); i += 1; continue; }
    if (ch === ')') { const f = stack.pop()!; if (f.isCmd) cache.substEnd.set(f.openPos, i + 1); quote = f.outerQ; i += 1; continue; }
    i += 1;
  }
  if (stack.length === 0) return cache.substEnd.get(start) ?? i;
  for (const f of stack) if (f.isCmd) cache.substEnd.set(f.openPos, -1);
  if (!stoppedEarly && scopeLimit === text.length) cache.unclosedSubstFrom = Math.min(cache.unclosedSubstFrom, start);
  return -1;
}

function scanBalancedBacktickSubst(text: string, start: number, le: number, outerQ: '"' | "'" | null, openTicks: number, scopeLimit = text.length): { readonly end: number; readonly lineEnd: number } | null {
  let r = start + 1; while (r < le && text[r] === '`') r += 1;
  if (r - start !== 1 || openTicks === 1) return null;
  for (let i = start + 1, curLe = Math.min(le, scopeLimit); i < curLe;) {
    const ch = text[i]!;
    if (ch === '\\') {
      if (i + 1 < curLe) { i += 2; continue; }
      if (curLe < scopeLimit) {
        const ns = nextLineStartAt(text, curLe);
        if (ns >= scopeLimit) return null;
        const ne = Math.min(lineEndAt(text, ns), scopeLimit);
        if (isDigestBoundaryLine(text, ns, ne)) return null;
        i = ns; curLe = ne; continue;
      }
    }
    if (ch === '`') {
      if (text[i + 1] === '`' && text[i + 2] === '`') return null;
      return { end: i + 1, lineEnd: curLe };
    }
    if (isOuterQuoteTerminator(text, i, curLe, outerQ)) return null;
    i += 1;
  }
  return null;
}

function scanShellArgEnd(
  text: string, start: number, lineStart: number, lineEnd: number, outerQuote: '"' | "'" | null, quoteIndex: CurlQuoteIndex,
  substCache: CommandSubstCache, openMarkdownTicks: number, scopeLimit: number, consumeUnquotedSubst: boolean,
  getQuoteIndex: (pos: number, curLineEnd: number, outerQuote: '"' | "'" | null) => CurlQuoteIndex,
): { readonly end: number; readonly lineStart: number; readonly lineEnd: number; readonly quoteIndex: CurlQuoteIndex; readonly sawSubst: boolean; readonly sawQuote: boolean; readonly sawBackslash: boolean } {
  let quote: '"' | "'" | null = null;
  let escapedQuote: '"' | "'" | null = null;
  let curLineStart = lineStart, curLineEnd = Math.min(lineEnd, scopeLimit), curQuoteIndex = quoteIndex, sawSubst = false, sawQuote = false, sawBackslash = false, i = start;
  const syncLineAt = (pos: number): void => {
    if (pos <= curLineEnd) return;
    if (pos >= substCache.lastLineStart && pos <= substCache.lastLineEnd) { curLineStart = substCache.lastLineStart; curLineEnd = Math.min(substCache.lastLineEnd, scopeLimit); }
    else { curLineStart = lineStartAt(text, pos); const fe = lineEndAt(text, pos); substCache.lastLineStart = curLineStart; substCache.lastLineEnd = fe; curLineEnd = Math.min(fe, scopeLimit); }
    curQuoteIndex = getQuoteIndex(pos, curLineEnd, outerQuote);
  };
  const tryContinueLine = (): 'continued' | 'boundary' | 'none' => {
    if (i + 1 !== curLineEnd || curLineEnd >= scopeLimit) return 'none';
    const nextStart = nextLineStartAt(text, curLineEnd);
    if (nextStart >= scopeLimit) return 'none';
    const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
    if (isDigestBoundaryLine(text, nextStart, nextEnd)) return 'boundary';
    curLineStart = i = nextStart; curLineEnd = nextEnd; curQuoteIndex = getQuoteIndex(nextStart, curLineEnd, outerQuote);
    return 'continued';
  };
  const consumeUnclosedSubstToScope = (): void => {
    while (i < scopeLimit) {
      if (i >= curLineEnd) {
        const ns = nextLineStartAt(text, curLineEnd); if (ns >= scopeLimit) break;
        const ne = Math.min(lineEndAt(text, ns), scopeLimit); if (isDigestBoundaryLine(text, ns, ne)) break;
        curLineStart = i = ns; curLineEnd = ne; curQuoteIndex = getQuoteIndex(ns, curLineEnd, outerQuote); continue;
      }
      if (isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) break;
      i += 1;
    }
  };
  for (;;) {
    while (i < curLineEnd) {
      const ch = text[i]!;
      if (escapedQuote !== null) {
        if (escapedQuote === '"' && ch === '$' && i + 1 < curLineEnd && text[i + 1] === '(') {
          sawSubst = true;
          const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd, scopeLimit);
          if (substEnd !== -1) { i = substEnd; syncLineAt(i); continue; }
          if (consumeUnquotedSubst && scopeLimit < text.length) { consumeUnclosedSubstToScope(); break; }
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
            const substEnd = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd, scopeLimit);
            if (substEnd !== -1) { i = substEnd; syncLineAt(i); continue; }
            if (consumeUnquotedSubst && scopeLimit < text.length) { consumeUnclosedSubstToScope(); break; }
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
        const se = scanBalancedCommandSubst(text, i, outerQuote, substCache, curLineStart, curLineEnd, scopeLimit);
        if (se !== -1) { i = se; syncLineAt(i); continue; }
        if (scopeLimit < text.length) { consumeUnclosedSubstToScope(); break; }
        while (i < curLineEnd && !isOuterQuoteTerminator(text, i, curLineEnd, outerQuote)) i += 1;
        break;
      }
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, curLineEnd, outerQuote, openMarkdownTicks, scopeLimit); if (bt === null) break;
        sawSubst = true; i = bt.end;
        if (bt.lineEnd !== curLineEnd) { curLineStart = lineStartAt(text, i); curLineEnd = Math.min(bt.lineEnd, scopeLimit); curQuoteIndex = getQuoteIndex(i, curLineEnd, outerQuote); }
        continue;
      }
      if (ch === '\\') {
        sawBackslash = true;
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
      curLineStart = i = nextStart;
      curLineEnd = nextEnd;
      curQuoteIndex = getQuoteIndex(nextStart, curLineEnd, outerQuote);
      continue;
    }
    break;
  }
  return { end: i, lineStart: curLineStart, lineEnd: curLineEnd, quoteIndex: curQuoteIndex, sawSubst, sawQuote, sawBackslash };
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
  let shortScanIdx = 1, shortAuthFlagIdx = -1;
  const shouldStopEarly = (): boolean => {
    if (!forCurlFlagOnly || decoded.length === 0) return false;
    if (decoded[0] !== '-') return true;
    if (decoded[1] === '-') return (decoded.length > CURL_MAX_LONG_FLAG_PREFIX && !CURL_VALUE_LONG_FLAG_EQ.some(f => decoded.startsWith(f))) || decoded.length > 128;
    while (shortAuthFlagIdx === -1 && shortScanIdx < decoded.length) {
      const c = decoded[shortScanIdx++]!;
      if (c === 'u' || c === 'U' || c === 'b') shortAuthFlagIdx = shortScanIdx - 1;
      else if (!CURL_NOARG_SHORT_FLAG_CHAR.test(c)) return true;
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
  scopeLimit = text.length,
): { readonly valueStart: number; readonly lineEnd: number } {
  let cur = pos;
  let curLineEnd = Math.min(lineEnd, scopeLimit);
  while (true) {
    while (cur < curLineEnd && (text[cur] === ' ' || text[cur] === '\t')) cur += 1;
    if (cur + 1 === curLineEnd && text[cur] === '\\' && curLineEnd < scopeLimit) {
      const nextStart = nextLineStartAt(text, curLineEnd);
      if (nextStart >= scopeLimit) return { valueStart: cur, lineEnd: curLineEnd };
      const nextEnd = Math.min(lineEndAt(text, nextStart), scopeLimit);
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

function matchCurlAuthFlag(decoded: string, rawOffsets: readonly number[] | null, rawStart = 0): CurlAuthFlagMatch | null {
  if (decoded.length < 2 || decoded[0] !== '-') return null;
  if (decoded[1] === '-') {
    for (let fi = 0; fi < CURL_VALUE_LONG_FLAGS.length; fi += 1) {
      const flag = CURL_VALUE_LONG_FLAGS[fi]!;
      if (decoded === flag) return { kind: 'next_token' };
      if (decoded.startsWith(CURL_VALUE_LONG_FLAG_EQ[fi]!)) {
        const valueIdx = flag.length + 1;
        if (valueIdx >= decoded.length) return null;
        return { kind: 'inline', valueStart: rawOffsets !== null ? rawOffsets[valueIdx]! : rawStart + valueIdx, decodedValue: decoded.slice(valueIdx) };
      }
    }
    return null;
  }
  let k = 1;
  while (k < decoded.length && CURL_NOARG_SHORT_FLAG_CHAR.test(decoded[k]!)) k += 1;
  if (k >= decoded.length || (decoded[k] !== 'u' && decoded[k] !== 'U' && decoded[k] !== 'b')) return null;
  const valueIdx = k + 1;
  if (valueIdx === decoded.length) return { kind: 'next_token' };
  return { kind: 'inline', valueStart: rawOffsets !== null ? rawOffsets[valueIdx]! : rawStart + valueIdx, decodedValue: decoded.slice(valueIdx) };
}

function visitCurlBasicAuth(
  text: string,
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  const curl = new RegExp(CURL_COMMAND_START.source, 'gi');
  const substCache: CommandSubstCache = { substEnd: new Map<number, number>(), unclosedSubstFrom: Infinity, lastLineStart: -1, lastLineEnd: -1 };
  const fenceState = createFenceTrackState(text);
  const inlineCodeState: InlineCodeLineState = { hasBackticks: text.includes('`'), backtickLineStart: -1, backtickPos: 0, openInlineCodeTicks: 0 };
  const spans: Array<readonly [number, number]> = [], curlPositions: Array<readonly [number, number]> = [], substStack: Array<readonly [number, number, boolean]> = [];
  let quoteLineStart = 0, quoteLineEnd = -1, quotePos = 0, activeQuote: '"' | "'" | null = null, outerEnd = 0;
  let cachedLineEnd = -1, cachedNullIndex: CurlQuoteIndex | null = null, cachedDoubleIndex: CurlQuoteIndex | null = null, cachedSingleIndex: CurlQuoteIndex | null = null;
  const getQuoteIndex = (pos: number, curLineEnd: number, outerQuote: '"' | "'" | null): CurlQuoteIndex => {
    if (curLineEnd !== cachedLineEnd) { cachedLineEnd = curLineEnd; cachedNullIndex = cachedDoubleIndex = cachedSingleIndex = null; }
    const existing = outerQuote === null ? cachedNullIndex : (outerQuote === '"' ? cachedDoubleIndex : cachedSingleIndex);
    if (existing !== null && pos < existing.scopeEnd) return existing;
    const built = buildCurlQuoteIndex(text, pos, curLineEnd, outerQuote);
    if (outerQuote === null) cachedNullIndex = built; else if (outerQuote === '"') cachedDoubleIndex = built; else cachedSingleIndex = built;
    return built;
  };
  let match: RegExpExecArray | null;
  while ((match = curl.exec(text)) !== null) curlPositions.push([match.index, match[0].length]);
  if (curlPositions.length === 0) return;
  const recordNestedSpan = (foundSubsts: Array<readonly [number, number, boolean]>, s: number, e: number, sawSubst: boolean, sawQuote: boolean): void => {
    if (!sawSubst && !sawQuote) return;
    const f = text[s]!, l = text[e - 1]!;
    let subS = s, subE = e;
    if ((f === '"' || f === "'") && l === f && e - s >= 2) { subS = s + 1; subE = e - 1; }
    else if (f === '\\' && (text[s + 1] === '"' || text[s + 1] === "'") && e - s >= 4 && text[e - 2] === '\\' && l === text[s + 1]) { subS = s + 2; subE = e - 2; }
    else if (sawQuote && (l === '"' || l === "'")) subE = e - 1;
    foundSubsts.push([subS, subE, !sawSubst]);
  };
  for (const [matchIndex, matchLen] of curlPositions) {
    while (substStack.length > 0 && substStack[substStack.length - 1]![1] <= matchIndex) substStack.pop();
    const topSubst = substStack.length > 0 && substStack[substStack.length - 1]![0] <= matchIndex ? substStack[substStack.length - 1]! : null;
    if (topSubst === null && matchIndex < outerEnd) continue;
    if (matchIndex > quoteLineEnd || matchIndex < quoteLineStart) { quoteLineStart = lineStartAt(text, matchIndex); quoteLineEnd = lineEndAt(text, matchIndex); quotePos = quoteLineStart; activeQuote = null; }
    const activeFenceLimit = activeFenceCloseLineStart(text, quoteLineStart, fenceState);
    const fenceEnd = activeFenceLimit < text.length ? fenceContentEnd(text, activeFenceLimit) : text.length;
    const scopeLimit = Math.min(topSubst !== null && topSubst[2] ? topSubst[1] : text.length, fenceEnd);
    let i = matchIndex + matchLen;
    let lineStart = quoteLineStart, lineEnd = Math.min(quoteLineEnd, scopeLimit);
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
    const outerQuote = activeQuote, openMarkdownTicks = openInlineCodeTicksAt(text, quoteLineStart, matchIndex, quoteLineEnd, inlineCodeState, fenceState);
    let quoteIndex = getQuoteIndex(i, lineEnd, outerQuote), pendingAttachedPrefix = false;
    const foundSubsts: Array<readonly [number, number, boolean]> = [], openSubsts: Array<{ readonly end: number; readonly attachedPrefix: boolean }> = [];
    const consumeUnclosedBacktickToScope = (valStart: number): void => {
      let bEnd = lineEnd;
      while (bEnd < scopeLimit && endsWithUnescapedBackslash(text, lineStart, bEnd)) {
        const ns = nextLineStartAt(text, bEnd); if (ns >= scopeLimit) break;
        const ne = Math.min(lineEndAt(text, ns), scopeLimit); if (isDigestBoundaryLine(text, ns, ne)) break;
        lineStart = ns; bEnd = lineEnd = ne; quoteIndex = getQuoteIndex(ns, lineEnd, outerQuote);
      }
      if (bEnd > valStart) spans.push([valStart, bEnd]);
      i = bEnd;
    };
    while (i < lineEnd || (openSubsts.length > 0 && lineEnd < openSubsts[openSubsts.length - 1]!.end)) {
      while (openSubsts.length > 0 && i >= openSubsts[openSubsts.length - 1]!.end) openSubsts.pop();
      if (i >= lineEnd) {
        if (openSubsts.length === 0 || lineEnd >= scopeLimit) break;
        const ns = nextLineStartAt(text, lineEnd);
        if (ns >= scopeLimit || ns >= openSubsts[openSubsts.length - 1]!.end) { openSubsts.length = 0; break; }
        const ne = Math.min(lineEndAt(text, ns), scopeLimit); if (isDigestBoundaryLine(text, ns, ne)) break;
        i = lineStart = ns; lineEnd = ne; quoteIndex = getQuoteIndex(i, lineEnd, outerQuote); pendingAttachedPrefix = false; continue;
      }
      const wsStart = i; while (i < lineEnd && (text[i] === ' ' || text[i] === '\t')) i += 1;
      if (i > wsStart) pendingAttachedPrefix = false;
      if (i >= lineEnd) continue;
      const ch = text[i]!;
      if (ch === '\\' && i + 1 === lineEnd && lineEnd < scopeLimit) {
        const ns = nextLineStartAt(text, lineEnd), ne = Math.min(lineEndAt(text, ns), scopeLimit);
        if (ns >= scopeLimit || isDigestBoundaryLine(text, ns, ne)) break;
        i = lineStart = ns; lineEnd = ne; quoteIndex = getQuoteIndex(i, lineEnd, outerQuote); continue;
      }
      if (ch === '$' && i + 1 < lineEnd && text[i + 1] === '(') {
        const se = scanBalancedCommandSubst(text, i, outerQuote, substCache, lineStart, lineEnd, scopeLimit);
        if (se !== -1) openSubsts.push({ end: Math.min(se, scopeLimit), attachedPrefix: pendingAttachedPrefix });
        pendingAttachedPrefix = false; i += 2; continue;
      }
      if (ch === ')' || ch === ';' || ch === '|' || ch === '&') {
        if (openSubsts.length === 0) break;
        const closedAttached = ch === ')' && i + 1 === openSubsts[openSubsts.length - 1]!.end ? openSubsts.pop()!.attachedPrefix : false;
        i += 1;
        if (closedAttached && i < lineEnd) {
          if (text[i] === '$' && i + 1 < lineEnd && text[i + 1] === '(') { pendingAttachedPrefix = true; continue; }
          if (!' \t;|&)`'.includes(text[i]!) && !isOuterQuoteTerminator(text, i, lineEnd, outerQuote)) {
            if (i >= quoteIndex.scopeEnd) quoteIndex = getQuoteIndex(i, lineEnd, outerQuote);
            const sx = scanShellArgEnd(text, i, lineStart, lineEnd, outerQuote, quoteIndex, substCache, openMarkdownTicks, scopeLimit, false, getQuoteIndex);
            lineStart = sx.lineStart; lineEnd = sx.lineEnd; quoteIndex = sx.quoteIndex;
            recordNestedSpan(foundSubsts, i, sx.end, sx.sawSubst, sx.sawQuote);
            pendingAttachedPrefix = sx.end + 1 < lineEnd && text[sx.end] === '$' && text[sx.end + 1] === '(';
            i = Math.max(sx.end, i + 1);
          }
        }
        continue;
      }
      if (ch === '#' && openSubsts.length > 0) { i = lineEnd; continue; }
      if (ch === '`') {
        const bt = scanBalancedBacktickSubst(text, i, lineEnd, outerQuote, openMarkdownTicks, scopeLimit); if (bt === null) break;
        foundSubsts.push([i, bt.end, false]); i = bt.end;
        if (bt.lineEnd !== lineEnd) { lineStart = lineStartAt(text, i); lineEnd = Math.min(bt.lineEnd, scopeLimit); quoteIndex = getQuoteIndex(i, lineEnd, outerQuote); }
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
      const token = scanShellArgEnd(text, i, lineStart, lineEnd, outerQuote, tokenStartQuoteIndex, substCache, openMarkdownTicks, scopeLimit, false, getQuoteIndex);
      lineStart = token.lineStart;
      lineEnd = token.lineEnd;
      quoteIndex = token.quoteIndex;
      if (token.end <= i) {
        i += 1;
        continue;
      }
      let decoded = '', hasDecoded = true, matched: CurlAuthFlagMatch | null = null;
      if (token.sawQuote || token.sawBackslash) {
        const word = decodeShellWord(text, i, token.end, outerQuote, tokenStartQuoteIndex, tokenStartLineEnd, true);
        decoded = word.decoded;
        hasDecoded = decoded.length > 0;
        matched = matchCurlAuthFlag(decoded, word.rawOffsets);
      } else if (text[i] === '-') {
        decoded = text.slice(i, token.end);
        matched = matchCurlAuthFlag(decoded, null, i);
      }
      const atInlineSubst = token.end + 1 < lineEnd && text[token.end] === '$' && text[token.end + 1] === '(';
      const atInlineUnclosedBt = token.end < lineEnd && text[token.end] === '`' && openMarkdownTicks === 0 && !(text[token.end + 1] === '`' && text[token.end + 2] === '`');
      const inlineSubstStart = atInlineSubst || atInlineUnclosedBt ? (matched?.kind === 'inline' ? matched.valueStart : (matched === null && decoded.length > 0 && CURL_VALUE_LONG_FLAG_EQ.includes(decoded) ? token.end : -1)) : -1;
      if (inlineSubstStart !== -1) {
        if (atInlineUnclosedBt) { consumeUnclosedBacktickToScope(inlineSubstStart); continue; }
        const ext = scanShellArgEnd(text, token.end, lineStart, lineEnd, outerQuote, quoteIndex, substCache, openMarkdownTicks, scopeLimit, true, getQuoteIndex);
        lineStart = ext.lineStart; lineEnd = ext.lineEnd; quoteIndex = ext.quoteIndex; i = ext.end;
        if (ext.end > inlineSubstStart) spans.push([inlineSubstStart, ext.end]);
        continue;
      }
      if (matched !== null) {
        if (matched.kind === 'inline') {
          i = token.end;
          if (matched.decodedValue.length > 0 && !ABSENT_ASSIGNMENT_VALUE.test(matched.decodedValue)) {
            spans.push([matched.valueStart, token.end]);
          }
          continue;
        }
        const nextVal = advanceCurlValueStart(text, token.end, lineEnd, scopeLimit);
        if (nextVal.lineEnd !== lineEnd) {
          lineStart = lineStartAt(text, nextVal.valueStart);
          lineEnd = Math.min(nextVal.lineEnd, scopeLimit);
          quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote);
        }
        if (nextVal.valueStart < lineEnd) {
          const valCh = text[nextVal.valueStart]!;
          if (valCh === ';' || valCh === '|' || valCh === '&' || valCh === ')'
            || isOuterQuoteTerminator(text, nextVal.valueStart, lineEnd, outerQuote)) {
            i = nextVal.valueStart;
            continue;
          }
          if (valCh === '`' && scanBalancedBacktickSubst(text, nextVal.valueStart, lineEnd, outerQuote, openMarkdownTicks, scopeLimit) === null) {
            if (openMarkdownTicks > 0 || (text[nextVal.valueStart + 1] === '`' && text[nextVal.valueStart + 2] === '`')) {
              i = nextVal.valueStart;
              continue;
            }
            consumeUnclosedBacktickToScope(nextVal.valueStart);
            continue;
          }
          if (nextVal.valueStart >= quoteIndex.scopeEnd) {
            quoteIndex = getQuoteIndex(nextVal.valueStart, lineEnd, outerQuote);
          }
          const valStartQuoteIndex = quoteIndex;
          const valStartLineEnd = lineEnd;
          const val = scanShellArgEnd(text, nextVal.valueStart, lineStart, lineEnd, outerQuote, valStartQuoteIndex, substCache, openMarkdownTicks, scopeLimit, true, getQuoteIndex);
          lineStart = val.lineStart;
          lineEnd = val.lineEnd;
          quoteIndex = val.quoteIndex;
          i = val.end;
          if (val.end > nextVal.valueStart) {
            const isSubstVal = val.sawSubst && ((text[nextVal.valueStart] === '$' && text[nextVal.valueStart + 1] === '(') || text[nextVal.valueStart] === '`');
            if (isSubstVal) spans.push([nextVal.valueStart, val.end]);
            else {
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
      recordNestedSpan(foundSubsts, i, token.end, token.sawSubst, token.sawQuote);
      pendingAttachedPrefix = atInlineSubst && hasDecoded;
      i = token.end;
    }
    if (topSubst === null && i > outerEnd) outerEnd = i;
    const parentEnd = topSubst !== null ? topSubst[1] : text.length;
    for (let k = foundSubsts.length - 1; k >= 0; k -= 1) { const [s, e, b] = foundSubsts[k]!; const ce = Math.min(e, parentEnd); if (ce - s >= 5) substStack.push([s, ce, b]); }
  }
  if (spans.length === 0) return;
  if (spans.length > 1) spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let [curStart, curEnd] = spans[0]!;
  for (let k = 1; k < spans.length; k += 1) {
    const [ns, ne] = spans[k]!;
    if (ns <= curEnd) { if (ne > curEnd) curEnd = ne; } else { if (onSecret(curStart, curEnd) === false) return; curStart = ns; curEnd = ne; }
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
  text: string, header: RegExp,
  options: { readonly caseInsensitiveKeys: boolean; readonly allowQuotedKeys: boolean; readonly notificationProse: boolean },
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  const splitMatches = findSplitContinuationAssignments(text, options.caseInsensitiveKeys, options.allowQuotedKeys, options.notificationProse);
  const state = createAssignmentScanState(text);
  let splitIdx = 0, lineStart = 0, lineEnd = -1, cursor = 0, regexMatch: RegExpExecArray | null = header.exec(text);
  let peekHeaderRe: RegExp | null = null, peekHeaderIdx = -2, peekSplitIdx = 0;
  let peekCurlRe: RegExp | null = null, peekCurlIdx = -2;
  let curValueStart = 0, curPickedRegex = false;
  const nextSameLineBoundary = (p: number, lim: number): number => {
    let cap = lim;
    if (curPickedRegex) { header.lastIndex = curValueStart; regexMatch = header.exec(text); curPickedRegex = false; }
    if (regexMatch !== null && regexMatch.index >= p) {
      if (regexMatch.index < cap) cap = regexMatch.index;
    } else if (regexMatch !== null) {
      if (peekHeaderIdx !== -1 && peekHeaderIdx < p) {
        if (peekHeaderRe === null) peekHeaderRe = new RegExp(header.source, header.flags);
        peekHeaderRe.lastIndex = p;
        const m = peekHeaderRe.exec(text);
        peekHeaderIdx = m !== null ? m.index : -1;
      }
      if (peekHeaderIdx >= p && peekHeaderIdx < cap) cap = peekHeaderIdx;
    }
    if (peekSplitIdx < splitIdx) peekSplitIdx = splitIdx;
    while (peekSplitIdx < splitMatches.length && splitMatches[peekSplitIdx]!.index < p) peekSplitIdx += 1;
    if (peekSplitIdx < splitMatches.length && splitMatches[peekSplitIdx]!.index < cap) cap = splitMatches[peekSplitIdx]!.index;
    if (peekCurlIdx !== -1 && peekCurlIdx < p) {
      if (peekCurlRe === null) peekCurlRe = new RegExp(CURL_COMMAND_START.source, 'gi');
      peekCurlRe.lastIndex = p;
      const cm = peekCurlRe.exec(text);
      peekCurlIdx = cm !== null ? cm.index : -1;
    }
    if (peekCurlIdx >= p && peekCurlIdx < cap) cap = peekCurlIdx;
    return cap;
  };
  while (regexMatch !== null || splitIdx < splitMatches.length) {
    while (splitIdx < splitMatches.length && splitMatches[splitIdx]!.index < cursor) splitIdx += 1;
    const split = splitIdx < splitMatches.length ? splitMatches[splitIdx]! : null;
    let matchIndex: number, valueStart: number, pickedRegex = false;
    if (split !== null && (regexMatch === null || split.index < regexMatch.index)) { matchIndex = split.index; valueStart = split.valueStart; splitIdx += 1; }
    else if (regexMatch !== null) { matchIndex = regexMatch.index; valueStart = regexMatch.index + regexMatch[0].length; pickedRegex = true; }
    else break;
    if (valueStart > lineEnd) { lineStart = lineStartAt(text, valueStart); lineEnd = lineEndAt(text, valueStart); }
    curValueStart = valueStart; curPickedRegex = pickedRegex;
    const scanned = scanAssignmentValue(text, valueStart, matchIndex >= lineStart ? lineStart : lineStartAt(text, matchIndex), lineEnd, options.notificationProse, state, nextSameLineBoundary);
    cursor = Math.max(scanned.end, valueStart);
    if (curPickedRegex || (regexMatch !== null && regexMatch.index < cursor)) { header.lastIndex = cursor; regexMatch = header.exec(text); }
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
