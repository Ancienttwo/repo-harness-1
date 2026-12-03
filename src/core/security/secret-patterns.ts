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
const SECRET_ASSIGNMENT_EXTENDED_CORE = '(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS|DATABASE[_-]?URL|POSTGRES[_-]?URL|MONGODB[_-]?URI|REDIS[_-]?URL|AUTHORIZATION)';
const SECRET_ASSIGNMENT_HEADER = new RegExp(`(?<!\\w)((?=[A-Z0-9_]*${SECRET_ASSIGNMENT_CORE})[A-Z0-9_]*)\\s*[:=][ \\t]*`, 'g');
const SECRET_FIELD_NAME_PATTERN = new RegExp(`^(?=[A-Za-z0-9_-]*${SECRET_ASSIGNMENT_EXTENDED_CORE})[A-Za-z0-9_-]+$`, 'i');
export const ABSENT_ASSIGNMENT_VALUE = /^(?:null|none|""|''|``|<unset>|redacted|(?:(?:bearer|basic)[ \t]+)?\[redacted\]|sha256:[0-9a-f]{64})$/i;
const YAML_BLOCK_SCALAR_HEADER = /^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#[^\r\n]*)?[ \t]*$/;
const SIBLING_KEY_LINE_PATTERN = /^(?:[A-Za-z_][A-Za-z0-9_-]*:[ \t]+|[A-Z_][A-Z0-9_]*=)/;
const CURL_COMMAND_START = /\bcurl(?=[ \t])/gi;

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

function buildAssignmentHeaderRegex(options: RedactSecretAssignmentsOptions): RegExp {
  const caseInsensitive = options.caseInsensitiveKeys === true;
  const allowQuoted = options.allowQuotedKeys === true;
  if (!caseInsensitive && !allowQuoted) {
    return new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g');
  }
  const core = caseInsensitive ? SECRET_ASSIGNMENT_EXTENDED_CORE : SECRET_ASSIGNMENT_CORE;
  const keyClass = caseInsensitive ? '[A-Za-z0-9_-]' : '[A-Z0-9_]';
  const bare = `(?=${keyClass}*${core})${keyClass}+`;
  // Negative lookbehind prevents rescanning inside long runs of key characters (such as `'-'.repeat(65536)`,
  // `'a'.repeat(65536)`, or `'_'.repeat(65536)`) while allowing bare keys right after punctuation/backticks
  // (for example `.npmrc` `//registry.npmjs.org/:_authToken=...` or inline `` `_authToken=...` ``).
  const keyBoundary = caseInsensitive ? '(?<![A-Za-z0-9_-])' : '(?<!\\w)';
  const labelTarget = caseInsensitive
    ? `(?:${bare}|(?:API|ACCESS|SECRET|AUTH|PRIVATE)[ \\t]+KEY|(?:DATABASE|POSTGRES|REDIS)[ \\t]+URL|MONGODB[ \\t]+URI)`
    : bare;
  const bareAssign = `${keyBoundary}${allowQuoted ? labelTarget : bare}\\s*[:=]`;
  if (!allowQuoted) {
    return new RegExp(`${bareAssign}[ \\t]*`, caseInsensitive ? 'gi' : 'g');
  }
  const labelPrefix = '(?:[A-Za-z0-9_-]+[ \\t]+){0,3}';
  const emphasisAfterColon = `${keyBoundary}[*~_]{1,6}${labelPrefix}${labelTarget}[:=][*~_]{1,6}(?=[ \\t\\r\\n"'\`]|$)`;
  const backtickAfterColon = `${keyBoundary}[*~_]{0,4}\`${labelPrefix}${labelTarget}[:=]\`[*~_]{0,4}(?=[ \\t\\r\\n"'\`]|$)`;
  const wrappedBeforeColon = `${keyBoundary}[*\`~_"']{1,8}${labelPrefix}${labelTarget}[*\`~_"']{0,8}\\s*[:=]`;
  return new RegExp(`(?:${emphasisAfterColon}|${backtickAfterColon}|${wrappedBeforeColon}|${bareAssign})[ \\t]*`, caseInsensitive ? 'gi' : 'g');
}

function scanUnquotedAssignmentEnd(text: string, start: number, lineEnd: number, notificationProse = false): number {
  let limit = lineEnd;
  if (!notificationProse) {
    let prevUnescapedSpace = false;
    let quote: '"' | "'" | '`' | null = null;
    for (let i = start; i < lineEnd; i += 1) {
      const ch = text[i];
      if (ch === '\\' && i + 1 < lineEnd) {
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
        break;
      }
      prevUnescapedSpace = ch === ' ' || ch === '\t';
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
 * True only when a closed quoted assignment value terminates at a structural boundary
 * (end of line, `;`, a contiguous run of `, ) ] }` followed by end of line / horizontal whitespace / `;`,
 * or in non-prose mode a whitespace-preceded `#` comment). Any other trailing token, shell suffix, or
 * expression on the same line fails closed and extends through `scanUnquotedAssignmentEnd`.
 */
function isQuotedValueBoundary(text: string, afterQuote: number, lineEnd: number, notificationProse = false): boolean {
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

function scanYamlBlockScalarEnd(text: string, headerLineStart: number, headerLineEnd: number): number {
  const headerIndent = lineIndentWidth(text, headerLineStart, headerLineEnd);
  let pos = nextLineStartAt(text, headerLineEnd);
  let lastContentEnd = headerLineEnd;
  while (pos < text.length) {
    const end = lineEndAt(text, pos);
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

interface QuoteScanState {
  unclosedDoubleFrom: number;
  unclosedSingleFrom: number;
  unclosedBacktickFrom: number;
}

function getUnclosedQuoteFrom(state: QuoteScanState, quote: '"' | "'" | '`'): number {
  if (quote === '"') return state.unclosedDoubleFrom;
  if (quote === "'") return state.unclosedSingleFrom;
  return state.unclosedBacktickFrom;
}

function setUnclosedQuoteFrom(state: QuoteScanState, quote: '"' | "'" | '`', pos: number): void {
  if (quote === '"') state.unclosedDoubleFrom = Math.min(state.unclosedDoubleFrom, pos);
  else if (quote === "'") state.unclosedSingleFrom = Math.min(state.unclosedSingleFrom, pos);
  else state.unclosedBacktickFrom = Math.min(state.unclosedBacktickFrom, pos);
}

/**
 * Scan one assignment value starting at `start` up to `lineEnd` in linear time.
 * In default mode, distinguishes unescaped whitespace-preceded `#` comments from literal or escaped `#`
 * characters inside secrets. When `notificationProse` is true, treats `#` as prose value text and
 * additionally captures closed multiline quoted values, YAML block scalars, and next-line values.
 */
function scanAssignmentValue(
  text: string,
  start: number,
  lineEnd: number,
  matchIndex: number,
  notificationProse = false,
  quoteState?: QuoteScanState,
): { readonly start: number; readonly end: number; readonly value: string } {
  if (start >= lineEnd) {
    if (!notificationProse || lineEnd >= text.length) return { start, end: start, value: '' };
    const nextStart = nextLineStartAt(text, lineEnd);
    if (nextStart >= text.length) return { start, end: start, value: '' };
    const nextEnd = lineEndAt(text, nextStart);
    const nextIndent = lineIndentWidth(text, nextStart, nextEnd);
    const nextContentStart = nextStart + nextIndent;
    if (nextContentStart >= nextEnd) return { start, end: start, value: '' };
    const headerIndent = lineIndentWidth(text, lineStartAt(text, matchIndex), lineEnd);
    const nextTrimmed = text.slice(nextContentStart, nextEnd);
    if (nextIndent <= headerIndent && SIBLING_KEY_LINE_PATTERN.test(nextTrimmed)) {
      return { start, end: start, value: '' };
    }
    return scanAssignmentValue(text, nextContentStart, nextEnd, nextStart, notificationProse, quoteState);
  }
  const first = text[start];
  if (!notificationProse && first === '#' && start > 0 && (text[start - 1] === ' ' || text[start - 1] === '\t')) {
    return { start, end: start, value: '' };
  }
  if (notificationProse && (first === '|' || first === '>')) {
    const restOfLine = text.slice(start, lineEnd);
    if (YAML_BLOCK_SCALAR_HEADER.test(restOfLine)) {
      const blockEnd = scanYamlBlockScalarEnd(text, lineStartAt(text, matchIndex), lineEnd);
      if (blockEnd > lineEnd) {
        return { start, end: blockEnd, value: text.slice(start, blockEnd) };
      }
    }
  }
  if (first === '"' || first === "'" || first === '`') {
    const searchLimit = notificationProse
      ? (quoteState !== undefined && start >= getUnclosedQuoteFrom(quoteState, first) ? lineEnd : text.length)
      : lineEnd;
    let closeIndex = -1;
    for (let i = start + 1; i < searchLimit; i += 1) {
      if (text[i] === '\\' && i + 1 < searchLimit) {
        i += 1;
        continue;
      }
      if (text[i] === first) {
        closeIndex = i;
        break;
      }
    }
    if (closeIndex === -1) {
      if (notificationProse && searchLimit === text.length && quoteState !== undefined) {
        setUnclosedQuoteFrom(quoteState, first, start + 1);
      }
      let end = lineEnd;
      while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
      return { start, end, value: text.slice(start, end) };
    }
    const afterQuote = closeIndex + 1;
    const closeLineEnd = closeIndex < lineEnd ? lineEnd : lineEndAt(text, afterQuote);
    if (isQuotedValueBoundary(text, afterQuote, closeLineEnd, notificationProse)) {
      return { start, end: afterQuote, value: text.slice(start, afterQuote) };
    }
    const end = scanUnquotedAssignmentEnd(text, afterQuote, closeLineEnd, notificationProse);
    return { start, end, value: text.slice(start, end) };
  }
  const end = scanUnquotedAssignmentEnd(text, start, lineEnd, notificationProse);
  return { start, end, value: text.slice(start, end) };
}

function lineEndAt(text: string, from: number): number {
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return i;
  }
  return text.length;
}

function scanShellArgEnd(text: string, start: number, lineEnd: number): number {
  let quote: '"' | "'" | null = null;
  let i = start;
  while (i < lineEnd) {
    const ch = text[i]!;
    if (ch === '\\' && i + 1 < lineEnd) {
      i += 2;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === ';' || ch === '|' || ch === '`' || (ch === '&' && text[i + 1] === '&')) {
      break;
    }
    i += 1;
  }
  return i;
}

function visitCurlBasicAuth(
  text: string,
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  const curl = new RegExp(CURL_COMMAND_START.source, 'gi');
  let lineEnd = -1;
  let match: RegExpExecArray | null;
  while ((match = curl.exec(text)) !== null) {
    let i = match.index + match[0].length;
    if (i > lineEnd) lineEnd = lineEndAt(text, i);
    while (i < lineEnd) {
      while (i < lineEnd && (text[i] === ' ' || text[i] === '\t')) i += 1;
      if (i >= lineEnd) break;
      const ch = text[i]!;
      if (ch === '\\' && i + 1 === lineEnd && lineEnd < text.length) {
        i = nextLineStartAt(text, lineEnd);
        lineEnd = lineEndAt(text, i);
        continue;
      }
      if (ch === ';' || ch === '|' || ch === '`' || (ch === '&' && text[i + 1] === '&')) break;
      let valueStart = -1;
      for (const flag of ['--user', '--proxy-user'] as const) {
        if (text.startsWith(`${flag}=`, i)) {
          valueStart = i + flag.length + 1;
          break;
        }
        if (text.startsWith(flag, i) && i + flag.length < lineEnd && (text[i + flag.length] === ' ' || text[i + flag.length] === '\t')) {
          let next = i + flag.length;
          while (next < lineEnd && (text[next] === ' ' || text[next] === '\t')) next += 1;
          valueStart = next;
          break;
        }
      }
      if (valueStart === -1 && (text.startsWith('-u', i) || text.startsWith('-U', i))) {
        if (i + 2 < lineEnd && (text[i + 2] === ' ' || text[i + 2] === '\t')) {
          let next = i + 2;
          while (next < lineEnd && (text[next] === ' ' || text[next] === '\t')) next += 1;
          valueStart = next;
        } else if (i + 2 < lineEnd) {
          const nextCh = text[i + 2]!;
          if (nextCh !== ';' && nextCh !== '|' && nextCh !== '`' && !(nextCh === '&' && text[i + 3] === '&')) {
            valueStart = i + 2;
          }
        }
      }
      if (valueStart !== -1 && valueStart < lineEnd) {
        const valueEnd = scanShellArgEnd(text, valueStart, lineEnd);
        i = valueEnd;
        if (valueEnd > valueStart && !ABSENT_ASSIGNMENT_VALUE.test(text.slice(valueStart, valueEnd))) {
          if (onSecret(valueStart, valueEnd) === false) return;
        }
        continue;
      }
      const tokenEnd = scanShellArgEnd(text, i, lineEnd);
      i = Math.max(tokenEnd, i + 1);
    }
    curl.lastIndex = Math.max(i, match.index + match[0].length);
  }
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
  notificationProse: boolean,
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  let lineEnd = -1;
  const quoteState: QuoteScanState = {
    unclosedDoubleFrom: Infinity,
    unclosedSingleFrom: Infinity,
    unclosedBacktickFrom: Infinity,
  };
  let match: RegExpExecArray | null;
  while ((match = header.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    if (valueStart > lineEnd) lineEnd = lineEndAt(text, valueStart);
    const scanned = scanAssignmentValue(text, valueStart, lineEnd, match.index, notificationProse, quoteState);
    header.lastIndex = Math.max(scanned.end, valueStart);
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
  visitSecretAssignments(text, buildAssignmentHeaderRegex(options), options.notificationProse === true, (valueStart, valueEnd) => {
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
  visitSecretAssignments(text, new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g'), false, () => {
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
