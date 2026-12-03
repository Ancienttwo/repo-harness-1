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
  { type: 'url_token', pattern: /https?:\/\/(?<!https?:\/\/[^\s<>"']*?https?:\/\/)[^\s<>"']*[?&](?:token|key|secret|auth|signature|sig|code)=[^\s<>"']+/gi, replacement: '[ENDPOINT REDACTED]' },
  { type: 'telegram_token', pattern: /\b\d{5,16}:[A-Za-z0-9_-]{30,}\b/g, replacement: '[TELEGRAM TOKEN REDACTED]' },
  { type: 'slack_token', pattern: /xox[abposr]-[A-Za-z0-9-]{10,}/g, replacement: 'xox[REDACTED]' },
] as const;

const SECRET_ASSIGNMENT_CORE = '(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS|DATABASE_?URL|POSTGRES_?URL|MONGODB_?URI|REDIS_?URL)';
const SECRET_ASSIGNMENT_EXTENDED_CORE = '(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS|DATABASE[_-]?URL|POSTGRES[_-]?URL|MONGODB[_-]?URI|REDIS[_-]?URL|AUTHORIZATION)';
const SECRET_ASSIGNMENT_HEADER = new RegExp(`(?<!\\w)((?=[A-Z0-9_]*${SECRET_ASSIGNMENT_CORE})[A-Z0-9_]*)\\s*[:=][ \\t]*`, 'g');
const SECRET_FIELD_NAME_PATTERN = new RegExp(`^(?=[A-Za-z0-9_-]*${SECRET_ASSIGNMENT_EXTENDED_CORE})[A-Za-z0-9_-]+$`, 'i');
export const ABSENT_ASSIGNMENT_VALUE = /^(?:null|none|""|''|``|<unset>|redacted|(?:(?:bearer|basic)[ \t]+)?\[redacted\]|sha256:[0-9a-f]{64})$/i;

export interface RedactSecretAssignmentsOptions {
  readonly caseInsensitiveKeys?: boolean;
  readonly allowQuotedKeys?: boolean;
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
  const bareAssign = `${keyBoundary}${bare}\\s*[:=]`;
  if (!allowQuoted) {
    return new RegExp(`${bareAssign}[ \\t]*`, caseInsensitive ? 'gi' : 'g');
  }
  const emphasisAfterColon = `${keyBoundary}[*~_]{1,6}${bare}[:=][*~_]{1,6}(?=[ \\t"'\`]|$)`;
  const backtickAfterColon = `${keyBoundary}[*~_]{0,4}\`${bare}[:=]\`[*~_]{0,4}(?=[ \\t"'\`]|$)`;
  const wrappedBeforeColon = `${keyBoundary}[*\`~_"']{1,8}${bare}[*\`~_"']{0,8}\\s*[:=]`;
  return new RegExp(`(?:${emphasisAfterColon}|${backtickAfterColon}|${wrappedBeforeColon}|${bareAssign})[ \\t]*`, caseInsensitive ? 'gi' : 'g');
}

function scanUnquotedAssignmentEnd(text: string, start: number, lineEnd: number): number {
  let limit = lineEnd;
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
 * or a whitespace-preceded `#` comment). Any other trailing token, shell suffix, or expression on the
 * same line (such as `'' ,battery-staple`, `'a']b`, `"" + "secret"`, `"%s" % "secret"`, `"{0}" -f "secret"`,
 * `"" or "secret"`, or `"{}".format("secret")`) fails closed and extends through `scanUnquotedAssignmentEnd`.
 */
function isQuotedValueBoundary(text: string, afterQuote: number, lineEnd: number): boolean {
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
  return ch === '#' && next > afterQuote;
}

/**
 * Scan one assignment value starting at `start` up to `lineEnd` in linear time.
 * Distinguishes unescaped whitespace-preceded `#` comments from literal or escaped `#` characters
 * inside secrets (such as `PASSWORD=none#S3cret!`, `PASSWORD=#secret`, `PASSWORD=foo\ #bar`), and
 * captures complete single-, double-, or backtick-quoted values containing spaces or `#` while
 * failing closed whenever non-boundary tokens follow the closing quote on the same line.
 */
function scanAssignmentValue(text: string, start: number, lineEnd: number): { readonly end: number; readonly value: string } {
  if (start >= lineEnd) return { end: start, value: '' };
  const first = text[start];
  if (first === '#' && start > 0 && (text[start - 1] === ' ' || text[start - 1] === '\t')) {
    return { end: start, value: '' };
  }
  if (first === '"' || first === "'" || first === '`') {
    let closeIndex = -1;
    for (let i = start + 1; i < lineEnd; i += 1) {
      if (text[i] === '\\' && i + 1 < lineEnd) {
        i += 1;
        continue;
      }
      if (text[i] === first) {
        closeIndex = i;
        break;
      }
    }
    if (closeIndex === -1) {
      let end = lineEnd;
      while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
      return { end, value: text.slice(start, end) };
    }
    const afterQuote = closeIndex + 1;
    if (isQuotedValueBoundary(text, afterQuote, lineEnd)) {
      return { end: afterQuote, value: text.slice(start, afterQuote) };
    }
    const end = scanUnquotedAssignmentEnd(text, afterQuote, lineEnd);
    return { end, value: text.slice(start, end) };
  }
  const end = scanUnquotedAssignmentEnd(text, start, lineEnd);
  return { end, value: text.slice(start, end) };
}

function lineEndAt(text: string, from: number): number {
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return i;
  }
  return text.length;
}

function visitSecretAssignments(
  text: string,
  header: RegExp,
  onSecret: (valueStart: number, valueEnd: number) => boolean | void,
): void {
  let lineEnd = -1;
  let match: RegExpExecArray | null;
  while ((match = header.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    if (valueStart > lineEnd) lineEnd = lineEndAt(text, valueStart);
    const scanned = scanAssignmentValue(text, valueStart, lineEnd);
    header.lastIndex = Math.max(scanned.end, valueStart);
    if (scanned.value.length === 0 || ABSENT_ASSIGNMENT_VALUE.test(scanned.value)) continue;
    if (onSecret(valueStart, scanned.end) === false) return;
  }
}

/**
 * Redact complete credential assignment values (`KEY=value`, `KEY: "my secret pass"`,
 * `PASSWORD=none#S3cret!`, `PASSWORD=foo\ #bar`, `PASSWORD='my #secret pass'`, and optionally
 * lowercase/quoted YAML/JSON/Authorization keys) while preserving empty/absent placeholder values
 * (`""`, `''`, `null`, `none`, `<unset>`, `redacted`, `[REDACTED]`, `sha256:<64hex>`) and
 * unescaped whitespace-preceded inline `#` comments.
 */
export function redactSecretAssignments(text: string, options: RedactSecretAssignmentsOptions = {}): string {
  let out = '';
  let cursor = 0;
  visitSecretAssignments(text, buildAssignmentHeaderRegex(options), (valueStart, valueEnd) => {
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
  visitSecretAssignments(text, new RegExp(SECRET_ASSIGNMENT_HEADER.source, 'g'), () => {
    found = true;
    return false;
  });
  return found;
}

/** Replace each token rule match with the rule's replacement. */
export function replaceSecrets(text: string): string {
  let out = text;
  for (const { pattern, replacement } of SECRET_TOKEN_PATTERNS) out = out.replace(new RegExp(pattern.source, pattern.flags), replacement);
  return out;
}

// Some replacements still match their own rule (`Authorization: Bearer [REDACTED]`),
// so the check runs on the text with the replacement strings taken out.
export function hasUnredactedSecret(text: string): boolean {
  let rest = text;
  for (const { replacement } of SECRET_TOKEN_PATTERNS) rest = rest.split(replacement).join('');
  return containsSecret(rest);
}
