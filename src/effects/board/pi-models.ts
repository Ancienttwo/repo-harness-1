import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { stripVTControlCharacters } from 'node:util';
import type { resolvePiPathTarget } from '../pi-executable';
import { terminateProcessGroup } from '../process-group-termination';

export const PI_MODEL_LIST_TIMEOUT_MS = 10_000;
const PI_MODEL_LIST_MAX_BUFFER = 1024 * 1024;
const PROCESS_GROUP_KILL_CONFIRM_MS = 500;
const PI_MODEL_COLUMNS = /^provider\s+model\s+context\s+max-out\s+thinking\s+images$/u;
const PI_MODEL_ROW = /^(\S+)\s+(\S+)\s+\d+(?:\.\d+)?[KM]?\s+\d+(?:\.\d+)?[KM]?\s+(?:yes|no)\s+(?:yes|no)$/u;
const FRAMED_PROBE_SCRIPT = 'printf "\\n%s\\n" "$1"; end=$2; shift 2; NO_COLOR=1 FORCE_COLOR=0 "$@"; rc=$?; printf "\\n%s\\n" "$end"; exit "$rc"';

export type PiLaunchTarget = NonNullable<ReturnType<typeof resolvePiPathTarget>>;

export type PiModelListTarget =
  | { readonly kind: 'direct'; readonly pi: PiLaunchTarget }
  | { readonly kind: 'login-shell'; readonly wrap: (argv: readonly string[]) => readonly [string, ...string[]] };

export type PiModelListResult =
  | { readonly status: 'empty' }
  | { readonly status: 'blank' }
  | { readonly status: 'unrecognized_list' }
  | {
      readonly status: 'table';
      readonly models: readonly string[];
      readonly hasInvalidProviderRow: boolean;
      readonly hasOtherUnrecognizedLine: boolean;
    }
  | { readonly status: 'error' };

export interface PiModelListOptions {
  readonly target: PiModelListTarget;
  readonly provider: string;
  /** Optional `--list-models` search filter; pass `null` to list unfiltered and match `provider` in memory. */
  readonly search?: string | null;
  readonly cwd: string;
  readonly env: NodeJS.ProcessEnv;
  readonly extensionArgs?: readonly string[];
  readonly timeoutMs?: number;
}

/** Extract the Pi provider prefix before the first `/` in `<provider>/<model>`, or null when absent. */
export function piModelProvider(model: string | null): string | null {
  if (model === null) return null;
  const slash = model.indexOf('/');
  return slash > 0 ? model.slice(0, slash) : null;
}

/**
 * Parse `pi --offline --list-models [search]` output for one exact provider column.
 * Returns structured facts so callers map strictness (`seats launch`) or legacy auth rules (`probeAcpAuth`) from one parser.
 */
export function parsePiModelList(
  stdout: string,
  provider: string,
  searchPattern?: string,
): Exclude<PiModelListResult, { readonly status: 'error' }> {
  const lines = stripVTControlCharacters(stdout).trim().split(/\r?\n/u).map(line => line.trim());
  const header = lines.findIndex(line => PI_MODEL_COLUMNS.test(line));
  if (header < 0) {
    const knownEmpty = lines.some(line =>
      line.startsWith('No models available.')
      || (searchPattern !== undefined && line === `No models matching "${searchPattern}"`),
    );
    if (knownEmpty) return { status: 'empty' };
    return lines.includes('') ? { status: 'blank' } : { status: 'unrecognized_list' };
  }
  const models = new Set<string>();
  let hasInvalidProviderRow = false;
  let hasOtherUnrecognizedLine = false;
  for (const line of lines.slice(header + 1)) {
    if (line === '') continue;
    const match = PI_MODEL_ROW.exec(line);
    if (match === null) {
      if (line.split(/\s+/u, 1)[0] === provider) hasInvalidProviderRow = true;
      else hasOtherUnrecognizedLine = true;
      continue;
    }
    if (match[1] === provider) models.add(match[2]!);
  }
  return { status: 'table', models: [...models], hasInvalidProviderRow, hasOtherUnrecognizedLine };
}

function extractFramedStdout(stdout: string, startMarker: string, endMarker: string): string | null {
  const lines = stripVTControlCharacters(stdout).split(/\r?\n/u);
  const start = lines.findIndex(line => line.trim() === startMarker);
  if (start < 0) return null;
  const end = lines.findIndex((line, index) => index > start && line.trim() === endMarker);
  if (end < 0) return null;
  return lines.slice(start + 1, end).join('\n');
}

async function runPiListCommand(options: {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly env: NodeJS.ProcessEnv;
  readonly timeoutMs: number;
  readonly processGroup: boolean;
}): Promise<string | null> {
  return await new Promise<string | null>((resolve) => {
    let settled = false;
    let failed = false;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const chunks: Buffer[] = [];
    let child: ReturnType<typeof spawn>;
    try {
      // For login-shell runs, `detached: true` calls `setsid()` before exec on POSIX: the interactive shell gets a new
      // session with no controlling terminal (`/dev/tty` -> ENXIO) and a dedicated process group for atomic timeout kill.
      child = spawn(options.command, [...options.args], {
        cwd: options.cwd,
        env: options.env,
        detached: options.processGroup,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch {
      resolve(null);
      return;
    }

    const finish = (value: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };

    const abortChild = async () => {
      if (failed || settled) return;
      failed = true;
      clearTimeout(timer);
      const pid = child.pid;
      if (options.processGroup && pid !== undefined && pid > 0) {
        try {
          await terminateProcessGroup(pid, PROCESS_GROUP_KILL_CONFIRM_MS, { initialSignal: 'SIGKILL' });
        } catch {
          try { child.kill('SIGKILL'); } catch { /* already exited */ }
        }
      } else {
        try { child.kill('SIGKILL'); } catch { /* already exited */ }
      }
      finish(null);
    };

    const timer = setTimeout(() => { void abortChild(); }, options.timeoutMs);

    child.once('error', () => {
      if (!failed) {
        failed = true;
        finish(null);
      }
    });

    child.stdout?.on('data', (chunk: Buffer) => {
      if (failed) return;
      stdoutBytes += chunk.length;
      if (stdoutBytes > PI_MODEL_LIST_MAX_BUFFER) {
        void abortChild();
        return;
      }
      chunks.push(chunk);
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (failed) return;
      stderrBytes += chunk.length;
      if (stderrBytes > PI_MODEL_LIST_MAX_BUFFER) {
        void abortChild();
      }
    });

    child.once('close', (code, signal) => {
      if (failed) return;
      if (code !== 0 || signal !== null) {
        finish(null);
        return;
      }
      finish(Buffer.concat(chunks).toString('utf8'));
    });
  });
}

/** Run `pi --offline --list-models` and return parsed model-list facts for `provider`. */
export async function listPiProviderModels(options: PiModelListOptions): Promise<PiModelListResult> {
  const { target, provider, search, cwd, env, extensionArgs = [], timeoutMs = PI_MODEL_LIST_TIMEOUT_MS } = options;
  const rawSearch = search === undefined ? provider : search;
  // Pi parses a `--list-models` argument starting with `-` or `@` as a flag or file argument instead of a search pattern.
  const searchPattern = rawSearch === null || rawSearch.startsWith('-') || rawSearch.startsWith('@')
    ? undefined
    : rawSearch;
  const piFlags = [
    '--offline',
    ...extensionArgs,
    '--list-models',
    ...(searchPattern === undefined ? [] : [searchPattern]),
  ];
  if (target.kind === 'direct') {
    const stdout = await runPiListCommand({
      command: target.pi.command,
      args: [...target.pi.args, ...piFlags],
      cwd,
      env: { ...env, NO_COLOR: '1', FORCE_COLOR: '0' },
      timeoutMs,
      processGroup: false,
    });
    if (stdout === null) return { status: 'error' };
    return parsePiModelList(stdout, provider, searchPattern);
  }
  const startMarker = `__RH_PI_MODEL_LIST_START_${randomUUID()}__`;
  const endMarker = `__RH_PI_MODEL_LIST_END_${randomUUID()}__`;
  const [command, ...args] = target.wrap([
    '/bin/sh',
    '-c',
    FRAMED_PROBE_SCRIPT,
    '_',
    startMarker,
    endMarker,
    'pi',
    ...piFlags,
  ]);
  const rawStdout = await runPiListCommand({
    command,
    args,
    cwd,
    env,
    timeoutMs,
    processGroup: true,
  });
  if (rawStdout === null) return { status: 'error' };
  const stdout = extractFramedStdout(rawStdout, startMarker, endMarker);
  if (stdout === null) return { status: 'error' };
  return parsePiModelList(stdout, provider, searchPattern);
}
