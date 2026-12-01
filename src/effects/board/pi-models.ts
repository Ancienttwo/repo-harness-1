import { execFile } from 'node:child_process';
import { promisify, stripVTControlCharacters } from 'node:util';
import { resolvePiLaunchTarget, type resolvePiPathTarget } from '../pi-executable';

const runPiModelList = promisify(execFile);

export const PI_MODEL_LIST_TIMEOUT_MS = 10_000;
const PI_MODEL_LIST_MAX_BUFFER = 1024 * 1024;
const PI_MODEL_COLUMNS = /^provider\s+model\s+context\s+max-out\s+thinking\s+images$/u;
const PI_MODEL_ROW = /^(\S+)\s+(\S+)\s+\d+(?:\.\d+)?[KM]?\s+\d+(?:\.\d+)?[KM]?\s+(?:yes|no)\s+(?:yes|no)$/u;

export type PiLaunchTarget = NonNullable<ReturnType<typeof resolvePiPathTarget>>;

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
  readonly pi: PiLaunchTarget;
  readonly provider: string;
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

/** Resolve the launch PATH's `pi` executable and unwrap Windows shims without invoking a shell. */
export function resolvePiProbeTarget(env: NodeJS.ProcessEnv, cwd: string): PiLaunchTarget | null {
  const executable = Bun.which('pi', { PATH: env.PATH ?? '' });
  if (executable === null) return null;
  return resolvePiLaunchTarget(executable, env, { requireDirectLaunch: true, repoRoot: cwd });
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

/** Run `pi --offline --list-models` and return unique model IDs whose provider column matches `provider` exactly. */
export async function listPiProviderModels(options: PiModelListOptions): Promise<PiModelListResult> {
  const { pi, provider, cwd, env, extensionArgs = [], timeoutMs = PI_MODEL_LIST_TIMEOUT_MS } = options;
  // Pi parses a `--list-models` argument starting with `-` or `@` as a flag or file argument instead of a search pattern.
  const searchPattern = provider.startsWith('-') || provider.startsWith('@') ? undefined : provider;
  const args = [
    ...pi.args,
    '--offline',
    ...extensionArgs,
    '--list-models',
    ...(searchPattern === undefined ? [] : [searchPattern]),
  ];
  try {
    const execution = runPiModelList(pi.command, args, {
      cwd,
      env: { ...env, NO_COLOR: '1', FORCE_COLOR: '0' },
      timeout: timeoutMs,
      killSignal: 'SIGKILL',
      maxBuffer: PI_MODEL_LIST_MAX_BUFFER,
      windowsHide: true,
    });
    execution.child.stdin?.end();
    const { stdout } = await execution;
    return parsePiModelList(stdout, provider, searchPattern);
  } catch {
    return { status: 'error' };
  }
}
