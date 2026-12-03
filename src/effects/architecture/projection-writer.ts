import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROJECTION_WRITER_DEFAULT_BRANCH, type ProjectionPublishStatusV1 } from 'archctx-contracts';
import type { ArchitectureProjectionPolicy } from '../../core/architecture/contracts';
import {
  ARCHCTX_REQUIRED_VERSION,
  PROJECTION_VERIFIED_STATE_PROTOCOL,
  classifyArchitectureFreshness,
  decodeProjectionPublishWindowState,
  decodeProjectionVerifiedPublishState,
  defaultProjectionPublishWindowState,
  defaultProjectionVerifiedPublishState,
  evaluateProjectionPublishWindow,
  parseProjectionPublishRunCompletion,
  parseProjectionPublishStatusCoverage,
  recordProjectionPublishWindowSuccess,
  resolveProjectionPublishWindowConfig,
  shouldBypassPublishWindowForFreshness,
  summarizeArchitectureRender,
  type ArchitectureFreshness,
  type ProjectionPublishWindowConfig,
  type ProjectionPublishWindowStateV1,
  type ProjectionVerifiedPublishStateV1,
} from '../../core/architecture/projection';
import { publishFileByRename } from '../atomic-append';
import { gitExecFileSync } from '../git/runner';
import { runProcess } from '../process-runner';
import { isRepoHarnessSourceCheckout } from '../source-checkout';
import {
  ArchctxClient,
  architectureProjectionRequest,
  assertSafeCodeGraphDestination,
  bootstrapWorktreeCodeGraph,
  resolveCompatibleNodeRuntime,
  resolvePackageLocalArchctx,
  runArchitectureProjection,
} from './archctx-provider';
import { readRenderClockStart } from './architecture-read';

const FOLLOW_INTERVAL_MS = 300_000;
/** EX_TEMPFAIL: the supervisor restarts the writer on a non-zero exit, now with the new code. */
export const WRITER_RESTART_EXIT_CODE = 75;
const UPDATE_SCHEMA_VERSION = 'repo-harness.projection-writer-update/v1';
const PROJECTION_MANIFEST_PATH = 'docs/architecture/.projection-manifest.json';
const ARCHCONTEXT_MANIFEST_PATH = '.archcontext/manifest.yaml';
const WRITER_DEFAULT_REMOTE = 'origin';
const WRITER_DEFAULT_BASE = 'main';

/**
 * Repository policy only. archctx owns locking, rendering, Git writes and PR publication.
 * The writer accepts proven observed major changes; archctx still declines unprovable ones.
 * The owner's GO to merge the rolling PR is the acceptance.
 * `follow` runs one `once` publication per interval; the repo-harness loop updates the writer code first.
 */
const ARCHCTX_STDOUT_DRAIN_AFTER_EXIT_MS = 250;
const SHA_HEX_PATTERN = /^[0-9a-f]{40}$/;

export interface ArchitectureWriterOptions {
  readonly baseSha?: string;
}

export function architectureWriterArgs(
  mode: string,
  stateDir: string | undefined,
  options: ArchitectureWriterOptions = {},
): string[] {
  if (!stateDir || !isAbsolute(stateDir)) throw new Error('ARCHCONTEXT_STATE_DIR must be an explicit absolute path for the shared writer state');
  if (!['status', 'once', 'follow'].includes(mode)) throw new Error('Usage: rh arch projection publish <status|once|follow>');
  if (options.baseSha !== undefined) {
    if (mode !== 'once') {
      throw new Error('--base-sha is supported only in once mode');
    }
    if (!SHA_HEX_PATTERN.test(options.baseSha)) {
      throw new Error(`Invalid --base-sha ${JSON.stringify(options.baseSha)}: expected 40-character lowercase hex SHA`);
    }
  }
  const target = ['--remote', 'origin', '--base', 'main'];
  return mode === 'status'
    ? ['projection', 'publish-status', ...target, '--json']
    : [
        'projection',
        'publish',
        ...target,
        '--branch',
        PROJECTION_WRITER_DEFAULT_BRANCH,
        '--publisher',
        'gh',
        '--accept-observed-major-change',
        '--json',
        ...(options.baseSha !== undefined ? ['--base-sha', options.baseSha] : []),
      ];
}

export type WriterCheckoutSync = { state: 'current' } | { state: 'updated'; from: string; to: string };

/** Lives in `node_modules`, so a removed dependency tree also removes the install proof. */
const INSTALL_MARKER = 'node_modules/.repo-harness-writer-install';

export class WriterUpdateFailure extends Error {
  constructor(message: string, readonly head: string | null, readonly target: string | null) { super(message); }
}

/**
 * The writer code is the checkout at `origin/main` with its dependencies installed for that commit.
 * archctx uses the checkout only as the Git repository: it renders in its own detached worktree
 * under ARCHCONTEXT_STATE_DIR, so moving this checkout's HEAD does not move the projection target.
 * `runningHead` is the commit the running process loaded. Any fast-forward or install returns
 * `updated`, because the process must restart to load the new code and dependencies.
 */
export function syncWriterCheckout(checkoutRoot: string, runningHead: string, bun: string): WriterCheckoutSync {
  const git = (args: string[]) => gitExecFileSync(['-C', checkoutRoot, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const markerPath = join(checkoutRoot, INSTALL_MARKER);
  let head: string | null = null;
  let target: string | null = null;
  try {
    head = git(['rev-parse', 'HEAD']);
    git(['fetch', '--quiet', 'origin', 'main']);
    target = git(['rev-parse', '--verify', 'refs/remotes/origin/main^{commit}']);
    const installed = existsSync(markerPath) ? readFileSync(markerPath, 'utf8').trim() : null;
    // Local edits are unreviewed code: refuse them whether or not main moved.
    if (git(['status', '--porcelain']) !== '') throw new Error(`the writer checkout has local changes; it refuses to run or fast-forward ${checkoutRoot}`);
    if (head === target && installed === target && runningHead === target) return { state: 'current' };
    if (head !== target) {
      git(['merge', '--ff-only', '--quiet', target]);
      head = git(['rev-parse', 'HEAD']);
      // A checkout ahead of main merges as a no-op; it is not the main code.
      if (head !== target) throw new Error(`the writer checkout has commits that are not on origin/main; it refuses to run ${head}`);
    }
    if (installed !== target) {
      rmSync(markerPath, { force: true });
      const install = runProcess(bun, ['install', '--frozen-lockfile'], { cwd: checkoutRoot, timeoutMs: FOLLOW_INTERVAL_MS });
      if (install.status !== 0) throw new Error(`bun install --frozen-lockfile failed: ${(install.stderr || install.error || '').trim()}`);
      writeFileSync(markerPath, `${target}\n`);
    }
    return { state: 'updated', from: runningHead, to: target };
  } catch (error) {
    throw new WriterUpdateFailure((error instanceof Error ? error.message : String(error)).trim(), head, target);
  }
}

export interface FreshnessGateEvaluation {
  readonly wouldFail: boolean;
  readonly freshness: ArchitectureFreshness | 'error';
  readonly reason?: string;
  readonly baseSha?: string;
}

export type WriterPublishOutcome = number | { readonly exitCode: number; readonly stdout: string };

export interface FollowWriterPorts {
  /** Runs one publication and returns its exit code (or exit code + stdout JSON envelope). */
  readonly publishOnce: () => Promise<WriterPublishOutcome>;
  /** Reads pre-publish status JSON so already-processed outcomes can verify complete coverage. */
  readonly readPublishStatus?: () => Promise<WriterPublishOutcome>;
  /** Waits one interval; returns true when the process must stop. */
  readonly wait: () => Promise<boolean>;
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly now?: () => Date;
  readonly windowConfig?: ProjectionPublishWindowConfig;
  readonly windowStatePath?: string;
  readonly verifiedStatePath?: string;
  readonly checkFreshness?: (now: Date) => Promise<FreshnessGateEvaluation> | FreshnessGateEvaluation;
}

function assertSafeWriterStatePath(target: string, label: string): void {
  const dir = dirname(target);
  const dirStat = lstatSync(dir, { throwIfNoEntry: false });
  if (dirStat !== undefined && (!dirStat.isDirectory() || dirStat.isSymbolicLink())) {
    throw new Error(`${label} directory is not a regular directory: ${dir}`);
  }
  const fileStat = lstatSync(target, { throwIfNoEntry: false });
  if (fileStat !== undefined && (!fileStat.isFile() || fileStat.isSymbolicLink())) {
    throw new Error(`${label} path is not a regular file: ${target}`);
  }
}

function stateScopedKey(identity: string): string {
  return createHash('sha256')
    .update(`${identity}\0${WRITER_DEFAULT_REMOTE}\0${WRITER_DEFAULT_BASE}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

function resolveRepositoryIdentity(repoRoot: string): string {
  const canonicalRepo = realpathSync(repoRoot);
  try {
    const commonDir = gitExecFileSync(
      ['-C', canonicalRepo, 'rev-parse', '--git-common-dir'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ).trim();
    if (commonDir.length > 0) {
      return realpathSync(resolve(canonicalRepo, commonDir));
    }
  } catch {
    // Non-git test roots fall back to their canonical directory path.
  }
  return canonicalRepo;
}

export function projectionPublishWindowStatePath(stateDir: string, repoRoot: string): string {
  return join(stateDir, 'repo-harness', 'publish-window', `${stateScopedKey(realpathSync(repoRoot))}.json`);
}

export function projectionVerifiedPublishStatePath(stateDir: string, repoRoot: string): string {
  return join(stateDir, 'repo-harness', 'verified-publish', `${stateScopedKey(resolveRepositoryIdentity(repoRoot))}.json`);
}

function readWriterStateFile<T>(
  path: string,
  label: string,
  fallback: () => T,
  decode: (parsed: unknown) => T,
): T {
  assertSafeWriterStatePath(path, label);
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return fallback();
    throw error;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${label} at ${path} is not valid JSON`);
  }
  return decode(parsed);
}

function writeWriterStateFile(path: string, label: string, state: unknown): void {
  assertSafeWriterStatePath(path, label);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  publishFileByRename(path, Buffer.from(`${JSON.stringify(state, null, 2)}\n`, 'utf8'), temporary);
}

export function readProjectionPublishWindowState(path: string): ProjectionPublishWindowStateV1 {
  return readWriterStateFile(
    path,
    'projection publish window state',
    defaultProjectionPublishWindowState,
    decodeProjectionPublishWindowState,
  );
}

function writeProjectionPublishWindowState(path: string, state: ProjectionPublishWindowStateV1): void {
  writeWriterStateFile(path, 'projection publish window state', state);
}

export function readProjectionVerifiedPublishState(path: string): ProjectionVerifiedPublishStateV1 {
  return readWriterStateFile(
    path,
    'projection verified publish state',
    defaultProjectionVerifiedPublishState,
    decodeProjectionVerifiedPublishState,
  );
}

export function writeProjectionVerifiedPublishState(path: string, state: ProjectionVerifiedPublishStateV1): void {
  writeWriterStateFile(path, 'projection verified publish state', state);
}

interface VerifiedPublishEvaluation {
  readonly verified: boolean;
  readonly baseShaMismatch: boolean;
  readonly actualBaseSha: string | null;
  readonly result: 'up-to-date' | 'published' | null;
  readonly baseSha: string | null;
}

function verifyPublishOutcome(
  outcome: WriterPublishOutcome,
  preStatusOutcome: WriterPublishOutcome | undefined,
  verifiedState: ProjectionVerifiedPublishStateV1,
  expectedBaseSha?: string,
): VerifiedPublishEvaluation {
  if (typeof outcome === 'number') {
    return { verified: false, baseShaMismatch: false, actualBaseSha: null, result: null, baseSha: null };
  }
  const completion = parseProjectionPublishRunCompletion(outcome.stdout);
  const actualBaseSha = 'baseSha' in completion ? completion.baseSha : null;
  if (outcome.exitCode !== 0) {
    return { verified: false, baseShaMismatch: false, actualBaseSha, result: null, baseSha: null };
  }
  if (expectedBaseSha !== undefined && actualBaseSha !== expectedBaseSha) {
    return { verified: false, baseShaMismatch: true, actualBaseSha, result: null, baseSha: null };
  }
  if (completion.complete) {
    return {
      verified: true,
      baseShaMismatch: false,
      actualBaseSha: completion.baseSha,
      result: completion.result,
      baseSha: completion.baseSha,
    };
  }
  if (!completion.needsStatusVerification || completion.baseSha === null) {
    return { verified: false, baseShaMismatch: false, actualBaseSha, result: null, baseSha: null };
  }
  const targetSha = completion.baseSha;
  const statusVerified =
    preStatusOutcome !== undefined
    && typeof preStatusOutcome !== 'number'
    && preStatusOutcome.exitCode === 0
    && parseProjectionPublishStatusCoverage(preStatusOutcome.stdout, targetSha).complete;
  const recordVerified =
    verifiedState.verified_base_sha === targetSha
    && verifiedState.verified_result !== null;
  if (!statusVerified && !recordVerified) {
    return { verified: false, baseShaMismatch: false, actualBaseSha: targetSha, result: null, baseSha: null };
  }
  return {
    verified: true,
    baseShaMismatch: false,
    actualBaseSha: targetSha,
    result: recordVerified ? verifiedState.verified_result : 'published',
    baseSha: targetSha,
  };
}

function buildRecordedVerifiedState(
  evaluation: VerifiedPublishEvaluation,
  now: Date,
): ProjectionVerifiedPublishStateV1 | null {
  if (!evaluation.verified || evaluation.baseSha === null || evaluation.result === null) return null;
  if (!SHA_HEX_PATTERN.test(evaluation.baseSha)) return null;
  return {
    protocol: PROJECTION_VERIFIED_STATE_PROTOCOL,
    verified_base_sha: evaluation.baseSha,
    verified_result: evaluation.result,
    updated_at: now.toISOString(),
  };
}

function writerProjectionPolicy(): ArchitectureProjectionPolicy {
  return {
    provider: 'archctx',
    applyMode: 'manual',
    requiredVersion: ARCHCTX_REQUIRED_VERSION,
    timeoutMs: 120_000,
  };
}

function isSafeCodeGraphSource(root: string, env: NodeJS.ProcessEnv): boolean {
  const indexDirectory = join(root, '.codegraph');
  if (
    lstatSync(indexDirectory, { throwIfNoEntry: false })?.isDirectory() !== true
    || lstatSync(join(indexDirectory, 'codegraph.db'), { throwIfNoEntry: false })?.isFile() !== true
  ) {
    return false;
  }
  try {
    assertSafeCodeGraphDestination(root, { env });
    return true;
  } catch {
    return false;
  }
}

/**
 * Evaluate the architecture freshness gate on `origin/main` inside an isolated detached worktree
 * using the same render-check, clock-start, and `classifyArchitectureFreshness` rules as daily CI,
 * keeping `repoRoot` and its `.codegraph/.gitignore` read-only.
 */
export function evaluateRepositoryFreshnessGate(
  repoRoot: string,
  checkoutRoot: string,
  env: NodeJS.ProcessEnv,
  now: Date,
): FreshnessGateEvaluation {
  const git = (cwd: string, args: string[]) => gitExecFileSync(['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const policy = writerProjectionPolicy();
  let originMainSha: string | undefined;
  let tempParent: string | undefined;
  let tempWorktree: string | undefined;
  try {
    if (realpathSync(repoRoot) !== realpathSync(checkoutRoot)) {
      git(repoRoot, ['fetch', '--quiet', WRITER_DEFAULT_REMOTE, WRITER_DEFAULT_BASE]);
    }
    originMainSha = git(repoRoot, ['rev-parse', '--verify', `refs/remotes/${WRITER_DEFAULT_REMOTE}/${WRITER_DEFAULT_BASE}^{commit}`]);
    let status: ProjectionPublishStatusV1 | null = null;
    try {
      status = new ArchctxClient(repoRoot, ARCHCTX_REQUIRED_VERSION, { env, policy }).data(
        ['projection', 'publish-status', '--remote', WRITER_DEFAULT_REMOTE, '--base', WRITER_DEFAULT_BASE, '--json'],
        policy.timeoutMs,
      ) as ProjectionPublishStatusV1;
    } catch {
      status = null;
    }

    tempParent = mkdtempSync(join(tmpdir(), 'rh-writer-freshness-'));
    tempWorktree = join(tempParent, 'wt');
    git(repoRoot, ['worktree', 'add', '--detach', '--quiet', tempWorktree, originMainSha]);
    const checkRoot = tempWorktree;

    if (!existsSync(join(checkRoot, PROJECTION_MANIFEST_PATH)) || !existsSync(join(checkRoot, ARCHCONTEXT_MANIFEST_PATH))) {
      return { wouldFail: true, freshness: 'incomplete', reason: 'manifest_missing', baseSha: originMainSha };
    }

    const sourceRoot = isSafeCodeGraphSource(repoRoot, env)
      ? repoRoot
      : typeof status?.worktreePath === 'string' && isSafeCodeGraphSource(status.worktreePath, env)
        ? status.worktreePath
        : null;
    if (sourceRoot !== null) {
      bootstrapWorktreeCodeGraph(sourceRoot, checkRoot, { env, policy });
    }

    const summary = summarizeArchitectureRender(
      runArchitectureProjection(architectureProjectionRequest('check', checkRoot, { policy }), checkRoot, { env, policy }),
    );
    if (summary.renderEquivalent === true) {
      return { wouldFail: false, freshness: 'fresh', baseSha: originMainSha };
    }
    if (summary.renderEquivalent === null) {
      const freshness = classifyArchitectureFreshness(summary, now, now);
      return {
        wouldFail: true,
        freshness,
        reason: summary.humanActions.map(action => action.reasonCode).join(',') || freshness,
        baseSha: originMainSha,
      };
    }

    const manifestCommit = git(checkRoot, ['log', '--first-parent', '-1', '--format=%H', '--', PROJECTION_MANIFEST_PATH]);
    if (!manifestCommit) {
      return { wouldFail: true, freshness: 'incomplete', reason: 'no_manifest_commit', baseSha: originMainSha };
    }
    const afterRaw = git(checkRoot, ['rev-list', '--first-parent', '--reverse', `${manifestCommit}..HEAD`]);
    const after = afterRaw === '' ? [] : afterRaw.split('\n').filter(Boolean);
    const startSha = readRenderClockStart(checkRoot, summary.differingTargets, manifestCommit, after, { env, policy });
    const sinceIso = git(checkRoot, ['show', '-s', '--format=%cI', startSha]);
    const since = new Date(sinceIso);
    if (Number.isNaN(since.getTime())) throw new Error(`invalid commit time ${sinceIso}`);
    const freshness = classifyArchitectureFreshness(summary, since, now);
    return {
      wouldFail: shouldBypassPublishWindowForFreshness(freshness),
      freshness,
      baseSha: originMainSha,
    };
  } catch (error) {
    return {
      wouldFail: true,
      freshness: 'error',
      reason: error instanceof Error ? error.message : String(error),
      ...(originMainSha !== undefined ? { baseSha: originMainSha } : {}),
    };
  } finally {
    if (tempWorktree !== undefined) {
      try { git(repoRoot, ['worktree', 'remove', '--force', tempWorktree]); } catch { /* best-effort worktree cleanup */ }
    }
    if (tempParent !== undefined) {
      rmSync(tempParent, { recursive: true, force: true });
    }
  }
}

/**
 * Each iteration first updates the writer code. An update failure writes a JSON line to stdout
 * every iteration and the same line to stderr once per distinct error, and skips publication:
 * the running code may be older than the archctx that main pins.
 */
export async function followArchitectureWriter(checkoutRoot: string, runningHead: string, bun: string, ports: FollowWriterPorts): Promise<number> {
  const windowConfig = ports.windowConfig ?? resolveProjectionPublishWindowConfig();
  const readNow = ports.now ?? (() => new Date());
  let inMemoryState = ports.windowStatePath ? null : defaultProjectionPublishWindowState();
  let inMemoryVerifiedState = ports.verifiedStatePath ? null : defaultProjectionVerifiedPublishState();
  let noticed: string | null = null;
  for (;;) {
    let sync: WriterCheckoutSync | null = null;
    try {
      sync = syncWriterCheckout(checkoutRoot, runningHead, bun);
      noticed = null;
    } catch (error) {
      if (!(error instanceof WriterUpdateFailure)) throw error;
      const line = JSON.stringify({ schemaVersion: UPDATE_SCHEMA_VERSION, result: 'update-failed', code: 'writer_update_failed', checkout: checkoutRoot, runningHead, head: error.head, target: error.target, error: error.message, at: readNow().toISOString() });
      ports.stdout(line);
      if (noticed !== error.message) ports.stderr(line);
      noticed = error.message;
    }
    if (sync?.state === 'updated') {
      ports.stdout(JSON.stringify({ schemaVersion: UPDATE_SCHEMA_VERSION, result: 'updated', from: sync.from, to: sync.to, at: readNow().toISOString() }));
      return WRITER_RESTART_EXIT_CODE;
    }
    if (sync?.state === 'current') {
      const now = readNow();
      const windowState = ports.windowStatePath
        ? readProjectionPublishWindowState(ports.windowStatePath)
        : inMemoryState!;
      const decision = evaluateProjectionPublishWindow(windowConfig, windowState, now);
      let shouldPublish = decision.due;
      let publishedSha: string | null = null;
      if (!decision.due) {
        const freshnessEval = ports.checkFreshness
          ? await ports.checkFreshness(now)
          : evaluateRepositoryFreshnessGate(checkoutRoot, checkoutRoot, process.env, now);
        if (freshnessEval.wouldFail) {
          shouldPublish = true;
          publishedSha = freshnessEval.baseSha ?? null;
        } else {
          ports.stdout(JSON.stringify({
            schemaVersion: UPDATE_SCHEMA_VERSION,
            result: 'skipped',
            reason: decision.reason,
            freshness: freshnessEval.freshness,
            nextAt: decision.next_at,
            ...(freshnessEval.baseSha !== undefined ? { baseSha: freshnessEval.baseSha } : {}),
            at: now.toISOString(),
          }));
        }
      }
      if (shouldPublish) {
        const verifiedState = ports.verifiedStatePath
          ? readProjectionVerifiedPublishState(ports.verifiedStatePath)
          : inMemoryVerifiedState!;
        const preStatusOutcome = ports.readPublishStatus
          ? await ports.readPublishStatus()
          : undefined;
        const outcome = await ports.publishOnce();
        const evaluation = verifyPublishOutcome(outcome, preStatusOutcome, verifiedState);
        if (evaluation.verified) {
          const nextState = recordProjectionPublishWindowSuccess(
            windowConfig,
            windowState,
            now,
            evaluation.baseSha ?? publishedSha,
          );
          if (ports.windowStatePath) {
            writeProjectionPublishWindowState(ports.windowStatePath, nextState);
          } else {
            inMemoryState = nextState;
          }
          const nextVerifiedState = buildRecordedVerifiedState(evaluation, now);
          if (nextVerifiedState) {
            if (ports.verifiedStatePath) {
              writeProjectionVerifiedPublishState(ports.verifiedStatePath, nextVerifiedState);
            } else {
              inMemoryVerifiedState = nextVerifiedState;
            }
          }
        }
      }
    }
    if (await ports.wait()) return 0;
  }
}

/**
 * Runs the pinned archctx from the repo-harness package against `repoRoot`.
 * archctx derives the writer repository from its cwd, so the cwd is the target repo, not the package.
 */
export async function runArchitectureWriter(
  repoRoot: string,
  mode: string,
  env: NodeJS.ProcessEnv,
  options: ArchitectureWriterOptions = {},
): Promise<number> {
  const args = architectureWriterArgs(mode, env.ARCHCONTEXT_STATE_DIR, options);
  if (mode === 'status') return runArchctx(repoRoot, args, env);
  const verifiedStatePath = projectionVerifiedPublishStatePath(env.ARCHCONTEXT_STATE_DIR!, repoRoot);
  const readStatus = () => runArchctxProcess(
    repoRoot,
    architectureWriterArgs('status', env.ARCHCONTEXT_STATE_DIR),
    env,
    true,
    false,
  );
  if (mode === 'once') {
    const existingVerified = readProjectionVerifiedPublishState(verifiedStatePath);
    const preStatusOutcome = await readStatus();
    const outcome = await runArchctxWithStdout(repoRoot, args, env);
    const evaluation = verifyPublishOutcome(outcome, preStatusOutcome, existingVerified, options.baseSha);
    if (outcome.exitCode === 0 && evaluation.verified) {
      const nextVerifiedState = buildRecordedVerifiedState(evaluation, new Date());
      if (nextVerifiedState) {
        writeProjectionVerifiedPublishState(verifiedStatePath, nextVerifiedState);
      }
    }
    if (options.baseSha !== undefined && outcome.exitCode === 0 && !evaluation.verified) {
      const detail = evaluation.baseShaMismatch
        ? `base SHA mismatch (expected ${options.baseSha}, got ${evaluation.actualBaseSha ?? 'none'})`
        : `unverified or partial projection outcome for ${options.baseSha}`;
      process.stderr.write(`rh arch projection publish once failed: ${detail}\n`);
      return 1;
    }
    return outcome.exitCode;
  }
  const windowConfig = resolveProjectionPublishWindowConfig(env);
  const windowStatePath = projectionPublishWindowStatePath(env.ARCHCONTEXT_STATE_DIR!, repoRoot);
  const checkoutRoot = realpathSync(fileURLToPath(new URL('../../..', import.meta.url)));
  const git = (args: string[]) => gitExecFileSync(['-C', checkoutRoot, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const topLevel = (() => { try { return realpathSync(git(['rev-parse', '--show-toplevel'])); } catch { return null; } })();
  if (!process.versions.bun || topLevel !== checkoutRoot || !isRepoHarnessSourceCheckout(checkoutRoot)) {
    throw new Error(`publish follow runs only under bun from a repo-harness Git source checkout; ${checkoutRoot} is not one`);
  }
  let stopped = false;
  const stop = () => { stopped = true; };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  try {
    return await followArchitectureWriter(checkoutRoot, git(['rev-parse', 'HEAD']), process.execPath, {
      publishOnce: () => runArchctxWithStdout(repoRoot, args, env),
      readPublishStatus: readStatus,
      wait: () => (stopped ? Promise.resolve(true) : waitOrStop()),
      stdout: (line) => process.stdout.write(`${line}\n`),
      stderr: (line) => process.stderr.write(`${line}\n`),
      windowConfig,
      windowStatePath,
      verifiedStatePath,
      checkFreshness: (at) => evaluateRepositoryFreshnessGate(repoRoot, checkoutRoot, env, at),
    });
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}

async function runArchctx(repoRoot: string, args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  return (await runArchctxProcess(repoRoot, args, env, false)).exitCode;
}

async function runArchctxWithStdout(repoRoot: string, args: string[], env: NodeJS.ProcessEnv): Promise<{ readonly exitCode: number; readonly stdout: string }> {
  return runArchctxProcess(repoRoot, args, env, true, true);
}

async function runArchctxProcess(
  repoRoot: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  captureStdout: boolean,
  echoStdout = captureStdout,
): Promise<{ readonly exitCode: number; readonly stdout: string }> {
  const provider = resolvePackageLocalArchctx();
  const node = resolveCompatibleNodeRuntime(env);
  const child = spawn(node, [provider.binaryPath, ...args], {
    cwd: repoRoot,
    env,
    stdio: captureStdout ? ['ignore', 'pipe', 'inherit'] : 'inherit',
  });
  const chunks: Buffer[] = [];
  let settled = false;
  const onStdoutData = (chunk: Buffer | string) => {
    if (settled) return;
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    chunks.push(buf);
    if (echoStdout) process.stdout.write(buf);
  };
  if (captureStdout && child.stdout) {
    child.stdout.on('data', onStdoutData);
  }
  const interrupt = () => child.kill('SIGINT');
  const terminate = () => child.kill('SIGTERM');
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', terminate);
  try {
    return await new Promise<{ readonly exitCode: number; readonly stdout: string }>((resolveExit, reject) => {
      let exitDrainTimer: ReturnType<typeof setTimeout> | undefined;
      let exitCodeSeen: number | undefined;
      const clearDrainTimer = () => {
        if (exitDrainTimer !== undefined) {
          clearTimeout(exitDrainTimer);
          exitDrainTimer = undefined;
        }
      };
      const finish = (code: number | null) => {
        if (settled) return;
        settled = true;
        clearDrainTimer();
        child.stdout?.off('data', onStdoutData);
        if (child.stdout && !child.stdout.destroyed) {
          child.stdout.destroy();
        }
        resolveExit({ exitCode: code ?? 1, stdout: Buffer.concat(chunks).toString('utf8') });
      };
      child.once('error', (error) => {
        if (settled) return;
        settled = true;
        clearDrainTimer();
        child.stdout?.off('data', onStdoutData);
        reject(error);
      });
      if (captureStdout) {
        child.once('exit', (code) => {
          exitCodeSeen = code ?? 1;
          exitDrainTimer = setTimeout(() => {
            finish(exitCodeSeen ?? 1);
          }, ARCHCTX_STDOUT_DRAIN_AFTER_EXIT_MS);
        });
      }
      child.once('close', (code) => finish(code ?? exitCodeSeen ?? 1));
    });
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', terminate);
  }
}

function waitOrStop(): Promise<boolean> {
  return new Promise((resolveWait) => {
    const finish = (stop: boolean) => {
      clearTimeout(timer);
      process.off('SIGINT', stopNow);
      process.off('SIGTERM', stopNow);
      resolveWait(stop);
    };
    const stopNow = () => finish(true);
    const timer = setTimeout(() => finish(false), FOLLOW_INTERVAL_MS);
    process.on('SIGINT', stopNow);
    process.on('SIGTERM', stopNow);
  });
}
