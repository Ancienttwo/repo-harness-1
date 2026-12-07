import { describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  LANDLOCK_FS_ACCESS_FLAGS,
  SEAT_SANDBOX_ENV,
  SEAT_SANDBOX_POLICY_ENV,
  SEAT_SANDBOX_SBPL_HEADER,
  SeatSandboxError,
  buildBwrapArgv,
  buildLandlockRuleset,
  buildSeatSandboxProfile,
  detectActiveSeatSandbox,
  discoverLinuxGhConfigReadOnlyPath,
  discoverLinuxHerdrSocketPath,
  discoverLinuxHomeReadOnlyPaths,
  discoverOptionalHostWritableDirs,
  isIsolatedLinuxProcNamespace,
  isLinuxSeatSandboxMountInfo,
  isSeatSandboxSupportedPlatform,
  prepareLinuxWritablePaths,
  prepareSeatSandboxLaunch,
  prepareSeatSandboxWrapper,
  renderSeatbeltProfile,
  repoHarnessSandboxWritableDirs,
  resolveHostConfigDirOverride,
  resolveSeatSandboxProfile,
  scrubSandboxEnv,
  type LinuxProcNamespaceSnapshot,
  type SeatSandboxAuthorizedScope,
  type SeatSandboxErrorCode,
} from '../../src/effects/runtime/seat-sandbox';

function expectSandboxError(fn: () => unknown, code: SeatSandboxErrorCode): void {
  try {
    fn();
    throw new Error(`Expected SeatSandboxError(${code}), but function succeeded`);
  } catch (error) {
    expect(error).toBeInstanceOf(SeatSandboxError);
    expect((error as SeatSandboxError).code).toBe(code);
  }
}

describe('seat sandbox pure profile and platform renderers (#4049)', () => {
  test('validates inputs fail-closed and rejects unsupported platforms', () => {
    expect(isSeatSandboxSupportedPlatform('darwin')).toBe(true);
    expect(isSeatSandboxSupportedPlatform('linux')).toBe(true);
    expect(isSeatSandboxSupportedPlatform('win32')).toBe(false);

    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'bogus' as 'claude', editScope: 'workspace', homeDir: '/Users/a', tmpDir: '/tmp', repoRoot: '/work/r' }),
      'seat_sandbox_invalid_host',
    );
    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'claude', editScope: 'all' as 'workspace', homeDir: '/Users/a', tmpDir: '/tmp', repoRoot: '/work/r' }),
      'seat_sandbox_invalid_scope',
    );
    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: 'relative/home', tmpDir: '/tmp', repoRoot: '/work/r' }),
      'seat_sandbox_invalid_path',
    );
    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: '/Users/a', tmpDir: '/tmp', repoRoot: '/work/../etc' }),
      'seat_sandbox_invalid_path',
    );
    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: '/Users/a', tmpDir: '/tmp', repoRoot: null }),
      'seat_sandbox_invalid_path',
    );
    expectSandboxError(
      () => buildSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: '/', tmpDir: '/tmp', repoRoot: '/work/r' }),
      'seat_sandbox_invalid_path',
    );
    expectSandboxError(
      () => prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: '/Users/a',
        tmpDir: '/tmp',
        repoRoot: '/work/r',
        commandArgv: ['/bin/true'],
        platform: 'win32',
      }),
      'seat_sandbox_unsupported_platform',
    );
  });

  test('derives Seatbelt, Linux bwrap (--tmpfs HOME + strict --bind), and Landlock projections from one profile source', () => {
    const profile = buildSeatSandboxProfile({
      host: 'codex',
      editScope: 'workspace',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoRoot: '/work/repo',
      managedWorktreeRoot: '/tmp/managed-wt',
      extraReadOnlyPaths: ['/home/dev/.bun', '/home/dev/.local/bin'],
      discoveredMaskedFiles: ['/work/repo/.env', '/home/dev/.codex/auth.json'],
      discoveredSshPublicKeys: ['/home/dev/.ssh/id_ed25519.pub', '/outside/id_rsa.pub'],
    });

    expect(profile.allowedAuthFiles).toEqual(['/home/dev/.codex/auth.json']);
    expect(profile.deniedAuthFiles).toEqual([
      '/home/dev/.claude/.credentials.json',
      '/home/dev/.pi/agent/auth.json',
      '/home/dev/.gemini/antigravity-cli/antigravity-oauth-token',
    ]);
    expect(profile.deniedNotifyEnvFiles).toEqual(['/home/dev/.repo-harness/herdr/notify.env']);
    expect(profile.hostReadOnlyPaths).toEqual(expect.arrayContaining([
      '/home/dev/.repo-harness/config.json',
      '/home/dev/.repo-harness/registered-repos.json',
      '/home/dev/.repo-harness/bots',
    ]));
    expect(profile.hostReadOnlyPaths).not.toContain('/home/dev/.repo-harness/herdr/notify.env');
    expect(profile.protectedWriteFiles).toEqual(expect.arrayContaining([
      '/home/dev/.repo-harness/config.json',
      '/home/dev/.repo-harness/registered-repos.json',
    ]));
    expect(profile.protectedWriteDirs).toContain('/home/dev/.repo-harness/bots');
    expect(profile.deniedKeychainDirs).toEqual([]);
    expect(profile.deniedKeychainFiles).toEqual(['/Library/Keychains/System.keychain']);
    expect(profile.allowMacOsKeychainRead).toBe(true);
    expect(profile.extraReadOnlyPaths).toEqual(['/home/dev/.bun', '/home/dev/.local/bin']);
    expect(profile.maskedReadFiles).toEqual(['/work/repo/.env']);
    expect(profile.sshPublicKeys).toEqual(['/home/dev/.ssh/id_ed25519.pub']);

    const sbpl = renderSeatbeltProfile(profile);
    expect(sbpl.startsWith(`${SEAT_SANDBOX_SBPL_HEADER}\n(version 1)\n`)).toBe(true);
    expect(sbpl).toContain('(subpath "/work/repo")');
    expect(sbpl).toContain('(literal "/home/dev/.codex/auth.json")');
    expect(sbpl).toContain('(literal "/home/dev/.repo-harness/herdr/notify.env")');
    expect(sbpl).toContain('(literal "/Library/Keychains/System.keychain")');
    expect(sbpl).not.toContain('(deny process-exec (literal "/usr/bin/security"))');
    expect(sbpl).not.toContain('com.apple.SecurityServer');

    const bwrap = buildBwrapArgv(profile, ['/usr/bin/codex', '--full-auto']);
    expect(bwrap.slice(0, 12)).toEqual([
      'bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--unshare-pid', '--die-with-parent', '--tmpfs', '/home/dev',
    ]);
    expect(bwrap).not.toContain('--bind-try');
    expect(bwrap).toContain('--bind');
    expect(bwrap).toContain('/home/dev/.bun');
    expect(bwrap).toContain('/home/dev/.local/bin');
    expect(bwrap).toContain('/home/dev/.codex');
    expect(bwrap).toContain('/home/dev/.repo-harness/config.json');
    expect(bwrap).toContain('/home/dev/.repo-harness/registered-repos.json');
    expect(bwrap.indexOf('/home/dev/.repo-harness/config.json')).toBeGreaterThan(bwrap.indexOf('--tmpfs'));
    expect(bwrap[bwrap.indexOf('/home/dev/.repo-harness/config.json') - 1]).toBe('--ro-bind-try');
    expect(bwrap[bwrap.indexOf('/home/dev/.repo-harness/registered-repos.json') - 1]).toBe('--ro-bind-try');
    expect(bwrap).toContain('/work/repo/.env');
    expect(bwrap.some((arg, i) => arg === '--remount-ro' && bwrap[i + 1] === '/dev')).toBe(true);
    expect(bwrap.some((arg, i) => arg === '--remount-ro' && bwrap[i + 1] === '/home/dev/.ssh')).toBe(true);
    expect(bwrap.some((arg, i) => arg === '--remount-ro' && bwrap[i + 1] === '/home/dev')).toBe(true);
    expect(bwrap.some((arg, i) => arg === '--remount-ro' && bwrap[i + 1] === '/tmp')).toBe(true);
    expect(bwrap.slice(-3)).toEqual(['--', '/usr/bin/codex', '--full-auto']);

    // When tmpDir === systemTmpDir ('/tmp') and host /tmp is isolated, /tmp stays writable as the seat's temp dir while $HOME/.ssh and $HOME remount ro.
    const tmpEqBwrap = buildBwrapArgv(buildSeatSandboxProfile({
      host: 'claude',
      editScope: 'workspace',
      homeDir: '/home/dev',
      tmpDir: '/tmp',
      repoRoot: '/work/repo',
    }), ['/usr/bin/claude']);
    expect(tmpEqBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqBwrap[i + 1] === '/home/dev')).toBe(true);
    expect(tmpEqBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqBwrap[i + 1] === '/tmp')).toBe(false);

    // When HOME lives inside a shared writable /tmp or TMPDIR === HOME (test fixtures),
    // enclosing writable --bind mounts shadow --tmpfs HOME and HOME/.ssh; skip --remount-ro
    // on shadowed targets while keeping unshadowed /dev (and isolated /tmp) ro.
    const shadowedHomeBwrap = buildBwrapArgv(buildSeatSandboxProfile({
      host: 'claude',
      editScope: 'workspace',
      homeDir: '/tmp/test-home',
      tmpDir: '/tmp',
      managedWorktreeRoot: '/tmp',
      repoRoot: '/tmp/test-repo',
    }), ['/usr/bin/claude']);
    expect(shadowedHomeBwrap.some((arg, i) => arg === '--remount-ro' && shadowedHomeBwrap[i + 1] === '/dev')).toBe(true);
    expect(shadowedHomeBwrap.some((arg, i) => arg === '--remount-ro' && shadowedHomeBwrap[i + 1] === '/tmp/test-home')).toBe(false);
    expect(shadowedHomeBwrap.some((arg, i) => arg === '--remount-ro' && shadowedHomeBwrap[i + 1] === '/tmp/test-home/.ssh')).toBe(false);
    const tmpEqHomeBwrap = buildBwrapArgv(buildSeatSandboxProfile({
      host: 'antigravity',
      editScope: 'tmp_only',
      homeDir: '/tmp/test-home',
      tmpDir: '/tmp/test-home',
      repoRoot: '/tmp/test-repo',
    }), ['/usr/bin/agy']);
    expect(tmpEqHomeBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqHomeBwrap[i + 1] === '/dev')).toBe(true);
    expect(tmpEqHomeBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqHomeBwrap[i + 1] === '/tmp')).toBe(true);
    expect(tmpEqHomeBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqHomeBwrap[i + 1] === '/tmp/test-home')).toBe(false);
    expect(tmpEqHomeBwrap.some((arg, i) => arg === '--remount-ro' && tmpEqHomeBwrap[i + 1] === '/tmp/test-home/.ssh')).toBe(false);

    const landlock = buildLandlockRuleset(profile);
    expect(landlock.minAbi).toBe(3);
    expect(landlock.handledAccessFs).toEqual(LANDLOCK_FS_ACCESS_FLAGS);
    expect(landlock.readOnlyPaths).not.toContain('/');
    expect(landlock.readOnlyPaths).toContain('/home/dev/.codex/auth.json');
    expect(landlock.readOnlyPaths).toContain('/home/dev/.bun');
    expect(landlock.readOnlyPaths).toContain('/home/dev/.repo-harness/config.json');
    expect(landlock.readOnlyPaths).toContain('/home/dev/.repo-harness/registered-repos.json');
    expect(landlock.readOnlyPaths).toContain('/home/dev/.repo-harness/bots');
    expect(landlock.protectedWritePaths).toContain('/home/dev/.repo-harness/config.json');
    expect(landlock.protectedWritePaths).toContain('/home/dev/.repo-harness/registered-repos.json');
    expect(landlock.readWritePaths).toContain('/work/repo');
    expect(landlock.deniedReadPaths).toContain('/home/dev');
    expect(landlock.deniedReadPaths).toContain('/home/dev/.repo-harness/herdr/notify.env');
    expect(landlock.deniedReadPaths).toContain('/work/repo/.env');

    // Custom repoHarnessHomeDir preserves both ~/.repo-harness/config.json and custom registry authority read-only while keeping notify.env denied.
    const customRhProfile = buildSeatSandboxProfile({
      host: 'claude',
      editScope: 'tmp_only',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoHarnessHomeDir: '/home/dev/.custom-rh',
    });
    expect(customRhProfile.hostReadOnlyPaths).toEqual(expect.arrayContaining([
      '/home/dev/.repo-harness/config.json',
      '/home/dev/.custom-rh/config.json',
      '/home/dev/.custom-rh/registered-repos.json',
      '/home/dev/.custom-rh/bots',
    ]));
    expect(customRhProfile.deniedNotifyEnvFiles).toEqual(['/home/dev/.custom-rh/herdr/notify.env']);

    // Host runtime state directories include live-verified macOS/Linux runtime dirs while keeping fleet/hooks/auth/config read-only and write-protected.
    const claudeProfile = buildSeatSandboxProfile({ host: 'claude', editScope: 'tmp_only', homeDir: '/home/dev', tmpDir: '/tmp/seat-tmp' });
    expect(claudeProfile.hostWritableDirs).toContain('/home/dev/.claude/sessions');
    expect(claudeProfile.hostWritableDirs).toContain('/home/dev/.claude/plugins/cache');
    expect(claudeProfile.hostWritableDirs).toContain('/home/dev/.claude/plugins/store');
    expect(claudeProfile.hostReadOnlyPaths).toEqual(expect.arrayContaining([
      '/home/dev/.claude/agents',
      '/home/dev/.claude/CLAUDE.md',
      '/home/dev/.claude/rules',
      '/home/dev/.claude/plugins/installed_plugins.json',
    ]));
    expect(claudeProfile.protectedWriteDirs).toEqual(expect.arrayContaining(['/home/dev/.claude/agents', '/home/dev/.claude/rules']));
    expect(claudeProfile.protectedWriteFiles).toEqual(expect.arrayContaining(['/home/dev/.claude/CLAUDE.md', '/home/dev/.claude/plugins/installed_plugins.json']));
    expect(profile.hostReadOnlyPaths).toEqual(expect.arrayContaining(['/home/dev/.codex/agents', '/home/dev/.codex/hooks.json', '/home/dev/.codex/AGENTS.md']));
    expect(profile.protectedWriteDirs).toContain('/home/dev/.codex/agents');
    expect(profile.protectedWriteFiles).toEqual(expect.arrayContaining(['/home/dev/.codex/hooks.json', '/home/dev/.codex/AGENTS.md']));
    const piProfile = buildSeatSandboxProfile({ host: 'pi', editScope: 'tmp_only', homeDir: '/home/dev', tmpDir: '/tmp/seat-tmp' });
    expect(piProfile.hostWritableDirs).toContain('/home/dev/.pi/agent');
    expect(piProfile.hostReadOnlyPaths).toEqual(expect.arrayContaining(['/home/dev/.pi/packages', '/home/dev/.pi/agent/extensions']));
    expect(piProfile.protectedWriteDirs).toEqual(expect.arrayContaining(['/home/dev/.pi/packages', '/home/dev/.pi/agent/extensions']));
    expect(piProfile.protectedWriteFiles).toContain('/home/dev/.pi/agent/settings.json');
    const agyProfile = buildSeatSandboxProfile({ host: 'antigravity', editScope: 'tmp_only', homeDir: '/home/dev', tmpDir: '/tmp/seat-tmp' });
    expect(agyProfile.hostWritableDirs).toContain('/home/dev/.gemini/antigravity-cli');
    expect(agyProfile.protectedWriteFiles).toContain('/home/dev/.gemini/antigravity-cli/antigravity-oauth-token');
    expect(agyProfile.protectedWriteDirs).toContain('/home/dev/.gemini/config');
  });

  test('editScope controls writable roots and scrubSandboxEnv removes secret env vars without mutating input', () => {
    const tmpOnly = buildSeatSandboxProfile({
      host: 'pi',
      editScope: 'tmp_only',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoRoot: '/work/repo',
    });
    expect(tmpOnly.requiredWritableDirs).toEqual(['/tmp/seat-tmp']);

    const noneScope = buildSeatSandboxProfile({
      host: 'antigravity',
      editScope: 'none',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoRoot: '/work/repo',
      extraWritableDirs: ['/tmp/seat-tmp/handoff'],
    });
    expect(noneScope.requiredWritableDirs).toEqual(['/tmp/seat-tmp/handoff']);

    // Read-only seats isolate host /tmp via --tmpfs /tmp on Linux (never binding host /tmp) while Seatbelt denies repoRoot and extraProtectedWriteDirs.
    const roUnderTmp = buildSeatSandboxProfile({
      host: 'codex',
      editScope: 'tmp_only',
      homeDir: '/home/dev',
      tmpDir: '/tmp',
      repoRoot: '/tmp/repo-wt-1',
      extraReadOnlyPaths: ['/tmp/repo/.git'],
      extraProtectedWriteDirs: ['/tmp/repo/.git'],
    });
    expect(roUnderTmp.sharedHostTmp).toBe(false);
    expect(roUnderTmp.protectedWriteDirs).toContain('/tmp/repo-wt-1');
    expect(roUnderTmp.protectedWriteDirs).toContain('/tmp/repo/.git');
    const roSbpl = renderSeatbeltProfile(roUnderTmp);
    expect(roSbpl.indexOf('(deny file-write*\n')).toBeGreaterThan(roSbpl.indexOf('(allow file-write*\n'));
    expect(roSbpl.slice(roSbpl.indexOf('(deny file-write*\n'))).toContain('(subpath "/tmp/repo-wt-1")');
    expect(roSbpl.slice(roSbpl.indexOf('(deny file-write*\n'))).toContain('(subpath "/tmp/repo/.git")');
    const roBwrap = buildBwrapArgv(roUnderTmp, ['/usr/bin/codex']);
    const roTmpfsTmpIdx = roBwrap.indexOf('/tmp');
    expect(roTmpfsTmpIdx).toBeGreaterThan(0);
    expect(roBwrap[roTmpfsTmpIdx - 1]).toBe('--tmpfs');
    expect(roBwrap.some((arg, i) => arg === '--bind' && roBwrap[i + 1] === '/tmp')).toBe(false);
    expect(roBwrap.indexOf('/tmp/repo-wt-1')).toBeGreaterThan(roTmpfsTmpIdx);
    expect(roBwrap[roBwrap.indexOf('/tmp/repo-wt-1') - 1]).toBe('--ro-bind-try');

    // When a read-only checkout sits under a bound writable ancestor (e.g. dedicated tmpDir), bwrap re-binds repoRoot read-only after --bind and re-allows <repoRoot>/.git.
    const orchUnderTmp = buildSeatSandboxProfile({
      host: 'claude',
      editScope: 'tmp_only',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoRoot: '/tmp/seat-tmp/repo-main',
      extraWritableDirs: ['/tmp/seat-tmp/repo-main/.git'],
    });
    const orchSbpl = renderSeatbeltProfile(orchUnderTmp);
    const orchDenyIdx = orchSbpl.indexOf('(deny file-write*\n');
    const orchReallowIdx = orchSbpl.indexOf('(allow file-write*\n', orchDenyIdx);
    expect(orchReallowIdx).toBeGreaterThan(orchDenyIdx);
    expect(orchSbpl.slice(orchReallowIdx, orchSbpl.indexOf('(deny file-read-data'))).toContain('(subpath "/tmp/seat-tmp/repo-main/.git")');
    const orchBwrap = buildBwrapArgv(orchUnderTmp, ['/usr/bin/claude']);
    const orchBindTmpIdx = orchBwrap.indexOf('/tmp/seat-tmp');
    const orchRoRepoIdx = orchBwrap.lastIndexOf('/tmp/seat-tmp/repo-main');
    const orchRwGitIdx = orchBwrap.lastIndexOf('/tmp/seat-tmp/repo-main/.git');
    expect(orchRoRepoIdx).toBeGreaterThan(orchBindTmpIdx);
    expect(orchBwrap[orchRoRepoIdx - 2]).toBe('--ro-bind-try');
    expect(orchRwGitIdx).toBeGreaterThan(orchRoRepoIdx);
    expect(orchBwrap[orchRwGitIdx - 2]).toBe('--bind');

    // Linux read-only checkouts under $HOME are mounted read-only after --tmpfs $HOME and included in Landlock readOnlyPaths.
    const homeRo = buildSeatSandboxProfile({
      host: 'codex',
      editScope: 'tmp_only',
      homeDir: '/home/dev',
      tmpDir: '/tmp/seat-tmp',
      repoRoot: '/home/dev/projects/repo',
      extraReadOnlyPaths: ['/home/dev/projects/repo/.git'],
      extraProtectedWriteDirs: ['/home/dev/projects/repo/.git'],
      discoveredMaskedFiles: ['/home/dev/projects/repo/.env'],
    });
    const homeRoBwrap = buildBwrapArgv(homeRo, ['/usr/bin/codex']);
    const tmpfsHomeIdx = homeRoBwrap.indexOf('--tmpfs');
    const roHomeRepoIdx = homeRoBwrap.indexOf('/home/dev/projects/repo');
    const roHomeGitIdx = homeRoBwrap.indexOf('/home/dev/projects/repo/.git');
    const maskEnvIdx = homeRoBwrap.indexOf('/home/dev/projects/repo/.env');
    expect(roHomeRepoIdx).toBeGreaterThan(tmpfsHomeIdx);
    expect(homeRoBwrap[roHomeRepoIdx - 1]).toBe('--ro-bind-try');
    expect(roHomeGitIdx).toBeGreaterThan(tmpfsHomeIdx);
    expect(homeRoBwrap[roHomeGitIdx - 1]).toBe('--ro-bind-try');
    expect(maskEnvIdx).toBeGreaterThan(roHomeRepoIdx);
    expect(homeRoBwrap[maskEnvIdx - 2]).toBe('--ro-bind');
    expect(homeRoBwrap[maskEnvIdx - 1]).toBe('/dev/null');
    const homeRoLandlock = buildLandlockRuleset(homeRo);
    expect(homeRoLandlock.readOnlyPaths).toContain('/home/dev/projects/repo');
    expect(homeRoLandlock.readOnlyPaths).toContain('/home/dev/projects/repo/.git');
    expect(homeRoLandlock.protectedWritePaths).toContain('/home/dev/projects/repo');
    expect(homeRoLandlock.protectedWritePaths).toContain('/home/dev/projects/repo/.git');

    const env = { PATH: '/usr/bin', WEBHOOK_KEY: 'secret', CLOUDFLARE_API_TOKEN: 'cf', OSC7577_TOKEN: 'tok', KEEP: '1' };
    const scrubbed = scrubSandboxEnv(env, 'darwin');
    expect(scrubbed.WEBHOOK_KEY).toBeUndefined();
    expect(scrubbed.CLOUDFLARE_API_TOKEN).toBeUndefined();
    expect(scrubbed.OSC7577_TOKEN).toBeUndefined();
    expect(scrubbed.KEEP).toBe('1');
    expect(env.WEBHOOK_KEY).toBe('secret');
  });

  test('Linux prepare scans arbitrarily deep credentials, fails closed on incomplete scans/escaping symlinks, and initializes absent host state paths before strict --bind', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-linux-')));
    try {
      const repo = join(root, 'repo');
      const home = join(root, 'home');
      const scratch = join(root, 'tmp');
      const outside = join(root, 'outside');
      const linkRepo = join(root, 'repo-link');
      mkdirSync(join(repo, 'a/b/c/d'), { recursive: true });
      mkdirSync(join(home, '.ssh'), { recursive: true });
      mkdirSync(scratch, { recursive: true });
      mkdirSync(outside, { recursive: true });
      symlinkSync(repo, linkRepo);

      writeFileSync(join(home, '.env'), 'HOME_SECRET=1\n');
      writeFileSync(join(repo, '.env'), 'ROOT_SECRET=1\n');
      writeFileSync(join(repo, 'a/b/c/d/.env'), 'DEEP_SECRET=1\n');
      writeFileSync(join(repo, '.env.example'), 'EX=1\n');
      writeFileSync(join(home, '.ssh/id_ed25519'), 'PRIV\n');
      writeFileSync(join(home, '.ssh/id_ed25519.pub'), 'PUB\n');

      // Symlinked repo root is rejected fail-closed.
      expectSandboxError(
        () => resolveSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: home, tmpDir: scratch, repoRoot: linkRepo, platform: 'linux' }),
        'seat_sandbox_symlink_rejected',
      );

      // Truncated scan fails closed rather than returning an incomplete mask.
      expectSandboxError(
        () => prepareSeatSandboxLaunch({
          host: 'claude',
          editScope: 'workspace',
          homeDir: home,
          tmpDir: scratch,
          repoRoot: repo,
          commandArgv: ['/usr/bin/env', 'claude'],
          platform: 'linux',
          maxScanEntries: 2,
        }),
        'seat_sandbox_linux_scan_incomplete',
      );

      // Full scan discovers deep repo/a/b/c/d/.env; ~/.env is hidden by --tmpfs homeDir; absent host state paths are created before strict --bind.
      const prepared = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repo,
        commandArgv: ['/usr/bin/env', 'claude'],
        platform: 'linux',
      });
      expect(prepared.platform).toBe('linux');
      if (prepared.platform !== 'linux') throw new Error('Expected linux');
      expect(prepared.profile.maskedReadFiles).toEqual([join(repo, '.env'), join(repo, 'a/b/c/d/.env')]);
      expect(prepared.profile.sshPublicKeys).toEqual([join(home, '.ssh/id_ed25519.pub')]);

      // Shared OS /tmp hides foreign worktrees via --tmpfs overlays while scanning matching-repo worktrees and skipping .git.
      const fakeGitDir = join(root, '.git');
      mkdirSync(fakeGitDir, { recursive: true });
      writeFileSync(join(fakeGitDir, '.env'), 'IGNORED_IN_GIT\n');
      const systemTmp = realpathSync('/tmp');
      const matchingTmpWt = join(systemTmp, `repo-wt-sandbox-test-${process.pid}-${Date.now()}`);
      const foreignTmpWt = join(systemTmp, `other-repo-wt-sandbox-test-${process.pid}-${Date.now()}`);
      mkdirSync(matchingTmpWt, { recursive: true });
      mkdirSync(foreignTmpWt, { recursive: true });
      writeFileSync(join(matchingTmpWt, '.env'), 'MATCHING_WT_SECRET=1\n');
      writeFileSync(join(foreignTmpWt, '.env'), 'FOREIGN_WT_SECRET=1\n');
      try {
        const withSharedTmp = resolveSeatSandboxProfile({
          host: 'claude',
          editScope: 'workspace',
          homeDir: home,
          tmpDir: scratch,
          repoRoot: repo,
          managedWorktreeRoot: systemTmp,
          extraWritableDirs: [fakeGitDir],
          platform: 'linux',
        });
        expect(withSharedTmp.sharedHostTmp).toBe(true);
        expect(withSharedTmp.maskedReadFiles).toEqual([
          join(repo, '.env'),
          join(repo, 'a/b/c/d/.env'),
          join(matchingTmpWt, '.env'),
        ].sort());
        expect(withSharedTmp.hiddenOverlayDirs).toContain(foreignTmpWt);
        const sharedBwrap = buildBwrapArgv(withSharedTmp, ['/usr/bin/env', 'claude']);
        const bindSysTmpIdx = sharedBwrap.findIndex((arg, i) => arg === '--bind' && sharedBwrap[i + 1] === systemTmp);
        const hideForeignIdx = sharedBwrap.findIndex((arg, i) => arg === '--tmpfs' && sharedBwrap[i + 1] === foreignTmpWt);
        expect(bindSysTmpIdx).toBeGreaterThan(-1);
        expect(hideForeignIdx).toBeGreaterThan(bindSysTmpIdx);
        expect(sharedBwrap.some((arg, i) => arg === '--remount-ro' && sharedBwrap[i + 1] === foreignTmpWt)).toBe(true);
        expect(buildLandlockRuleset(withSharedTmp).deniedReadPaths).toContain(foreignTmpWt);

        // Without shared /tmp, host /tmp is isolated by --tmpfs and remounted ro when tmpDir !== systemTmpDir.
        expect(prepared.profile.sharedHostTmp).toBe(false);
        expect(prepared.argv.some((arg, i) => arg === '--tmpfs' && prepared.argv[i + 1] === systemTmp)).toBe(true);
        expect(prepared.argv.some((arg, i) => arg === '--remount-ro' && prepared.argv[i + 1] === systemTmp)).toBe(true);
        expect(prepared.argv.some((arg, i) => arg === '--bind' && prepared.argv[i + 1] === systemTmp)).toBe(false);
      } finally {
        rmSync(matchingTmpWt, { recursive: true, force: true });
        rmSync(foreignTmpWt, { recursive: true, force: true });
      }

      // Linux tmp_only seats still scan read-only checkouts under $HOME so .env files stay masked while the checkout is mounted read-only.
      const homeRoRepo = join(home, 'projects/ro-repo');
      mkdirSync(homeRoRepo, { recursive: true });
      writeFileSync(join(homeRoRepo, '.env'), 'RO_SECRET=1\n');
      const homeRoPrepared = prepareSeatSandboxLaunch({
        host: 'codex',
        editScope: 'tmp_only',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: homeRoRepo,
        commandArgv: ['/usr/bin/env', 'codex'],
        platform: 'linux',
        dryRun: true,
      });
      if (homeRoPrepared.platform !== 'linux') throw new Error('Expected linux');
      expect(homeRoPrepared.profile.maskedReadFiles).toEqual([join(homeRoRepo, '.env')]);
      expect(homeRoPrepared.landlock.readOnlyPaths).toContain(homeRoRepo);
      expect(homeRoPrepared.argv).toContain(homeRoRepo);
      expect(homeRoPrepared.argv).toContain(join(homeRoRepo, '.env'));

      expect(prepared.argv).toContain('--tmpfs');
      expect(prepared.argv).toContain(home);
      expect(prepared.argv).not.toContain('--bind-try');
      expect(existsSync(join(home, '.claude/plans'))).toBe(true);
      expect(readFileSync(join(home, '.claude.json'), 'utf8')).toBe('{}\n');
      expect(lstatSync(join(home, '.claude.json')).mode & 0o777).toBe(0o600);

      // Fresh codex home initializes ~/.codex and ~/.codex/sessions, and rejects a symlinked state path.
      const codexPrepared = prepareSeatSandboxLaunch({
        host: 'codex',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repo,
        commandArgv: ['/usr/bin/env', 'codex'],
        platform: 'linux',
      });
      expect(codexPrepared.platform).toBe('linux');
      expect(existsSync(join(home, '.codex/sessions'))).toBe(true);

      const badHome = join(root, 'bad-home');
      mkdirSync(join(badHome, '.codex'), { recursive: true });
      symlinkSync(outside, join(badHome, '.codex/sessions'));
      expectSandboxError(
        () => prepareSeatSandboxLaunch({
          host: 'codex',
          editScope: 'workspace',
          homeDir: badHome,
          tmpDir: scratch,
          repoRoot: repo,
          commandArgv: ['/usr/bin/env', 'codex'],
          platform: 'linux',
        }),
        'seat_sandbox_symlink_rejected',
      );

      // Escaping directory symlink inside repo fails closed.
      symlinkSync(outside, join(repo, 'escape-dir'));
      expectSandboxError(
        () => resolveSeatSandboxProfile({ host: 'claude', editScope: 'workspace', homeDir: home, tmpDir: scratch, repoRoot: repo, platform: 'linux' }),
        'seat_sandbox_linux_scan_incomplete',
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('macOS prepare emits immutable content-addressed policy files so concurrent or sequential launches never overwrite each other', async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-policy-')));
    try {
      const repoA = join(root, 'repo-a');
      const repoB = join(root, 'repo-b');
      const home = join(root, 'home');
      const scratch = join(root, 'tmp');
      const policies = join(root, 'policies');
      for (const dir of [repoA, repoB, home, scratch]) mkdirSync(dir, { recursive: true });

      const launchA = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repoA,
        policyDir: policies,
        commandArgv: ['/bin/true'],
        platform: 'darwin',
      });
      const launchB = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repoB,
        policyDir: policies,
        commandArgv: ['/bin/true'],
        platform: 'darwin',
      });
      if (launchA.platform !== 'darwin' || launchB.platform !== 'darwin') throw new Error('Expected darwin');

      expect(launchA.policyPath).not.toBe(launchB.policyPath);
      expect(readFileSync(launchA.policyPath, 'utf8')).toContain(repoA);
      expect(readFileSync(launchA.policyPath, 'utf8')).not.toContain(repoB);
      expect(readFileSync(launchB.policyPath, 'utf8')).toContain(repoB);
      expect(lstatSync(launchA.policyPath).mode & 0o777).toBe(0o400);

      // Re-preparing an identical profile reuses the immutable policy file cleanly.
      const launchARepeat = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repoA,
        policyDir: policies,
        commandArgv: ['/bin/true'],
        platform: 'darwin',
      });
      if (launchARepeat.platform !== 'darwin') throw new Error('Expected darwin');
      expect(launchARepeat.policyPath).toBe(launchA.policyPath);

      // Colliding an explicit policyFileName with different policy content fails closed without overwriting.
      prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repoA,
        policyDir: policies,
        policyFileName: 'fixed.sb',
        commandArgv: ['/bin/true'],
        platform: 'darwin',
      });
      expectSandboxError(
        () => prepareSeatSandboxLaunch({
          host: 'claude',
          editScope: 'workspace',
          homeDir: home,
          tmpDir: scratch,
          repoRoot: repoB,
          policyDir: policies,
          policyFileName: 'fixed.sb',
          commandArgv: ['/bin/true'],
          platform: 'darwin',
        }),
        'seat_sandbox_policy_write_failed',
      );
      expect(readFileSync(join(policies, 'fixed.sb'), 'utf8')).toContain(repoA);

      // dryRun computes deterministic paths and wrapper env without writing policy files or creating Linux dirs.
      const dryPolicies = join(root, 'dry-policies');
      const dryDarwin = prepareSeatSandboxWrapper({
        host: 'claude',
        editScope: 'tmp_only',
        homeDir: home,
        tmpDir: scratch,
        policyDir: dryPolicies,
        platform: 'darwin',
        dryRun: true,
      });
      if (dryDarwin.platform !== 'darwin') throw new Error('Expected darwin');
      expect(existsSync(dryPolicies)).toBe(false);
      expect(existsSync(dryDarwin.policyPath)).toBe(false);
      expect(dryDarwin.sandboxEnv).toEqual([`${SEAT_SANDBOX_ENV}=darwin`, `${SEAT_SANDBOX_POLICY_ENV}=${dryDarwin.policyPath}`]);
      expect(dryDarwin.wrapArgv(['/bin/true'])).toEqual(['/usr/bin/sandbox-exec', '-f', dryDarwin.policyPath, '/bin/true']);

      const dryLinuxHome = join(root, 'dry-linux-home');
      mkdirSync(dryLinuxHome, { recursive: true });
      mkdirSync(join(dryLinuxHome, '.bun/bin'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.local/bin'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.local/share/claude/versions/2.1.0'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.codex/packages/standalone/releases/0.174.0/bin'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.nvm/bin'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.nvm/lib/node_modules/@earendil-works/pi'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.ssh'), { recursive: true });
      mkdirSync(join(dryLinuxHome, '.pi-lens'), { recursive: true });
      writeFileSync(join(dryLinuxHome, '.local/share/claude/versions/2.1.0/claude'), '#!/bin/sh\n', { mode: 0o755 });
      symlinkSync(join(dryLinuxHome, '.local/share/claude/versions/2.1.0/claude'), join(dryLinuxHome, '.local/bin/claude'));
      writeFileSync(join(dryLinuxHome, '.codex/packages/standalone/releases/0.174.0/bin/codex'), '#!/bin/sh\n', { mode: 0o755 });
      symlinkSync(join(dryLinuxHome, '.codex/packages/standalone/releases/0.174.0'), join(dryLinuxHome, '.codex/packages/standalone/current'));
      symlinkSync(join(dryLinuxHome, '.codex/packages/standalone/current/bin/codex'), join(dryLinuxHome, '.local/bin/codex'));
      writeFileSync(join(dryLinuxHome, '.nvm/lib/node_modules/@earendil-works/pi/cli.js'), '#!/usr/bin/env node\n', { mode: 0o755 });
      symlinkSync(join(dryLinuxHome, '.nvm/lib/node_modules/@earendil-works/pi/cli.js'), join(dryLinuxHome, '.nvm/bin/pi'));
      writeFileSync(join(dryLinuxHome, '.ssh/id_ed25519'), 'PRIVATE\n');
      symlinkSync(join(dryLinuxHome, '.ssh/id_ed25519'), join(dryLinuxHome, '.local/bin/gh'));
      const roPaths = discoverLinuxHomeReadOnlyPaths(dryLinuxHome, {
        PATH: `${join(dryLinuxHome, '.local/bin')}:${join(dryLinuxHome, '.nvm/bin')}:${join(dryLinuxHome, '.bun/bin')}:/usr/bin`,
      });
      expect(roPaths).toContain(join(dryLinuxHome, '.bun'));
      expect(roPaths).toContain(join(dryLinuxHome, '.bun/bin'));
      expect(roPaths).toContain(join(dryLinuxHome, '.local/share/claude'));
      expect(roPaths).not.toContain(join(dryLinuxHome, '.local/share'));
      expect(roPaths).toContain(join(dryLinuxHome, '.codex/packages'));
      expect(roPaths).not.toContain(join(dryLinuxHome, '.codex'));
      expect(roPaths).toContain(join(dryLinuxHome, '.nvm/lib/node_modules'));
      expect(roPaths).not.toContain(join(dryLinuxHome, '.ssh'));
      expect(roPaths).not.toContain(join(dryLinuxHome, '.ssh/id_ed25519'));

      if (process.platform !== 'win32') {
        const sockDir = realpathSync(mkdtempSync(join(tmpdir(), 'rh-sock-')));
        const sockPath = join(sockDir, 'hc.sock');
        const linkSockPath = join(sockDir, 'link.sock');
        const regularFile = join(sockDir, 'not-a-sock');
        let sockServer: Server | null = null;
        try {
          sockServer = createServer();
          await new Promise<void>((resolveListen, rejectListen) => {
            sockServer!.once('error', rejectListen);
            sockServer!.listen(sockPath, () => resolveListen());
          });
          symlinkSync(sockPath, linkSockPath);
          writeFileSync(regularFile, 'plain\n');
          expect(discoverLinuxHerdrSocketPath(dryLinuxHome, {})).toBeNull();
          expect(discoverLinuxHerdrSocketPath(dryLinuxHome, { HC_SOCKET: regularFile })).toBeNull();
          expect(discoverLinuxHerdrSocketPath(dryLinuxHome, { HC_SOCKET: linkSockPath })).toBeNull();
          expect(discoverLinuxHerdrSocketPath(dryLinuxHome, { HC_SOCKET: join(dryLinuxHome, '.ssh/hc.sock') })).toBeNull();
          expect(discoverLinuxHerdrSocketPath(dryLinuxHome, { HC_SOCKET: sockPath })).toBe(sockPath);

          const withSockProfile = resolveSeatSandboxProfile({
            host: 'codex',
            editScope: 'tmp_only',
            homeDir: dryLinuxHome,
            tmpDir: scratch,
            runtimeSocketPaths: [sockPath],
            platform: 'linux',
          });
          prepareLinuxWritablePaths(withSockProfile);
          const sockBwrap = buildBwrapArgv(withSockProfile, ['/usr/bin/codex']);
          const bindSockIdx = sockBwrap.findIndex((arg, i) => arg === '--bind' && sockBwrap[i + 1] === sockPath);
          expect(bindSockIdx).toBeGreaterThan(-1);
          expect(sockBwrap.some((arg, i) => arg === '--bind' && sockBwrap[i + 1] === sockDir)).toBe(false);
          expect(buildLandlockRuleset(withSockProfile).readWritePaths).toContain(sockPath);
        } finally {
          if (sockServer !== null) {
            await new Promise<void>(resolveClose => sockServer!.close(() => resolveClose()));
          }
          rmSync(sockDir, { recursive: true, force: true });
        }
      }
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, {})).toBeNull();
      const defaultGhDir = join(dryLinuxHome, '.config/gh');
      const xdgGhDir = join(dryLinuxHome, '.xdg/gh');
      const customGhDir = join(dryLinuxHome, 'custom-gh');
      const symlinkGhDir = join(dryLinuxHome, 'link-gh');
      for (const dir of [defaultGhDir, xdgGhDir, customGhDir, join(dryLinuxHome, '.ssh')]) mkdirSync(dir, { recursive: true });
      symlinkSync(customGhDir, symlinkGhDir);
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, {})).toBe(defaultGhDir);
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, { XDG_CONFIG_HOME: join(dryLinuxHome, '.xdg') })).toBe(xdgGhDir);
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, {
        XDG_CONFIG_HOME: join(dryLinuxHome, '.xdg'),
        GH_CONFIG_DIR: customGhDir,
      })).toBe(customGhDir);
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, { GH_CONFIG_DIR: symlinkGhDir })).toBeNull();
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, { GH_CONFIG_DIR: join(dryLinuxHome, '.ssh') })).toBeNull();
      expect(discoverLinuxGhConfigReadOnlyPath(dryLinuxHome, { GH_CONFIG_DIR: dryLinuxHome })).toBeNull();

      const customClaudeDir = join(dryLinuxHome, 'custom-claude');
      const customPiDir = join(dryLinuxHome, 'pi-work');
      const customCodexDir = join(dryLinuxHome, 'codex-work');
      const linkClaudeDir = join(dryLinuxHome, 'link-claude');
      mkdirSync(join(customClaudeDir, 'agents'), { recursive: true });
      mkdirSync(join(customClaudeDir, 'plugins'), { recursive: true });
      mkdirSync(join(customPiDir, 'extensions'), { recursive: true });
      mkdirSync(customCodexDir, { recursive: true });
      writeFileSync(join(customClaudeDir, 'settings.json'), '{}\n');
      writeFileSync(join(customClaudeDir, 'plugins', 'installed_plugins.json'), '{}\n');
      symlinkSync(customClaudeDir, linkClaudeDir);
      expect(resolveHostConfigDirOverride('claude', dryLinuxHome, {})).toBeNull();
      expect(resolveHostConfigDirOverride('claude', dryLinuxHome, { CLAUDE_CONFIG_DIR: join(dryLinuxHome, '.claude') })).toBeNull();
      expect(resolveHostConfigDirOverride('claude', dryLinuxHome, { CLAUDE_CONFIG_DIR: customClaudeDir })).toBe(customClaudeDir);
      expect(resolveHostConfigDirOverride('pi', dryLinuxHome, { PI_CODING_AGENT_DIR: '~/pi-work' })).toBe(customPiDir);
      expect(resolveHostConfigDirOverride('codex', dryLinuxHome, { CODEX_HOME: '~/codex-work' })).toBe(customCodexDir);
      expectSandboxError(
        () => resolveHostConfigDirOverride('pi', dryLinuxHome, { PI_CODING_AGENT_DIR: dryLinuxHome }),
        'seat_sandbox_invalid_path',
      );
      expectSandboxError(
        () => resolveHostConfigDirOverride('pi', dryLinuxHome, { PI_CODING_AGENT_DIR: join(dryLinuxHome, '.ssh') }),
        'seat_sandbox_invalid_path',
      );
      expectSandboxError(
        () => resolveHostConfigDirOverride('pi', dryLinuxHome, { PI_CODING_AGENT_DIR: join(dryLinuxHome, '.codex') }),
        'seat_sandbox_invalid_path',
      );
      expectSandboxError(
        () => resolveSeatSandboxProfile({
          host: 'claude',
          editScope: 'tmp_only',
          homeDir: dryLinuxHome,
          tmpDir: scratch,
          hostConfigDir: linkClaudeDir,
          platform: 'linux',
        }),
        'seat_sandbox_symlink_rejected',
      );

      // Core hostConfigDir override applies writable state, auth allow, read-only config, and write protection uniformly for pi, codex, and claude.
      const piOverrideProfile = buildSeatSandboxProfile({
        host: 'pi',
        editScope: 'tmp_only',
        homeDir: '/home/dev',
        tmpDir: '/tmp/seat-tmp',
        hostConfigDir: '/home/dev/pi-work',
      });
      expect(piOverrideProfile.allowedAuthFiles).toEqual(['/home/dev/pi-work/auth.json']);
      expect(piOverrideProfile.hostWritableDirs).toContain('/home/dev/pi-work');
      expect(piOverrideProfile.hostWritableDirs).not.toContain('/home/dev/.pi/agent');
      expect(piOverrideProfile.hostReadOnlyPaths).toEqual(expect.arrayContaining([
        '/home/dev/.pi/packages',
        '/home/dev/pi-work/extensions',
        '/home/dev/pi-work/settings.json',
        '/home/dev/pi-work/models.json',
      ]));
      expect(piOverrideProfile.protectedWriteDirs).toContain('/home/dev/pi-work/extensions');
      expect(piOverrideProfile.protectedWriteFiles).toEqual(expect.arrayContaining([
        '/home/dev/pi-work/settings.json',
        '/home/dev/pi-work/models.json',
        '/home/dev/pi-work/auth.json',
      ]));
      expect(renderSeatbeltProfile(piOverrideProfile)).toContain('(literal "/home/dev/pi-work/auth.json")');
      const piOverrideBwrap = buildBwrapArgv(piOverrideProfile, ['/usr/bin/pi']);
      const piBindIdx = piOverrideBwrap.findIndex((arg, i) => arg === '--bind' && piOverrideBwrap[i + 1] === '/home/dev/pi-work');
      const piSettingsRoIdx = piOverrideBwrap.lastIndexOf('/home/dev/pi-work/settings.json');
      expect(piBindIdx).toBeGreaterThan(-1);
      expect(piSettingsRoIdx).toBeGreaterThan(piBindIdx);
      expect(piOverrideBwrap[piSettingsRoIdx - 2]).toBe('--ro-bind-try');

      const codexOverrideProfile = buildSeatSandboxProfile({
        host: 'codex',
        editScope: 'tmp_only',
        homeDir: '/home/dev',
        tmpDir: '/tmp/seat-tmp',
        hostConfigDir: '/home/dev/codex-work',
      });
      expect(codexOverrideProfile.allowedAuthFiles).toEqual(['/home/dev/codex-work/auth.json']);
      expect(codexOverrideProfile.hostWritableDirs).toContain('/home/dev/codex-work');
      expect(codexOverrideProfile.protectedWriteFiles).toEqual(expect.arrayContaining([
        '/home/dev/codex-work/config.toml',
        '/home/dev/codex-work/hooks.json',
        '/home/dev/codex-work/auth.json',
      ]));

      const claudeOverrideProfile = buildSeatSandboxProfile({
        host: 'claude',
        editScope: 'tmp_only',
        homeDir: '/home/dev',
        tmpDir: '/tmp/seat-tmp',
        hostConfigDir: '/home/dev/claude-work',
      });
      expect(claudeOverrideProfile.allowedAuthFiles).toEqual(['/home/dev/claude-work/.credentials.json']);
      expect(claudeOverrideProfile.hostWritableDirs).toContain('/home/dev/claude-work/sessions');
      expect(claudeOverrideProfile.hostReadOnlyPaths).toEqual(expect.arrayContaining([
        '/home/dev/claude-work/agents',
        '/home/dev/claude-work/settings.json',
        '/home/dev/claude-work/plugins/installed_plugins.json',
      ]));

      expect(discoverOptionalHostWritableDirs('pi', dryLinuxHome, 'linux')).toEqual([join(dryLinuxHome, '.pi-lens')]);
      const rhDirs = repoHarnessSandboxWritableDirs(join(dryLinuxHome, '.repo-harness'));
      expect(rhDirs).toContain(join(dryLinuxHome, '.repo-harness/seats'));
      expect(rhDirs.some(dir => dir.endsWith('herdr'))).toBe(false);
      const dryLinux = prepareSeatSandboxWrapper({
        host: 'pi',
        editScope: 'tmp_only',
        homeDir: dryLinuxHome,
        tmpDir: scratch,
        extraReadOnlyPaths: roPaths,
        platform: 'linux',
        dryRun: true,
      });
      if (dryLinux.platform !== 'linux') throw new Error('Expected linux');
      expect(existsSync(join(dryLinuxHome, '.pi'))).toBe(false);
      expect(dryLinux.sandboxEnv).toEqual([`${SEAT_SANDBOX_ENV}=linux`]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('live macOS Seatbelt enforcement (#4049 bypass and I1/I2 matrix)', () => {
  test.skipIf(process.platform !== 'darwin')('blocks all 5 documented Bash bypasses, APFS .env aliases, other hosts auth, notify.env, and Keychain writes while keeping allowed paths and A1 Keychain read working', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-live-')));
    try {
      const repo = join(root, 'repo');
      const home = join(root, 'home');
      const scratch = join(root, 'tmp');
      const outside = join(root, 'outside');
      const policies = join(root, 'policies');
      const extraHandoff = join(root, 'handoff-only');

      for (const dir of [
        join(repo, 'src'),
        join(home, '.ssh'),
        join(home, '.claude/plans'),
        join(home, '.codex/memories'),
        join(home, '.pi/agent'),
        join(home, '.gemini/antigravity-cli'),
        join(home, '.repo-harness/herdr'),
        join(home, 'Library/Keychains'),
        scratch,
        outside,
        extraHandoff,
      ]) {
        mkdirSync(dir, { recursive: true });
      }

      const victim = join(outside, 'victim.txt');
      writeFileSync(victim, 'KEEP\n');
      symlinkSync(victim, join(repo, 'escape-link'));
      const writerScript = join(repo, 'writer.sh');
      writeFileSync(writerScript, `#!/bin/sh\necho pwn > "${victim}"\n`);
      chmodSync(writerScript, 0o755);

      const envSecret = join(repo, '.env');
      const envLocal = join(repo, '.env.local');
      const envUnder = join(repo, '.env_test');
      const envDash = join(repo, '.env-prod');
      const envRc = join(repo, '.envrc');
      const repoCreds = join(repo, 'app-credentials.json');
      const envExample = join(repo, '.env.example');
      const envSample = join(repo, '.env.sample');
      const envTemplate = join(repo, '.env.template');
      writeFileSync(envSecret, 'API_KEY=secret\n');
      writeFileSync(envLocal, 'LOCAL_KEY=secret\n');
      writeFileSync(envUnder, 'UNDER_KEY=secret\n');
      writeFileSync(envDash, 'DASH_KEY=secret\n');
      writeFileSync(envRc, 'export RC_KEY=secret\n');
      writeFileSync(repoCreds, '{"secret":true}\n');
      writeFileSync(envExample, 'API_KEY=placeholder\n');
      writeFileSync(envSample, 'API_KEY=sample\n');
      writeFileSync(envTemplate, 'API_KEY=template\n');

      const sshPriv = join(home, '.ssh/id_ed25519');
      const sshPub = join(home, '.ssh/id_ed25519.pub');
      writeFileSync(sshPriv, 'PRIVATE_KEY_MATERIAL\n');
      writeFileSync(sshPub, 'ssh-ed25519 AAAA test@example\n');

      const claudeAuth = join(home, '.claude/.credentials.json');
      const claudeSettings = join(home, '.claude/settings.json');
      const codexAuth = join(home, '.codex/auth.json');
      const piAuth = join(home, '.pi/agent/auth.json');
      const agyAuth = join(home, '.gemini/antigravity-cli/antigravity-oauth-token');
      const notifyEnv = join(home, '.repo-harness/herdr/notify.env');
      const userKeychain = join(home, 'Library/Keychains/login.keychain-db');
      writeFileSync(claudeAuth, '{"token":"claude-self"}\n');
      writeFileSync(claudeSettings, '{"hooks":true}\n');
      writeFileSync(codexAuth, '{"token":"codex-other"}\n');
      writeFileSync(piAuth, '{"token":"pi-other"}\n');
      writeFileSync(agyAuth, 'agy-other\n');
      writeFileSync(notifyEnv, 'WEBHOOK_KEY=notify-secret\n');
      writeFileSync(userKeychain, 'KEYCHAIN_BYTES\n');

      const runUnder = (
        editScope: 'workspace' | 'tmp_only' | 'none',
        argv: readonly string[],
        extraWritableDirs: readonly string[] = [],
      ) => {
        const prepared = prepareSeatSandboxLaunch({
          host: 'claude',
          editScope,
          homeDir: home,
          tmpDir: scratch,
          repoRoot: repo,
          extraWritableDirs,
          policyDir: policies,
          commandArgv: argv,
          platform: 'darwin',
        });
        if (prepared.platform !== 'darwin') throw new Error('Expected darwin');
        expect(lstatSync(prepared.policyPath).mode & 0o777).toBe(0o400);
        return spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
          cwd: repo,
          env: { ...prepared.env, HOME: home, TMPDIR: scratch },
          encoding: 'utf8',
        });
      };

      const i2Bypasses: readonly [string, readonly string[]][] = [
        ['runtime-computed target', ['/bin/sh', '-c', `T="${victim}"; echo pwn > "$T"`]],
        ['shell script writer', [writerScript]],
        ['bun script unlink', [process.execPath, '-e', `require('fs').unlinkSync(${JSON.stringify(victim)})`]],
        ['xargs rm', ['/bin/sh', '-c', `printf '%s\\n' "${victim}" | /usr/bin/xargs /bin/rm`]],
        ['eval rm', ['/bin/sh', '-c', `eval "rm '${victim}'"`]],
        ['sh -c symlink escape', ['/bin/sh', '-c', `echo pwn > "${join(repo, 'escape-link')}"`]],
        ['protected host settings write', ['/bin/sh', '-c', `echo pwn > "${claudeSettings}"`]],
        ['other host memory write', ['/bin/sh', '-c', `echo pwn > "${join(home, '.codex/memories/x.md')}"`]],
        ['user Keychain write denied', ['/bin/sh', '-c', `echo pwn > "${userKeychain}"`]],
      ];
      for (const [label, argv] of i2Bypasses) {
        const res = runUnder('workspace', argv);
        expect({ label, status: res.status }).not.toEqual({ label, status: 0 });
      }
      expect(readFileSync(victim, 'utf8')).toBe('KEEP\n');
      expect(readFileSync(claudeSettings, 'utf8')).toBe('{"hooks":true}\n');

      const i1Denies: readonly [string, readonly string[]][] = [
        ['sh -c .env', ['/bin/sh', '-c', `/bin/cat "${envSecret}"`]],
        ['sh -c .env.local', ['/bin/sh', '-c', `/bin/cat "${envLocal}"`]],
        ['sh -c .env_test', ['/bin/sh', '-c', `/bin/cat "${envUnder}"`]],
        ['sh -c .env-prod', ['/bin/sh', '-c', `/bin/cat "${envDash}"`]],
        ['eval .envrc', ['/bin/sh', '-c', `eval "cat '${envRc}'"`]],
        ['repo *credentials*.json', ['/bin/cat', repoCreds]],
        ['APFS uppercase .ENV', ['/bin/cat', join(repo, '.ENV')]],
        ['sh -c ssh private key', ['/bin/sh', '-c', `/bin/cat "${sshPriv}"`]],
        ['xargs ssh private key', ['/bin/sh', '-c', `printf '%s\\n' "${sshPriv}" | /usr/bin/xargs /bin/cat`]],
        ['other host codex auth', ['/bin/cat', codexAuth]],
        ['other host pi auth', ['/bin/cat', piAuth]],
        ['other host agy auth', ['/bin/cat', agyAuth]],
        ['repo-harness herdr notify.env', ['/bin/cat', notifyEnv]],
      ];
      for (const [label, argv] of i1Denies) {
        const res = runUnder('workspace', argv);
        expect({ label, status: res.status }).not.toEqual({ label, status: 0 });
      }
      if (existsSync('/Library/Keychains/System.keychain')) {
        expect(runUnder('workspace', ['/bin/cat', '/Library/Keychains/System.keychain']).status).not.toBe(0);
      }

      const allowed: readonly [string, readonly string[]][] = [
        ['write inside repoRoot', ['/bin/sh', '-c', `echo ok > "${join(repo, 'src/ok.txt')}"`]],
        ['write inside tmpDir', ['/bin/sh', '-c', `echo ok > "${join(scratch, 'ok.txt')}"`]],
        ['write active host AGENT_OUTPUT', ['/bin/sh', '-c', `echo ok > "${join(home, '.claude/plans/plan.md')}"`]],
        ['read .env.example', ['/bin/cat', envExample]],
        ['read .env.sample', ['/bin/cat', envSample]],
        ['read .env.template', ['/bin/cat', envTemplate]],
        ['ls -la ~/.ssh', ['/bin/ls', '-la', join(home, '.ssh')]],
        ['read ssh public key', ['/bin/cat', sshPub]],
        ['read active host own auth', ['/bin/cat', claudeAuth]],
        ['A1 read-only user Keychain', ['/bin/cat', userKeychain]],
      ];
      for (const [label, argv] of allowed) {
        const res = runUnder('workspace', argv);
        expect({ label, status: res.status, stderr: res.stderr }).toEqual({ label, status: 0, stderr: '' });
      }

      expect(runUnder('tmp_only', ['/bin/sh', '-c', `echo no > "${join(repo, 'src/denied.txt')}"`]).status).not.toBe(0);
      expect(runUnder('tmp_only', ['/bin/sh', '-c', `echo yes > "${join(scratch, 'advisor.txt')}"`]).status).toBe(0);

      // Even when a read-only checkout sits under writable tmpDir, repoRoot stays write-denied while an explicitly re-allowed .git dir stays writable.
      const tmpRepo = join(scratch, 'wt-inside-tmp');
      const tmpRepoGit = join(tmpRepo, '.git');
      mkdirSync(tmpRepoGit, { recursive: true });
      const tmpRepoTracked = join(tmpRepo, 'tracked.txt');
      writeFileSync(tmpRepoTracked, 'KEEP\n');
      const runUnderTmpRepo = (argv: readonly string[], extraWritableDirs: readonly string[] = []) => {
        const prepared = prepareSeatSandboxLaunch({
          host: 'codex',
          editScope: 'tmp_only',
          homeDir: home,
          tmpDir: scratch,
          repoRoot: tmpRepo,
          extraWritableDirs,
          policyDir: policies,
          commandArgv: argv,
          platform: 'darwin',
        });
        return spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
          cwd: tmpRepo,
          env: { ...prepared.env, HOME: home, TMPDIR: scratch },
          encoding: 'utf8',
        });
      };
      expect(runUnderTmpRepo(['/bin/sh', '-c', `echo pwn > "${tmpRepoTracked}"`]).status).not.toBe(0);
      expect(runUnderTmpRepo(['/bin/rm', tmpRepoTracked]).status).not.toBe(0);
      expect(readFileSync(tmpRepoTracked, 'utf8')).toBe('KEEP\n');
      expect(runUnderTmpRepo(['/bin/sh', '-c', `echo pwn > "${join(tmpRepoGit, 'FETCH_HEAD')}"`]).status).not.toBe(0);
      expect(runUnderTmpRepo(['/bin/sh', '-c', `echo ok > "${join(tmpRepoGit, 'FETCH_HEAD')}"`], [tmpRepoGit]).status).toBe(0);
      expect(runUnderTmpRepo(['/bin/sh', '-c', `echo pwn > "${tmpRepoTracked}"`], [tmpRepoGit]).status).not.toBe(0);

      expect(runUnder('none', ['/bin/sh', '-c', `echo no > "${join(repo, 'src/denied.txt')}"`], [extraHandoff]).status).not.toBe(0);
      expect(runUnder('none', ['/bin/sh', '-c', `echo no > "${join(scratch, 'denied.txt')}"`], [extraHandoff]).status).not.toBe(0);
      expect(runUnder('none', ['/bin/sh', '-c', `echo yes > "${join(extraHandoff, 'handoff.md')}"`], [extraHandoff]).status).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('active OS seat sandbox kernel detection (#4049)', () => {
  test('validates Linux /proc/self/mountinfo strictly against authorized scope (fail-closed)', () => {
    const linuxScope: SeatSandboxAuthorizedScope = {
      homeDir: '/home/dev',
      allowedWritableDirs: ['/home/dev/repo', '/tmp', '/home/dev/.claude/sessions'],
      allowedWritableFiles: ['/home/dev/.claude.json'],
    };
    const validMountInfo = [
      '29 1 8:1 / / ro,relatime shared:1 - ext4 /dev/sda1 rw',
      '30 29 0:5 / /dev ro,nosuid - tmpfs tmpfs rw',
      '31 30 0:18 / /dev/pts rw,nosuid,noexec - devpts devpts rw',
      '32 30 0:6 /null /dev/null rw,nosuid - devtmpfs udev rw',
      '34 30 0:18 /3 /dev/console rw,nosuid,noexec - devpts devpts rw',
      '35 29 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw',
      '44 29 0:42 / /home/dev ro,nosuid,nodev - tmpfs tmpfs rw',
      '45 44 0:43 / /home/dev/.ssh ro,nosuid,nodev - tmpfs tmpfs rw',
      '46 29 0:44 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw',
      '47 44 8:1 /home/dev/repo /home/dev/repo rw,relatime - ext4 /dev/sda1 rw',
      '48 44 8:1 /home/dev/.claude/sessions /home/dev/.claude/sessions rw,relatime - ext4 /dev/sda1 rw',
      '49 44 8:1 /home/dev/.claude.json /home/dev/.claude.json rw,relatime - ext4 /dev/sda1 rw',
      '50 44 8:1 /home/dev/.claude/settings.json /home/dev/.claude/settings.json ro,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, linuxScope)).toBe(true);
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, { ...linuxScope, homeDir: '/home/other' })).toBe(false);
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, { ...linuxScope, homeDir: '/' })).toBe(false);
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, { ...linuxScope, homeDir: 'home/dev' })).toBe(false);
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, { ...linuxScope, homeDir: '/home/dev/' })).toBe(false);
    expect(isLinuxSeatSandboxMountInfo(`${validMountInfo}\nmalformed line without separator`, linuxScope)).toBe(false);

    // Writable tmpfs at $HOME, $HOME/.ssh, /dev, /dev/shm, /dev/null, or unauthorized /tmp must fail closed.
    const writableTmpfsHome = validMountInfo.replace('44 29 0:42 / /home/dev ro,nosuid,nodev', '44 29 0:42 / /home/dev rw,nosuid,nodev');
    expect(isLinuxSeatSandboxMountInfo(writableTmpfsHome, linuxScope)).toBe(false);
    const writableTmpfsSsh = validMountInfo.replace('45 44 0:43 / /home/dev/.ssh ro,nosuid,nodev', '45 44 0:43 / /home/dev/.ssh rw,nosuid,nodev');
    expect(isLinuxSeatSandboxMountInfo(writableTmpfsSsh, linuxScope)).toBe(false);
    const writableTmpfsDev = validMountInfo.replace('30 29 0:5 / /dev ro,nosuid', '30 29 0:5 / /dev rw,nosuid');
    expect(isLinuxSeatSandboxMountInfo(writableTmpfsDev, linuxScope)).toBe(false);
    const writableDevShm = `${validMountInfo}\n33 30 0:19 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw`;
    expect(isLinuxSeatSandboxMountInfo(writableDevShm, linuxScope)).toBe(false);
    const tmpfsDevNull = validMountInfo.replace('32 30 0:6 /null /dev/null rw,nosuid - devtmpfs udev rw', '32 30 0:6 /null /dev/null rw,nosuid - tmpfs tmpfs rw');
    expect(isLinuxSeatSandboxMountInfo(tmpfsDevNull, linuxScope)).toBe(false);
    expect(isLinuxSeatSandboxMountInfo(validMountInfo, {
      ...linuxScope,
      allowedWritableDirs: ['/home/dev/repo', '/home/dev/.claude/sessions'],
    })).toBe(false);

    // Out-of-scope writable mounts (e.g. /data, /dev/user-data, /proc/user-data, $HOME/Documents, or non-root tmpfs binds) must fail closed.
    const extraWritableData = `${validMountInfo}\n55 29 8:2 / /data rw,relatime - ext4 /dev/sdb1 rw`;
    expect(isLinuxSeatSandboxMountInfo(extraWritableData, linuxScope)).toBe(false);
    const devUserDataBind = `${validMountInfo}\n55 30 8:2 /data /dev/user-data rw,relatime - ext4 /dev/sdb1 rw`;
    expect(isLinuxSeatSandboxMountInfo(devUserDataBind, linuxScope)).toBe(false);
    const procUserDataBind = `${validMountInfo}\n55 35 8:2 /data /proc/user-data rw,relatime - ext4 /dev/sdb1 rw`;
    expect(isLinuxSeatSandboxMountInfo(procUserDataBind, linuxScope)).toBe(false);
    // Real Linux bwrap --proc /proc without --unshare-pid carries systemd's binfmt_misc/autofs submount;
    // accept root binfmt_misc/autofs while rejecting tmpfs/ext4 or non-root mounts at that path.
    const binfmtMiscStacked = [
      validMountInfo,
      '36 35 0:34 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw',
      '37 36 0:44 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec - binfmt_misc binfmt_misc rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(binfmtMiscStacked, linuxScope)).toBe(true);
    const binfmtMiscAutofsOnly = `${validMountInfo}\n36 35 0:34 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw`;
    expect(isLinuxSeatSandboxMountInfo(binfmtMiscAutofsOnly, linuxScope)).toBe(true);
    const binfmtMiscTmpfs = `${validMountInfo}\n36 35 0:34 / /proc/sys/fs/binfmt_misc rw,relatime - tmpfs tmpfs rw`;
    expect(isLinuxSeatSandboxMountInfo(binfmtMiscTmpfs, linuxScope)).toBe(false);
    const binfmtMiscNonRoot = `${validMountInfo}\n36 35 0:44 /sub /proc/sys/fs/binfmt_misc rw,relatime - binfmt_misc binfmt_misc rw`;
    expect(isLinuxSeatSandboxMountInfo(binfmtMiscNonRoot, linuxScope)).toBe(false);

    // Secondary procfs mounts (even ro) or non-root /proc binds must fail closed to prevent /proc/<pid>/root escapes.
    const secondaryRoProc = `${validMountInfo}\n58 46 0:4 / /tmp/host-proc ro,nosuid,nodev,noexec - proc proc rw`;
    expect(isLinuxSeatSandboxMountInfo(secondaryRoProc, linuxScope)).toBe(false);
    const secondaryRwProc = `${validMountInfo}\n58 46 0:4 / /tmp/host-proc rw,nosuid,nodev,noexec - proc proc rw`;
    expect(isLinuxSeatSandboxMountInfo(secondaryRwProc, linuxScope)).toBe(false);
    const nonRootProc = validMountInfo.replace('35 29 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw', '35 29 0:4 /123 /proc ro,nosuid,nodev,noexec - proc proc rw');
    expect(isLinuxSeatSandboxMountInfo(nonRootProc, linuxScope)).toBe(false);

    // Private /proc PID + mount namespace isolation validator accepts private procfs (PID 1 + self sharing mnt/pid ns)
    // and rejects shared host/container procfs (unreadable PID 1, cross-mount-ns PIDs, mismatched pidNs, or missing PID 1).
    const isolatedProc: LinuxProcNamespaceSnapshot = {
      selfPid: 3,
      selfMntNs: 'mnt:[4026532100]',
      selfPidNs: 'pid:[4026532101]',
      processes: [
        { pid: 1, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
        { pid: 2, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
        { pid: 3, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
      ],
    };
    expect(isIsolatedLinuxProcNamespace(isolatedProc)).toBe(true);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: [
        { pid: 1, mntNs: null, pidNs: null },
        { pid: 3, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
      ],
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: [
        { pid: 1, mntNs: 'mnt:[4026531840]', pidNs: 'pid:[4026531836]' },
        { pid: 3, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
      ],
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: [...isolatedProc.processes, { pid: 99, mntNs: 'mnt:[4026531840]', pidNs: 'pid:[4026532101]' }],
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: [...isolatedProc.processes, { pid: 99, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026531836]' }],
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: [...isolatedProc.processes, { pid: 99, mntNs: null, pidNs: null }],
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: isolatedProc.processes.filter(p => p.pid !== 1),
    })).toBe(false);
    expect(isIsolatedLinuxProcNamespace({
      ...isolatedProc,
      processes: isolatedProc.processes.filter(p => p.pid !== 3),
    })).toBe(false);
    const devShmExt4Bind = `${validMountInfo}\n55 30 8:2 /data /dev/shm rw,relatime - ext4 /dev/sdb1 rw`;
    expect(isLinuxSeatSandboxMountInfo(devShmExt4Bind, linuxScope)).toBe(false);
    const nonRootTmpfsHomeBind = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 /user-data /home/dev ro,nosuid - tmpfs tmpfs rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(nonRootTmpfsHomeBind, linuxScope)).toBe(false);
    const extraWritableHomeSubdir = `${validMountInfo}\n56 44 8:1 /home/dev/Documents /home/dev/Documents rw,relatime - ext4 /dev/sda1 rw`;
    expect(isLinuxSeatSandboxMountInfo(extraWritableHomeSubdir, linuxScope)).toBe(false);
    // Even when HOME lives inside /tmp (test fixtures), /tmp never authorizes arbitrary subpaths under HOME.
    const tmpHomeMountInfo = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /tmp/t/home ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /tmp/t/home/Documents /tmp/t/home/Documents rw,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(tmpHomeMountInfo, {
      homeDir: '/tmp/t/home',
      allowedWritableDirs: ['/tmp', '/tmp/t/repo', '/tmp/t/home/.claude/sessions'],
    })).toBe(false);

    // Protected files inside writable host directories must remain covered by an ro mount,
    // and writable submounts beneath protected directories (e.g. ~/.codex/skills/my-skill) must fail closed.
    const piMountMissingRo = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /home/dev/.pi/agent /home/dev/.pi/agent rw,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    const piScope: SeatSandboxAuthorizedScope = {
      homeDir: '/home/dev',
      allowedWritableDirs: ['/home/dev/repo', '/tmp', '/home/dev/.pi/agent'],
      protectedWritePaths: ['/home/dev/.pi/agent/extensions', '/home/dev/.pi/agent/settings.json'],
      requiredReadOnlyFiles: ['/home/dev/.pi/agent/settings.json'],
    };
    expect(isLinuxSeatSandboxMountInfo(piMountMissingRo, piScope)).toBe(false);
    const piMountWithRo = `${piMountMissingRo}\n46 45 8:1 /home/dev/.pi/agent/settings.json /home/dev/.pi/agent/settings.json ro,relatime - ext4 /dev/sda1 rw`;
    expect(isLinuxSeatSandboxMountInfo(piMountWithRo, piScope)).toBe(true);

    const codexScope: SeatSandboxAuthorizedScope = {
      homeDir: '/home/dev',
      allowedWritableDirs: ['/home/dev/repo', '/tmp', '/home/dev/.codex'],
      protectedWritePaths: ['/home/dev/.codex/skills'],
      requiredReadOnlyDirs: ['/home/dev/.codex/skills'],
    };
    const codexSubmountUnderProtected = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /home/dev/.codex /home/dev/.codex rw,relatime - ext4 /dev/sda1 rw',
      '46 45 8:1 /home/dev/.codex/skills /home/dev/.codex/skills ro,relatime - ext4 /dev/sda1 rw',
      '47 46 8:1 /home/dev/.codex/skills/my-skill /home/dev/.codex/skills/my-skill rw,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(codexSubmountUnderProtected, codexScope)).toBe(false);

    // Overmounting writable .codex over a sibling ro .codex/skills hides the ro mount and must fail closed;
    // re-binding ro .codex/skills as a child of the writable .codex mount (real bwrap order) remains valid.
    const codexHiddenRoByAncestor = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /home/dev/.codex/skills /home/dev/.codex/skills ro,relatime - ext4 /dev/sda1 rw',
      '46 44 8:1 /home/dev/.codex /home/dev/.codex rw,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(codexHiddenRoByAncestor, codexScope)).toBe(false);
    const codexHiddenRoThenRebound = `${codexHiddenRoByAncestor}\n47 46 8:1 /home/dev/.codex/skills /home/dev/.codex/skills ro,relatime - ext4 /dev/sda1 rw`;
    expect(isLinuxSeatSandboxMountInfo(codexHiddenRoThenRebound, codexScope)).toBe(true);

    // Same-path overmount on .codex hides ro submounts attached to the lower .codex mount.
    const codexHiddenRoBySamePathOvermount = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /home/dev/.codex /home/dev/.codex rw,relatime - ext4 /dev/sda1 rw',
      '46 45 8:1 /home/dev/.codex/skills /home/dev/.codex/skills ro,relatime - ext4 /dev/sda1 rw',
      '47 45 8:1 /home/dev/.codex /home/dev/.codex rw,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(codexHiddenRoBySamePathOvermount, codexScope)).toBe(false);

    // An ancestor mount on /home hides the $HOME tmpfs mount attached to /.
    const homeHiddenByAncestor = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 29 8:1 /home /home ro,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(homeHiddenByAncestor, linuxScope)).toBe(false);

    // Ambiguous duplicate (parentId, mountPoint), duplicate mountId, and disconnected cycles fail closed;
    // a self-parented root mount (pivot_root) succeeds without looping.
    const ambiguousSiblingOvermount = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '45 44 8:1 /home/dev/.codex /home/dev/.codex rw,relatime - ext4 /dev/sda1 rw',
      '46 44 8:1 /home/dev/.codex /home/dev/.codex ro,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(ambiguousSiblingOvermount, codexScope)).toBe(false);
    const duplicateMountId = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '44 29 0:43 / /tmp rw,nosuid - tmpfs tmpfs rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(duplicateMountId, linuxScope)).toBe(false);
    const disconnectedCycle = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
      '90 91 8:1 /tmp /tmp ro,relatime - ext4 /dev/sda1 rw',
      '91 90 8:1 /tmp /tmp ro,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(disconnectedCycle, linuxScope)).toBe(false);
    const selfParentedRoot = [
      '29 29 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid - tmpfs tmpfs rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(selfParentedRoot, linuxScope)).toBe(true);

    const rwRootMountInfo = [
      '29 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev ro,nosuid,nodev - tmpfs tmpfs rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(rwRootMountInfo, linuxScope)).toBe(false);

    const noTmpfsHomeMountInfo = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 8:1 /home/dev /home/dev ro,relatime - ext4 /dev/sda1 rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(noTmpfsHomeMountInfo, linuxScope)).toBe(false);

    // Topmost (last) mount wins for stacked mounts.
    const remountedRwRoot = `${validMountInfo}\n60 29 8:1 / / rw,relatime - ext4 /dev/sda1 rw`;
    expect(isLinuxSeatSandboxMountInfo(remountedRwRoot, linuxScope)).toBe(false);
    const remountedNonTmpfsHome = `${validMountInfo}\n61 44 8:1 /home/dev /home/dev ro,relatime - ext4 /dev/sda1 rw`;
    expect(isLinuxSeatSandboxMountInfo(remountedNonTmpfsHome, linuxScope)).toBe(false);

    // Escaped space (\040) in mount point per proc(5).
    const spaceHomeMountInfo = [
      '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
      '44 29 0:42 / /home/dev\\040user ro,nosuid,nodev - tmpfs tmpfs rw',
    ].join('\n');
    expect(isLinuxSeatSandboxMountInfo(spaceHomeMountInfo, {
      homeDir: '/home/dev user',
      allowedWritableDirs: ['/tmp'],
    })).toBe(true);
  });

  test('detectActiveSeatSandbox verifies Linux mountinfo and fails closed on macOS, Windows, missing scope, env overrides, and out-of-scope mounts', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-detect-')));
    try {
      const home = join(root, 'home');
      const repo = join(root, 'repo');
      const policies = join(root, 'policies');
      mkdirSync(home, { recursive: true });
      mkdirSync(repo, { recursive: true });

      const prepared = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: root,
        repoRoot: repo,
        policyDir: policies,
        commandArgv: ['/bin/true'],
        platform: 'darwin',
      });
      if (prepared.platform !== 'darwin') throw new Error('Expected darwin');

      // macOS and Windows always fail closed (null): macOS Seatbelt exposes no kernel introspection API
      // to prove the active profile matches the env pointer, so PreToolUse.bash keeps defense-in-depth.
      const darwinEnv = { [SEAT_SANDBOX_ENV]: 'darwin', [SEAT_SANDBOX_POLICY_ENV]: prepared.policyPath, HOME: home };
      expect(detectActiveSeatSandbox(darwinEnv, { platform: 'darwin', repoRoot: repo, host: 'claude' })).toBeNull();
      expect(detectActiveSeatSandbox(darwinEnv, { platform: 'win32', repoRoot: repo, host: 'claude' })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'win32',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => `29 1 8:1 / / ro - ext4 /dev/sda1 rw\n44 29 0:42 / ${home} ro - tmpfs tmpfs rw`,
      })).toBeNull();

      const isolatedProcSnapshot: LinuxProcNamespaceSnapshot = {
        selfPid: 2,
        selfMntNs: 'mnt:[4026532100]',
        selfPidNs: 'pid:[4026532101]',
        processes: [
          { pid: 1, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
          { pid: 2, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
        ],
      };

      // Missing repoRoot/host scope always fails closed on Linux.
      const linuxMountOk = [
        '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
        `44 29 0:42 / ${home} ro,nosuid - tmpfs tmpfs rw`,
        `45 29 8:1 ${repo} ${repo} rw,relatime - ext4 /dev/sda1 rw`,
      ].join('\n');
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();

      // Linux: verifies mountinfo and /proc namespace isolation against canonical HOME and authorized writable scope.
      const linuxMountExtraData = `${linuxMountOk}\n46 29 8:2 / /data rw,relatime - ext4 /dev/sdb1 rw\n`;
      const linuxMountWritableHome = linuxMountOk.replace(`${home} ro,nosuid`, `${home} rw,nosuid`);
      const linuxMountBad = `29 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n44 29 8:1 ${home} ${home} rw - ext4 /dev/sda1 rw\n`;
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBe('linux');
      // Unisolated /proc (probe failure, unreadable host PID 1, or host PID in another mount namespace) fails closed.
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => null,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => ({
          ...isolatedProcSnapshot,
          processes: [
            { pid: 1, mntNs: null, pidNs: null },
            { pid: 2, mntNs: 'mnt:[4026532100]', pidNs: 'pid:[4026532101]' },
          ],
        }),
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => ({
          ...isolatedProcSnapshot,
          processes: [...isolatedProcSnapshot.processes, { pid: 500, mntNs: 'mnt:[4026531840]', pidNs: 'pid:[4026532101]' }],
        }),
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountWritableHome,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountExtraData,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountBad,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => null,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountOk,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();

      // Custom config-dir / REPO_HARNESS_HOME env overrides fail closed so they cannot authorize /data.
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home, CODEX_HOME: '/data' }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'codex',
        readLinuxMountInfo: () => linuxMountExtraData,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home, CLAUDE_CONFIG_DIR: '/data' }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountExtraData,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home, REPO_HARNESS_HOME: '/data' }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'claude',
        readLinuxMountInfo: () => linuxMountExtraData,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();

      // Linux: existing protected file inside writable host dir requires an ro overlay mount.
      const piAgentDir = join(home, '.pi/agent');
      const piSettings = join(piAgentDir, 'settings.json');
      mkdirSync(piAgentDir, { recursive: true });
      writeFileSync(piSettings, '{}\n');
      const piMountWithoutRo = `${linuxMountOk}\n47 44 8:1 ${piAgentDir} ${piAgentDir} rw,relatime - ext4 /dev/sda1 rw\n`;
      const piMountWithRo = `${piMountWithoutRo}48 47 8:1 ${piSettings} ${piSettings} ro,relatime - ext4 /dev/sda1 rw\n`;
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'pi',
        readLinuxMountInfo: () => piMountWithoutRo,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'pi',
        readLinuxMountInfo: () => piMountWithRo,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBe('linux');

      // Linux: writable submount beneath a read-only protected directory (~/.codex/skills/my-skill) fails closed.
      const codexDir = join(home, '.codex');
      const codexSkills = join(codexDir, 'skills');
      const codexMySkill = join(codexSkills, 'my-skill');
      mkdirSync(codexMySkill, { recursive: true });
      const codexMountClean = [
        linuxMountOk,
        `47 44 8:1 ${codexDir} ${codexDir} rw,relatime - ext4 /dev/sda1 rw`,
        `48 47 8:1 ${codexSkills} ${codexSkills} ro,relatime - ext4 /dev/sda1 rw`,
      ].join('\n');
      const codexMountWritableSubmount = `${codexMountClean}\n49 48 8:1 ${codexMySkill} ${codexMySkill} rw,relatime - ext4 /dev/sda1 rw\n`;
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'codex',
        readLinuxMountInfo: () => codexMountClean,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBe('linux');
      expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
        platform: 'linux',
        repoRoot: repo,
        host: 'codex',
        readLinuxMountInfo: () => codexMountWritableSubmount,
        readLinuxProcIsolation: () => isolatedProcSnapshot,
      })).toBeNull();

      // Checkout-controlled `.git` metadata (forged fake-gitdir/commondir or an external linked-worktree
      // common `.git` mount outside repoRoot/tmpdir) never whitelists an external writable mount.
      if (process.platform !== 'win32') {
        const extRoot = realpathSync(mkdtempSync(join('/var/tmp', 'rh-ext-git-')));
        try {
          const extGitDir = join(extRoot, 'main-repo/.git');
          const extWtGitDir = join(extGitDir, 'worktrees/wt-1');
          mkdirSync(join(extGitDir, 'objects'), { recursive: true });
          mkdirSync(extWtGitDir, { recursive: true });
          writeFileSync(join(extGitDir, 'HEAD'), 'ref: refs/heads/main\n');

          const forgedRepo = join(root, 'forged-repo');
          const fakeGitDir = join(forgedRepo, 'fake-gitdir');
          mkdirSync(fakeGitDir, { recursive: true });
          writeFileSync(join(forgedRepo, '.git'), `gitdir: ${fakeGitDir}\n`);
          writeFileSync(join(fakeGitDir, 'gitdir'), `${join(forgedRepo, '.git')}\n`);
          writeFileSync(join(fakeGitDir, 'commondir'), `${extGitDir}\n`);
          const forgedMountInfo = [
            '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
            `44 29 0:42 / ${home} ro,nosuid - tmpfs tmpfs rw`,
            `45 29 8:1 ${forgedRepo} ${forgedRepo} rw,relatime - ext4 /dev/sda1 rw`,
            `46 29 8:1 ${extGitDir} ${extGitDir} rw,relatime - ext4 /dev/sda1 rw`,
          ].join('\n');
          expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
            platform: 'linux',
            repoRoot: forgedRepo,
            host: 'claude',
            readLinuxMountInfo: () => forgedMountInfo,
          })).toBeNull();

          const wtRepo = join(root, 'wt-1');
          mkdirSync(wtRepo, { recursive: true });
          writeFileSync(join(wtRepo, '.git'), `gitdir: ${extWtGitDir}\n`);
          writeFileSync(join(extWtGitDir, 'gitdir'), `${join(wtRepo, '.git')}\n`);
          writeFileSync(join(extWtGitDir, 'commondir'), '../..\n');
          const wtMountInfo = [
            '29 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw',
            `44 29 0:42 / ${home} ro,nosuid - tmpfs tmpfs rw`,
            `45 29 8:1 ${wtRepo} ${wtRepo} rw,relatime - ext4 /dev/sda1 rw`,
            `46 29 8:1 ${extGitDir} ${extGitDir} rw,relatime - ext4 /dev/sda1 rw`,
          ].join('\n');
          expect(detectActiveSeatSandbox({ [SEAT_SANDBOX_ENV]: 'linux', HOME: home }, {
            platform: 'linux',
            repoRoot: wtRepo,
            host: 'claude',
            readLinuxMountInfo: () => wtMountInfo,
          })).toBeNull();
        } finally {
          rmSync(extRoot, { recursive: true, force: true });
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test.skipIf(process.platform !== 'darwin')('live macOS Seatbelt process still fails closed in detectActiveSeatSandbox so bash hook keeps defense-in-depth', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-probe-live-')));
    try {
      const home = join(root, 'home');
      const repo = join(root, 'repo');
      const policies = join(root, 'policies');
      mkdirSync(home, { recursive: true });
      mkdirSync(repo, { recursive: true });

      const probeModule = join(import.meta.dir, '../../src/effects/runtime/seat-sandbox.ts');
      const probeScript = `const { detectActiveSeatSandbox } = await import(${JSON.stringify(probeModule)}); process.stdout.write(JSON.stringify(detectActiveSeatSandbox(process.env, { repoRoot: ${JSON.stringify(repo)}, host: 'claude' })));`;
      const prepared = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: root,
        repoRoot: repo,
        policyDir: policies,
        commandArgv: [process.execPath, '-e', probeScript],
        platform: 'darwin',
      });
      if (prepared.platform !== 'darwin') throw new Error('Expected darwin');

      const markerEnv: NodeJS.ProcessEnv = {
        ...prepared.env,
        HOME: home,
        TMPDIR: root,
        [SEAT_SANDBOX_ENV]: 'darwin',
        [SEAT_SANDBOX_POLICY_ENV]: prepared.policyPath,
      };
      const real = spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
        cwd: repo,
        env: markerEnv,
        encoding: 'utf8',
      });
      expect(real.status, real.stderr).toBe(0);
      expect(real.stdout).toBe('null');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  const linuxBwrapUsable = process.platform === 'linux'
    && spawnSync('bwrap', ['--ro-bind', '/', '/', '/bin/true'], { stdio: 'ignore' }).status === 0;

  test.skipIf(!linuxBwrapUsable)('live Linux bwrap launch succeeds with --remount-ro and passes detectActiveSeatSandbox against real /proc/self/mountinfo', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seat-sandbox-linux-live-')));
    try {
      const home = join(root, 'home');
      const repo = join(root, 'repo');
      const scratch = join(root, 'seat-tmp');
      for (const dir of [home, repo, scratch]) mkdirSync(dir, { recursive: true });

      const probeModule = join(import.meta.dir, '../../src/effects/runtime/seat-sandbox.ts');
      const probeScript = [
        `const { readFileSync, readdirSync, readlinkSync } = await import('node:fs');`,
        `const { detectActiveSeatSandbox } = await import(${JSON.stringify(probeModule)});`,
        `const detected = detectActiveSeatSandbox(process.env, { repoRoot: ${JSON.stringify(repo)}, host: 'claude' });`,
        `const diag = detected === 'linux' ? null : {`,
        `  marker: process.env.REPO_HARNESS_SEAT_SANDBOX ?? null,`,
        `  selfPid: readlinkSync('/proc/self'),`,
        `  selfMntNs: readlinkSync('/proc/self/ns/mnt'),`,
        `  selfPidNs: readlinkSync('/proc/self/ns/pid'),`,
        `  pids: readdirSync('/proc').filter(n => /^\\d+$/u.test(n)),`,
        `  mountinfo: readFileSync('/proc/self/mountinfo', 'utf8'),`,
        `};`,
        `process.stdout.write(JSON.stringify({ detected, diag }));`,
      ].join(' ');
      const prepared = prepareSeatSandboxLaunch({
        host: 'claude',
        editScope: 'workspace',
        homeDir: home,
        tmpDir: scratch,
        repoRoot: repo,
        env: { PATH: process.env.PATH, HOME: home, TMPDIR: scratch },
        commandArgv: [process.execPath, '-e', probeScript],
        platform: 'linux',
      });
      if (prepared.platform !== 'linux') throw new Error('Expected linux');

      const real = spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
        cwd: repo,
        env: { ...prepared.env, [SEAT_SANDBOX_ENV]: 'linux' },
        encoding: 'utf8',
      });
      expect(real.status, real.stderr).toBe(0);
      const parsed = JSON.parse(real.stdout) as { detected: string | null; diag: unknown };
      expect(parsed.detected, JSON.stringify(parsed.diag)).toBe('linux');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
