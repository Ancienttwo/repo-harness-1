/** The PreToolUse command route. */
import { isAbsolute } from 'path';
import { detectActiveSeatSandbox, type ActiveSeatSandboxProbeOptions } from '../../effects/runtime/seat-sandbox';
import { payloadString } from './hook-input';
import { runMutationDenial, type MutationGuardInput, type MutationGuardResult } from './mutation-guard';
import { bashSafetyDenial, sandboxedBashSafetyDenial, windowsAntigravitySafetyDenial } from './safety-hook';

export function runBashMutationGuard(
  opts: MutationGuardInput,
  platform = process.platform,
  sandboxProbe?: ActiveSeatSandboxProbeOptions,
): MutationGuardResult {
  const command = payloadString(opts.payload, 'tool_input.command');
  const cwd = payloadString(opts.payload, 'cwd');
  const scope = { repoRoot: opts.repoRoot, env: opts.env, host: opts.identity.host };
  // Without an absolute host cwd, a relative target is not known.
  const activeSandbox = platform === 'win32'
    ? null
    : detectActiveSeatSandbox(opts.env, {
      platform,
      repoRoot: opts.repoRoot,
      host: opts.identity.host,
      ...sandboxProbe,
    });
  const denial = platform === 'win32' && scope.host === 'antigravity'
    ? windowsAntigravitySafetyDenial(command, scope)
    : activeSandbox !== null
      ? sandboxedBashSafetyDenial(command, isAbsolute(cwd) ? cwd : null, scope)
      : bashSafetyDenial(command, isAbsolute(cwd) ? cwd : null, scope);
  return denial ? runMutationDenial(opts, denial) : { exitCode: 0, stdout: '', stderr: '' };
}
