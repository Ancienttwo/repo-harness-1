import { afterEach, describe, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Runtime, SessionOptions } from '@botiverse/oar';
import { scriptedRuntime, type ScriptedTurn } from '@botiverse/oar/testing';

import {
  checkEnvironmentDocContent,
  decodeEnvironmentChatAccepted,
  decodeEnvironmentChatMessageRequest,
  decodeEnvironmentChatView,
  ENVIRONMENT_CHAT_RUNTIME_IDS,
  ENVIRONMENT_CHAT_TEXT_MAX_CHARS,
  ENVIRONMENT_DOC_ZONES,
  environmentChatClaudeLaunchArgs,
  environmentRecheckState,
  environmentRepairPlan,
  environmentRepairPrefill,
  placeEnvironmentDoc,
  publicEnvironmentChatText,
  type EnvironmentChatToolV1,
} from '../../src/core/operator/environment-chat';
import { decodeSetupSnapshot, unavailableSetupSnapshot } from '../../src/core/setup/decode';
import type { SetupCheck, SetupSnapshotV2 } from '../../src/core/setup/types';
import type { EnvironmentChatRuntimePort } from '../../src/effects/operator/environment-chat-host';
import { environmentChatTools, type EnvironmentChatToolPorts, type EnvironmentChatTurnLedger } from '../../src/effects/operator/environment-chat-tools';
import { startOperatorServer, type OperatorServerHandle } from '../../src/effects/operator/server';
import { operatorAuditPath } from '../../src/effects/operator/write-audit';

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function temporary(prefix: string): string {
  const path = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  cleanups.push(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

const REPAIR: SetupCheck = { id: 'status.adapter.claude', status: 'needs_agent', title: 'Claude adapter', detail: 'missing', command: 'rh install --target claude --location global' };
const INIT: SetupCheck = { id: 'doctor.repo-init', status: 'needs_agent', title: 'Repository adapter', detail: 'missing', command: 'rh init --repo example' };
const WARN: SetupCheck = { id: 'doctor.skill-projection', status: 'warn', title: 'Skill projection', detail: 'drift', command: null };

function snapshot(checks: readonly SetupCheck[]): SetupSnapshotV2 {
  const hosts = ['claude', 'codex', 'pi', 'antigravity'].map(host => ({
    host, reported: false, adapter_check: null, detected: null, adapter: null, cli_version: null, ...(host === 'pi' ? { package_check: null } : {}),
  }));
  return decodeSetupSnapshot({
    ...unavailableSetupSnapshot(), status: 'ready', reason: null, collected_at: '2026-12-10T00:00:00.000Z', setup_status: 'attention',
    summary: { ok: 0, warn: 1, fail: 0, na: 0, needs_agent: checks.length }, hosts, checks,
  });
}

describe('environment chat contract', () => {
  test('the message decoder is closed and binds action_id to the repair prefill', () => {
    const sessionId = randomUUID();
    expect(decodeEnvironmentChatMessageRequest({ runtime: 'claude', text: 'fix it', source: 'typed' }))
      .toEqual({ session_id: null, runtime: 'claude', text: 'fix it', source: 'typed', action_id: null });
    expect(decodeEnvironmentChatMessageRequest({ session_id: sessionId, text: 'go', source: 'repair_prefill', action_id: REPAIR.id }).action_id).toBe(REPAIR.id);
    for (const fields of [
      { text: 'x', source: 'typed' },
      { session_id: sessionId, runtime: 'claude', text: 'x', source: 'typed' },
      { runtime: 'claude', text: '   ', source: 'typed' },
      { runtime: 'claude', text: 'bell\u0007', source: 'typed' },
      { runtime: 'claude', text: 'x', source: 'repair_prefill' },
      { runtime: 'claude', text: 'x', source: 'typed', action_id: REPAIR.id },
      { runtime: 'claude', text: 'x', source: 'auto' },
      { runtime: 'claude', text: 'x', source: 'typed', extra: 1 },
      { session_id: 'not-a-uuid', text: 'x', source: 'typed' },
    ]) expect(() => decodeEnvironmentChatMessageRequest(fields)).toThrow('environment_chat_request_invalid');
  });

  test('only claude is restrictable, and its launch arguments carry no permission bypass', () => {
    expect([...ENVIRONMENT_CHAT_RUNTIME_IDS]).toEqual(['claude']);
    const args = environmentChatClaudeLaunchArgs();
    expect(args).toEqual(['--tools', '', '--permission-mode', 'dontAsk', '--allowed-tools', 'mcp__rh_environment']);
    expect(args.some(arg => /dangerously|bypass|skip-permissions/u.test(arg))).toBe(false);
  });

  test('the public text keeps home paths as ~ paths and masks every other absolute path and secret', () => {
    const home = '/Users/someone';
    const text = publicEnvironmentChatText(`Wrote /Users/someone/.claude/settings.json and read /etc/hosts with ghp_${'a'.repeat(36)}`, home);
    expect(text).toContain('~/.claude/settings.json');
    expect(text).toContain('[private path]');
    expect(text).not.toContain('/Users/someone');
    expect(text).not.toContain('/etc/hosts');
    expect(text).not.toContain('a'.repeat(36));
    expect(publicEnvironmentChatText('/Users/someoneelse/x', home)).toBe('[private path]');
  });

  test('the view decoder refuses an absolute path, a secret and two running turns', () => {
    const turn = (fields: Record<string, unknown> = {}) => ({
      turn_id: randomUUID(), source: 'typed', action_id: null, prompt: 'p', state: 'completed', reply: 'r', tools: [], recheck: null, ...fields,
    });
    const view = (turns: unknown[], active: string | null = null) => ({ protocol: 1, kind: 'repo-harness.environment-chat', session_id: randomUUID(), runtime: 'claude', active_turn: active, turns });
    expect(decodeEnvironmentChatView(view([turn({ reply: 'see ~/.repo-harness/config.json' })])).turns).toHaveLength(1);
    expect(() => decodeEnvironmentChatView(view([turn({ reply: 'see /etc/passwd' })]))).toThrow('environment_chat_invalid');
    expect(() => decodeEnvironmentChatView(view([turn({ prompt: `token ghp_${'b'.repeat(36)}` })]))).toThrow('environment_chat_invalid');
    expect(() => decodeEnvironmentChatView(view([turn({ tools: [{ name: 'write_config_file', category: 'write', state: 'ok', file: '/Users/x/.claude/settings.json', refusal: null }] })]))).toThrow('environment_chat_invalid');
    const running = [turn({ state: 'running' }), turn({ state: 'running' })];
    expect(() => decodeEnvironmentChatView(view(running, (running[0] as { turn_id: string }).turn_id))).toThrow('environment_chat_invalid');
    expect(() => decodeEnvironmentChatView({ ...view([]), runtime: 'codex' })).toThrow('environment_chat_invalid');
  });

  test('a recheck passes only when a ready snapshot no longer lists the check', () => {
    expect(environmentRecheckState(REPAIR.id, snapshot([REPAIR]))).toBe('still_failing');
    expect(environmentRecheckState(REPAIR.id, snapshot([WARN]))).toBe('passed');
    expect(environmentRecheckState(REPAIR.id, null)).toBe('unavailable');
    expect(environmentRecheckState(REPAIR.id, unavailableSetupSnapshot('setup_check_failed'))).toBe('unavailable');
  });

  test('repair commands run with fixed argv; repository, credential and deletion commands come back for the user', () => {
    expect(environmentRepairPlan('rh install --target claude --location global')).toEqual({ kind: 'run', argv: ['install', '--target', 'claude', '--location', 'global'] });
    expect(environmentRepairPlan('rh install --target both')).toEqual({ kind: 'run', argv: ['install', '--target', 'both'] });
    expect(environmentRepairPlan('rh init --repo /tmp/x')).toEqual({ kind: 'command_only', reason: 'not_allowed' });
    expect(environmentRepairPlan('claude auth login')).toEqual({ kind: 'command_only', reason: 'hard_boundary' });
    expect(environmentRepairPlan('rm -rf ~/.codex')).toEqual({ kind: 'command_only', reason: 'hard_boundary' });
    expect(environmentRepairPlan('rh install --target claude --location global; rm -rf ~')).toEqual({ kind: 'command_only', reason: 'hard_boundary' });
    expect(environmentRepairPlan(null)).toEqual({ kind: 'command_only', reason: 'no_command' });
  });

  test('the repair prefill names the issue, the expected state and the command, and the message decoder accepts it', () => {
    const labels = { issue: 'Issue', expected: 'Expected', command: 'Command', expected_text: 'the check passes' };
    const text = environmentRepairPrefill({ title: 'Hooks drift', detail: 'line one\r\nline\x1b two\t', command: 'rh install --target claude --location global' }, labels);
    expect(text).toBe('Issue: Hooks drift\nline one\nline  two\nExpected: the check passes\nCommand: rh install --target claude --location global');
    expect(decodeEnvironmentChatMessageRequest({ runtime: 'claude', text, source: 'repair_prefill', action_id: 'status.hooks' }).text).toBe(text);
    expect(environmentRepairPrefill({ title: 'No command', detail: '', command: null }, labels)).toBe('Issue: No command\nExpected: the check passes');
  });
});

describe('environment chat doc whitelist', () => {
  const home = '/home/someone';
  const place = (requested: string, overrides: Partial<Parameters<typeof placeEnvironmentDoc>[0]> = {}) => {
    const relative = requested.startsWith('~/') ? requested.slice(2) : requested.slice(home.length + 1);
    return placeEnvironmentDoc({ home, requested, resolved: `${home}/${relative}`, code_roots: [], in_git_work_tree: false, ...overrides });
  };

  test('allows rh state and each runtime hook and skill file', () => {
    for (const path of ['~/.repo-harness/config.json', '~/.claude/settings.json', '~/.claude/skills/a/SKILL.md', '~/.claude/hooks/x.sh',
      '~/.codex/hooks.json', '~/.codex/skills/a/SKILL.md', '~/.agents/skills/a/SKILL.md', '~/.pi/agent/skills/a/SKILL.md', `${home}/.claude/skills/b/SKILL.md`]) {
      const result = place(path);
      expect(result.ok ? result.display : result.code).toBe(path.startsWith('~/') ? path : `~${path.slice(home.length)}`);
    }
  });

  test('refuses paths outside the whitelist, rh operator state, credential files and links that leave the place', () => {
    expect(place('~/.ssh/config')).toEqual({ ok: false, code: 'outside_whitelist' });
    expect(place('~/.claude.json')).toEqual({ ok: false, code: 'outside_whitelist' });
    expect(place('~/.codex/config.toml')).toEqual({ ok: false, code: 'outside_whitelist' });
    expect(place('~/.claude/skills')).toEqual({ ok: false, code: 'outside_whitelist' });
    expect(place('/etc/hosts', { resolved: '/etc/hosts' })).toEqual({ ok: false, code: 'outside_whitelist' });
    expect(place('~/.claude/../.ssh/id_rsa')).toEqual({ ok: false, code: 'path_invalid' });
    expect(place('relative/path')).toEqual({ ok: false, code: 'path_invalid' });
    expect(place('~/.repo-harness/operator/audit.jsonl')).toEqual({ ok: false, code: 'operator_state' });
    expect(place('~/.repo-harness/credentials.json')).toEqual({ ok: false, code: 'credential_file' });
    expect(place('~/.claude/skills/a/.env')).toEqual({ ok: false, code: 'credential_file' });
    expect(place('~/.claude/skills/a/SKILL.md', { resolved: `${home}/work/repo/SKILL.md` })).toEqual({ ok: false, code: 'outside_whitelist' });
  });

  test('refuses every write in a code repository', () => {
    expect(place('~/.claude/skills/a/SKILL.md', { in_git_work_tree: true })).toEqual({ ok: false, code: 'code_repository' });
    expect(place('~/.repo-harness/repos/x/notes.md', { code_roots: [`${home}/.repo-harness/repos`] })).toEqual({ ok: false, code: 'code_repository' });
  });

  test('claude settings may change only hooks; secrets are a hard boundary', () => {
    const settings = ENVIRONMENT_DOC_ZONES.find(zone => zone.id === 'claude_settings')!;
    const before = JSON.stringify({ permissions: { allow: ['Read'] }, hooks: {} });
    expect(checkEnvironmentDocContent(settings, before, JSON.stringify({ permissions: { allow: ['Read'] }, hooks: { Stop: [] } }))).toBeNull();
    expect(checkEnvironmentDocContent(settings, before, JSON.stringify({ permissions: { allow: ['Bash'] }, hooks: {} }))).toBe('json_key_not_allowed');
    expect(checkEnvironmentDocContent(settings, before, JSON.stringify({ hooks: {} }))).toBe('json_key_not_allowed');
    expect(checkEnvironmentDocContent(settings, null, JSON.stringify({ env: { A: '1' } }))).toBe('json_key_not_allowed');
    expect(checkEnvironmentDocContent(settings, before, 'not json')).toBe('json_invalid');
    const skills = ENVIRONMENT_DOC_ZONES.find(zone => zone.id === 'claude_skills')!;
    expect(checkEnvironmentDocContent(skills, null, `key: ghp_${'c'.repeat(36)}`)).toBe('content_has_secret');
    expect(checkEnvironmentDocContent(skills, `key: ghp_${'c'.repeat(36)}`, 'clean')).toBe('existing_has_secret');
  });
});

/** A ledger that collects what the served tools record. */
function ledger(actionId: string | null): EnvironmentChatTurnLedger & { readonly entries: EnvironmentChatToolV1[] } {
  const entries: EnvironmentChatToolV1[] = [];
  return { action_id: actionId, record: entry => entries.push(entry), entries };
}

function toolPorts(checks: () => readonly SetupCheck[], ran: (readonly string[])[] = [], roots: readonly string[] = []): EnvironmentChatToolPorts {
  return {
    check: async () => ({ ok: true, snapshot: snapshot(checks()) }),
    run_rh: async (argv) => { ran.push(argv); return true; },
    code_roots: () => roots,
  };
}

describe('environment chat served tools', () => {
  async function call(tools: ReturnType<typeof environmentChatTools>, name: string, input: Record<string, unknown>): Promise<{ text: string; error: boolean }> {
    const result = await tools.find(tool => tool.name === name)!.handler(input, { signal: new AbortController().signal });
    return typeof result === 'string' ? { text: result, error: false } : { text: (result.content[0] as { text: string }).text, error: result.isError === true };
  }

  function setup(actionId: string | null = null, checks: readonly SetupCheck[] = [REPAIR, INIT], roots: readonly string[] = []) {
    const home = temporary('rh-envchat-home-');
    const turn = ledger(actionId);
    const ran: (readonly string[])[] = [];
    const tools = environmentChatTools({ home, backup_dir: join(home, '.repo-harness', 'operator', 'backups'), ports: toolPorts(() => checks, ran, roots), turn: () => turn });
    return { home, turn, ran, tools };
  }

  test('writes a whitelisted file, keeps a backup of the old file and records only the ~ path', async () => {
    const { home, turn, tools } = setup();
    mkdirSync(join(home, '.claude'), { recursive: true });
    writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ permissions: { allow: ['Read'] }, hooks: {} }));
    const next = JSON.stringify({ permissions: { allow: ['Read'] }, hooks: { Stop: [{ hooks: [] }] } });
    expect(await call(tools, 'write_config_file', { path: '~/.claude/settings.json', content: next })).toEqual({ text: JSON.stringify({ path: '~/.claude/settings.json', written: true }), error: false });
    expect(readFileSync(join(home, '.claude', 'settings.json'), 'utf8')).toBe(next);
    expect(readdirSync(join(home, '.repo-harness', 'operator', 'backups')).filter(name => name.endsWith('.bak'))).toHaveLength(1);
    expect(turn.entries).toEqual([{ name: 'write_config_file', category: 'write', state: 'ok', file: '~/.claude/settings.json', refusal: null }]);
  });

  test('refuses a path outside the whitelist, a permission change, a link out and a write in a code repository', async () => {
    const { home, turn, tools } = setup();
    mkdirSync(join(home, '.claude'), { recursive: true });
    writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ permissions: { allow: ['Read'] } }));
    expect((await call(tools, 'write_config_file', { path: '~/.ssh/config', content: 'x' })).error).toBe(true);
    expect((await call(tools, 'write_config_file', { path: '~/.claude/settings.json', content: JSON.stringify({ permissions: { allow: ['Bash(*)'] } }) })).error).toBe(true);
    const outside = temporary('rh-envchat-outside-');
    mkdirSync(join(home, '.claude', 'skills'), { recursive: true });
    symlinkSync(outside, join(home, '.claude', 'skills', 'linked'));
    expect((await call(tools, 'write_config_file', { path: '~/.claude/skills/linked/SKILL.md', content: 'x' })).error).toBe(true);
    expect(existsSync(join(outside, 'SKILL.md'))).toBe(false);
    mkdirSync(join(home, '.codex', '.git'), { recursive: true });
    expect((await call(tools, 'write_config_file', { path: '~/.codex/hooks.json', content: '{}' })).error).toBe(true);
    expect(existsSync(join(home, '.codex', 'hooks.json'))).toBe(false);
    expect(turn.entries.map(entry => entry.refusal)).toEqual(['outside_whitelist', 'json_key_not_allowed', 'outside_whitelist', 'code_repository']);
    expect(JSON.parse(readFileSync(join(home, '.claude', 'settings.json'), 'utf8'))).toEqual({ permissions: { allow: ['Read'] } });
  });

  test('refuses a write under a registered repository', async () => {
    const home = temporary('rh-envchat-home-');
    const turn = ledger(null);
    const tools = environmentChatTools({ home, backup_dir: join(home, 'b'), ports: toolPorts(() => [], [], [join(home, '.repo-harness', 'repos', 'app')]), turn: () => turn });
    expect((await call(tools, 'write_config_file', { path: '~/.repo-harness/repos/app/README.md', content: 'x' })).error).toBe(true);
    expect(turn.entries[0]!.refusal).toBe('code_repository');
  });

  test('runs only the repair action that the user sent, and returns repository commands for the user', async () => {
    const typed = setup(null);
    expect(await call(typed.tools, 'run_repair_action', { action_id: REPAIR.id })).toMatchObject({ error: true });
    expect(typed.ran).toEqual([]);
    expect(typed.turn.entries[0]!.refusal).toBe('action_not_authorized');

    const other = setup(REPAIR.id);
    expect((await call(other.tools, 'run_repair_action', { action_id: INIT.id })).error).toBe(true);
    expect(other.ran).toEqual([]);

    const repair = setup(REPAIR.id);
    expect(await call(repair.tools, 'run_repair_action', { action_id: REPAIR.id })).toEqual({ text: JSON.stringify({ result: 'ran' }), error: false });
    expect(repair.ran).toEqual([['install', '--target', 'claude', '--location', 'global']]);

    const init = setup(INIT.id);
    const answer = await call(init.tools, 'run_repair_action', { action_id: INIT.id });
    expect(answer.error).toBe(true);
    expect(JSON.parse(answer.text)).toEqual({ refused: 'not_allowed', command_for_user: INIT.command });
    expect(init.ran).toEqual([]);
  });

  test('a write outside a turn is refused', async () => {
    const home = temporary('rh-envchat-home-');
    const tools = environmentChatTools({ home, backup_dir: join(home, 'b'), ports: toolPorts(() => []), turn: () => null });
    expect((await call(tools, 'write_config_file', { path: '~/.claude/skills/a/SKILL.md', content: 'x' })).error).toBe(true);
    expect(existsSync(join(home, '.claude'))).toBe(false);
  });
});

interface ChatHarness {
  readonly server: OperatorServerHandle;
  readonly home: string;
  readonly harnessHome: string;
  readonly opened: SessionOptions[];
  readonly ran: (readonly string[])[];
  setup: SetupSnapshotV2;
  recheck: (() => readonly SetupCheck[]) | null;
}

type Script = (turn: ScriptedTurn) => void | Promise<void>;

async function startChat(script: Script, enabled: readonly string[] = ['claude']): Promise<ChatHarness> {
  const home = temporary('rh-envchat-home-');
  const harnessHome = temporary('rh-envchat-state-');
  mkdirSync(join(home, '.repo-harness'), { recursive: true });
  writeFileSync(join(home, '.repo-harness', 'config.json'), JSON.stringify({ agents: { enabled, uses: { docs: [], review: [] }, default_docs: null } }));
  const opened: SessionOptions[] = [];
  const ran: (readonly string[])[] = [];
  const runtime: Runtime = scriptedRuntime({ id: 'claude', model: 'scripted', turn: script });
  const port: EnvironmentChatRuntimePort = {
    open: async (_runtime, options) => {
      opened.push(options);
      // The scripted runtime runs no claude process; it takes the managed options a real open would.
      return runtime.session({ kind: 'available', via: 'bundled' }, { cwd: options.cwd, ...(options.resume ? { resume: options.resume } : {}) });
    },
  };
  const harness = { home, harnessHome, opened, ran, setup: snapshot([REPAIR, WARN]), recheck: null } as unknown as ChatHarness;
  const server = await startOperatorServer({
    port: 0,
    env: { HOME: home, REPO_HARNESS_HOME: harnessHome },
    read_setup: () => harness.setup,
    environment_chat: {
      home,
      runtime: port,
      tools: {
        check: async () => harness.recheck === null ? { ok: false } : { ok: true, snapshot: snapshot(harness.recheck()) },
        run_rh: async (argv) => { ran.push(argv); return true; },
        code_roots: () => [],
      },
    },
  });
  cleanups.push(() => server.close());
  Object.assign(harness, { server });
  return harness;
}

function send(h: ChatHarness, path: string, body: Record<string, unknown>, requestId = randomUUID()): Promise<Response> {
  return fetch(`${h.server.url}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Repo-Harness-Write-Token': h.server.write_token },
    body: JSON.stringify({ request_id: requestId, ...body }),
  });
}

async function view(h: ChatHarness, sessionId: string) {
  const response = await fetch(`${h.server.url}/api/v1/environment/chat/${sessionId}`);
  expect(response.status).toBe(200);
  return decodeEnvironmentChatView(await response.json());
}

async function until<T>(read: () => Promise<T>, done: (value: T) => boolean): Promise<T> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const value = await read();
    if (done(value)) return value;
    await Bun.sleep(10);
  }
  throw new Error('timed out');
}

async function errorCode(response: Response): Promise<[number, string]> {
  return [response.status, ((await response.json()) as { error: { code: string } }).error.code];
}

const MESSAGES = '/api/v1/environment/chat/messages';

describe('environment chat routes', () => {
  test('a typed message opens a restricted session, answers 202 and folds the turn into a redacted view', async () => {
    const h = await startChat(async ({ say, tool }) => {
      await tool('Bash', JSON.stringify({ command: 'cat /etc/shadow', secret: 'raw-argument-value' }), () => 'terminal output line');
      say(`Wrote ~/.claude/settings.json. Token ghp_${'d'.repeat(36)}`);
    });
    const response = await send(h, MESSAGES, { runtime: 'claude', text: `Please fix ${h.home}/.claude/settings.json`, source: 'typed' });
    expect(response.status).toBe(202);
    const accepted = decodeEnvironmentChatAccepted(await response.json());
    const current = await until(() => view(h, accepted.session_id), value => value.active_turn === null);
    expect(current.turns).toHaveLength(1);
    const [turn] = current.turns;
    expect(turn!.state).toBe('completed');
    expect(turn!.prompt).toBe('Please fix ~/.claude/settings.json');
    expect(turn!.reply).toContain('~/.claude/settings.json');
    expect(turn!.reply).not.toContain('d'.repeat(36));
    expect(turn!.tools).toEqual([{ name: 'Bash', category: 'other', state: 'ok', file: null, refusal: null }]);
    const raw = JSON.stringify(current);
    for (const hidden of ['raw-argument-value', '/etc/shadow', 'terminal output line', h.home]) expect(raw).not.toContain(hidden);

    const [options] = h.opened;
    expect(options!.launchArgs).toEqual(environmentChatClaudeLaunchArgs());
    expect(options!.userConfiguration).toBe('exclude');
    expect(options!.mcpServers).toHaveLength(1);
    expect(options!.mcpServers![0]!.name).toBe('rh_environment');
    expect(options!.cwd.startsWith(join(h.harnessHome, 'operator', 'environment-chat'))).toBe(true);

    const audit = readFileSync(operatorAuditPath({ HOME: h.home, REPO_HARNESS_HOME: h.harnessHome }), 'utf8').trim().split('\n').map(line => JSON.parse(line));
    expect(audit.map(entry => [entry.phase, entry.operation ?? entry.status])).toEqual([['intent', 'environment_chat_message'], ['result', 202]]);
  });

  test('one session runs one turn: a second message answers 409 turn_active; abort ends the turn aborted and keeps the session', async () => {
    let started = (): void => {};
    const running = new Promise<void>(resolve => { started = resolve; });
    const h = await startChat(async ({ signal, say }) => {
      started();
      await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }));
      say('stopped');
    });
    const accepted = decodeEnvironmentChatAccepted(await (await send(h, MESSAGES, { runtime: 'claude', text: 'first', source: 'typed' })).json());
    await running;
    expect(await errorCode(await send(h, MESSAGES, { session_id: accepted.session_id, text: 'second', source: 'typed' }))).toEqual([409, 'turn_active']);
    const abort = await send(h, `/api/v1/environment/chat/${accepted.session_id}/abort`, {});
    expect(abort.status).toBe(202);
    expect(decodeEnvironmentChatAccepted(await abort.json()).turn_id).toBe(accepted.turn_id);
    const ended = await until(() => view(h, accepted.session_id), value => value.active_turn === null);
    expect(ended.turns.map(turn => turn.state)).toEqual(['aborted']);
    expect(await errorCode(await send(h, `/api/v1/environment/chat/${accepted.session_id}/abort`, {}))).toEqual([409, 'no_active_turn']);
  });

  test('refuses a runtime that is not enabled, a runtime that cannot be restricted, a long text and an unknown session', async () => {
    const h = await startChat(() => {}, ['claude', 'codex']);
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'pi', text: 'x', source: 'typed' }))).toEqual([422, 'runtime_not_enabled']);
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'codex', text: 'x', source: 'typed' }))).toEqual([422, 'runtime_not_restrictable']);
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'claude', text: 'x'.repeat(ENVIRONMENT_CHAT_TEXT_MAX_CHARS + 1), source: 'typed' }))).toEqual([422, 'text_too_long']);
    expect(await errorCode(await send(h, MESSAGES, { session_id: randomUUID(), text: 'x', source: 'typed' }))).toEqual([404, 'session_not_found']);
    expect(h.opened).toEqual([]);
    expect((await fetch(`${h.server.url}/api/v1/environment/chat/${randomUUID()}`)).status).toBe(404);
  });

  test('a repair prefill must name a needs_agent check of the current snapshot', async () => {
    const h = await startChat(() => {});
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'claude', text: 'fix', source: 'repair_prefill', action_id: WARN.id }))).toEqual([422, 'action_not_repairable']);
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'claude', text: 'fix', source: 'repair_prefill', action_id: 'doctor.unknown' }))).toEqual([422, 'action_not_repairable']);
    h.setup = unavailableSetupSnapshot('setup_check_failed');
    expect(await errorCode(await send(h, MESSAGES, { runtime: 'claude', text: 'fix', source: 'repair_prefill', action_id: REPAIR.id }))).toEqual([422, 'action_not_repairable']);
    expect(h.opened).toEqual([]);
  });

  test('the recheck after a repair turn never shows a failed check as passed', async () => {
    const h = await startChat(({ say }) => { say('done'); });
    const start = async () => decodeEnvironmentChatAccepted(await (await send(h, MESSAGES, { runtime: 'claude', text: 'fix', source: 'repair_prefill', action_id: REPAIR.id })).json());
    const recheckOf = async (sessionId: string) => (await until(() => view(h, sessionId), value => {
      const recheck = value.turns.at(-1)?.recheck;
      return recheck !== null && recheck !== undefined && recheck.state !== 'running';
    })).turns.at(-1)!;

    h.recheck = () => [REPAIR];
    const failing = await recheckOf((await start()).session_id);
    expect(failing.state).toBe('completed');
    expect(failing.recheck).toEqual({ action_id: REPAIR.id, state: 'still_failing' });

    h.recheck = null;
    expect((await recheckOf((await start()).session_id)).recheck).toEqual({ action_id: REPAIR.id, state: 'unavailable' });

    h.recheck = () => [WARN];
    expect((await recheckOf((await start()).session_id)).recheck).toEqual({ action_id: REPAIR.id, state: 'passed' });
  });

  test('the chat routes are POST-only writes and the view is GET-only', async () => {
    const h = await startChat(() => {});
    expect((await fetch(`${h.server.url}${MESSAGES}`)).status).toBe(405);
    expect((await send(h, `/api/v1/environment/chat/${randomUUID()}`, {})).status).toBe(405);
    const noToken = await fetch(`${h.server.url}${MESSAGES}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ request_id: randomUUID(), runtime: 'claude', text: 'x', source: 'typed' }) });
    expect(await errorCode(noToken)).toEqual([403, 'write_token_invalid']);
    expect(await errorCode(await send(h, `/api/v1/environment/chat/${randomUUID()}/abort`, { extra: 1 }))).toEqual([400, 'invalid_body']);
  });
});
