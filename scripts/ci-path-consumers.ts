import { readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname, posix } from 'node:path';
import { createHash } from 'node:crypto';
import { API } from 'typescript/unstable/async';
import { createVirtualFileSystem } from 'typescript/unstable/fs';
import {
  isArrayLiteralExpression, isArrowFunction, isAsExpression, isBinaryExpression, isBlock, isCallExpression,
  isConditionalExpression, isExpressionStatement, isForOfStatement, isFunctionDeclaration, isFunctionExpression,
  isIdentifier, isImportDeclaration, isNamedImports, isNamespaceImport, isNewExpression, isObjectLiteralExpression,
  isParenthesizedExpression, isPropertyAccessExpression, isPropertyAssignment, isReturnStatement,
  isShorthandPropertyAssignment, isSpreadElement, isStringLiteralLikeNode, isTemplateExpression,
  isVariableDeclaration, isVariableStatement, SyntaxKind, type Node, type SourceFile,
} from 'typescript/unstable/ast';
import { getLeadingCommentRanges, getTrailingCommentRanges } from 'typescript/unstable/ast/scanner';
import { createPathEvaluator, walk } from './lib/path-values';

export type PathReference = { path: string; operation: 'data' | 'execute' | 'literal' | 'constructed'; rooted: boolean; start: number; end: number };
export type SourceEvidence = { start: number; end: number; reason: string; paths?: string[] };
export type CliAddedCommand = {
  builder: { specifier: string; exportName: string } | null;
  specifiers: string[];
  inspectsAll: boolean;
};
export type CliBuilderSpec = {
  command: string | null;
  booleanOptions: string[];
  inlineCommands: Record<string, string[]>;
  addedCommands: CliAddedCommand[];
  sharedSpecifiers: string[];
  unresolved: boolean;
};
export type CliRouterInfo = {
  builders: Record<string, CliBuilderSpec>;
  versionSpecifiers: string[];
  exportSpecifiers: Record<string, string[]>;
  allSpecifiers: string[];
};
export type CliExportedRunner = { name: string; paramIndex: number; isRest: boolean };
export type CliPrefixRunner = { name: string; paramIndex: number; prop: string; commands: string[][] };
export type CliPrefixDelegation = { specifier: string; exportName: string; prop: string; enclosingCommand?: string };
export type CliUsageInfo = {
  referencesCli: boolean;
  resolved: boolean;
  commands: string[][];
  exports: string[];
  exportedRunners: CliExportedRunner[];
  exportedCliVars: string[];
  exportedPrefixRunners: CliPrefixRunner[];
  prefixDelegations: CliPrefixDelegation[];
};
export const sourceEvidence = new Map<string, SourceEvidence[]>();
export const cliRouters = new Map<string, CliRouterInfo>();
export const cliUsages = new Map<string, CliUsageInfo>();
const cache = new Map<string, PathReference[]>();
const helperCallCache = new Map<string, { resolved: boolean; commands: string[][] }>();
const root = '/__repo_harness_ci__';
const pathOperations = new Set(['join', 'resolve', 'URL', 'dirname', 'fileURLToPath']);
const pathInspections = new Set(['basename', 'isAbsolute', 'extname']);
const readers = new Set(['readFileSync', 'readFile', 'readdirSync', 'readdir', 'existsSync', 'statSync', 'lstatSync', 'copyFileSync', 'cpSync', 'file']);
const fsNonExecuting = new Set([...readers, 'realpathSync', 'writeFileSync', 'chmodSync', 'symlinkSync', 'unlinkSync', 'rmSync', 'mkdirSync']);
const launchers = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'execSync', 'exec']);
export const sourceKey = (file: string, source: string) => file + ':' + createHash('sha256').update(source).digest('hex');

type CacheEntry = {
  references: PathReference[];
  evidence: SourceEvidence[];
  cliRouter?: CliRouterInfo;
  cliUsage?: CliUsageInfo;
};
type CacheFile = { analyzer: string; entries: Record<string, CacheEntry> };
const range = (value: any) => Number.isInteger(value?.start) && Number.isInteger(value?.end);
const stringArray = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === 'string');
const stringMatrix = (value: unknown): value is string[][] => Array.isArray(value) && value.every(stringArray);
const stringRecord = (value: unknown): value is Record<string, string[]> => !!value && typeof value === 'object' && !Array.isArray(value)
  && Object.values(value).every(stringArray);
const validReference = (value: any) => range(value) && typeof value.path === 'string' && typeof value.rooted === 'boolean'
  && ['data', 'execute', 'literal', 'constructed'].includes(value.operation);
const validEvidence = (value: any) => range(value) && typeof value.reason === 'string'
  && (value.paths === undefined || stringArray(value.paths));
const validBuilder = (value: any): boolean => !!value && typeof value === 'object' && !Array.isArray(value)
  && (value.command === null || typeof value.command === 'string')
  && stringArray(value.booleanOptions)
  && stringRecord(value.inlineCommands)
  && Array.isArray(value.addedCommands) && value.addedCommands.every((item: any) => !!item && typeof item === 'object'
    && (item.builder === null || (typeof item.builder?.specifier === 'string' && typeof item.builder?.exportName === 'string'))
    && stringArray(item.specifiers) && typeof item.inspectsAll === 'boolean')
  && stringArray(value.sharedSpecifiers) && typeof value.unresolved === 'boolean';
const validCliRouter = (value: any): boolean => value === undefined || (!!value && typeof value === 'object' && !Array.isArray(value)
  && !!value.builders && typeof value.builders === 'object' && !Array.isArray(value.builders) && Object.values(value.builders).every(validBuilder)
  && stringArray(value.versionSpecifiers) && stringRecord(value.exportSpecifiers) && stringArray(value.allSpecifiers));
const validCliUsage = (value: any): boolean => value === undefined || (!!value && typeof value === 'object' && !Array.isArray(value)
  && typeof value.referencesCli === 'boolean' && typeof value.resolved === 'boolean'
  && stringMatrix(value.commands) && stringArray(value.exports)
  && Array.isArray(value.exportedRunners) && value.exportedRunners.every((item: any) => typeof item?.name === 'string' && Number.isInteger(item.paramIndex) && typeof item.isRest === 'boolean')
  && stringArray(value.exportedCliVars)
  && Array.isArray(value.exportedPrefixRunners) && value.exportedPrefixRunners.every((item: any) => typeof item?.name === 'string' && Number.isInteger(item.paramIndex) && typeof item.prop === 'string' && stringMatrix(item.commands))
  && Array.isArray(value.prefixDelegations) && value.prefixDelegations.every((item: any) => typeof item?.specifier === 'string' && typeof item?.exportName === 'string' && typeof item?.prop === 'string' && (item.enclosingCommand === undefined || typeof item.enclosingCommand === 'string')));

/**
 * The persisted file is a projection of full parses, keyed by the analyzer fingerprint and by
 * file path plus content SHA-256. A missing file, another analyzer or a malformed entry is a miss,
 * so that file parses in full. Returns the number of entries loaded.
 */
export function loadPathReferences(file: string, analyzer: string): number {
  let parsed: CacheFile;
  try { parsed = JSON.parse(readFileSync(file, 'utf8')); } catch { return 0; }
  if (parsed?.analyzer !== analyzer || !parsed.entries || typeof parsed.entries !== 'object') return 0;
  let loaded = 0;
  for (const [key, entry] of Object.entries(parsed.entries)) {
    if (!/:[0-9a-f]{64}$/.test(key) || !Array.isArray(entry?.references) || !Array.isArray(entry.evidence)
      || !entry.references.every(validReference) || !entry.evidence.every(validEvidence)
      || !validCliRouter(entry.cliRouter) || !validCliUsage(entry.cliUsage)) continue;
    cache.set(key, entry.references);
    sourceEvidence.set(key, entry.evidence);
    if (entry.cliRouter) cliRouters.set(key, entry.cliRouter);
    if (entry.cliUsage) cliUsages.set(key, entry.cliUsage);
    loaded++;
  }
  return loaded;
}

/** Saves only the entries of these sources, so the file does not keep old file versions. */
export function savePathReferences(file: string, analyzer: string, entries: readonly (readonly [string, string])[]): void {
  const saved: CacheFile = { analyzer, entries: {} };
  for (const [path, source] of entries) {
    const key = sourceKey(path, source);
    const references = cache.get(key);
    if (references) {
      const cliRouter = cliRouters.get(key);
      const cliUsage = cliUsages.get(key);
      saved.entries[key] = {
        references,
        evidence: sourceEvidence.get(key)!,
        ...(cliRouter ? { cliRouter } : {}),
        ...(cliUsage ? { cliUsage } : {}),
      };
    }
  }
  writeFileSync(file, JSON.stringify(saved));
}

/** Parse immutable source strings, including deleted versions, without running repository code. */
export async function discoverPathReferences(entries: readonly (readonly [string, string])[]): Promise<ReadonlyMap<string, PathReference[]>> {
  const missing = [...new Map(entries
    .filter(([file]) => /\.[cm]?[jt]sx?$/.test(file))
    .map(([file, source]) => [sourceKey(file, source), { file, source }])).entries()]
    .filter(([key]) => !cache.has(key));
  if (!missing.length) return cache;
  const virtual: Record<string, string> = {};
  const names = missing.map(([, entry], index) => {
    const name = `${index}.${entry.file.endsWith('x') ? 'tsx' : 'ts'}`;
    virtual[`${root}/${name}`] = entry.source;
    return name;
  });
  virtual[`${root}/tsconfig.json`] = JSON.stringify({ compilerOptions: { noLib: true, noResolve: true, jsx: 'preserve' }, files: names });
  const api = new API({ fs: createVirtualFileSystem(virtual) });
  let snapshot;
  try {
    snapshot = await api.updateSnapshot({ openProjects: [`${root}/tsconfig.json`] });
    const project = snapshot.getProjects()[0];
    if (!project) throw new Error('Path discovery requires a TypeScript project');
    for (let index = 0; index < missing.length; index++) {
      const [key, { file, source: text }] = missing[index]!;
      const source = await project.program.getSourceFile(`${root}/${names[index]}`);
      if (!source) throw new Error(`Path discovery could not parse ${file}`);
      const product = file.startsWith('src/');
      const { nodes, bindingFor, op, values, certain } = createPathEvaluator(source, root, file, product ? '/__target_repository__' : root);
      const evidence: SourceEvidence[] = [];
      for (const node of nodes) {
        for (const range of [...(getLeadingCommentRanges(text, node.pos) ?? []), ...(getTrailingCommentRanges(text, node.getEnd()) ?? [])]) {
          evidence.push({ start: range.pos, end: range.end, reason: 'comment-not-code' });
        }
        if (isStringLiteralLikeNode(node)) {
          const parent = node.parent;
          if (parent && isPropertyAccessExpression(parent) && parent.expression === node && parent.name.text === 'length') {
            evidence.push({ start: node.getStart(), end: node.getEnd(), reason: 'string-length-only' });
          }
          if (parent && isCallExpression(parent) && isPropertyAccessExpression(parent.expression)
            && ['startsWith', 'endsWith'].includes(parent.expression.name.text) && parent.arguments[0] === node) {
            evidence.push({ start: node.getStart(), end: node.getEnd(), reason: 'string-predicate-argument' });
          }
        }
      }
      sourceEvidence.set(key, evidence);
      const found = new Map<string, PathReference>();
      const add = (value: string, operation: PathReference['operation'], node: Node, proven = certain(node), filesystemRead = false) => {
        value = value.replaceAll('\\', '/');
        const rooted = proven && value.startsWith(root + '/') && !value.startsWith(root + '/*');
        if (product && !filesystemRead && !value.startsWith(root + '/')) return;
        if (value.startsWith(root + '/')) value = value.slice(root.length + 1);
        else if (value.startsWith('/')) return;
        value = value.replace(/^(?:\.\/|\*\/)+/, '').replace(/\/$/, '');
        if (filesystemRead) value = value.replace(/^(?:\.\.\/)+/, '');
        if (!value || value === '*' || value === '.' || value.startsWith('../') || value.includes('\n')) return;
        const reference = { path: value, operation, rooted, start: node.getStart(), end: node.getEnd() };
        found.set(operation + ':' + rooted + ':' + value, reference);
      };
      // Prune only a proven intermediate directory. Returned, exported, spread,
      // defaulted or otherwise opaque values retain their conservative data edge.
      const pathDerivation = (node: Node): boolean => {
        const parent = node.parent;
        if (!parent) return false;
        return ((isCallExpression(parent) || isNewExpression(parent))
          && (pathOperations.has(op(parent.expression)) || pathInspections.has(op(parent.expression))))
          || (isBinaryExpression(parent) && parent.operatorToken.kind === SyntaxKind.PlusToken);
      };
      const isEqualityComparison = (node: Node): boolean => {
        const parent = node.parent;
        return !!parent && isBinaryExpression(parent) && [
          SyntaxKind.EqualsEqualsToken, SyntaxKind.EqualsEqualsEqualsToken,
          SyntaxKind.ExclamationEqualsToken, SyntaxKind.ExclamationEqualsEqualsToken,
        ].includes(parent.operatorToken.kind);
      };
      const intermediateBinding = (declaration: Node, seen: Set<Node>): { ok: boolean; derived: boolean } => {
        if (seen.has(declaration)) return { ok: true, derived: false };
        if (!isVariableDeclaration(declaration) || !isIdentifier(declaration.name)
          || /^export\b/.test(declaration.parent.parent.getText())) return { ok: false, derived: false };
        seen.add(declaration);
        const uses = nodes.filter(candidate => isIdentifier(candidate) && candidate !== declaration.name
          && candidate.text === declaration.name.getText() && bindingFor(candidate) === declaration);
        if (!uses.length) return { ok: false, derived: false };
        let derived = false;
        for (const use of uses) {
          if (pathDerivation(use)) { derived = true; continue; }
          if (isEqualityComparison(use)) continue;
          const parent = use.parent;
          if (parent && isBinaryExpression(parent) && parent.operatorToken.kind === SyntaxKind.EqualsToken) {
            if (parent.left === use) continue;
            if (parent.right === use && isIdentifier(parent.left)) {
              const target = bindingFor(parent.left);
              if (!target) return { ok: false, derived: false };
              const sub = intermediateBinding(target, seen);
              if (!sub.ok) return { ok: false, derived: false };
              if (sub.derived) derived = true;
              continue;
            }
          }
          return { ok: false, derived: false };
        }
        return { ok: true, derived };
      };
      const intermediate = (node: Node): boolean => {
        if (pathDerivation(node)) return true;
        const declaration = node.parent;
        if (!declaration || !isVariableDeclaration(declaration) || declaration.initializer !== node) return false;
        const res = intermediateBinding(declaration, new Set());
        return res.ok && res.derived;
      };
      const object = (node: Node | undefined, seen = new Set<Node>()): Node | undefined => {
        if (!node || seen.has(node)) return undefined;
        seen.add(node);
        if (isObjectLiteralExpression(node)) return node;
        if (isIdentifier(node)) {
          const declaration = bindingFor(node);
          if (!declaration || nodes.some(candidate => isIdentifier(candidate) && candidate !== declaration.name
            && bindingFor(candidate) === declaration && !(isCallExpression(candidate.parent) && launchers.has(op(candidate.parent.expression))))) return undefined;
          return object(declaration.initializer, seen);
        }
        return undefined;
      };
      const property = (node: Node | undefined, name: string): Node | undefined => {
        const value = object(node);
        if (!value || !isObjectLiteralExpression(value)) return undefined;
        // An opaque spread can replace cwd. Keep the inherited/unknown policy.
        if (name === 'cwd' && value.properties.some(entry => (!isPropertyAssignment(entry) && !isShorthandPropertyAssignment(entry))
          || entry.name.kind === SyntaxKind.ComputedPropertyName)) return undefined;
        const entry = [...value.properties].reverse().find(entry => (isPropertyAssignment(entry) || isShorthandPropertyAssignment(entry))
          && entry.name.getText().replace(/['"]/g, '') === name);
        return entry && isPropertyAssignment(entry) ? entry.initializer : entry && isShorthandPropertyAssignment(entry) ? entry.name : undefined;
      };
      const launcherArguments = new Set<Node>();
      const enclosedByLauncher = (node: Node): boolean => {
        for (let parent: Node | undefined = node; parent; parent = parent.parent) {
          if (launcherArguments.has(parent)) return true;
        }
        return false;
      };
      const rootedFragment = (node: Node): boolean => {
        const parent = node.parent;
        return !!parent && pathDerivation(node) && certain(parent)
          && values(parent).every(path => path.startsWith('/'));
      };
      for (const node of nodes) {
        const concatenation = isBinaryExpression(node) && node.operatorToken.kind === SyntaxKind.PlusToken;
        if (concatenation || ((isCallExpression(node) || isNewExpression(node)) && pathOperations.has(op(node.expression)))) {
          const paths = values(node);
          for (const value of paths) add(value, intermediate(node) ? 'constructed' : 'data', node);
          evidence.push({ start: node.getStart(), end: node.getEnd(), reason: intermediate(node) ? 'resolved-construction' : 'resolved-path',
            paths: paths.map(path => !certain(node) && path.startsWith(root + '/') ? '*/' + path.slice(root.length + 1) : path) });
        }
        if (isCallExpression(node) || isNewExpression(node)) {
          const operation = op(node.expression);
          if (node.expression.kind === SyntaxKind.ImportKeyword) for (const value of values(node.arguments?.[0])) {
            if (value.startsWith('.')) {
              const target = resolve(root, dirname(file), value);
              for (const path of [target, `${target}.ts`, `${target}.tsx`, `${target}/index.ts`, `${target}/index.tsx`]) add(path, 'execute', node, certain(node.arguments?.[0]));
            }
          }
          if (readers.has(operation)) for (const value of values(node.arguments?.[0])) add(value, 'data', node, certain(node.arguments?.[0]), true);
          if (launchers.has(operation)) {
            const args = [...(node.arguments ?? [])];
            const options = args.find(arg => object(arg));
            const cwdNode = property(options, 'cwd');
            const cwd = values(cwdNode);
            const knownCwd = certain(cwdNode) && cwd.length > 0 && cwd.every(value => value.startsWith('/') && !value.includes('*'));
            const command = property(options, 'cmd');
            const argumentsToResolve = [...args.filter(arg => arg !== options), ...(command ? [command] : [])];
            const commandArray = command ?? (args[0] && isArrayLiteralExpression(args[0]) ? args[0] : undefined);
            const array = commandArray && isArrayLiteralExpression(commandArray) ? commandArray.elements : undefined;
            const executable = array?.[0] ?? args[0];
            const argv = array ? [...array].slice(1) : args[1] && isArrayLiteralExpression(args[1]) ? [...args[1].elements] : [];
            const interpreter = executable?.getText() === 'process.execPath'
              || (certain(executable) && values(executable).every(value => /(?:^|\/)(?:bun|node|deno|tsx|ts-node|bash|sh|zsh|python(?:3)?)$/.test(value)));
            const runSubcommand = certain(executable) && values(executable).every(value => /(?:^|\/)(?:bun|deno)$/.test(value))
              && values(argv[0]).length === 1 && values(argv[0])[0] === 'run';
            const script = runSubcommand ? argv[1] : argv[0];
            const target = interpreter ? script : executable;
            const explicitTarget = !!target && certain(target) && values(target).every(value =>
              !value.startsWith('-') && (value.includes('/') || (interpreter && /\.[\w]+$/.test(value))));
            // Absolute entrypoints do not depend on the child's working directory.
            const absoluteTarget = explicitTarget && values(target).every(value => value.startsWith('/') && !value.includes('*'));
            const gitTool = certain(executable) && values(executable).every(value => /(?:^|\/)git$/.test(value));
            for (const arg of argumentsToResolve.flatMap(arg => isArrayLiteralExpression(arg) ? [...arg.elements] : [arg])) {
              launcherArguments.add(arg);
              // A script may resolve its data arguments through another root.
              // Shell command strings and opaque argv arrays also keep aliases.
              const rootedTarget = !['exec', 'execSync'].includes(operation) && explicitTarget && arg === target && (knownCwd || absoluteTarget);
              const opKind: PathReference['operation'] = gitTool ? 'data' : 'execute';
              const paths = values(arg).flatMap(value => !rootedTarget || value.startsWith('/') ? [value] : cwd.map(directory => resolve(directory, value)));
              for (const path of paths) add(path, opKind, arg, rootedTarget);
              if (rootedTarget) evidence.push({ start: arg.getStart(), end: arg.getEnd(), reason: 'resolved-launcher', paths });
              else walk(arg, child => { if (isStringLiteralLikeNode(child)) add(child.text, opKind, child, false); });
            }
          }
        }
        if (!product && isStringLiteralLikeNode(node) && !rootedFragment(node) && !enclosedByLauncher(node)
          && (/[\/\\]/.test(node.text) || /^[\w.-]+\.[\w]+$/.test(node.text))) add(node.text, 'literal', node);
      }
      cache.set(key, [...found.values()]);
      const router = extractCliRouter(source, nodes);
      if (router) cliRouters.set(key, router);
      const usage = extractCliUsage(file, source, nodes, bindingFor, values, op);
      if (usage) cliUsages.set(key, usage);
    }
  } finally {
    if (snapshot) await snapshot.dispose();
    await api.close();
  }
  return cache;
}

const CLI_ENTRY_FILE = 'src/cli/index.ts';

function unwrapExpr(node: Node): Node {
  let current = node;
  while (true) {
    if (isParenthesizedExpression(current) || isAsExpression(current)
      || current.kind === SyntaxKind.NonNullExpression || current.kind === SyntaxKind.SatisfiesExpression
      || current.kind === SyntaxKind.TypeAssertionExpression) {
      current = (current as unknown as { expression: Node }).expression;
      continue;
    }
    return current;
  }
}

function isPropertyKeyPosition(node: Node): boolean {
  const parent = node.parent;
  if (!parent) return false;
  if (isPropertyAccessExpression(parent) && parent.name === node) return true;
  if (isPropertyAssignment(parent) && parent.name === node) return true;
  return false;
}

function isExportedStatement(node: Node): boolean {
  return /^export\b/.test(node.getText());
}

function enclosingStatement(node: Node): Node | undefined {
  let current: Node | undefined = node;
  while (current && current.parent && !isBlock(current.parent) && current.parent.kind !== SyntaxKind.SourceFile) {
    current = current.parent;
  }
  return current;
}

function collectLocalValueImports(source: SourceFile): Map<string, { specifier: string; exportName: string }> {
  const imported = new Map<string, { specifier: string; exportName: string }>();
  for (const stmt of source.statements) {
    if (!isImportDeclaration(stmt) || !isStringLiteralLikeNode(stmt.moduleSpecifier)) continue;
    const specifier = stmt.moduleSpecifier.text;
    if (!specifier.startsWith('.')) continue;
    const clause = stmt.importClause;
    if (!clause || clause.phaseModifier === SyntaxKind.TypeKeyword) continue;
    if (clause.name) imported.set(clause.name.text, { specifier, exportName: 'default' });
    if (clause.namedBindings && isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        if (el.isTypeOnly) continue;
        imported.set(el.name.text, { specifier, exportName: el.propertyName?.text ?? el.name.text });
      }
    }
  }
  return imported;
}

function resolveImportToFile(fromFile: string, specifier: string): string {
  const rel = posix.normalize(posix.join(dirname(fromFile), specifier));
  return rel.endsWith('.ts') || rel.endsWith('.tsx') || rel.endsWith('.js') || rel.endsWith('.mjs') ? rel : `${rel}.ts`;
}

function matchesCliEntryPath(raw: string): boolean {
  const norm = raw.replaceAll('\\', '/').replace(/^(?:\.\/|\*\/)+/, '');
  return norm === CLI_ENTRY_FILE || norm.endsWith('/' + CLI_ENTRY_FILE);
}

function dynamicImportSpecifier(node: Node): string | null {
  if (!isCallExpression(node)) return null;
  const arg = node.arguments[0];
  if (!arg || !isStringLiteralLikeNode(arg) || !arg.text.startsWith('.')) return null;
  if (node.expression.kind === SyntaxKind.ImportKeyword) return arg.text;
  if (isIdentifier(node.expression) && node.expression.text === 'require') return arg.text;
  return null;
}

function callChainRoot(expr: Node): { root: Node; calls: Array<{ name: string; node: ReturnType<typeof unwrapExpr> & { arguments: readonly Node[] } }> } {
  const calls: Array<{ name: string; node: any }> = [];
  let current = unwrapExpr(expr);
  while (isCallExpression(current) && isPropertyAccessExpression(unwrapExpr(current.expression))) {
    const access = unwrapExpr(current.expression);
    if (!isPropertyAccessExpression(access)) break;
    calls.unshift({ name: access.name.text, node: current });
    current = unwrapExpr(access.expression);
  }
  return { root: current, calls };
}

function isNewCommandExpr(node: Node): { ok: true; command: string | null } | { ok: false } {
  const expr = unwrapExpr(node);
  if (!isNewExpression(expr)) return { ok: false };
  const callee = unwrapExpr(expr.expression);
  const name = isIdentifier(callee) ? callee.text : isPropertyAccessExpression(callee) ? callee.name.text : '';
  if (name !== 'Command') return { ok: false };
  const arg0 = expr.arguments?.[0];
  if (!arg0) return { ok: true, command: null };
  const unwrapped = unwrapExpr(arg0);
  if (isStringLiteralLikeNode(unwrapped)) {
    const token = unwrapped.text.trim().split(/\s+/)[0] ?? '';
    return { ok: true, command: token || null };
  }
  return { ok: true, command: null };
}

function extractBooleanOptions(calls: ReadonlyArray<{ name: string; node: any }>): string[] {
  const flags: string[] = [];
  for (const call of calls) {
    if (call.name !== 'option') continue;
    const arg0 = call.node.arguments?.[0];
    const unwrapped = unwrapExpr(arg0);
    if (!isStringLiteralLikeNode(unwrapped)) continue;
    const spec = unwrapped.text;
    if (/[<\[]/.test(spec)) continue;
    for (const match of spec.matchAll(/--[A-Za-z][\w-]*|-[A-Za-z]\b/g)) flags.push(match[0]);
  }
  return [...new Set(flags)];
}

/** Extract Commander router structure from a file that constructs `new Command(...)`. */
function extractCliRouter(source: SourceFile, nodes: readonly Node[]): CliRouterInfo | undefined {
  if (!nodes.some(node => isNewCommandExpr(node).ok)) return undefined;
  const importedIds = collectLocalValueImports(source);
  const allSpecifiers = new Set<string>([...importedIds.values()].map(entry => entry.specifier));
  for (const node of nodes) {
    const dyn = dynamicImportSpecifier(node);
    if (dyn) allSpecifiers.add(dyn);
  }
  const topDecls = new Map<string, Node>();
  const topObjectProps = new Map<string, Map<string, Node>>();
  const exportedConstDecls: Array<{ name: string; init: Node }> = [];
  const decorators = new Set<string>();

  for (const stmt of source.statements) {
    if (isFunctionDeclaration(stmt) && stmt.name) {
      topDecls.set(stmt.name.text, stmt);
      const firstParam = stmt.parameters[0];
      if (firstParam && isIdentifier(firstParam.name) && stmt.body) {
        const returns: Node[] = [];
        walk(stmt.body, child => {
          if (isReturnStatement(child) && child.expression) returns.push(child.expression);
        });
        if (returns.length > 0 && returns.every(ret => {
          const chain = callChainRoot(ret);
          return isIdentifier(chain.root) && chain.root.text === firstParam.name.getText();
        })) decorators.add(stmt.name.text);
      }
    } else if (stmt.kind === SyntaxKind.ClassDeclaration && (stmt as any).name && isIdentifier((stmt as any).name)) {
      topDecls.set((stmt as any).name.text, stmt);
    } else if (isVariableStatement(stmt)) {
      const exported = isExportedStatement(stmt);
      for (const decl of stmt.declarationList.declarations) {
        if (!isIdentifier(decl.name) || !decl.initializer) continue;
        const name = decl.name.text;
        topDecls.set(name, decl.initializer);
        const init = unwrapExpr(decl.initializer);
        if (isObjectLiteralExpression(init)) {
          const props = new Map<string, Node>();
          for (const prop of init.properties) {
            if (isPropertyAssignment(prop)) {
              props.set(prop.name.getText().replace(/['"]/g, ''), prop.initializer);
            } else if (isShorthandPropertyAssignment(prop) && isIdentifier(prop.name)) {
              props.set(prop.name.text, prop.name);
            }
          }
          topObjectProps.set(name, props);
        }
        if (exported) exportedConstDecls.push({ name, init: decl.initializer });
      }
    }
  }

  const collectSpecs = (
    target: Node,
    options: { skipDecorators?: boolean; localVars?: ReadonlyMap<string, Node>; excludeTop?: ReadonlySet<string> } = {},
  ): string[] => {
    const specs = new Set<string>();
    const visited = new Set<Node>();
    const visit = (node: Node) => {
      if (visited.has(node)) return;
      visited.add(node);
      if (options.skipDecorators && isCallExpression(node)) {
        const callee = unwrapExpr(node.expression);
        if (isIdentifier(callee) && decorators.has(callee.text)) {
          if (node.arguments[0]) visit(node.arguments[0]);
          return;
        }
      }
      const dyn = dynamicImportSpecifier(node);
      if (dyn) { specs.add(dyn); return; }
      if (isPropertyAccessExpression(node)) {
        const obj = unwrapExpr(node.expression);
        if (isIdentifier(obj) && topObjectProps.has(obj.text)) {
          const propInit = topObjectProps.get(obj.text)!.get(node.name.text);
          if (propInit) { visit(propInit); return; }
        }
      }
      if (isIdentifier(node) && !isPropertyKeyPosition(node)) {
        const parent = node.parent;
        const isDeclName = (parent && isVariableDeclaration(parent) && parent.name === node)
          || (parent && isFunctionDeclaration(parent) && parent.name === node);
        if (!isDeclName) {
          const imp = importedIds.get(node.text);
          if (imp) specs.add(imp.specifier);
          if (options.localVars?.has(node.text)) visit(options.localVars.get(node.text)!);
          else if (topDecls.has(node.text) && !options.excludeTop?.has(node.text)) visit(topDecls.get(node.text)!);
        }
      }
      node.forEachChild(visit);
    };
    visit(target);
    return [...specs].sort();
  };

  const exportSpecifiers: Record<string, string[]> = {};
  for (const { name, init } of exportedConstDecls) {
    exportSpecifiers[name] = collectSpecs(init);
    const props = topObjectProps.get(name);
    if (props) {
      for (const [prop, propInit] of props) exportSpecifiers[`${name}.${prop}`] = collectSpecs(propInit);
    }
  }

  const versionSpecifiers = new Set<string>();
  const runCliDecl = topDecls.get('runCli');
  if (runCliDecl) {
    for (const spec of collectSpecs(runCliDecl, { excludeTop: new Set(['buildProgram']) })) versionSpecifiers.add(spec);
  }

  const unwrapDecorator = (expr: Node): Node => {
    let current = unwrapExpr(expr);
    while (isCallExpression(current)) {
      const callee = unwrapExpr(current.expression);
      if (isIdentifier(callee) && decorators.has(callee.text) && current.arguments[0]) {
        current = unwrapExpr(current.arguments[0]);
        continue;
      }
      break;
    }
    return current;
  };

  const referencesIdent = (rootNode: Node, name: string): boolean => {
    let found = false;
    walk(rootNode, child => {
      if (found) return;
      if (isIdentifier(child) && child.text === name && !isPropertyKeyPosition(child)) found = true;
    });
    return found;
  };

  const analyzeBuilderStatements = (stmts: readonly Node[]): CliBuilderSpec | undefined => {
    let rootVar: string | null = null;
    let command: string | null = null;
    const booleanOptions = new Set<string>();
    const localVars = new Map<string, Node>();
    const inlineCommands = new Map<string, Set<string>>();
    const inlineVars = new Map<string, string>();
    const addedVarDecl = new Map<string, { init: Node; stmts: Node[] }>();
    const addedCommands: CliAddedCommand[] = [];
    const preambleSpecs = new Set<string>();
    let unresolved = false;

    const addPreambleSpecs = (specs: readonly string[]) => {
      for (const spec of specs) preambleSpecs.add(spec);
    };

    const addInlineSpecs = (cmdName: string, specs: readonly string[]) => {
      const set = inlineCommands.get(cmdName) ?? new Set<string>();
      for (const spec of specs) set.add(spec);
      inlineCommands.set(cmdName, set);
    };

    // Pass 1: find root `new Command(...)` and collect local bindings in the block.
    for (const stmt of stmts) {
      if (isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (!isIdentifier(decl.name) || !decl.initializer) continue;
          const chain = callChainRoot(decl.initializer);
          const created = isNewCommandExpr(chain.root);
          if (created.ok && rootVar === null) {
            rootVar = decl.name.text;
            command = created.command;
            for (const flag of extractBooleanOptions(chain.calls)) booleanOptions.add(flag);
            addPreambleSpecs(collectSpecs(chain.root, { skipDecorators: true, localVars }));
            // Inline `.command(...)` chained directly onto `const x = new Command(...)`
            for (const call of chain.calls) {
              const arg0 = call.node.arguments[0] && unwrapExpr(call.node.arguments[0]);
              if (call.name === 'command' && arg0 && isStringLiteralLikeNode(arg0)) {
                const subName = arg0.text.trim().split(/\s+/)[0]!;
                addInlineSpecs(subName, collectSpecs(call.node, { skipDecorators: true, localVars }));
              } else if (call.name !== 'command' && call.name !== 'action') {
                for (const arg of call.node.arguments) addPreambleSpecs(collectSpecs(arg, { skipDecorators: true, localVars }));
              }
            }
            continue;
          }
          localVars.set(decl.name.text, decl.initializer);
        }
      } else if (isReturnStatement(stmt) && stmt.expression && rootVar === null) {
        const chain = callChainRoot(stmt.expression);
        const created = isNewCommandExpr(chain.root);
        if (created.ok) {
          command = created.command;
          for (const flag of extractBooleanOptions(chain.calls)) booleanOptions.add(flag);
          for (const call of chain.calls) {
            if (call.name === 'command') {
              const arg0 = call.node.arguments[0] && unwrapExpr(call.node.arguments[0]);
              if (arg0 && isStringLiteralLikeNode(arg0)) {
                const subName = arg0.text.trim().split(/\s+/)[0]!;
                addInlineSpecs(subName, collectSpecs(call.node, { skipDecorators: true, localVars }));
              } else {
                unresolved = true;
              }
            }
          }
        }
      }
    }
    if (rootVar === null && command === null) return undefined;

    // Pass 2: collect statements for local command variables and registrations on `rootVar`.
    for (const stmt of stmts) {
      if (rootVar === null) break;
      if (isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (!isIdentifier(decl.name) || !decl.initializer) continue;
          if (decl.name.text === rootVar) continue;
          const chain = callChainRoot(decl.initializer);
          if (isIdentifier(chain.root) && chain.root.text === rootVar && chain.calls[0]?.name === 'command') {
            const arg0 = chain.calls[0].node.arguments[0] && unwrapExpr(chain.calls[0].node.arguments[0]);
            if (arg0 && isStringLiteralLikeNode(arg0)) {
              const subName = arg0.text.trim().split(/\s+/)[0]!;
              inlineVars.set(decl.name.text, subName);
              addInlineSpecs(subName, collectSpecs(decl.initializer, { skipDecorators: true, localVars }));
            } else {
              unresolved = true;
            }
          } else {
            const unwrapped = unwrapDecorator(decl.initializer);
            const unwrappedCallee = isCallExpression(unwrapped) ? unwrapExpr(unwrapped.expression) : undefined;
            if (unwrappedCallee && isIdentifier(unwrappedCallee) && importedIds.has(unwrappedCallee.text)) {
              addedVarDecl.set(decl.name.text, { init: decl.initializer, stmts: [stmt] });
            }
          }
        }
        continue;
      }

      // Check statements operating on an inline subcommand variable (e.g. `security.command('scan')`, `advisorTimer.command('start')`).
      let matchedInlineVar = false;
      for (const [varName, cmdName] of inlineVars) {
        if (referencesIdent(stmt, varName)) {
          addInlineSpecs(cmdName, collectSpecs(stmt, { skipDecorators: true, localVars }));
          matchedInlineVar = true;
        }
      }
      if (matchedInlineVar) continue;

      // Check registrations directly on `rootVar`.
      if (isExpressionStatement(stmt)) {
        const chain = callChainRoot(stmt.expression);
        if (isIdentifier(chain.root) && chain.root.text === rootVar && chain.calls.length > 0) {
          const first = chain.calls[0]!;
          if (first.name === 'option') {
            for (const flag of extractBooleanOptions(chain.calls)) booleanOptions.add(flag);
            for (const call of chain.calls) {
              if (call.name !== 'action') for (const arg of call.node.arguments) addPreambleSpecs(collectSpecs(arg, { skipDecorators: true, localVars }));
            }
            continue;
          }
          if (first.name !== 'command' && first.name !== 'addCommand' && first.name !== 'action') {
            for (const call of chain.calls) {
              if (call.name !== 'action') for (const arg of call.node.arguments) addPreambleSpecs(collectSpecs(arg, { skipDecorators: true, localVars }));
            }
            continue;
          }
          if (first.name === 'command') {
            const arg0 = first.node.arguments[0] && unwrapExpr(first.node.arguments[0]);
            if (arg0 && isStringLiteralLikeNode(arg0)) {
              const subName = arg0.text.trim().split(/\s+/)[0]!;
              addInlineSpecs(subName, collectSpecs(stmt, { skipDecorators: true, localVars }));
            } else {
              unresolved = true;
            }
            continue;
          }
          if (first.name === 'addCommand') {
            const arg0 = first.node.arguments[0];
            if (!arg0) { unresolved = true; continue; }
            const inner = unwrapDecorator(arg0);
            const innerCallee = isCallExpression(inner) ? unwrapExpr(inner.expression) : undefined;
            if (innerCallee && isIdentifier(innerCallee)) {
              const calleeName = innerCallee.text;
              const builder = importedIds.get(calleeName) ?? null;
              if (!builder) unresolved = true;
              addedCommands.push({
                builder,
                specifiers: collectSpecs(inner, { skipDecorators: true, localVars }),
                inspectsAll: referencesIdent(inner, rootVar),
              });
            } else if (isIdentifier(inner) && addedVarDecl.has(inner.text)) {
              const entry = addedVarDecl.get(inner.text)!;
              const initExpr = unwrapDecorator(entry.init);
              const initCallee = isCallExpression(initExpr) ? unwrapExpr(initExpr.expression) : undefined;
              const calleeName = initCallee && isIdentifier(initCallee) ? initCallee.text : '';
              const builder = importedIds.get(calleeName) ?? null;
              if (!builder) unresolved = true;
              const specs = new Set<string>();
              let inspectsAll = false;
              for (const related of entry.stmts) {
                for (const spec of collectSpecs(related, { skipDecorators: true, localVars })) specs.add(spec);
                if (referencesIdent(related, rootVar)) inspectsAll = true;
              }
              addedCommands.push({ builder, specifiers: [...specs].sort(), inspectsAll });
            } else {
              unresolved = true;
            }
            continue;
          }
        }
      }

      // Track setup statements mutating a local added command variable (e.g. `arch.addCommand(child)` or `operator.commands.find(...)`).
      for (const [varName, entry] of addedVarDecl) {
        if (referencesIdent(stmt, varName)) entry.stmts.push(stmt);
      }
    }

    const assignedSpecs = new Set<string>();
    for (const specs of inlineCommands.values()) for (const spec of specs) assignedSpecs.add(spec);
    for (const added of addedCommands) for (const spec of added.specifiers) assignedSpecs.add(spec);
    for (const specs of Object.values(exportSpecifiers)) for (const spec of specs) assignedSpecs.add(spec);
    for (const spec of versionSpecifiers) assignedSpecs.add(spec);

    const sharedSpecifiers = [...new Set([
      ...preambleSpecs,
      ...[...allSpecifiers].filter(spec => !assignedSpecs.has(spec)),
    ])].sort();
    return {
      command,
      booleanOptions: [...booleanOptions].sort(),
      inlineCommands: Object.fromEntries([...inlineCommands.entries()].map(([name, specs]) => [name, [...specs].sort()])),
      addedCommands,
      sharedSpecifiers,
      unresolved,
    };
  };

  const builders: Record<string, CliBuilderSpec> = {};
  for (const stmt of source.statements) {
    if (isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      const spec = analyzeBuilderStatements(stmt.body.statements);
      if (spec) builders[stmt.name.text] = spec;
    }
  }
  const topSpec = analyzeBuilderStatements(source.statements);
  if (topSpec && (Object.keys(topSpec.inlineCommands).length > 0 || topSpec.addedCommands.length > 0)) {
    builders['<top>'] = topSpec;
  }
  if (!Object.keys(builders).length) return undefined;
  return { builders, versionSpecifiers: [...versionSpecifiers].sort(), exportSpecifiers, allSpecifiers: [...allSpecifiers].sort() };
}

type ArgvResult = { ok: true; prefixes: string[][] } | { ok: false };
type TokenResult = { ok: true; values: string[] } | { ok: false };

function dedupePrefixes(lists: readonly string[][]): string[][] {
  const seen = new Set<string>();
  const out: string[][] = [];
  for (const list of lists) {
    const key = list.join('\0');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(list);
  }
  return out;
}

/** Shared bounded AST evaluator for CLI argv literals, spreads, local helpers and loops. */
function createArgvEvaluator(
  source: SourceFile,
  nodes: readonly Node[],
  bindingFor: (node: Node) => any,
) {
  const calls = nodes.filter(isCallExpression);
  const functions = nodes.filter(node => isFunctionDeclaration(node) || isArrowFunction(node) || isFunctionExpression(node));
  const ancestor = (outer: Node, inner: Node): boolean => {
    for (let current: Node | undefined = inner; current; current = current.parent) if (current === outer) return true;
    return false;
  };
  const functionNameOf = (fn: Node): string | undefined => {
    if (isFunctionDeclaration(fn)) return fn.name?.text;
    if (fn.parent && isVariableDeclaration(fn.parent) && isIdentifier(fn.parent.name)) return fn.parent.name.text;
    if (fn.parent && isPropertyAssignment(fn.parent)) return fn.parent.name.getText().replace(/['"]/g, '');
    return undefined;
  };
  const isFunctionExported = (fn: Node): boolean => {
    if (isFunctionDeclaration(fn)) return isExportedStatement(fn);
    const stmt = enclosingStatement(fn);
    if (stmt && isExportedStatement(stmt) && fn.parent && isVariableDeclaration(fn.parent)) return true;
    return false;
  };
  const scopeOf = (node: Node): Node => {
    let current = node.parent;
    while (current && !isBlock(current) && current.kind !== SyntaxKind.SourceFile) current = current.parent;
    return current ?? source;
  };
  const isReassigned = (decl: Node): boolean => {
    if (!isVariableDeclaration(decl) || !isIdentifier(decl.name)) return false;
    const declName = decl.name.text;
    return nodes.some(candidate => isIdentifier(candidate) && candidate !== decl.name && candidate.text === declName
      && bindingFor(candidate) === decl
      && !!candidate.parent && isBinaryExpression(candidate.parent)
      && candidate.parent.operatorToken.kind === SyntaxKind.EqualsToken && candidate.parent.left === candidate);
  };
  const forOfExpressionFor = (binding: Node): Node | undefined => {
    if (!isVariableDeclaration(binding) || !isIdentifier(binding.name)) return undefined;
    let parent: Node | undefined = binding.parent;
    while (parent && !isForOfStatement(parent) && parent !== source) parent = parent.parent;
    if (parent && isForOfStatement(parent) && ancestor(parent.initializer, binding)) return parent.expression;
    return undefined;
  };
  const callSitesFor = (fn: Node, name: string) => {
    // Scope direct calls `fn(...)` to the lexical scope declaring `fn`; allow property calls `fixture.fn(...)`
    // only within the enclosing scope of the fixture function returning `{ fn }`.
    const owner = fn.parent && isVariableDeclaration(fn.parent) ? scopeOf(fn.parent) : scopeOf(fn);
    const searchScope = isFunctionDeclaration(owner.parent ?? owner) || isArrowFunction(owner.parent ?? owner) || isFunctionExpression(owner.parent ?? owner)
      ? scopeOf(owner.parent!) : owner;
    const declNode = isFunctionDeclaration(fn) ? fn.name : fn.parent && isVariableDeclaration(fn.parent) ? fn.parent.name : undefined;
    // Fail closed if the local helper escapes as a callback value (other than direct call or fixture property).
    if (declNode) {
      const escaped = nodes.some(candidate => {
        if (!isIdentifier(candidate) || candidate === declNode || candidate.text !== name || isPropertyKeyPosition(candidate)) return false;
        if (!ancestor(owner, candidate)) return false;
        const parent = candidate.parent;
        if (!parent) return true;
        if (isCallExpression(parent) && unwrapExpr(parent.expression) === candidate) return false;
        if (isShorthandPropertyAssignment(parent) && parent.name === candidate) return false;
        if (isPropertyAssignment(parent) && parent.initializer === candidate) return false;
        return true;
      });
      if (escaped) return [];
    }
    return calls.filter(call => {
      const callee = unwrapExpr(call.expression);
      if (isIdentifier(callee)) return callee.text === name && ancestor(owner, call);
      if (isPropertyAccessExpression(callee)) return callee.name.text === name && ancestor(searchScope, call);
      return false;
    });
  };

  /** Find `test.each(rows)(title, fn)` or `describe.each(rows)(title, fn)` row array for a callback `fn`. */
  const testEachRowsFor = (fn: Node): Node | undefined => {
    if (!fn.parent || !isCallExpression(fn.parent) || fn.parent.arguments[1] !== fn) return undefined;
    const outer = unwrapExpr(fn.parent.expression);
    if (!isCallExpression(outer) || !isPropertyAccessExpression(unwrapExpr(outer.expression))) return undefined;
    const access = unwrapExpr(outer.expression);
    if (!isPropertyAccessExpression(access) || access.name.text !== 'each') return undefined;
    return outer.arguments[0];
  };

  /**
   * Find call sites to an anonymous callback `fn` passed into a fixture helper's callback parameter:
   * e.g. `function withCoreHome(run) { run(env, (...args) => spawnSync(..., [CLI, ...args])); }`
   * called as `withCoreHome((env, rh) => { rh('install', ...); })`.
   */
  const callbackPassedCallSitesFor = (fn: Node): ReturnType<typeof callSitesFor> | null => {
    if (!fn.parent || !isCallExpression(fn.parent)) return null;
    const invoke = fn.parent;
    const argIndexInInvoke = invoke.arguments.indexOf(fn as any);
    if (argIndexInInvoke < 0) return null;
    const callee = unwrapExpr(invoke.expression);
    if (!isIdentifier(callee)) return null;
    for (const outer of functions) {
      if (!ancestor(outer, invoke)) continue;
      const outerParams = (outer as any).parameters as readonly any[];
      const cbParamIdx = outerParams.findIndex(p => isIdentifier(p.name) && p.name.text === callee.text);
      if (cbParamIdx < 0) continue;
      if (isFunctionExported(outer)) return null;
      const outerName = functionNameOf(outer);
      if (!outerName) return null;
      const outerSites = callSitesFor(outer, outerName);
      if (!outerSites.length) return null;
      const innerCalls: typeof calls = [];
      for (const outerSite of outerSites) {
        const userCb = outerSite.arguments[cbParamIdx] && unwrapExpr(outerSite.arguments[cbParamIdx]!);
        if (!userCb || !(isArrowFunction(userCb) || isFunctionExpression(userCb))) return null;
        const userParam = userCb.parameters[argIndexInInvoke];
        if (!userParam) continue;
        if (!isIdentifier(userParam.name)) return null;
        const paramName = userParam.name.text;
        const escaped = nodes.some(candidate => {
          if (!isIdentifier(candidate) || candidate === userParam.name || candidate.text !== paramName || isPropertyKeyPosition(candidate)) return false;
          if (!ancestor(userCb, candidate)) return false;
          return !(candidate.parent && isCallExpression(candidate.parent) && unwrapExpr(candidate.parent.expression) === candidate);
        });
        if (escaped) return null;
        for (const call of calls) {
          if (!ancestor(userCb, call)) continue;
          const innerCallee = unwrapExpr(call.expression);
          if (isIdentifier(innerCallee) && innerCallee.text === paramName) innerCalls.push(call);
        }
      }
      return innerCalls.length ? innerCalls : null;
    }
    return null;
  };

  const MAX_BRANCHES = 256;
  let steps = 0;
  const MAX_STEPS = 4000;
  const tokenMemo = new Map<Node, TokenResult>();
  const argvMemo = new Map<Node, ArgvResult>();

  const evalToken = (raw: Node | undefined, env: ReadonlyMap<string, string>, remaining = 14, seen = new Set<Node>()): TokenResult => {
    if (!raw || remaining <= 0 || seen.has(raw) || ++steps > MAX_STEPS) return { ok: false };
    if (env.size === 0 && remaining === 14 && tokenMemo.has(raw)) return tokenMemo.get(raw)!;
    const node = unwrapExpr(raw);
    const next = new Set(seen).add(raw).add(node);
    const finish = (res: TokenResult) => { if (env.size === 0 && remaining === 14) tokenMemo.set(raw, res); return res; };
    if (isStringLiteralLikeNode(node)) return finish({ ok: true, values: [node.text] });
    if (isConditionalExpression(node)) {
      const a = evalToken(node.whenTrue, env, remaining - 1, next);
      const b = evalToken(node.whenFalse, env, remaining - 1, next);
      if (!a.ok || !b.ok) return { ok: false };
      return { ok: true, values: [...new Set([...a.values, ...b.values])] };
    }
    if (isBinaryExpression(node) && node.operatorToken.kind === SyntaxKind.PlusToken) {
      const l = evalToken(node.left, env, remaining - 1, next);
      const r = evalToken(node.right, env, remaining - 1, next);
      if (!l.ok || !r.ok || l.values.length * r.values.length > MAX_BRANCHES) return { ok: false };
      return { ok: true, values: [...new Set(l.values.flatMap(a => r.values.map(b => `${a}${b}`)))] };
    }
    if (isTemplateExpression(node)) {
      let acc = [node.head.text];
      for (const span of node.templateSpans) {
        const part = evalToken(span.expression, env, remaining - 1, next);
        if (!part.ok || acc.length * part.values.length > MAX_BRANCHES) return { ok: false };
        acc = acc.flatMap(prefix => part.values.map(val => `${prefix}${val}${span.literal.text}`));
      }
      return { ok: true, values: [...new Set(acc)] };
    }
    if (isIdentifier(node)) {
      if (env.has(node.text)) return { ok: true, values: [env.get(node.text)!] };
      const binding = bindingFor(node);
      if (binding && isReassigned(binding)) return { ok: false };
      if (binding?.initializer) return evalToken(binding.initializer, env, remaining - 1, next);
      const forOfExpr = binding ? forOfExpressionFor(binding) : undefined;
      if (forOfExpr) return evalTokenArray(forOfExpr, env, remaining - 1, next);
      // Check enclosing function parameter
      for (const fn of functions) {
        const params = (fn as any).parameters as readonly any[];
        const idx = params.findIndex(p => isIdentifier(p.name) && p.name.text === node.text);
        if (idx < 0 || !ancestor(fn, node)) continue;
        // Handle `test.each(rows)(title, (cmd, ...) => ...)` row binding.
        const eachRows = testEachRowsFor(fn);
        if (eachRows) {
          const rowsNode = unwrapExpr(eachRows);
          if (isArrayLiteralExpression(rowsNode)) {
            const out = new Set<string>();
            for (const row of rowsNode.elements) {
              const rowExpr = unwrapExpr(row);
              const cell = isArrayLiteralExpression(rowExpr) ? rowExpr.elements[idx] : idx === 0 ? rowExpr : undefined;
              const evaluated = evalToken(cell, env, remaining - 1, next);
              if (!evaluated.ok) return { ok: false };
              for (const val of evaluated.values) out.add(val);
            }
            return out.size ? { ok: true, values: [...out] } : { ok: false };
          }
          return { ok: false };
        }
        if (isFunctionExported(fn)) return { ok: false };
        const fnName = functionNameOf(fn);
        const sites = fnName ? callSitesFor(fn, fnName) : callbackPassedCallSitesFor(fn);
        if (!sites?.length) return { ok: false };
        const out = new Set<string>();
        for (const site of sites) {
          const arg = site.arguments[idx] ?? params[idx]!.initializer;
          const evaluated = evalToken(arg, env, remaining - 1, next);
          if (!evaluated.ok) return { ok: false };
          for (const val of evaluated.values) out.add(val);
        }
        return out.size ? { ok: true, values: [...out] } : { ok: false };
      }
      return { ok: false };
    }
    return { ok: false };
  };

  /** Evaluate an expression that yields a list of string tokens (e.g. iterable in `for (const cmd of ['install', 'update'])`). */
  const evalTokenArray = (raw: Node | undefined, env: ReadonlyMap<string, string>, remaining = 14, seen = new Set<Node>()): TokenResult => {
    if (!raw || remaining <= 0 || seen.has(raw) || ++steps > MAX_STEPS) return { ok: false };
    const node = unwrapExpr(raw);
    const next = new Set(seen).add(raw).add(node);
    if (isArrayLiteralExpression(node)) {
      const out: string[] = [];
      for (const el of node.elements) {
        if (isSpreadElement(el)) {
          const sub = evalTokenArray(el.expression, env, remaining - 1, next);
          if (!sub.ok) return { ok: false };
          out.push(...sub.values);
        } else {
          const tok = evalToken(el, env, remaining - 1, next);
          if (!tok.ok) return { ok: false };
          out.push(...tok.values);
        }
        if (out.length > MAX_BRANCHES) return { ok: false };
      }
      return out.length ? { ok: true, values: [...new Set(out)] } : { ok: false };
    }
    if (isIdentifier(node)) {
      const binding = bindingFor(node);
      if (binding && isReassigned(binding)) return { ok: false };
      if (binding?.initializer) return evalTokenArray(binding.initializer, env, remaining - 1, next);
    }
    return { ok: false };
  };

  /** Evaluate an expression that yields an argv array (list of possible leading token tuples). */
  const evalArgvArray = (raw: Node | undefined, env: ReadonlyMap<string, string>, remaining = 14, seen = new Set<Node>()): ArgvResult => {
    if (!raw || remaining <= 0 || seen.has(raw) || ++steps > MAX_STEPS) return { ok: false };
    if (env.size === 0 && remaining === 14 && argvMemo.has(raw)) return argvMemo.get(raw)!;
    const node = unwrapExpr(raw);
    const next = new Set(seen).add(raw).add(node);
    const finish = (res: ArgvResult) => { if (env.size === 0 && remaining === 14) argvMemo.set(raw, res); return res; };
    if (isArrayLiteralExpression(node)) return finish(evalElements(node.elements, env, remaining - 1, next));
    if (isConditionalExpression(node)) {
      const a = evalArgvArray(node.whenTrue, env, remaining - 1, next);
      const b = evalArgvArray(node.whenFalse, env, remaining - 1, next);
      if (!a.ok || !b.ok) return { ok: false };
      return { ok: true, prefixes: dedupePrefixes([...a.prefixes, ...b.prefixes]) };
    }
    if (isPropertyAccessExpression(node)) {
      const prop = node.name.text;
      const objs = evalObjectExprs(node.expression, env, remaining - 1, next);
      if (!objs.ok) return { ok: false };
      const out: string[][] = [];
      for (const obj of objs.objects) {
        const propNode = findObjectProp(obj, prop);
        if (!propNode) return { ok: false };
        const res = evalArgvArray(propNode, env, remaining - 1, next);
        if (!res.ok) return { ok: false };
        out.push(...res.prefixes);
        if (out.length > MAX_BRANCHES) return { ok: false };
      }
      return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
    }
    if (isCallExpression(node)) {
      // Handle local unexported helper function returning an argv array (e.g. `attemptArgv(args)`).
      const callee = unwrapExpr(node.expression);
      if (isIdentifier(callee)) {
        const fn = functions.find(candidate => functionNameOf(candidate) === callee.text);
        if (fn && !isFunctionExported(fn)) {
          const returns = collectReturnExprs(fn);
          if (returns.length) {
            const out: string[][] = [];
            for (const ret of returns) {
              const res = evalArgvArray(ret, env, remaining - 1, next);
              if (!res.ok) return { ok: false };
              out.push(...res.prefixes);
            }
            return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
          }
        }
      }
      return { ok: false };
    }
    if (isIdentifier(node)) {
      const binding = bindingFor(node);
      if (binding && isReassigned(binding)) return { ok: false };
      if (binding?.initializer) return evalArgvArray(binding.initializer, env, remaining - 1, next);
      const forOfExpr = binding ? forOfExpressionFor(binding) : undefined;
      if (forOfExpr) return evalMatrixOfArgvs(forOfExpr, env, remaining - 1, next);
      // Enclosing local function parameter
      for (const fn of functions) {
        const params = (fn as any).parameters as readonly any[];
        const idx = params.findIndex(p => isIdentifier(p.name) && p.name.text === node.text);
        if (idx < 0 || !ancestor(fn, node)) continue;
        const eachRows = testEachRowsFor(fn);
        if (eachRows) {
          const rowsNode = unwrapExpr(eachRows);
          if (isArrayLiteralExpression(rowsNode)) {
            const out: string[][] = [];
            for (const row of rowsNode.elements) {
              const rowExpr = unwrapExpr(row);
              const cell = isArrayLiteralExpression(rowExpr) ? rowExpr.elements[idx] : idx === 0 ? rowExpr : undefined;
              const res = evalArgvArray(cell, env, remaining - 1, next);
              if (!res.ok) return { ok: false };
              out.push(...res.prefixes);
            }
            return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
          }
          return { ok: false };
        }
        if (isFunctionExported(fn)) return { ok: false };
        const fnName = functionNameOf(fn);
        const sites = fnName ? callSitesFor(fn, fnName) : callbackPassedCallSitesFor(fn);
        if (!sites?.length) return { ok: false };
        const isRest = !!params[idx]!.dotDotDotToken;
        const out: string[][] = [];
        for (const site of sites) {
          const res = isRest
            ? evalElements(site.arguments.slice(idx), env, remaining - 1, next)
            : evalArgvArray(site.arguments[idx] ?? params[idx]!.initializer, env, remaining - 1, next);
          if (!res.ok) return { ok: false };
          out.push(...res.prefixes);
          if (out.length > MAX_BRANCHES) return { ok: false };
        }
        return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
      }
      return { ok: false };
    }
    return { ok: false };
  };

  /** Evaluate an array-of-argv-arrays expression (e.g. `const commands = [['install', ...], ...['a','b'].map(x => ['review', x])]`). */
  const evalMatrixOfArgvs = (raw: Node | undefined, env: ReadonlyMap<string, string>, remaining = 14, seen = new Set<Node>()): ArgvResult => {
    if (!raw || remaining <= 0 || seen.has(raw) || ++steps > MAX_STEPS) return { ok: false };
    const node = unwrapExpr(raw);
    const next = new Set(seen).add(raw).add(node);
    if (isArrayLiteralExpression(node)) {
      const out: string[][] = [];
      for (const el of node.elements) {
        if (isSpreadElement(el)) {
          const sub = evalMatrixOfArgvs(el.expression, env, remaining - 1, next);
          if (!sub.ok) return { ok: false };
          out.push(...sub.prefixes);
        } else {
          const res = evalArgvArray(el, env, remaining - 1, next);
          if (!res.ok) return { ok: false };
          out.push(...res.prefixes);
        }
        if (out.length > MAX_BRANCHES) return { ok: false };
      }
      return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
    }
    if (isCallExpression(node) && isPropertyAccessExpression(unwrapExpr(node.expression))) {
      const access = unwrapExpr(node.expression);
      if (isPropertyAccessExpression(access) && access.name.text === 'map' && node.arguments[0]) {
        const cb = unwrapExpr(node.arguments[0]);
        if (isArrowFunction(cb) || isFunctionExpression(cb)) {
          const param = cb.parameters[0];
          const bodyExpr = isBlock(cb.body) ? collectReturnExprs(cb)[0] : cb.body;
          if (param && isIdentifier(param.name) && bodyExpr) {
            const items = evalTokenArray(access.expression, env, remaining - 1, next);
            if (!items.ok) return { ok: false };
            const out: string[][] = [];
            for (const item of items.values) {
              const childEnv = new Map(env);
              childEnv.set(param.name.text, item);
              const res = evalArgvArray(bodyExpr, childEnv, remaining - 1, next);
              if (!res.ok) return { ok: false };
              out.push(...res.prefixes);
              if (out.length > MAX_BRANCHES) return { ok: false };
            }
            return out.length ? { ok: true, prefixes: dedupePrefixes(out) } : { ok: false };
          }
        }
      }
    }
    if (isIdentifier(node)) {
      const binding = bindingFor(node);
      if (binding && isReassigned(binding)) return { ok: false };
      if (binding?.initializer) return evalMatrixOfArgvs(binding.initializer, env, remaining - 1, next);
    }
    return { ok: false };
  };

  const collectReturnExprs = (fn: Node): Node[] => {
    if (isArrowFunction(fn) && !isBlock(fn.body)) return [fn.body];
    const body = (fn as any).body;
    if (!body) return [];
    const returns: Node[] = [];
    const visit = (child: Node) => {
      if (child !== fn && (isFunctionDeclaration(child) || isArrowFunction(child) || isFunctionExpression(child))) return;
      if (isReturnStatement(child) && child.expression) returns.push(child.expression);
      child.forEachChild(visit);
    };
    visit(body);
    return returns;
  };

  const findObjectProp = (obj: Node, prop: string): Node | undefined => {
    if (!isObjectLiteralExpression(obj)) return undefined;
    for (const entry of [...obj.properties].reverse()) {
      if (isPropertyAssignment(entry) && entry.name.getText().replace(/['"]/g, '') === prop) return entry.initializer;
      if (isShorthandPropertyAssignment(entry) && isIdentifier(entry.name) && entry.name.text === prop) return entry.name;
    }
    return undefined;
  };

  const evalObjectExprs = (raw: Node | undefined, env: ReadonlyMap<string, string>, remaining = 10, seen = new Set<Node>()): { ok: true; objects: Node[] } | { ok: false } => {
    if (!raw || remaining <= 0 || seen.has(raw) || ++steps > MAX_STEPS) return { ok: false };
    const node = unwrapExpr(raw);
    const next = new Set(seen).add(raw).add(node);
    if (isObjectLiteralExpression(node)) return { ok: true, objects: [node] };
    if (isCallExpression(node)) {
      const callee = unwrapExpr(node.expression);
      if (isIdentifier(callee)) {
        const fn = functions.find(candidate => functionNameOf(candidate) === callee.text);
        if (fn && !isFunctionExported(fn)) {
          const returns = collectReturnExprs(fn);
          const objs: Node[] = [];
          for (const ret of returns) {
            const sub = evalObjectExprs(ret, env, remaining - 1, next);
            if (!sub.ok) return { ok: false };
            objs.push(...sub.objects);
          }
          return objs.length ? { ok: true, objects: objs } : { ok: false };
        }
      }
      return { ok: false };
    }
    if (isIdentifier(node)) {
      const binding = bindingFor(node);
      if (binding?.initializer) return evalObjectExprs(binding.initializer, env, remaining - 1, next);
      for (const fn of functions) {
        const params = (fn as any).parameters as readonly any[];
        const idx = params.findIndex(p => isIdentifier(p.name) && p.name.text === node.text);
        if (idx < 0 || !ancestor(fn, node)) continue;
        if (isFunctionExported(fn)) return { ok: false };
        const fnName = functionNameOf(fn);
        if (!fnName) return { ok: false };
        const sites = callSitesFor(fn, fnName);
        if (!sites.length) return { ok: false };
        const objs: Node[] = [];
        for (const site of sites) {
          const sub = evalObjectExprs(site.arguments[idx] ?? params[idx]!.initializer, env, remaining - 1, next);
          if (!sub.ok) return { ok: false };
          objs.push(...sub.objects);
        }
        return objs.length ? { ok: true, objects: objs } : { ok: false };
      }
    }
    return { ok: false };
  };

  /** Evaluate an argv element sequence into leading command-path prefixes (up to 3 tokens). */
  const evalElements = (elements: readonly Node[], env: ReadonlyMap<string, string> = new Map(), remaining = 14, seen = new Set<Node>()): ArgvResult => {
    let acc: string[][] = [[]];
    const hasTopCommand = (prefixes: readonly string[][]) => prefixes.every(p => p.length >= 1 && (!p[0]!.startsWith('-') || p[0] === '--version' || p[0] === '-V'));
    const saturated = (prefixes: readonly string[][]) => prefixes.every(p => p.length >= 3 || (p.length >= 2 && !p[1]!.startsWith('-')) || p[0] === '--version' || p[0] === '-V');
    for (const el of elements) {
      if (saturated(acc)) break;
      if (isSpreadElement(el)) {
        const spread = evalArgvArray(el.expression, env, remaining - 1, seen);
        if (!spread.ok) {
          if (hasTopCommand(acc)) break;
          return { ok: false };
        }
        const combined: string[][] = [];
        for (const left of acc) {
          for (const right of spread.prefixes) {
            combined.push([...left, ...right].slice(0, 3));
            if (combined.length > MAX_BRANCHES) return { ok: false };
          }
        }
        acc = dedupePrefixes(combined);
      } else {
        const tok = evalToken(el, env, remaining - 1, seen);
        if (!tok.ok) {
          if (hasTopCommand(acc)) break;
          return { ok: false };
        }
        const combined: string[][] = [];
        for (const left of acc) {
          for (const val of tok.values) {
            combined.push([...left, val].slice(0, 3));
            if (combined.length > MAX_BRANCHES) return { ok: false };
          }
        }
        acc = dedupePrefixes(combined);
      }
    }
    if (!acc.length || !hasTopCommand(acc)) return { ok: false };
    return { ok: true, prefixes: dedupePrefixes(acc) };
  };

  return { evalElements, evalArgvArray, functions, functionNameOf, isFunctionExported, ancestor };
}

/** Extract CLI command/export invocations and exported CLI wrappers for one file. */
function extractCliUsage(
  file: string,
  source: SourceFile,
  nodes: readonly Node[],
  bindingFor: (node: Node) => any,
  values: (node: Node | undefined) => string[],
  op: (node: Node) => string,
): CliUsageInfo | undefined {
  const text = source.getText();
  const mentionsIndex = text.includes('index.ts') || text.includes('/index') || text.includes('../index') || text.includes('./index');
  const mayHavePrefixRunner = text.includes('export ') && text.includes('...');
  if (!mentionsIndex && !mayHavePrefixRunner) return undefined;
  const importedIds = collectLocalValueImports(source);
  const pathMemo = new Map<Node, string[]>();
  const evalPath = (node: Node | undefined, remaining = 12, seen = new Set<Node>()): string[] => {
    if (!node || remaining <= 0 || seen.has(node)) return ['*'];
    if (remaining === 12 && pathMemo.has(node)) return pathMemo.get(node)!;
    const unwrapped = unwrapExpr(node);
    const next = new Set(seen).add(node).add(unwrapped);
    let result: string[];
    try {
      if (isPropertyAccessExpression(unwrapped) && unwrapped.name.text === 'pathname') {
        result = evalPath(unwrapped.expression, remaining - 1, next);
      } else if (isIdentifier(unwrapped)) {
        const decl = bindingFor(unwrapped);
        if (decl?.initializer) {
          const init = evalPath(decl.initializer, remaining - 1, next);
          result = !init.includes('*') ? init : values(unwrapped);
        } else {
          result = values(unwrapped);
        }
      } else {
        result = values(unwrapped);
      }
    } catch {
      result = ['*'];
    }
    if (remaining === 12) pathMemo.set(node, result);
    return result;
  };
  const isPathExprNode = (node: Node): boolean => {
    const unwrapped = unwrapExpr(node);
    if (isStringLiteralLikeNode(unwrapped)) return unwrapped.text.includes('index') && !unwrapped.text.includes('\n');
    if (isCallExpression(unwrapped) || isNewExpression(unwrapped)) return pathOperations.has(op(unwrapped.expression)) && unwrapped.getText().includes('index');
    if (isPropertyAccessExpression(unwrapped)) return unwrapped.name.text === 'pathname' && unwrapped.getText().includes('index');
    if (isBinaryExpression(unwrapped)) return unwrapped.operatorToken.kind === SyntaxKind.PlusToken && unwrapped.getText().includes('index') && !unwrapped.getText().includes('\n');
    if (isTemplateExpression(unwrapped)) return unwrapped.getText().includes('index') && !unwrapped.getText().includes('\n');
    return false;
  };
  const isCliPathInit = (node: Node): boolean => {
    const unwrapped = unwrapExpr(node);
    if (isPathExprNode(unwrapped)) return true;
    if (isConditionalExpression(unwrapped)) return isCliPathInit(unwrapped.whenTrue) || isCliPathInit(unwrapped.whenFalse);
    if (isIdentifier(unwrapped)) return cliDeclNames.has(unwrapped.text);
    return false;
  };

  let lazyArgvEval: ReturnType<typeof createArgvEvaluator> | undefined;
  const getArgvEval = () => (lazyArgvEval ??= createArgvEvaluator(source, nodes, bindingFor));

  // Detect exported prefix runners: exported function accepting `{ [prop]: cli }` and building `[...param.prop, 'cmd', ...]`.
  const exportedPrefixRunners: CliPrefixRunner[] = [];
  if (mayHavePrefixRunner) {
    const { evalElements, functions, functionNameOf, isFunctionExported } = getArgvEval();
    for (const fn of functions) {
      if (!isFunctionExported(fn)) continue;
      const fnName = functionNameOf(fn);
      if (!fnName) continue;
      const params = (fn as any).parameters as readonly any[];
      for (let paramIndex = 0; paramIndex < params.length; paramIndex++) {
        const param = params[paramIndex]!;
        if (!isIdentifier(param.name)) continue;
        const paramName = param.name.text;
        const propSpreads = new Map<string, { ok: boolean; commands: string[][] }>();
        walk((fn as any).body ?? fn, child => {
          if (!isPropertyAccessExpression(child)) return;
          const obj = unwrapExpr(child.expression);
          if (!isIdentifier(obj) || obj.text !== paramName) return;
          const prop = child.name.text;
          const parent = child.parent;
          if (parent && isSpreadElement(parent) && parent.parent && isArrayLiteralExpression(parent.parent)) {
            const arr = parent.parent;
            const idx = arr.elements.indexOf(parent);
            const rest = arr.elements.slice(idx + 1);
            if (!rest.length || !isStringLiteralLikeNode(unwrapExpr(rest[0]!))) return;
            const entry = propSpreads.get(prop) ?? { ok: true, commands: [] };
            const res = evalElements(rest);
            if (!res.ok) entry.ok = false;
            else entry.commands.push(...res.prefixes);
            propSpreads.set(prop, entry);
          }
        });
        for (const [prop, entry] of propSpreads) {
          if (entry.ok && entry.commands.length) {
            exportedPrefixRunners.push({ name: fnName, paramIndex, prop, commands: dedupePrefixes(entry.commands) });
          }
        }
      }
    }
  }
  if (!mentionsIndex) {
    if (!exportedPrefixRunners.length) return undefined;
    return { referencesCli: false, resolved: true, commands: [], exports: [], exportedRunners: [], exportedCliVars: [], exportedPrefixRunners, prefixDelegations: [] };
  }
  const { evalElements, functions, functionNameOf, isFunctionExported, ancestor } = getArgvEval();

  // Check static imports of `src/cli/index.ts`.
  const staticCliImports: Array<{ localName: string; exportName: string }> = [];
  let hasNamespaceCliImport = false;
  for (const stmt of source.statements) {
    if (!isImportDeclaration(stmt) || !isStringLiteralLikeNode(stmt.moduleSpecifier)) continue;
    const spec = stmt.moduleSpecifier.text;
    if (!spec.startsWith('.')) continue;
    if (resolveImportToFile(file, spec) !== CLI_ENTRY_FILE) continue;
    const clause = stmt.importClause;
    if (!clause || clause.phaseModifier === SyntaxKind.TypeKeyword) continue;
    if (clause.name) hasNamespaceCliImport = true;
    if (clause.namedBindings) {
      if (isNamespaceImport(clause.namedBindings)) hasNamespaceCliImport = true;
      else if (isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          if (el.isTypeOnly) continue;
          staticCliImports.push({ localName: el.name.text, exportName: el.propertyName?.text ?? el.name.text });
        }
      }
    }
  }

  // Find variable declarations initialized to `src/cli/index.ts` and direct CLI path nodes.
  const cliDecls = new Set<Node>();
  const cliDeclNames = new Set<string>();
  const exportedCliVars: string[] = [];
  if (mentionsIndex) {
    for (const node of nodes) {
      if (isVariableDeclaration(node) && isIdentifier(node.name) && node.initializer
        && isCliPathInit(node.initializer) && evalPath(node.initializer).some(matchesCliEntryPath)) {
        cliDecls.add(node);
        cliDeclNames.add(node.name.text);
        const stmt = enclosingStatement(node);
        if (stmt && isExportedStatement(stmt)) exportedCliVars.push(node.name.text);
      }
    }
  }

  const isInsideCliDeclInit = (node: Node): boolean => {
    for (let current: Node | undefined = node; current; current = current.parent) {
      if (current.parent && isVariableDeclaration(current.parent) && current.parent.initializer === current && cliDecls.has(current.parent)) return true;
    }
    return false;
  };

  const isInsidePathExprEvaluatingToCli = (node: Node): boolean => {
    for (let parent = node.parent; parent; parent = parent.parent) {
      if (isArrayLiteralExpression(parent) || isObjectLiteralExpression(parent) || isVariableDeclaration(parent)) return false;
      if (isCallExpression(parent) || isNewExpression(parent)) {
        const name = op(parent.expression);
        if (pathOperations.has(name) && evalPath(parent).some(matchesCliEntryPath)) return true;
        return false;
      }
      if ((isPropertyAccessExpression(parent) && parent.name.text === 'pathname')
        || (isBinaryExpression(parent) && parent.operatorToken.kind === SyntaxKind.PlusToken)
        || isTemplateExpression(parent) || isConditionalExpression(parent)) {
        if (evalPath(parent).some(matchesCliEntryPath)) return true;
      }
    }
    return false;
  };

  const isInLauncher = (node: Node): boolean => {
    for (let parent = node.parent; parent; parent = parent.parent) {
      if (isCallExpression(parent) && launchers.has(op(parent.expression))) return true;
    }
    return false;
  };

  const isInNonExecutingCall = (node: Node): boolean => {
    const parent = node.parent;
    if (!parent) return false;
    if (isCallExpression(parent)) {
      const name = op(parent.expression);
      if (fsNonExecuting.has(name) || pathOperations.has(name) || pathInspections.has(name)) return true;
      if (['toContain', 'toBe', 'toEqual', 'endsWith', 'startsWith', 'includes', 'get', 'has', 'set', 'add', 'delete', 'sourceKey', 'resolveLocalCandidates'].includes(name)) return true;
      if (isPropertyAccessExpression(parent.expression) && parent.expression.expression === node
        && ['endsWith', 'startsWith', 'includes', 'replace', 'slice'].includes(parent.expression.name.text)) return true;
      if (name === 'from' && parent.expression.getText() === 'Buffer.from' && isInNonExecutingCall(parent)) return true;
    }
    if (isBinaryExpression(parent) && [
      SyntaxKind.EqualsEqualsToken, SyntaxKind.EqualsEqualsEqualsToken,
      SyntaxKind.ExclamationEqualsToken, SyntaxKind.ExclamationEqualsEqualsToken,
    ].includes(parent.operatorToken.kind)) return true;
    if (isBinaryExpression(parent) && parent.operatorToken.kind === SyntaxKind.PlusToken && isInNonExecutingCall(parent)) return true;
    if (parent.kind === SyntaxKind.TemplateSpan && parent.parent && isTemplateExpression(parent.parent)) {
      const tmpl = parent.parent;
      if (isInNonExecutingCall(tmpl)) return true;
      // Error/detail diagnostic strings outside launchers (e.g. `detail: \`missing: ${entry}\``).
      if (!isInLauncher(tmpl) && tmpl.parent && isPropertyAssignment(tmpl.parent)
        && ['detail', 'message', 'reason', 'error'].includes(tmpl.parent.name.getText().replace(/['"]/g, ''))) return true;
      // Node-id string construction outside launchers (e.g. `` `${CLI_ROUTER_ENTRY}#all` ``).
      if (!isInLauncher(tmpl) && tmpl.head.text === '' && tmpl.templateSpans.length === 1 && tmpl.templateSpans[0]!.literal.text.startsWith('#')) return true;
    }
    return false;
  };

  const isNonExecutingPathArray = (arr: Node): boolean => {
    if (isInLauncher(arr)) return false;
    const parent = arr.parent;
    if (!parent) return false;
    if (isForOfStatement(parent) && parent.expression === arr) return true;
    if (isPropertyAssignment(parent) && parent.initializer === arr) {
      // Property inside an object literal not passed to a launcher (e.g. retired-names scan table).
      return !isCallExpression(parent.parent?.parent);
    }
    if (isVariableDeclaration(parent) && parent.initializer === arr && isIdentifier(parent.name)) {
      const uses = nodes.filter(candidate => isIdentifier(candidate) && candidate !== parent.name
        && candidate.text === parent.name.getText() && bindingFor(candidate) === parent);
      if (uses.length > 0 && uses.every(use => {
        const up = use.parent;
        if (!up) return false;
        if (up.kind === SyntaxKind.ElementAccessExpression && up.parent && isInNonExecutingCall(up)) return true;
        if (isPropertyAccessExpression(up) && up.name.text === 'forEach' && up.parent && isCallExpression(up.parent)) {
          const cb = up.parent.arguments[0];
          if (cb && (isArrowFunction(cb) || isFunctionExpression(cb))) {
            let safe = true;
            walk(cb.body, inner => {
              if (isCallExpression(inner) && !fsNonExecuting.has(op(inner.expression))) safe = false;
            });
            return safe;
          }
        }
        return false;
      })) return true;
    }
    return false;
  };

  // Collect direct CLI path use sites (either references to `cliDecls` or inline path expressions).
  const cliUseSites: Node[] = [];
  if (mentionsIndex) {
    for (const node of nodes) {
      if (isIdentifier(node)) {
        if (!cliDeclNames.has(node.text) || isPropertyKeyPosition(node)) continue;
        const decl = bindingFor(node);
        if (decl && cliDecls.has(decl) && node !== decl.name && !isInsideCliDeclInit(node)) cliUseSites.push(node);
        continue;
      }
      if (!isPathExprNode(node)) continue;
      if (isInsideCliDeclInit(node)) continue;
      if (isInsidePathExprEvaluatingToCli(node)) continue;
      if (evalPath(node).some(matchesCliEntryPath)) cliUseSites.push(node);
    }
  }

  const referencesCli = staticCliImports.length > 0 || hasNamespaceCliImport || cliUseSites.length > 0 || cliDecls.size > 0;
  if (!referencesCli && !exportedPrefixRunners.length) return undefined;

  let resolved = !hasNamespaceCliImport;
  const commands: string[][] = [];
  const exportsUsed = new Set<string>();
  const exportedRunners: CliExportedRunner[] = [];
  const prefixDelegations: CliPrefixDelegation[] = [];

  const checkExportedRunnerSpread = (rest: readonly Node[], site: Node): boolean => {
    if (rest.length !== 1 || !isSpreadElement(rest[0]!)) return false;
    const spreadId = unwrapExpr(rest[0]!.expression);
    if (!isIdentifier(spreadId)) return false;
    for (const fn of functions) {
      if (!isFunctionExported(fn) || !ancestor(fn, site)) continue;
      const fnName = functionNameOf(fn);
      const params = (fn as any).parameters as readonly any[];
      const idx = params.findIndex(p => isIdentifier(p.name) && p.name.text === spreadId.text);
      if (fnName && idx >= 0) {
        if (!exportedRunners.some(r => r.name === fnName && r.paramIndex === idx)) {
          exportedRunners.push({ name: fnName, paramIndex: idx, isRest: !!params[idx]!.dotDotDotToken });
        }
        return true;
      }
    }
    return false;
  };

  // Analyze static imports of `src/cli/index.ts`.
  for (const { localName, exportName } of staticCliImports) {
    const uses = nodes.filter(node => isIdentifier(node) && !isPropertyKeyPosition(node) && node.text === localName
      && !isImportDeclaration(node.parent?.parent?.parent ?? node));
    // Exclude the import specifier identifier itself.
    const refUses = uses.filter(node => {
      for (let p: Node | undefined = node; p; p = p.parent) if (isImportDeclaration(p)) return false;
      return true;
    });
    if (exportName === 'CLI_PORTS') {
      for (const use of refUses) {
        if (use.parent && isPropertyAccessExpression(use.parent) && use.parent.expression === use) {
          exportsUsed.add(`CLI_PORTS.${use.parent.name.text}`);
        } else {
          resolved = false;
        }
      }
    } else if (exportName === 'runCli') {
      for (const use of refUses) {
        if (use.parent && isCallExpression(use.parent) && use.parent.expression === use && use.parent.arguments[0]) {
          const arg0 = unwrapExpr(use.parent.arguments[0]);
          if (isArrayLiteralExpression(arg0) && arg0.elements.length > 2) {
            const rest = arg0.elements.slice(2);
            if (checkExportedRunnerSpread(rest, arg0)) continue;
            const res = evalElements(rest);
            if (res.ok) commands.push(...res.prefixes);
            else resolved = false;
          } else {
            resolved = false;
          }
        } else {
          resolved = false;
        }
      }
    } else if (exportName === 'buildProgram') {
      for (const use of refUses) {
        const call = use.parent && isCallExpression(use.parent) && use.parent.expression === use ? use.parent : undefined;
        if (!call) { resolved = false; continue; }
        // Direct `buildProgram().parseAsync(['bun', 'rh', ...])`
        if (call.parent && isPropertyAccessExpression(call.parent) && call.parent.name.text === 'parseAsync'
          && call.parent.parent && isCallExpression(call.parent.parent) && call.parent.parent.arguments[0]) {
          const arg0 = unwrapExpr(call.parent.parent.arguments[0]);
          if (isArrayLiteralExpression(arg0) && arg0.elements.length > 2) {
            const rest = arg0.elements.slice(2);
            if (checkExportedRunnerSpread(rest, arg0)) continue;
            const res = evalElements(rest);
            if (res.ok) { commands.push(...res.prefixes); continue; }
          }
          resolved = false;
          continue;
        }
        // Assigned `const program = buildProgram(); ... program.parseAsync(['bun', 'rh', ...])`
        if (call.parent && isVariableDeclaration(call.parent) && call.parent.initializer === call && isIdentifier(call.parent.name)) {
          const progDecl = call.parent;
          const progUses = nodes.filter(candidate => isIdentifier(candidate) && candidate !== progDecl.name
            && candidate.text === progDecl.name.getText() && bindingFor(candidate) === progDecl);
          let parsedAny = false;
          let progOk = progUses.length > 0;
          for (const pu of progUses) {
            if (pu.parent && isPropertyAccessExpression(pu.parent) && pu.parent.expression === pu
              && pu.parent.name.text === 'parseAsync' && pu.parent.parent && isCallExpression(pu.parent.parent)
              && pu.parent.parent.arguments[0]) {
              const arg0 = unwrapExpr(pu.parent.parent.arguments[0]);
              if (isArrayLiteralExpression(arg0) && arg0.elements.length > 2) {
                const rest = arg0.elements.slice(2);
                parsedAny = true;
                if (checkExportedRunnerSpread(rest, arg0)) continue;
                const res = evalElements(rest);
                if (res.ok) { commands.push(...res.prefixes); continue; }
              }
              progOk = false;
            } else if (pu.parent && isCallExpression(pu.parent) && isIdentifier(pu.parent.expression)
              && pu.parent.expression.text === 'overrideExit') {
              continue;
            } else if (pu.parent && isPropertyAccessExpression(pu.parent) && pu.parent.name.text === 'exitOverride') {
              continue;
            } else {
              progOk = false;
            }
          }
          if (!progOk || !parsedAny) resolved = false;
        } else {
          resolved = false;
        }
      }
    } else {
      resolved = false;
    }
  }

  // Handle local 2-arg CLI runner `const run = (cli, args) => spawnSync(..., [..., cli, ...args])` called as `run(CLI, ['install', ...])`.
  const tryLocalRunnerCall = (site: Node): boolean => {
    if (!site.parent || !isCallExpression(site.parent)) return false;
    const call = site.parent;
    const cliArgIdx = call.arguments.indexOf(site as any);
    if (cliArgIdx < 0) return false;
    const callee = unwrapExpr(call.expression);
    if (!isIdentifier(callee)) return false;
    const fn = functions.find(candidate => !isFunctionExported(candidate) && functionNameOf(candidate) === callee.text);
    if (!fn) return false;
    const params = (fn as any).parameters as readonly any[];
    const cliParam = params[cliArgIdx];
    if (!cliParam || !isIdentifier(cliParam.name)) return false;
    const cliParamName = cliParam.name.text;
    const body = (fn as any).body;
    if (!body) return false;
    const paramUses: Node[] = [];
    walk(body, child => {
      if (isIdentifier(child) && child !== cliParam.name && child.text === cliParamName && !isPropertyKeyPosition(child)) paramUses.push(child);
    });
    if (!paramUses.length) return false;
    const localCommands: string[][] = [];
    for (const use of paramUses) {
      if (!use.parent || !isArrayLiteralExpression(use.parent)) return false;
      const arr = use.parent;
      const idx = arr.elements.indexOf(use as any);
      const rest = arr.elements.slice(idx + 1);
      if (!rest.length) return false;
      // Map `...argsParam` directly to the corresponding argument at `call`.
      if (rest.length === 1 && isSpreadElement(rest[0]!)) {
        const spreadTarget = unwrapExpr(rest[0]!.expression);
        if (isIdentifier(spreadTarget)) {
          const argsIdx = params.findIndex(p => isIdentifier(p.name) && p.name.text === spreadTarget.text);
          if (argsIdx < 0) return false;
          const res = params[argsIdx]!.dotDotDotToken
            ? evalElements(call.arguments.slice(argsIdx))
            : getArgvEval().evalArgvArray(call.arguments[argsIdx], new Map());
          if (!res.ok) return false;
          localCommands.push(...res.prefixes);
          continue;
        }
      }
      const res = evalElements(rest);
      if (!res.ok) return false;
      localCommands.push(...res.prefixes);
    }
    commands.push(...localCommands);
    return true;
  };

  // Analyze every direct/variable CLI path use site.
  for (const site of cliUseSites) {
    // Reassignment of a CLI variable fails closed.
    if (site.parent && isBinaryExpression(site.parent) && site.parent.operatorToken.kind === SyntaxKind.EqualsToken && site.parent.left === site) {
      resolved = false;
      continue;
    }
    if (isInNonExecutingCall(site)) continue;
    // Bare string literal outside any launcher and outside any array-argv context (e.g. object property or assertion).
    if (isStringLiteralLikeNode(site) && !isInLauncher(site) && !isArrayLiteralExpression(site.parent)) continue;
    if (tryLocalRunnerCall(site)) continue;

    if (site.parent && isArrayLiteralExpression(site.parent)) {
      const arr = site.parent;
      if (isStringLiteralLikeNode(site) && !isInLauncher(arr) && !isCallExpression(arr.parent)) continue;
      if (isNonExecutingPathArray(arr)) continue;
      const idx = arr.elements.indexOf(site as any);
      const rest = arr.elements.slice(idx + 1);
      if (rest.length > 0) {
        if (checkExportedRunnerSpread(rest, arr)) continue;
        const res = evalElements(rest);
        if (res.ok) { commands.push(...res.prefixes); continue; }
        resolved = false;
        continue;
      }
      // Empty tail `[..., CLI_ENTRY]`: check prefix delegation `callee({ ..., cli: [..., CLI_ENTRY] })`.
      if (arr.parent && isPropertyAssignment(arr.parent) && arr.parent.initializer === arr
        && arr.parent.parent && isObjectLiteralExpression(arr.parent.parent)
        && arr.parent.parent.parent && isCallExpression(arr.parent.parent.parent)) {
        const prop = arr.parent.name.getText().replace(/['"]/g, '');
        const call = arr.parent.parent.parent;
        const callee = unwrapExpr(call.expression);
        if (isIdentifier(callee)) {
          const imp = importedIds.get(callee.text);
          if (imp) {
            let enclosingCommand: string | undefined;
            for (let cur: Node | undefined = call.parent; cur; cur = cur.parent) {
              if (!isCallExpression(cur)) continue;
              const chain = callChainRoot(cur);
              if (chain.calls[0]?.name !== 'command') continue;
              const arg0 = chain.calls[0].node.arguments?.[0];
              const argNode = arg0 ? unwrapExpr(arg0) : undefined;
              const subName = argNode && isStringLiteralLikeNode(argNode) ? argNode.text.trim().split(/\s+/)[0] : undefined;
              if (!subName) continue;
              if (isIdentifier(chain.root)) {
                const rootDecl = bindingFor(chain.root);
                if (rootDecl?.initializer) {
                  const outerChain = callChainRoot(rootDecl.initializer);
                  if (outerChain.calls[0]?.name === 'command') {
                    const outerArg = outerChain.calls[0].node.arguments?.[0];
                    const outerNode = outerArg ? unwrapExpr(outerArg) : undefined;
                    if (outerNode && isStringLiteralLikeNode(outerNode)) {
                      enclosingCommand = outerNode.text.trim().split(/\s+/)[0] || subName;
                      break;
                    }
                  }
                }
              }
              enclosingCommand = subName;
              break;
            }
            prefixDelegations.push({ specifier: imp.specifier, exportName: imp.exportName, prop, ...(enclosingCommand ? { enclosingCommand } : {}) });
            continue;
          }
          // Local function in the same file (e.g. `startAdvisorTimer` inside `advisor-timer.ts`).
          const localPrefix = exportedPrefixRunners.find(runner => runner.name === callee.text && runner.prop === prop);
          if (localPrefix) {
            commands.push(...localPrefix.commands);
            continue;
          }
        }
      }
      resolved = false;
      continue;
    }

    resolved = false;
  }

  return {
    referencesCli,
    resolved,
    commands: dedupePrefixes(commands),
    exports: [...exportsUsed].sort(),
    exportedRunners,
    exportedCliVars: [...new Set(exportedCliVars)].sort(),
    exportedPrefixRunners,
    prefixDelegations,
  };
}

export type CliHelperTarget = {
  readonly file: string;
  readonly runners: readonly CliExportedRunner[];
  readonly cliVars: readonly string[];
};

/** Resolve calls to cross-file CLI test helpers (`runStateCli`, `runCliInProcess`, `RULES_CLI_ENTRY`, etc.). */
export async function discoverCliHelperCalls(
  entries: readonly (readonly [string, string])[],
  targets: ReadonlyMap<string, CliHelperTarget>,
): Promise<ReadonlyMap<string, { resolved: boolean; commands: string[][] }>> {
  const results = new Map<string, { resolved: boolean; commands: string[][] }>();
  if (!entries.length || !targets.size) return results;
  const targetFingerprint = [...targets.entries()].sort(([a], [b]) => a.localeCompare(b))
    .map(([file, t]) => `${file}:${t.runners.map(r => `${r.name}/${r.paramIndex}/${r.isRest}`).join(',')}:${t.cliVars.join(',')}`).join('|');
  const missing: Array<{ file: string; source: string; cacheKey: string }> = [];
  for (const [file, source] of entries) {
    if (!/\.[cm]?[jt]sx?$/.test(file)) continue;
    const cacheKey = `${sourceKey(file, source)}::${targetFingerprint}`;
    const cached = helperCallCache.get(cacheKey);
    if (cached) results.set(file, cached);
    else missing.push({ file, source, cacheKey });
  }
  if (!missing.length) return results;
  const virtual: Record<string, string> = {};
  const names = missing.map((entry, index) => {
    const name = `${index}.${entry.file.endsWith('x') ? 'tsx' : 'ts'}`;
    virtual[`${root}/${name}`] = entry.source;
    return name;
  });
  virtual[`${root}/tsconfig.json`] = JSON.stringify({ compilerOptions: { noLib: true, noResolve: true, jsx: 'preserve' }, files: names });
  const api = new API({ fs: createVirtualFileSystem(virtual) });
  let snapshot;
  try {
    snapshot = await api.updateSnapshot({ openProjects: [`${root}/tsconfig.json`] });
    const project = snapshot.getProjects()[0];
    if (!project) return results;
    for (let index = 0; index < missing.length; index++) {
      const { file, cacheKey } = missing[index]!;
      const source = await project.program.getSourceFile(`${root}/${names[index]}`);
      if (!source) continue;
      const { nodes, bindingFor } = createPathEvaluator(source, root, file, root);
      const { evalElements, evalArgvArray } = createArgvEvaluator(source, nodes, bindingFor);
      const importedIds = collectLocalValueImports(source);
      let resolved = true;
      const commands: string[][] = [];
      for (const stmt of source.statements) {
        if (!isImportDeclaration(stmt) || !isStringLiteralLikeNode(stmt.moduleSpecifier)) continue;
        const spec = stmt.moduleSpecifier.text;
        if (!spec.startsWith('.') || !targets.has(resolveImportToFile(file, spec))) continue;
        const clause = stmt.importClause;
        if (!clause || clause.phaseModifier === SyntaxKind.TypeKeyword) continue;
        if (clause.name || (clause.namedBindings && isNamespaceImport(clause.namedBindings))) resolved = false;
      }
      for (const [localName, { specifier, exportName }] of importedIds) {
        const resolvedFile = resolveImportToFile(file, specifier);
        const target = targets.get(resolvedFile);
        if (!target) continue;
        const runner = target.runners.find(r => r.name === exportName);
        const isCliVar = target.cliVars.includes(exportName);
        if (!runner && !isCliVar) continue;
        const refUses = nodes.filter(node => {
          if (!isIdentifier(node) || isPropertyKeyPosition(node) || node.text !== localName) return false;
          for (let p: Node | undefined = node; p; p = p.parent) if (isImportDeclaration(p)) return false;
          return true;
        });
        if (runner) {
          for (const use of refUses) {
            if (use.parent && isCallExpression(use.parent) && use.parent.expression === use) {
              const res = runner.isRest
                ? evalElements(use.parent.arguments.slice(runner.paramIndex))
                : evalArgvArray(use.parent.arguments[runner.paramIndex], new Map());
              if (res.ok) commands.push(...res.prefixes);
              else resolved = false;
            } else {
              resolved = false;
            }
          }
        } else if (isCliVar) {
          for (const use of refUses) {
            if (use.parent && isArrayLiteralExpression(use.parent)) {
              const idx = use.parent.elements.indexOf(use as any);
              const res = evalElements(use.parent.elements.slice(idx + 1));
              if (res.ok) commands.push(...res.prefixes);
              else resolved = false;
            } else if (use.parent && isBinaryExpression(use.parent) && [
              SyntaxKind.EqualsEqualsToken, SyntaxKind.EqualsEqualsEqualsToken,
              SyntaxKind.ExclamationEqualsToken, SyntaxKind.ExclamationEqualsEqualsToken,
            ].includes(use.parent.operatorToken.kind)) {
              continue;
            } else {
              resolved = false;
            }
          }
        }
      }
      const outcome = { resolved, commands: dedupePrefixes(commands) };
      helperCallCache.set(cacheKey, outcome);
      results.set(file, outcome);
    }
  } finally {
    if (snapshot) await snapshot.dispose();
    await api.close();
  }
  return results;
}
