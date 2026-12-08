// Checks the app's one UI standard, the shadcn/ui kit in app/ui (app/ui/README.md):
// - the Lucide icons in assets/icons stay byte-equal to the pinned lucide-static devDependency;
// - screens (app/shell, app/features, app/desktop, app/components) compose the kit only: no `nsh/base` control
//   (window chrome `TitleBar` excepted), no import of app/legacy-ui, no arbitrary `-[…]` / `[prop:value]` class, no
//   raw hex or rgb() color literal, and no value import that reaches app/legacy-ui (see `legacyTaint`).
// The rules read TSX syntax nodes (TypeScript's parser, `typescript/unstable`), so comments, JSX text, regular
// expressions and types are never read as code or classes. `--sync-icons` refreshes the icon copies instead of checking
// them.
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { API } from "typescript/unstable/async";
import { NodeFlags, SyntaxKind } from "typescript/unstable/ast";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ICONS_DIR = join(ROOT, "assets/icons");
const SCREEN_DIRS = ["app/shell", "app/features", "app/desktop", "app/components"];

// The kit is a clean boundary: it composes `nsh/base` by design, and no legacy taint passes through it.
const KIT_DIR = "app/ui/";
// The earlier `Rh*` components, deleted when the last screen moved to the kit. An import of it fails the check.
const LEGACY_UI = /(?:^|\/)legacy-ui(?:\/|$)/;

// One class token: an arbitrary value (`w-[42px]`, `font-['Fira_Code']`, `data-[open]:p-1`) or a standalone arbitrary
// property (`[width:42px]`, `hover:[--gap:8px]`).
const ARBITRARY_CLASS = /[a-z0-9]-\[[^\]]+\]|(?:^|:)\[[a-z-][a-z0-9-]*:[^\]]+\]/;

const HEX_LITERAL = /^#[0-9a-fA-F]{3,8}$/;

/** A complete rgb()/rgba() value: balanced parentheses (`calc()`, `var()`, `from hsl(…)` inside) and a non-empty body. */
function hasRgbColor(text) {
  for (const match of text.matchAll(/\brgba?\(/gi)) {
    let depth = 1;
    let i = match.index + match[0].length;
    while (i < text.length && depth > 0) {
      if (text[i] === "(") depth++;
      if (text[i] === ")") depth--;
      i++;
    }
    if (depth === 0 && text.slice(match.index + match[0].length, i - 1).trim().length > 0) return true;
  }
  return false;
}

// A template's `${}` stands for one value, so `w-[${width}px]` reads as the class `w-[0px]`.
const TEMPLATE_HOLE = "0";

function templateText(node) {
  return [node.head.text, ...node.templateSpans.map((span) => TEMPLATE_HOLE + span.literal.text)].join("");
}

function isClassName(name) {
  return name === "class" || name.endsWith("Class");
}

function staticSpecifier(node) {
  return node?.kind === SyntaxKind.StringLiteral || node?.kind === SyntaxKind.NoSubstitutionTemplateLiteral
    ? node.text
    : null;
}

function propertyName(node) {
  return node.kind === SyntaxKind.Identifier || node.kind === SyntaxKind.StringLiteral ? node.text : null;
}

const FUNCTION_KINDS = new Set([
  SyntaxKind.FunctionDeclaration,
  SyntaxKind.FunctionExpression,
  SyntaxKind.ArrowFunction,
  SyntaxKind.MethodDeclaration,
  SyntaxKind.Constructor,
  SyntaxKind.GetAccessor,
  SyntaxKind.SetAccessor,
]);

const SCOPE_KINDS = new Set([
  ...FUNCTION_KINDS,
  SyntaxKind.SourceFile,
  SyntaxKind.Block,
  SyntaxKind.ModuleBlock,
  SyntaxKind.CaseBlock,
  SyntaxKind.ForStatement,
  SyntaxKind.ForInStatement,
  SyntaxKind.ForOfStatement,
  SyntaxKind.CatchClause,
  SyntaxKind.ClassStaticBlockDeclaration,
]);

/** The nearest scope that encloses `node` (not `node` itself). */
function scopeOf(node) {
  let at = node.parent;
  while (at && !SCOPE_KINDS.has(at.kind)) at = at.parent;
  return at;
}

/** The scope a `var` binds in: the enclosing function, class static block or file. */
function functionScopeOf(node) {
  let at = scopeOf(node);
  const varScope = (kind) => kind === SyntaxKind.SourceFile || kind === SyntaxKind.ClassStaticBlockDeclaration || FUNCTION_KINDS.has(kind);
  while (at && !varScope(at.kind)) at = scopeOf(at);
  return at;
}

const WRAPPER_KINDS = new Set([
  SyntaxKind.ParenthesizedExpression,
  SyntaxKind.AsExpression,
  SyntaxKind.SatisfiesExpression,
  SyntaxKind.NonNullExpression,
]);

function selectionStep(pattern, element) {
  if (element.dotDotDotToken) return null;
  if (pattern.kind === SyntaxKind.ObjectBindingPattern) {
    const key = propertyName(element.propertyName ?? element.name);
    return key === null ? null : { kind: "prop", key };
  }
  if (pattern.kind === SyntaxKind.ArrayBindingPattern) {
    const index = pattern.elements.indexOf(element);
    return index < 0 ? null : { kind: "index", index };
  }
  return null;
}

/**
 * The values one selection step takes from `init` when the expression says which: the named property of an object
 * literal, or the element at its index of an array literal (`[]` when it has none). Null when it cannot say (a spread,
 * a rest element, a computed key, or any other expression): the selection may take any part of `init`.
 */
function pickStep(step, init) {
  if (!step) return null;
  let source = init;
  while (WRAPPER_KINDS.has(source.kind)) source = source.expression;
  if (step.kind === "prop" && source.kind === SyntaxKind.ObjectLiteralExpression) {
    const picked = [];
    for (const property of source.properties) {
      if (property.kind === SyntaxKind.ShorthandPropertyAssignment && property.name.text === step.key) picked.push(property.name);
      else if (property.kind === SyntaxKind.PropertyAssignment && propertyName(property.name) === step.key) picked.push(property.initializer);
      else if (property.kind !== SyntaxKind.PropertyAssignment && property.kind !== SyntaxKind.ShorthandPropertyAssignment) return null;
      else if (property.kind === SyntaxKind.PropertyAssignment && propertyName(property.name) === null) return null;
    }
    return picked;
  }
  if (step.kind === "index" && source.kind === SyntaxKind.ArrayLiteralExpression) {
    const before = source.elements.slice(0, step.index + 1);
    if (before.some((entry) => entry.kind === SyntaxKind.SpreadElement)) return null;
    const value = source.elements[step.index];
    return value && value.kind !== SyntaxKind.OmittedExpression ? [value] : [];
  }
  return null;
}

/**
 * Applies a destructuring selection path to `init`. Once a step cannot resolve a node, that node stays unresolved
 * through the remaining steps instead of applying later steps to the original expression.
 */
function pickPath(path, init) {
  if (!path || path.length === 0) return [init];
  let resolved = [init];
  const unresolved = [];
  for (const step of path) {
    const next = [];
    for (const node of resolved) {
      const picked = pickStep(step, node);
      if (picked !== null) next.push(...picked);
      else unresolved.push(node);
    }
    resolved = next;
  }
  return [...resolved, ...unresolved];
}

/** Every value a class can come from that the props of a component carry: a component's props flow to all. */
const ALL_PROPS = "*";

/**
 * What the rules read from one source file's syntax tree. Each name a class reads resolves to the binding it sees, as
 * JavaScript scopes it: `decls` maps a scope node to its bindings (name → decl). A decl holds its values (initializer and
 * every assignment), its import, the function it declares, or the component prop it stands for.
 */
function sourceFacts(sourceFile, file) {
  const imports = [];
  const strings = [];
  const decls = new Map();
  const classRoots = [];
  const elements = [];
  const calls = [];
  const assignments = [];
  // A legal redeclaration (`var`, a `var` over a parameter, a function) adds to the binding it redeclares.
  const declare = (scope, name, decl) => {
    if (!decls.has(scope)) decls.set(scope, new Map());
    const existing = decls.get(scope).get(name);
    if (!existing) {
      decls.get(scope).set(name, { file, values: [], ...decl });
      return;
    }
    existing.values.push(...(decl.values ?? []));
    if (decl.fn && (!existing.fn || (!existing.fn.body && decl.fn.body))) existing.fn = decl.fn;
    for (const key of ["prop", "param", "import"]) existing[key] ??= decl[key];
  };
  // A destructured name takes its default and the part of each initializer it selects; once a step cannot say which
  // part (see `pickStep`), the initializer stays unresolved through the rest of the nested pattern.
  const declarePattern = (scope, pattern, decl, resolved, unresolved = [], path = []) => {
    if (pattern.kind === SyntaxKind.Identifier) {
      declare(scope, pattern.text, decl(pattern, [...resolved, ...unresolved], path));
      return;
    }
    for (const element of pattern.elements) {
      if (!element.name) continue; // an array pattern's hole
      const step = selectionStep(pattern, element);
      const nextResolved = element.initializer ? [element.initializer] : [];
      const nextUnresolved = [...unresolved];
      for (const init of resolved) {
        const picked = pickStep(step, init);
        if (picked !== null) nextResolved.push(...picked);
        else nextUnresolved.push(init);
      }
      const nextPath = path === null || step === null ? null : [...path, step];
      declarePattern(scope, element.name, decl, nextResolved, nextUnresolved, nextPath);
    }
  };
  const visit = (node) => {
    switch (node.kind) {
      case SyntaxKind.ImportDeclaration: {
        const clause = node.importClause;
        const named = clause?.namedBindings?.kind === SyntaxKind.NamedImports ? clause.namedBindings.elements : [];
        const specifier = node.moduleSpecifier.text;
        const entry = {
          specifier,
          kind: "import",
          typeOnly: Boolean(clause?.isTypeOnly) || (clause !== undefined && !clause.name && named.length > 0 && named.every((n) => n.isTypeOnly)),
          defaultName: clause?.name?.text ?? null,
          namespaceName: clause?.namedBindings?.kind === SyntaxKind.NamespaceImport ? clause.namedBindings.name.text : null,
          named: named.map((n) => ({ imported: (n.propertyName ?? n.name).text, local: n.name.text })),
          sideEffect: clause === undefined,
        };
        imports.push(entry);
        if (entry.defaultName) declare(sourceFile, entry.defaultName, { import: { specifier, name: "default" } });
        for (const n of entry.named) declare(sourceFile, n.local, { import: { specifier, name: n.imported } });
        return;
      }
      case SyntaxKind.ExportDeclaration:
        if (node.moduleSpecifier) {
          const elements = node.exportClause?.kind === SyntaxKind.NamedExports ? node.exportClause.elements : [];
          imports.push({
            specifier: node.moduleSpecifier.text,
            kind: "export",
            typeOnly: Boolean(node.isTypeOnly) || (elements.length > 0 && elements.every((n) => n.isTypeOnly)),
            named: elements.map((n) => ({ imported: (n.propertyName ?? n.name).text, local: n.name.text })),
          });
        }
        return;
      case SyntaxKind.CallExpression: {
        const callee = node.expression;
        const dynamic = callee.kind === SyntaxKind.ImportKeyword || (callee.kind === SyntaxKind.Identifier && callee.text === "require");
        const specifier = dynamic ? staticSpecifier(node.arguments[0]) : null;
        if (specifier !== null) imports.push({ specifier, kind: "dynamic", typeOnly: false, named: [] });
        else if (callee.kind === SyntaxKind.Identifier) calls.push(node);
        break;
      }
      case SyntaxKind.VariableDeclaration: {
        const list = node.parent;
        // A catch clause's variable binds in the clause; a declaration list's by its keyword.
        const scope =
          list.kind === SyntaxKind.CatchClause
            ? list
            : (list.flags & (NodeFlags.Let | NodeFlags.Const)) !== 0
              ? scopeOf(list)
              : functionScopeOf(list);
        if (node.name.kind === SyntaxKind.Identifier) {
          declare(scope, node.name.text, {});
          if (node.initializer) assignments.push({ target: node.name, value: node.initializer });
        } else declarePattern(scope, node.name, (_, values) => ({ values }), node.initializer ? [node.initializer] : []);
        break;
      }
      case SyntaxKind.FunctionDeclaration:
        if (node.name) declare(scopeOf(node), node.name.text, { fn: node });
        break;
      case SyntaxKind.Parameter: {
        const fn = node.parent;
        const index = fn.parameters?.indexOf(node) ?? -1;
        // A parameter takes each call's argument at its index (`param`), narrowed by its destructured path. A
        // component's first parameter is its props: `props.tone` stands for the prop `tone`, a bare `props` for all.
        const defaults = node.initializer ? [node.initializer] : [];
        const rest = Boolean(node.dotDotDotToken);
        if (node.name.kind === SyntaxKind.Identifier) {
          const param = { fn, index, rest, path: rest ? null : [] };
          declare(fn, node.name.text, { param, values: defaults, ...(index === 0 ? { prop: { fn, name: ALL_PROPS } } : {}) });
        } else {
          declarePattern(fn, node.name, (_, values, path) => {
            const param = { fn, index, rest, path: rest ? null : path };
            if (index !== 0) return { param, values };
            const propName = !rest && path?.[0]?.kind === "prop" ? path[0].key : ALL_PROPS;
            return { param, values, prop: { fn, name: propName } };
          }, defaults);
        }
        break;
      }
      case SyntaxKind.BinaryExpression:
        if (node.operatorToken.kind === SyntaxKind.EqualsToken && node.left.kind === SyntaxKind.Identifier) {
          assignments.push({ target: node.left, value: node.right });
        }
        break;
      case SyntaxKind.JsxOpeningElement:
      case SyntaxKind.JsxSelfClosingElement:
        elements.push(node);
        break;
      case SyntaxKind.JsxAttribute:
        if (node.name.kind === SyntaxKind.Identifier && isClassName(node.name.text) && node.initializer) classRoots.push(node.initializer);
        break;
      case SyntaxKind.JsxSpreadAttribute:
        classRoots.push(node.expression);
        break;
      case SyntaxKind.PropertyAssignment: {
        const name = propertyName(node.name);
        if (name !== null && isClassName(name)) classRoots.push(node.initializer);
        break;
      }
      case SyntaxKind.StringLiteral:
      case SyntaxKind.NoSubstitutionTemplateLiteral:
        strings.push(node.text);
        break;
      case SyntaxKind.TemplateExpression:
        strings.push(templateText(node));
        break;
    }
    node.forEachChild(visit);
  };
  visit(sourceFile);
  const facts = { file, sourceFile, imports, strings, decls, classRoots, elements, calls };
  for (const { target, value } of assignments) resolveLocal(facts, target)?.values.push(value);
  return facts;
}

/** The binding a name sees in its own file, or null (a global). */
function resolveLocal(facts, identifier) {
  for (let scope = scopeOf(identifier); scope; scope = scopeOf(scope)) {
    const decl = facts.decls.get(scope)?.get(identifier.text);
    if (decl) return decl;
  }
  return null;
}

/**
 * Class texts of every file: its class roots, following each name to the values of the binding it sees, here and in
 * imported files. A local component's call-site prop is a class root only when the component can pass that prop to a
 * class (`<Box tone="w-[1px]" />` → `class={props.tone}`); its display props (`text="v2-[build-id]"`) are not. A local
 * function's call argument is one when its parameter reaches a class (`render(props.tone)` → `class={tone}`).
 */
function resolveClasses(facts, known) {
  // Function → the props it passes to a class (`ALL_PROPS` for all), and the argument selections it passes to one. Both
  // grow until no walk adds an entry.
  const flows = new Map();
  const argFlows = new Map();
  let grew = true;
  const addFlow = (fn, name) => {
    const entries = flows.get(fn) ?? new Set();
    if (entries.has(name)) return;
    entries.add(name);
    flows.set(fn, entries);
    grew = true;
  };
  const addArgFlow = (param) => {
    if (!param || param.index < 0) return;
    const rest = Boolean(param.rest);
    const path = !rest && param.path && param.path.length > 0 ? param.path : null;
    const key = rest ? `${param.index}:...` : path ? `${param.index}:${JSON.stringify(path)}` : `${param.index}:*`;
    const entries = argFlows.get(param.fn) ?? new Map();
    if (entries.has(key)) return;
    entries.set(key, { index: param.index, rest, path });
    argFlows.set(param.fn, entries);
    grew = true;
  };
  const flowsInto = (fn, name) => flows.get(fn)?.has(ALL_PROPS) || flows.get(fn)?.has(name);
  const localFunctions = (own, identifier) => {
    const decl = resolveLocal(own, identifier);
    if (!decl || decl.import) return [];
    return [decl.fn, ...decl.values].filter((node) => node && FUNCTION_KINDS.has(node.kind));
  };

  const walkFile = (file) => {
    const out = [];
    const followed = new Set();
    const valued = new Set();
    const exported = new Set();
    const visitValues = (decl) => {
      if (valued.has(decl)) return;
      valued.add(decl);
      for (const value of decl.values) collect(decl.file, value);
    };
    const visitDecl = (decl) => {
      if (followed.has(decl)) return;
      followed.add(decl);
      if (decl.prop) addFlow(decl.prop.fn, decl.prop.name);
      addArgFlow(decl.param);
      visitValues(decl);
      if (decl.import) {
        const target = resolveModule(decl.file, decl.import.specifier, known);
        if (target && facts.has(target)) visitExport(target, decl.import.name);
      }
    };
    const visitExport = (at, name) => {
      const key = `${at}\0${name}`;
      if (exported.has(key)) return;
      exported.add(key);
      const here = facts.get(at);
      const top = here.decls.get(here.sourceFile)?.get(name);
      if (top) visitDecl(top);
      for (const entry of here.imports) {
        if (entry.kind !== "export") continue;
        const match = entry.named.find((n) => n.local === name);
        const from = resolveModule(at, entry.specifier, known);
        if (from && facts.has(from) && (match || entry.named.length === 0)) visitExport(from, match ? match.imported : name);
      }
    };
    const collect = (at, node) => {
      switch (node.kind) {
        case SyntaxKind.StringLiteral:
        case SyntaxKind.NoSubstitutionTemplateLiteral:
          out.push(node.text);
          return;
        case SyntaxKind.TemplateExpression:
          out.push(templateText(node));
          break;
        case SyntaxKind.Identifier: {
          const decl = resolveLocal(facts.get(at), node);
          if (decl) visitDecl(decl);
          return;
        }
        case SyntaxKind.PropertyAccessExpression: {
          // `props.tone` reads the prop `tone`, the call's argument at that member and any value assigned to `props`;
          // a member name is never a binding of its own.
          const decl = node.expression.kind === SyntaxKind.Identifier ? resolveLocal(facts.get(at), node.expression) : null;
          if (decl?.prop?.name === ALL_PROPS || decl?.param) {
            if (decl.prop) addFlow(decl.prop.fn, decl.prop.name === ALL_PROPS ? node.name.text : decl.prop.name);
            if (decl.param) {
              const path = decl.param.path ? [...decl.param.path, { kind: "prop", key: node.name.text }] : null;
              addArgFlow({ ...decl.param, path });
            }
            visitValues(decl);
          } else collect(at, node.expression);
          return;
        }
        case SyntaxKind.PropertyAssignment:
          // A quoted or computed key can be a class (`cn({ "w-[1px]": on })`); a bare key names no binding.
          if (node.name.kind !== SyntaxKind.Identifier) collect(at, node.name);
          collect(at, node.initializer);
          return;
        case SyntaxKind.Parameter:
        case SyntaxKind.VariableDeclaration:
        case SyntaxKind.BindingElement:
          // A declared name is not a read of it; only its default or initializer is.
          if (node.initializer) collect(at, node.initializer);
          return;
        case SyntaxKind.FunctionDeclaration:
        case SyntaxKind.FunctionExpression:
        case SyntaxKind.ArrowFunction:
          if (node.body) collect(at, node.body);
          return;
      }
      node.forEachChild((child) => collect(at, child));
    };
    const own = facts.get(file);
    const read = new Set();
    const readRoot = (root) => {
      if (read.has(root)) return;
      read.add(root);
      collect(file, root);
    };
    own.classRoots.forEach(readRoot);
    for (let before = -1; before !== read.size; ) {
      before = read.size;
      for (const call of own.calls) {
        for (const fn of localFunctions(own, call.expression)) {
          for (const { index, rest, path } of argFlows.get(fn)?.values() ?? []) {
            if (rest) {
              for (const arg of call.arguments.slice(index)) readRoot(arg);
              continue;
            }
            const spreads = call.arguments.slice(0, index + 1).filter((arg) => arg.kind === SyntaxKind.SpreadElement);
            if (spreads.length > 0) {
              spreads.forEach(readRoot);
              if (call.arguments[index]) readRoot(call.arguments[index]);
            } else if (call.arguments[index]) {
              for (const value of pickPath(path, call.arguments[index])) readRoot(value);
            }
          }
        }
      }
      for (const element of own.elements) {
        if (element.tagName.kind !== SyntaxKind.Identifier) continue;
        const components = localFunctions(own, element.tagName);
        for (const attribute of element.attributes.properties) {
          if (attribute.kind !== SyntaxKind.JsxAttribute || !attribute.initializer) continue;
          const name = propertyName(attribute.name);
          if (components.some((fn) => flowsInto(fn, name))) readRoot(attribute.initializer);
        }
      }
    }
    return out;
  };

  let classes;
  while (grew) {
    grew = false;
    classes = new Map([...facts.keys()].map((file) => [file, walkFile(file)]));
  }
  return classes;
}

/**
 * Parses TSX sources (path → text) with TypeScript's parser in one session; returns path → facts. The sources are
 * written to a temporary project, so the parser reads real paths on every platform.
 */
export async function parseSources(sources) {
  const files = Object.keys(sources);
  const dir = mkdtempSync(join(tmpdir(), "rh-check-ui-"));
  const api = new API({ cwd: dir });
  try {
    for (const file of files) {
      mkdirSync(join(dir, dirname(file)), { recursive: true });
      writeFileSync(join(dir, file), sources[file]);
    }
    const config = { compilerOptions: { jsx: "preserve", noLib: true, noResolve: true, types: [] }, files };
    writeFileSync(join(dir, "tsconfig.json"), JSON.stringify(config));
    const snapshot = await api.updateSnapshot({ openProjects: [join(dir, "tsconfig.json")] });
    const [project] = snapshot.getProjects();
    const parsed = (await project.program.getSourceFileNames()).map((name) => name.replaceAll("\\", "/"));
    const facts = new Map();
    for (const file of files) {
      const name = parsed.find((entry) => entry.endsWith(`/${file}`));
      const sourceFile = name === undefined ? undefined : await project.program.getSourceFile(name);
      if (!sourceFile) throw new Error(`${file}: TypeScript returned no syntax tree`);
      facts.set(file, sourceFacts(sourceFile, file));
    }
    return facts;
  } finally {
    await api.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

function importsDisallowedNshBase({ imports }) {
  return imports.some((entry) => {
    if (entry.specifier !== "nsh/base" && !entry.specifier.startsWith("nsh/base/")) return false;
    if (entry.kind !== "import" || entry.specifier !== "nsh/base" || entry.sideEffect) return true;
    if (entry.defaultName || entry.namespaceName) return true;
    return entry.named.some((name) => name.imported !== "TitleBar");
  });
}

const RULES = [
  { name: "imports a control from nsh/base", test: importsDisallowedNshBase },
  { name: "imports app/legacy-ui", test: ({ imports }) => imports.some((entry) => LEGACY_UI.test(entry.specifier)) },
  {
    name: "writes an arbitrary [...] class",
    test: ({ classes }) => classes.some((text) => text.split(/\s+/).some((token) => ARBITRARY_CLASS.test(token))),
  },
  {
    name: "writes a hex or rgb() color literal",
    test: ({ strings }) => strings.some((text) => HEX_LITERAL.test(text) || hasRgbColor(text)),
  },
];

function fileViolations(facts, classes) {
  return RULES.filter((rule) => rule.test({ ...facts, classes })).map((rule) => rule.name);
}

/** The single-file rules a screen source breaks. */
export async function ruleViolations(src) {
  const file = "app/screen.tsx";
  const facts = await parseSources({ [file]: src });
  return fileViolations(facts.get(file), resolveClasses(facts, new Set([file])).get(file));
}

function resolveModule(from, specifier, known) {
  if (!specifier.startsWith(".")) return null;
  const target = posix.normalize(posix.join(posix.dirname(from), specifier));
  return ["", ".tsx", ".ts", "/index.tsx", "/index.ts"].map((ext) => target + ext).find((path) => known.has(path)) ?? null;
}

/**
 * Legacy taint: a module that value-imports app/legacy-ui (static, `import()` or `require()`), or imports, re-exports
 * or `export *`s from a tainted module, over relative imports. Type-only imports carry no code. The kit stops it.
 * Returns module → the import chain that taints it.
 */
function legacyTaint(facts, known) {
  const edges = new Map();
  for (const [file, own] of facts) {
    if (file.startsWith(KIT_DIR)) continue;
    edges.set(file, own.imports.filter((entry) => !entry.typeOnly).flatMap((entry) => {
      if (LEGACY_UI.test(entry.specifier)) return [{ legacyUi: true }];
      const target = resolveModule(file, entry.specifier, known);
      return target && !target.startsWith(KIT_DIR) ? [{ target }] : [];
    }));
  }
  const chains = new Map();
  for (const [file, out] of edges) {
    if (out.some((edge) => edge.legacyUi)) chains.set(file, ["app/legacy-ui"]);
  }
  for (let grew = true; grew; ) {
    grew = false;
    for (const [file, out] of edges) {
      if (chains.has(file)) continue;
      const via = out.find((edge) => edge.target && chains.has(edge.target));
      if (via) {
        chains.set(file, [via.target, ...chains.get(via.target)]);
        grew = true;
      }
    }
  }
  return chains;
}

function moduleFiles(dir) {
  return readdirSync(join(ROOT, dir)).flatMap((name) => {
    const path = posix.join(dir, name);
    if (statSync(join(ROOT, path)).isDirectory()) return moduleFiles(path);
    return /\.tsx?$/.test(name) && !/\.test\.tsx?$|\.d\.ts$/.test(name) ? [path] : [];
  });
}

function isScreen(file) {
  return SCREEN_DIRS.some((dir) => file.startsWith(`${dir}/`));
}

export function listScreenFiles() {
  return moduleFiles("app").filter(isScreen).sort();
}

// The app's modules the taint can pass through: all but tests and the kit.
function readModules() {
  const files = moduleFiles("app").filter((file) => !file.startsWith(KIT_DIR));
  return Object.fromEntries(files.map((file) => [file, readFileSync(join(ROOT, file), "utf8")]));
}

/** The layering failures of the screens among `sources` (path → source; default: the app's modules). */
export async function layeringFailures(sources = readModules()) {
  const known = new Set(Object.keys(sources));
  const facts = await parseSources(sources);
  const classes = resolveClasses(facts, known);
  const taint = legacyTaint(facts, known);
  const failures = [];
  for (const file of [...known].filter(isScreen).sort()) {
    const broken = fileViolations(facts.get(file), classes.get(file));
    if (taint.has(file)) broken.push(`imports legacy code: ${[file, ...taint.get(file)].join(" → ")}`);
    if (broken.length > 0) failures.push(`${file}: ${broken.join("; ")} (compose app/ui instead)`);
  }
  return failures;
}

export function iconCopies() {
  const lucide = dirname(createRequire(import.meta.url).resolve("lucide-static/package.json"));
  const names = readdirSync(ICONS_DIR).filter((name) => name.endsWith(".svg"));
  return [
    { file: "LICENSE", source: join(lucide, "LICENSE") },
    ...names.map((name) => ({ file: name, source: join(lucide, "icons", name) })),
  ].map(({ file, source }) => ({
    file,
    vendored: readFileSync(join(ICONS_DIR, file), "utf8"),
    upstream: readFileSync(source, "utf8"),
  }));
}

if (import.meta.main) {
  const stale = iconCopies().filter((copy) => copy.vendored !== copy.upstream);
  if (process.argv.includes("--sync-icons")) {
    for (const copy of stale) writeFileSync(join(ICONS_DIR, copy.file), copy.upstream);
    console.log(`${stale.length} icon file(s) refreshed`);
    process.exit(0);
  }
  const failures = [
    ...stale.map((copy) => `assets/icons/${copy.file}: differs from lucide-static; run bun run icons:sync`),
    ...(await layeringFailures()),
  ];
  if (failures.length > 0) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
  console.log("ui check passed");
}
