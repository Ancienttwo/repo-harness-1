import { ARCHCONTEXT_NODE_RANGE, productVersionManifest } from 'archctx-contracts';
import { ARCHITECTURE_CONTRACT_VERSION, type ArchitectureSetupPort, type ManagedArchctxReadback } from '../../core/architecture/contracts';
import { archctxCapabilities, inspectArchitectureProjectionReadiness } from '../../effects/architecture/archctx-provider';
import { architectureModelReady } from '../../effects/architecture/architecture-read';
import { readGlobalArchitectureConfiguration } from '../../effects/architecture/projection-config';
import { ARCHCTX_PACKAGES } from '../installer/install-profile';
import { ensureGlobalArchitectureProjection } from './architecture-configuration';
import { findInstalledPackageRoot, readPackageManifest, recordValue } from './global-runtime';

function readManagedPackages(globalPackageRoot: string, cwd: string, env: NodeJS.ProcessEnv): ManagedArchctxReadback {
  const dependencies = recordValue(readPackageManifest(globalPackageRoot).dependencies);
  const versions: string[] = [];
  for (const packageName of ARCHCTX_PACKAGES) {
    const expected = dependencies[packageName];
    if (typeof expected !== 'string') {
      return { status: 'package-mismatch', detail: `installed repo-harness does not declare mandatory dependency ${packageName}` };
    }
    const packageRoot = findInstalledPackageRoot(globalPackageRoot, packageName);
    if (packageRoot === null) {
      return { status: 'package-mismatch', detail: `mandatory dependency is missing: ${packageName}@${expected}` };
    }
    const actual = readPackageManifest(packageRoot).version;
    if (actual !== expected) {
      return { status: 'package-mismatch', detail: `mandatory dependency mismatch: expected ${packageName}@${expected}, got ${String(actual)}` };
    }
    versions.push(`${packageName}@${actual}`);
  }

  const archctxRoot = findInstalledPackageRoot(globalPackageRoot, 'archctx')!;
  const archctx = readPackageManifest(archctxRoot);
  const nodeRange = recordValue(archctx.engines).node;
  if (nodeRange !== ARCHCONTEXT_NODE_RANGE) {
    return { status: 'package-mismatch', detail: `archctx Node runtime contract mismatch: expected ${ARCHCONTEXT_NODE_RANGE}, got ${String(nodeRange)}` };
  }
  const codeFacts = productVersionManifest().runtime.codeFacts;
  if (codeFacts.provider !== 'builtin' || !Number.isInteger(codeFacts.extractionVersion) || codeFacts.extractionVersion < 1) {
    return { status: 'package-mismatch', detail: `archctx code-facts manifest contract mismatch: provider=${String(codeFacts.provider)}, extractionVersion=${String(codeFacts.extractionVersion)}` };
  }
  const grammarPkg = codeFacts.grammars.packageName;
  const declaredGrammar = recordValue(archctx.dependencies)[grammarPkg];
  if (typeof declaredGrammar !== 'string' || declaredGrammar !== codeFacts.grammars.version) {
    return { status: 'package-mismatch', detail: `archctx grammar contract mismatch: expected ${grammarPkg}@${codeFacts.grammars.version}, got ${String(declaredGrammar)}` };
  }
  const grammarRoot = findInstalledPackageRoot(archctxRoot, grammarPkg);
  const actualGrammar = grammarRoot === null ? null : readPackageManifest(grammarRoot).version;
  if (actualGrammar !== declaredGrammar) {
    return { status: 'package-mismatch', detail: `archctx package-local grammar mismatch: expected ${grammarPkg}@${declaredGrammar}, got ${String(actualGrammar)}` };
  }

  try {
    archctxCapabilities(cwd, {
      consumerRoot: globalPackageRoot,
      env,
      policy: { provider: 'archctx', applyMode: 'manual', requiredVersion: String(dependencies.archctx), timeoutMs: 10_000 },
    }, archctxRoot);
  } catch (error) {
    return { status: 'runtime-mismatch', detail: error instanceof Error ? error.message : String(error) };
  }
  versions.push(`${grammarPkg}@${actualGrammar}`, `node=${ARCHCONTEXT_NODE_RANGE}`);
  return { status: 'ready', versions };
}

/** The setup provider that only the CLI root registers, and only when the architecture plugin is selected. */
export const ARCHITECTURE_SETUP_PROVIDER: ArchitectureSetupPort = {
  contractVersion: ARCHITECTURE_CONTRACT_VERSION,
  readManagedPackages,
  ensureGlobalConfiguration: ensureGlobalArchitectureProjection,
  readiness: (repoRoot, env) => inspectArchitectureProjectionReadiness(repoRoot, architectureModelReady, { env }),
  configuration: (env) => {
    const { path, initialized } = readGlobalArchitectureConfiguration(env);
    return { scope: 'global', path, initialized };
  },
};
