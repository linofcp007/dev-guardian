/**
 * dev-guardian's own settings are not inherited by a test run (3.21.1).
 *
 * The shell that starts vitest may carry them: the owner's Claude Code
 * settings put `GUARDIAN_PULL_REQUESTS=off` in every Bash child, and then
 * `init_project` installs no `renovate.json` and `create_fix_pr` refuses
 * `apply: true` — four rows that never set the variable failed (main too).
 * `GUARDIAN_HOOKS=off`, `GUARDIAN_PKG_VET=0`, a `GUARDIAN_DATA_DIR` or a
 * `GUARDIAN_RETENTION_SCANS` would bend other rows the same way.
 *
 * The rule is a property, not a list: a `GUARDIAN_*` variable the shipped code
 * spells (`mcp/src`, `hooks`, `cli`) is a setting of the product, and the run
 * starts without it; a row that needs one sets it itself (`vi.stubEnv`, or
 * the environment it hands a child) — a test seam the shipped code reads
 * (`GUARDIAN_CI_INIT_PIN_SHA`) included. The test suite's own switches stay,
 * since no shipped code spells them: `GUARDIAN_TEST_*`, `GUARDIAN_REQUIRE_*`,
 * `GUARDIAN_PERF_STRICT`, the ablation corpora. The global setup
 * (`test/setup/inheritedEnv.ts`) applies it in the main process before any
 * worker starts: workers and every process a test spawns inherit the result,
 * and the config's own `env` (`GUARDIAN_OFFLINE: '1'`) is applied in each
 * worker after it.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { MCP_ROOT } from './tsxNode.js';

/** The shipped code, relative to the repository root. */
const PRODUCT_DIRS = ['mcp/src', 'hooks', 'cli'];

function sourcesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const child = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourcesUnder(child));
    else if (/\.(ts|mjs|js|cjs)$/.test(entry.name)) out.push(child);
  }
  return out;
}

/** Every `GUARDIAN_*` name the shipped code spells, upper-case. */
export function productVariableNames(): Set<string> {
  const names = new Set<string>();
  for (const file of PRODUCT_DIRS.flatMap((d) => sourcesUnder(join(MCP_ROOT, '..', d)))) {
    for (const m of readFileSync(file, 'utf8').matchAll(/(?<![A-Z0-9_])GUARDIAN_[A-Z0-9_]*[A-Z0-9]/g)) names.add(m[0]);
  }
  return names;
}

/**
 * Whether a run keeps the inherited variable `name`: any name the shipped
 * code does not spell. Compared upper-case: Windows reads a variable whatever
 * the case it was set in.
 */
export function keepsInherited(name: string, product: ReadonlySet<string>): boolean {
  return !product.has(name.toUpperCase());
}

/** Deletes from `env` every variable a run does not keep ({@link keepsInherited}); the names deleted, sorted. */
export function dropInheritedProductVariables(env: NodeJS.ProcessEnv, product: ReadonlySet<string> = productVariableNames()): string[] {
  const dropped = Object.keys(env).filter((k) => !keepsInherited(k, product));
  for (const k of dropped) delete env[k];
  return dropped.sort();
}
