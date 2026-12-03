/**
 * The run does not inherit dev-guardian's own settings from the shell
 * (`test/helpers/inheritedEnv.ts`, 3.21.1): with `GUARDIAN_PULL_REQUESTS=off`
 * in the owner's environment, three `init_project` rows and `create_fix_pr`'s
 * T-04 failed — on main too.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { dropInheritedProductVariables, keepsInherited, productVariableNames } from '../../helpers/inheritedEnv.js';
import { MCP_ROOT } from '../../helpers/tsxNode.js';

const product = productVariableNames();

/** The backticked `GUARDIAN_*` names of a `## ` section of docs/env.md. */
function envSection(heading: string): string[] {
  const doc = readFileSync(join(MCP_ROOT, '..', 'docs', 'env.md'), 'utf8').replace(/\r\n/g, '\n');
  const at = doc.indexOf(`\n## ${heading}\n`);
  expect(at, heading).toBeGreaterThan(-1);
  const rest = doc.slice(at + heading.length + 5);
  const end = rest.search(/^## /m);
  const body = end === -1 ? rest : rest.slice(0, end);
  return [...new Set([...body.matchAll(/`(GUARDIAN_[A-Z0-9_]*[A-Z0-9])`/g)].map((m) => m[1] ?? ''))];
}

describe("the shell's dev-guardian settings are not inherited by a test run (3.21.1)", () => {
  it('H1 every variable docs/env.md lists as read at runtime or set by dev-guardian is dropped', () => {
    const runtime = [...envSection('Runtime'), ...envSection('Set by dev-guardian, not by you')];
    expect(runtime).toContain('GUARDIAN_PULL_REQUESTS');
    expect(runtime.length).toBeGreaterThan(15);
    expect(runtime.filter((n) => keepsInherited(n, product))).toEqual([]);
  });

  it("H2 a shell's settings go, the suite's own switches and everything else stay", () => {
    const env: NodeJS.ProcessEnv = {
      GUARDIAN_PULL_REQUESTS: 'off',
      GUARDIAN_HOOKS: 'off',
      GUARDIAN_PKG_VET: '0',
      GUARDIAN_RETENTION_SCANS: '1',
      GUARDIAN_ENGINE_LOAD_DEADLINE_MS: '1000',
      GUARDIAN_REQUIRE_SEMGREP: '1',
      GUARDIAN_TEST_LIVE_CVE_INTEL: '1',
      GUARDIAN_PERF_STRICT: '1',
      PATH: 'p',
      CI: 'true',
    };
    expect(dropInheritedProductVariables(env, product)).toEqual([
      'GUARDIAN_ENGINE_LOAD_DEADLINE_MS',
      'GUARDIAN_HOOKS',
      'GUARDIAN_PKG_VET',
      'GUARDIAN_PULL_REQUESTS',
      'GUARDIAN_RETENTION_SCANS',
    ]);
    expect(env).toEqual({ GUARDIAN_REQUIRE_SEMGREP: '1', GUARDIAN_TEST_LIVE_CVE_INTEL: '1', GUARDIAN_PERF_STRICT: '1', PATH: 'p', CI: 'true' });
  });

  it('H3 a setting spelled in another case goes too: Windows reads it whatever its case', () => {
    const env: NodeJS.ProcessEnv = { guardian_pull_requests: 'off', Guardian_Hooks: 'off' };
    expect(dropInheritedProductVariables(env, product)).toEqual(['Guardian_Hooks', 'guardian_pull_requests']);
    expect(env).toEqual({});
  });

  it('H4 this worker inherited none of them (a row that needs one sets it itself)', () => {
    const left = Object.keys(process.env).filter((k) => !keepsInherited(k, product));
    // The config's own `env` (GUARDIAN_OFFLINE) and the global setup's data directory are the run's, set after the drop.
    expect(left.filter((k) => !['GUARDIAN_OFFLINE', 'GUARDIAN_DATA_DIR'].includes(k.toUpperCase()))).toEqual([]);
    expect(process.env['GUARDIAN_PULL_REQUESTS']).toBeUndefined();
  });
});
