/**
 * HD-1's regression cases (3.21.0): `dev-guardian scan --diff-base main`, as dev-spec-driven's finish launcher runs it,
 * reads `.guardian/baseline.json` at the merge base too — and what the base already accepted stays accepted:
 *
 *   - case 2: the baseline recorded on the base before the change accepts its old debt;
 *   - case 4: a change that fixes a finding and records the baseline again (an entry removed) — the tree's reading;
 *   - case 5: a change that renames a file with a baselined finding and records the baseline again — the merge base's
 *     reading matches it through the renames since the merge base;
 *   - C7: a secret the change adds blocks (the control), and still blocks once the change records it in its baseline
 *     — a credential is a group of its own, never traded for another.
 *
 * Real scanners, a real subprocess; git isolated in every repository and in the CLI's environment
 * (`helpers/diffBaseRepo.ts`). The accepts a change adds, the limits and the one merge base:
 * `ciDiffBaseAccepts.test.ts`.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { GITLEAKS_INSTALLED, RUN_REAL } from '../helpers/ciRefGate.js';
import { blockingOf, CLEAN_JS, diffBaseRepo, EMPTY_BASELINE, RUN_TIMEOUT_MS, secretJs, type DiffBaseRepo } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 3 * RUN_TIMEOUT_MS, hookTimeout: 3 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);

const REQUIRE_GITLEAKS = process.env['GUARDIAN_REQUIRE_GITLEAKS'] === '1';
/** Two findings of the eval rule, on lines of their own text. */
const OLD_DEBT = 'export function a(input) {\n  return eval(input);\n}\nexport function b(text) {\n  return eval(text);\n}\n';

describe.skipIf(!RUN_REAL)('what the base already accepted stays accepted (real scanners)', () => {
  let r: DiffBaseRepo;

  beforeAll(() => {
    r = diffBaseRepo('ci-accepts-cases-');
    r.write('src/old.js', OLD_DEBT);
    r.commit('base: old debt');
    r.baselineUpdate();
    expect((JSON.parse(r.read('.guardian/baseline.json')) as { entries: unknown[] }).entries).toHaveLength(2);
    r.commit('base: the baseline, before any feature');
  });

  it('case 2: the baseline recorded on the base accepts its old debt — exit 0, nothing not applied', () => {
    r.git('switch', '-q', '-c', 'c2', 'main');
    r.write('src/clean.js', CLEAN_JS);
    r.commit('c2');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(0);
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: r.git('merge-base', 'main', 'HEAD'), present: true, not_applied: 0 });
  });

  it('case 4: one finding fixed, the baseline recorded again without it — the other still accepted by both, exit 0', () => {
    r.git('switch', '-q', '-c', 'c4', 'main');
    r.write('src/old.js', OLD_DEBT.replace('return eval(input);', 'return JSON.parse(input);'));
    r.commit('c4: fix a');
    r.baselineUpdate();
    expect((JSON.parse(r.read('.guardian/baseline.json')) as { entries: unknown[] }).entries).toHaveLength(1);
    r.commit('c4: the baseline again');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(0);
    expect(report.new_findings_count).toBe(0);
    expect(report.baseline_source.merge_base?.not_applied).toBe(0);
  });

  it('case 5: the file renamed and the baseline recorded again — the merge base reads its entries through the renames, exit 0', () => {
    r.git('switch', '-q', '-c', 'c5', 'main');
    r.git('mv', 'src/old.js', 'src/moved.js');
    r.commit('c5: rename');
    r.baselineUpdate();
    r.commit('c5: the baseline again, under the new path');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(0);
    expect(report.new_findings_count).toBe(0);
    expect(report.baseline_source.merge_base).toMatchObject({ present: true, not_applied: 0 });
  });
});

describe.skipIf(!RUN_REAL)("a taint-incomplete file the change adds, recorded by the change's own baseline update (real scanners)", () => {
  /** The taint rule: request data reaching `exec`. */
  const TAINT_RULE =
    'rules:\n  - id: dg321-exec-taint\n    mode: taint\n    languages: [javascript]\n    severity: ERROR\n    message: request data reaches exec\n' +
    '    pattern-sources:\n      - pattern: $REQ.query.$X\n    pattern-sinks:\n      - pattern: exec(...)\n';
  /** `heavy`, whose taint analysis Semgrep always gives up on (a chain of links written backwards: ciTaintIncomplete.test.ts), and `plain`, a finding. */
  const heavy = (links: number): string => {
    const lines = ["const { exec } = require('child_process');", 'function heavy(req, n) {', '  let a0 = req.query.cmd;'];
    for (let i = 1; i <= links; i++) lines.push(`  let a${i} = '';`);
    lines.push('  while (n-- > 0) {');
    for (let i = links; i >= 1; i--) lines.push(`    a${i} = a${i - 1} + '';`);
    lines.push('  }', `  exec(a${links});`, '}', 'function plain(req) {', '  exec(req.query.other);', '}', 'module.exports = { heavy, plain };');
    return `${lines.join('\n')}\n`;
  };

  it("the merge base has no record of it: its record relaxes nothing there — the finding blocks", () => {
    const r = diffBaseRepo('ci-accepts-taint-');
    r.write('.semgrep.yml', TAINT_RULE);
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/heavy.js', heavy(1500));
    r.commit('feature: heavy');
    r.baselineUpdate();
    // The premise: the change's baseline accepts the finding AND records the file as taint-incomplete.
    const tree = JSON.parse(r.read('.guardian/baseline.json')) as { entries: unknown[]; taint_incomplete?: Array<{ file: string }> };
    expect(tree.entries.length).toBeGreaterThan(0);
    expect(tree.taint_incomplete?.map((t) => t.file)).toEqual(['src/heavy.js']);
    r.commit('feature: the baseline');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toContain('dg321-exec-taint src/heavy.js');
    expect(report.baseline_source.merge_base?.not_applied).toBeGreaterThanOrEqual(1);
  });
});

describe.skipIf(!RUN_REAL || !(GITLEAKS_INSTALLED || REQUIRE_GITLEAKS))('C7: a secret the change adds (real scanners, gitleaks)', () => {
  let r: DiffBaseRepo;

  beforeAll(() => {
    r = diffBaseRepo('ci-accepts-secret-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
  });

  it('control: the secret blocks', () => {
    r.git('switch', '-q', '-c', 'c7', 'main');
    r.write('src/config.js', secretJs('c7'));
    r.commit('c7: config');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toContain('generic-api-key src/config.js');
  });

  it('recorded in the baseline the change commits: still blocking, not applied', () => {
    r.git('switch', '-q', '-c', 'c7b', 'main');
    r.write('src/config.js', secretJs('c7b'));
    r.commit('c7b: config');
    r.baselineUpdate();
    r.commit('c7b: the baseline');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toContain('generic-api-key src/config.js');
    expect(report.baseline_source.merge_base?.not_applied).toBeGreaterThanOrEqual(1);
  });
});
