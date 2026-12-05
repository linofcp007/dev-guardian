/**
 * -08 (3.22.0): `dev-guardian scan --diff-base main` — dev-spec-driven's finish gate, as its launcher runs it — on a
 * change that shares no commit with its base, in a clone that is not shallow (`git checkout --orphan`, one command):
 * a gating gap (tool `git`, kind `no_merge_base`, exit 2), in place of the shallow clone's note — the diff passes read no
 * change there and the baseline at the merge base cannot be read, so the branch's own baseline entries, directives and
 * deleted tests would stand unjudged. A shallow clone keeps its note and its own history gap; a branch off the base is
 * unchanged.
 *
 * The real CLI with the real scanners, git isolated (`helpers/diffBaseRepo.ts`). Unit rows: `unit/ci/gateNoMergeBase.test.ts`.
 */

import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { RUN_REAL } from '../helpers/ciRefGate.js';
import { blockingOf, CLEAN_JS, diffBaseRepo, EMPTY_BASELINE, EVAL_JS, RUN_TIMEOUT_MS, type DiffBaseRepo, type Verdict } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 4 * RUN_TIMEOUT_MS, hookTimeout: 4 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);

const TEST = "const add = (a, b) => a + b;\n\ndescribe('add', () => {\n  it('adds', () => {\n    expect(add(1, 1)).toBe(2);\n  });\n});\n";
// No merge of main into it: git refuses one of unrelated histories (3.22.0 cross-plugin review).
const REMEDY =
  'Base the change on main — rebase it onto main (or re-create the branch from main) — or name the commit it was made from in --diff-base, and rerun.';
// Beside the gap, never the shallow clone's baseline note and its fetch remedy (the gap says the clone is not shallow).
const noShallowNote = (v: Verdict): void => {
  expect(v.coverage_notes.filter((n) => n.startsWith('baseline at the merge base'))).toEqual([]);
  expect(v.coverage_gap_details.filter((d) => /unshallow|shallow fetch/.test(`${d.detail} ${d.remedy}`))).toEqual([]);
};
const DETAIL =
  'git: no_merge_base: no merge base of main and HEAD, and this clone is not shallow: the change shares no commit with its ' +
  'base (an orphan branch, or a base from another history) — nothing was judged against the base';

const noMergeBase = (v: Verdict): Verdict['coverage_gap_details'] => v.coverage_gap_details.filter((d) => d.kind === 'no_merge_base');

describe.skipIf(!RUN_REAL)('-08: no merge base in a clone that is not shallow is a gap (real CLI, real scanners)', () => {
  let r: DiffBaseRepo;

  beforeAll(() => {
    r = diffBaseRepo('ci-no-merge-base-');
    r.write('src/app.js', CLEAN_JS);
    r.write('test/add.test.js', TEST);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
  });

  it('an orphan branch that records its own baseline: exit 2, the git gap, gating — the finding its baseline accepts stays accepted', () => {
    r.git('checkout', '-q', '--orphan', 'o1', 'main');
    r.write('src/new.js', EVAL_JS);
    r.commit('o1: run');
    r.baselineUpdate();
    r.commit('o1: baseline');
    expect(() => r.git('merge-base', 'main', 'HEAD')).toThrow();
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(2);
    expect(blockingOf(report)).toEqual([]);
    expect(noMergeBase(report)).toEqual([{ tool: 'git', kind: 'no_merge_base', gating: true, detail: DETAIL, remedy: REMEDY }]);
    noShallowNote(report);
  });

  it('an orphan branch with no baseline that deletes a test: the same gap — the check does not wait for a baseline', () => {
    r.git('checkout', '-q', '--orphan', 'o2', 'main');
    // An orphan's index holds main's files as staged additions: removed with -f.
    r.git('rm', '-q', '-f', '.guardian/baseline.json', 'test/add.test.js');
    r.commit('o2: no baseline, no test');
    expect(r.git('ls-files')).not.toMatch(/baseline\.json|add\.test\.js/);
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(2);
    expect(noMergeBase(report).map((d) => [d.kind, d.gating, d.remedy])).toEqual([['no_merge_base', true, REMEDY]]);
    noShallowNote(report);
  });

  it('control: a branch off main — no such gap, the gate as before (its finding blocks)', () => {
    r.git('switch', '-q', '-c', 'n1', 'main');
    r.write('src/more.js', EVAL_JS);
    r.commit('n1: more');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/more.js']);
    expect(noMergeBase(report)).toEqual([]);
    expect(report.baseline_source.merge_base?.commit).toBe(r.git('merge-base', 'main', 'HEAD'));
  });

  it("control: a shallow clone with no merge base — no such gap; the baseline's note and the history's own gap, as before", () => {
    const s = diffBaseRepo('ci-no-merge-base-shallow-', ['--depth', '1', '--branch', 'n1', pathToFileURL(r.dir).href]);
    s.git('fetch', '-q', '--depth', '1', 'origin', 'main:main');
    expect(s.git('rev-parse', '--is-shallow-repository')).toBe('true');
    const { status, report } = s.scan('--diff-base', 'main');
    // n1's finding blocks (exit 1 outranks the history's gap, exit 2).
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/more.js']);
    expect(noMergeBase(report)).toEqual([]);
    const gating = report.coverage_gap_details.filter((d) => d.gating);
    expect(gating.length).toBeGreaterThan(0);
    for (const g of gating) expect(g.remedy).toMatch(/^Fetch the whole history/);
    expect(report.coverage_notes).toContain(
      "baseline at the merge base: no merge base of main and HEAD in this clone (a shallow fetch?) — only the scanned tree's .guardian/baseline.json was applied",
    );
  });
});
