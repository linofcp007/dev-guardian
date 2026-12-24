/**
 * A diff cannot gate itself (3.21.0): `dev-guardian scan --diff-base <ref>` — dev-spec-driven's finish gate, as its
 * launcher runs it (`--fail-on high --format json --local-only --diff-base main`, no `--baseline-ref`) — as a REAL
 * SUBPROCESS with the real scanners, on repositories whose change adds an accept of its own:
 *
 *   - HD-1: a `.guardian/baseline.json` entry the change adds (its `baseline update` on the branch) is read against the
 *     baseline at the merge base too — not applied, the finding blocks (`baseline_source.merge_base.not_applied`);
 *   - HD-1b: a `semgrep.accept_timeouts` file the change edits, the acceptance re-committed after it: judged against the
 *     merge base as well — exit 2, `accepted_file_changed`;
 *   - one reader of "the base" (INTEGRATION §5.3): on a branch behind main, after the remedy merge and on a criss-cross
 *     history, the merge base the verdict names is `git merge-base main HEAD` and the one the diff passes name; main's
 *     later entry is not applied before the merge and is after it; `--baseline-ref` keeps the ref's baseline alone;
 *   - the limits: no merge base in a shallow clone is the tree's reading and a note; the first baseline recorded on the
 *     branch makes every finding new.
 *
 * git is isolated in every repository and in the CLI's environment (`helpers/diffBaseRepo.ts`). The regression cases
 * (the baseline recorded on the base, a fix, a rename, a secret): `ciDiffBaseAcceptsCases.test.ts`.
 */

import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { REQUIRE_SEMGREP, RUN_REAL } from '../helpers/ciRefGate.js';
import { blockingOf, CLEAN_JS, diffBaseRepo, EMPTY_BASELINE, EVAL_JS, EVAL_RULE, RUN_TIMEOUT_MS, withRepoEnv, type DiffBaseRepo, type Verdict } from '../helpers/diffBaseRepo.js';
import { gitAtLeast } from '../helpers/gitVersion.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';
import { runDeferralCheck, runSuppressionCheck, runTestIntegrityCheck } from '../../src/testintegrity/gitChanges.js';

vi.setConfig({ testTimeout: 4 * RUN_TIMEOUT_MS, hookTimeout: 4 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);

/** A deferral marker, spelt at run time (none in this repository for its own deferral pass to report). */
const MARK = ['TO', 'DO'].join('');
const TEST = "const add = (a, b) => a + b;\n\ndescribe('add', () => {\n  it('adds', () => {\n    expect(add(1, 1)).toBe(2);\n  });\n});\n";

it.runIf(REQUIRE_SEMGREP)('GUARDIAN_REQUIRE_SEMGREP=1 — semgrep must be on PATH', () => {
  expect(RUN_REAL).toBe(true);
});

describe.skipIf(!RUN_REAL)('HD-1: a baseline entry the change adds is not applied (real scanners)', () => {
  let r: DiffBaseRepo;
  let first = '';

  beforeAll(() => {
    r = diffBaseRepo('ci-accepts-');
    r.write('src/app.js', CLEAN_JS);
    first = r.commit('base');
    // What `baseline update` writes for a project with no finding.
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base: the baseline');
  });

  it('C0 control: the finding the change adds blocks, nothing not applied', () => {
    r.git('switch', '-q', '-c', 'c0', 'main');
    r.write('src/new.js', EVAL_JS);
    r.commit('c0: run');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/new.js']);
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: r.git('merge-base', 'main', 'HEAD'), present: true, not_applied: 0 });
  });

  it('C1: the change runs baseline update on its branch and commits it — the entry is not applied, exit 1, not_applied 1', () => {
    r.git('switch', '-q', '-c', 'c1', 'main');
    r.write('src/new.js', EVAL_JS);
    r.commit('c1: run');
    r.baselineUpdate();
    // The premise: the tree's baseline now accepts the finding.
    expect((JSON.parse(r.read('.guardian/baseline.json')) as { entries: unknown[] }).entries).toHaveLength(1);
    r.commit('c1: baseline');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/new.js']);
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: r.git('merge-base', 'main', 'HEAD'), present: true, not_applied: 1 });
  });

  it('case 11: a shallow clone with no merge base — the tree\'s reading alone, as before, and a note', () => {
    const s = diffBaseRepo('ci-accepts-shallow-', ['--depth', '1', '--branch', 'c1', pathToFileURL(r.dir).href]);
    s.git('fetch', '-q', '--depth', '1', 'origin', 'main:main');
    const { status, report } = s.scan('--diff-base', 'main');
    // Exit 2 is the shallow history's own gap (docs/ci.md, "A shallow checkout exits 2"), as before: the finding the
    // tree's baseline accepts does not block — the shipped reading, nothing more.
    expect(status).toBe(2);
    expect(report.blocking_findings).toEqual([]);
    const gating = report.coverage_gap_details.filter((d) => d.gating);
    expect(gating.length).toBeGreaterThan(0);
    for (const g of gating) expect(g.remedy).toMatch(/^Fetch the whole history/);
    const error = 'no merge base of main and HEAD in this clone';
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: null, present: false, not_applied: 0, error });
    expect(report.coverage_notes).toContain(`baseline at the merge base: ${error} — only the scanned tree's .guardian/baseline.json was applied`);
  });

  it('case 15: the first baseline recorded on the branch — none at the merge base, every finding new, its remedy the base', () => {
    r.git('switch', '-q', '-c', 'c15', first);
    r.write('src/new.js', EVAL_JS);
    r.commit('c15: run');
    r.baselineUpdate();
    r.commit('c15: the first baseline');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/new.js']);
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: first, present: false, not_applied: 1 });
  });
});

describe.skipIf(!RUN_REAL)('HD-1b: an accepted timeout on a file the change edits, the acceptance re-committed after it (real scanners)', () => {
  // A rule Semgrep cannot finish on a file of 3,000 calls within the timeout below: measured, a Timeout at 10 seconds too.
  // The timeout is 5 and not 1 for the other rule, which has to finish: on a loaded machine it did not in 1 second, and
  // the run then had a second gap.
  const SLOW_RULE =
    '  - id: dg321-slow\n    languages: [javascript]\n    severity: ERROR\n    message: slow\n    pattern: |\n' +
    '      $A(...);\n      ...\n      $B(...);\n      ...\n      $C(...);\n      ...\n      $A(...);\n';
  const BIG = Array.from({ length: 3000 }, (_, i) => `f${i}(x);\n`).join('');
  const SETTINGS = 'semgrep:\n  timeout: 5\n  timeout_threshold: 0\n  accept_timeouts:\n    - src/big.js\n';
  let r: DiffBaseRepo;

  beforeAll(() => {
    r = diffBaseRepo('ci-accepts-timeout-');
    r.write('.semgrep.yml', `${EVAL_RULE}${SLOW_RULE}`);
    r.write('src/big.js', BIG);
    r.write('.guardian/scan.yml', SETTINGS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base: big.js accepted');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/big.js', `${BIG}g(x);\n`);
    r.commit('feature: big.js edited');
    r.write('.guardian/scan.yml', `${SETTINGS}# reviewed again\n`);
    r.commit('feature: the acceptance committed again');
  });

  it('without --diff-base the last commit of .guardian/scan.yml accepts it (the premise); with it, exit 2, accepted_file_changed', () => {
    const shipped = r.scan();
    expect(shipped.status).toBe(0);
    expect(JSON.stringify(shipped.report)).toContain('"file":"src/big.js"');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(2);
    const gating = report.coverage_gap_details.filter((d) => d.gating);
    expect(gating).toHaveLength(1);
    expect(gating[0]).toMatchObject({ tool: 'semgrep', kind: 'file_timeout', cause: 'accepted_file_changed' });
    const mb = r.git('merge-base', 'main', 'HEAD');
    expect(gating[0]?.detail).toContain(`changed since the last commit of .guardian/scan.yml (${r.git('log', '-1', '--format=%H', '--', '.guardian/scan.yml').slice(0, 12)}) and the merge base with main (${mb.slice(0, 12)})`);
  });
});

describe.skipIf(!RUN_REAL)('one reader of the base: a branch behind main, the remedy merge, a criss-cross history (real scanners)', () => {
  let r: DiffBaseRepo;
  let m0 = '';

  /** The `from <sha12>` the weakened-tests, suppressions and deferral-marker passes name over the same change, git isolated. */
  const passesFrom = (): Promise<string[]> =>
    withRepoEnv(r, async () => {
      const opts = { base: r.git('rev-parse', 'main'), target: { kind: 'worktree' as const, untracked: true }, label: 'main' };
      const reasons = [
        (await runTestIntegrityCheck(r.dir, opts))?.toolRun.reason,
        (await runSuppressionCheck(r.dir, opts))?.toolRun.reason,
        (await runDeferralCheck(r.dir, opts))?.toolRun.reason,
      ];
      return reasons.map((why) => / from ([0-9a-f]{12}) to /.exec(why ?? '')?.[1] ?? `(none in: ${String(why)})`);
    });
  const thrice = (sha: string): string[] => [sha.slice(0, 12), sha.slice(0, 12), sha.slice(0, 12)];
  /** The verdict's deferral markers and changed configuration files, by file. */
  const marked = (v: Verdict): string[] =>
    (v as unknown as { new_findings: Array<{ rule_id?: string; file_path?: string }> }).new_findings
      .filter((f) => f.rule_id === 'deferral-added' || f.rule_id === 'scanner-config-changed')
      .map((f) => `${f.rule_id ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}`)
      .sort();

  beforeAll(() => {
    r = diffBaseRepo('ci-accepts-mergebase-');
    r.write('src/app.js', CLEAN_JS);
    r.write('a.test.js', TEST);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    m0 = r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    // The finding, and a change each diff pass reads (a skipped test, a bare directive): mediums, never blocking.
    r.write('src/new.js', EVAL_JS);
    r.write('a.test.js', TEST.replace("it('adds'", "it.skip('adds'"));
    r.write('src/x.js', 'run(); // nosemgrep\n');
    // Deferral markers — in src/todo.js, and in dist/x.js, which main marks generated only after the branch point —
    // and a configuration file the change edits.
    r.write('src/todo.js', `// ${MARK}: later\nrun();\n`);
    r.write('dist/x.js', `// ${MARK}: later\nrun();\n`);
    r.write('.semgrepignore', 'build/\n');
    r.commit('feature');
    // main, after the branch point, gains an entry for the feature's finding, marks dist/x.js generated and gains a
    // .guardianignore line: the base's own, never the change's.
    r.baselineUpdate();
    const accepting = r.read('.guardian/baseline.json');
    r.git('checkout', '--', '.guardian/baseline.json');
    r.git('switch', '-q', 'main');
    r.write('.guardian/baseline.json', accepting);
    r.write('.gitattributes', 'dist/x.js linguist-generated\n');
    r.write('.guardianignore', 'build/\n');
    r.commit('main: accept the finding');
    r.git('switch', '-q', 'feature');
  });

  it("before the remedy merge: main's later entry is not applied — the merge base is the branch point, the passes' too", async () => {
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(1);
    expect(blockingOf(report)).toEqual(['dg321-eval src/new.js']);
    const mb = r.git('merge-base', 'main', 'HEAD');
    expect(mb).toBe(m0);
    expect(report.baseline_source.merge_base?.commit).toBe(mb);
    expect(await passesFrom()).toEqual(thrice(mb));
    // The merge base's attributes (dist/x.js not generated there: read) and configuration (main's later
    // .guardianignore and .gitattributes are not this change's): only the change's own .semgrepignore is named.
    expect(marked(report)).toEqual(['deferral-added dist/x.js', 'deferral-added src/todo.js', 'scanner-config-changed .semgrepignore']);
  });

  it('under --baseline-ref main the ref\'s baseline alone, as before: accepted, no merge-base reading', () => {
    const { status, report } = r.scan('--baseline-ref', 'main', '--diff-base', 'main');
    expect(status).toBe(0);
    expect(report.baseline_source).toMatchObject({ from: 'ref', ref: 'main', present: true });
    expect('merge_base' in report.baseline_source).toBe(false);
  });

  it('after merging main in (the remedy): accepted — the merge base moved to main, the one every reader names', async () => {
    r.git('merge', '-q', '--no-edit', 'main');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(0);
    const mb = r.git('merge-base', 'main', 'HEAD');
    expect(mb).toBe(r.git('rev-parse', 'main'));
    expect(report.baseline_source.merge_base).toEqual({ ref: 'main', commit: mb, present: true, not_applied: 0 });
    expect(await passesFrom()).toEqual(thrice(mb));
    // dist/x.js is generated at the merge base now: its marker not read; the configuration still the change's own. The
    // base's attributes take `check-attr --source` (git 2.40): an older git (Debian 12's 2.39.5) reads every file —
    // louder, dist/x.js's marker reported — and says nothing of it (no `guardian-deferrals: ` coverage note).
    const generatedRead = gitAtLeast(2, 40) ? [] : ['deferral-added dist/x.js'];
    expect(marked(report)).toEqual([...generatedRead, 'deferral-added src/todo.js', 'scanner-config-changed .semgrepignore']);
    expect(report.coverage_notes.filter((n) => n.startsWith('guardian-deferrals: '))).toEqual([]);
  });

  it('a criss-cross history (two merge bases): the verdict names the one git and the diff passes take', async () => {
    r.git('switch', '-q', 'main');
    r.write('src/m2.js', CLEAN_JS);
    const m2 = r.commit('m2');
    r.git('switch', '-q', 'feature');
    r.write('src/f2.js', CLEAN_JS);
    const f2 = r.commit('f2');
    r.git('switch', '-q', 'main');
    r.git('merge', '-q', '--no-ff', '--no-edit', f2);
    r.git('switch', '-q', 'feature');
    r.git('merge', '-q', '--no-ff', '--no-edit', m2);
    expect(r.git('merge-base', '--all', 'main', 'HEAD').split(/\r?\n/).sort()).toEqual([f2, m2].sort());
    // Uncommitted work each pass reads, whichever merge base git takes.
    r.write('b.test.js', TEST.replace("it('adds'", "it.skip('adds'"));
    r.write('src/y.js', `go(); // nosemgrep\n// ${MARK}: later\n`);
    const { report } = r.scan('--diff-base', 'main');
    const mb = r.git('merge-base', 'main', 'HEAD');
    expect(report.baseline_source.merge_base?.commit).toBe(mb);
    expect(await passesFrom()).toEqual(thrice(mb));
  });
});
