/**
 * HD-3 for Bandit (3.22.0): what a `# nosec` the change adds hides, through the real CLI gate (`scan --diff-base`) with
 * the real Bandit — `runners/banditRestore.ts` repeats the whole-project run's `--ini` and `-x` with `--ignore-nosec`
 * over the files holding one, and `testintegrity/hiddenByDirective.ts` judges what that run adds (Bandit honours its
 * directive on any line of the statement it reports, never on the line above; measured on 1.9.4).
 *
 * One gate run for every shape. Gated on Semgrep (the gate's scan) and Bandit; `GUARDIAN_REQUIRE_BANDIT=1` turns a
 * missing Bandit into a failure (`npm run test:docker -- --toolchain` sets it).
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { RUN_REAL } from '../helpers/ciRefGate.js';
import { diffBaseRepo, EMPTY_BASELINE, RUN_TIMEOUT_MS, type Verdict } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

vi.setConfig({ testTimeout: 3 * RUN_TIMEOUT_MS, hookTimeout: 3 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);

const BANDIT_INSTALLED = await isInstalled('bandit');
if (!BANDIT_INSTALLED && process.env['GUARDIAN_REQUIRE_BANDIT'] === '1') {
  throw new Error('GUARDIAN_REQUIRE_BANDIT=1 but Bandit is not installed');
}

const NOSEC = ['no', 'sec'].join('');

interface Seen {
  tool?: string;
  rule_id?: string;
  severity?: string;
  file_path?: string;
  line_start?: number;
  hidden_by_added_directive?: { file: string; line: number; kind: string };
}
const seen = (v: Verdict): Seen[] => (v as unknown as { new_findings: Seen[] }).new_findings;
const listed = (v: Verdict, tool: string): string[] =>
  seen(v)
    .filter((f) => f.tool === tool)
    .map((f) => `${f.rule_id ?? ''} ${f.severity ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}:${String(f.line_start ?? '')}${f.hidden_by_added_directive !== undefined ? ' hidden' : ''}`)
    .sort();

/** A module running `call` (its lines) in a function — `import subprocess` on line 1, the call from line 4. */
const py = (...call: string[]): string => ['import subprocess', '', 'def f(x):', ...call, ''].join('\n');

describe.skipIf(!RUN_REAL || !BANDIT_INSTALLED)("HD-3 for Bandit (3.22.0): what a # nosec the change adds hides (real gate, real Bandit)", () => {
  let v: Verdict;
  let status: number | null = null;

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-bandit-');
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    // The project's own configuration skips B307 (eval): the second run must read it too.
    r.write('.bandit', '[bandit]\nskips: B307\n');
    r.write('app/base.py', 'X = 1\n');
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('app/b01.py', py(`    return subprocess.call(x, shell=True)  # ${NOSEC}`));
    // On the statement's first line; Bandit reports it at its second.
    r.write('app/b08.py', py(`    return subprocess.call(  # ${NOSEC}`, '        x, shell=True)'));
    r.write('app/b10.py', py(`    return subprocess.call(x, shell=True)  # ${NOSEC} B602 -- the value is a literal`));
    // Alone on the line above: Bandit hides nothing.
    r.write('app/b06.py', py(`    # ${NOSEC}`, '    return subprocess.call(x, shell=True)'));
    // One with a reason on line 1 over the import there (B404, low) and the whole file's B613 (a bidi character, high).
    r.write('app/b12.py', `import subprocess  # ${NOSEC} -- the reviewed text below\n\nTEXT = "abc${String.fromCharCode(0x202e)}def"\n`);
    // A test the project's .bandit skips, under a bare directive: nothing to restore.
    r.write('app/cfg.py', `def g(y):\n    return eval(y)  # ${NOSEC}\n`);
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('bare, inline or on the first line of a multi-line statement: the high comes back marked, and blocks', () => {
    expect(status).toBe(1);
    expect(listed(v, 'bandit').filter((l) => !l.startsWith('B404'))).toEqual([
      'B602 high app/b01.py:4 hidden',
      'B602 high app/b06.py:5',
      'B602 high app/b08.py:5 hidden',
    ]);
    expect(seen(v).find((f) => f.file_path === 'app/b08.py' && f.rule_id === 'B602')?.hidden_by_added_directive).toEqual({ file: 'app/b08.py', line: 4, kind: '# nosec' });
  });

  it('reasoned: one suppressed-finding-added medium, the worst of what it hides; a test the project skips is not restored (the same --ini)', () => {
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added'))).toEqual([
      'suppressed-finding-added medium app/b10.py:4',
      // Over a low (the first Bandit reports) and a high: one finding, at the high's severity capped (3.23.0).
      'suppressed-finding-added medium app/b12.py:1',
    ]);
    expect(seen(v).filter((f) => f.rule_id === 'B307')).toEqual([]);
  });
});
