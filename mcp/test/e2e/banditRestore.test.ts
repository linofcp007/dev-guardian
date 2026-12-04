/**
 * `runners/banditRestore.ts#restoreBandit` against the REAL Bandit (3.22.0, HD-3): the second run repeats the normal
 * run's configuration — no `--ini` where review_pr's run read none, the project's `--ini` where scan_sast's did — over
 * the files that run analysed, with `--ignore-nosec`. The configuration row is the false high a second run without the
 * project's `.bandit` would make: a test the project skips, under a bare `# nosec`, read as hidden.
 *
 * Gated on Bandit; `GUARDIAN_REQUIRE_BANDIT=1` turns a missing one into a failure.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { restoreBandit, type BanditRunTrace } from '../../src/runners/banditRestore.js';
import { banditOnFiles } from '../../src/runners/fileBatchScan.js';
import type { AddedScannerDirective, DirectiveHandOff } from '../../src/testintegrity/suppressions.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

const BANDIT_INSTALLED = await isInstalled('bandit');
if (!BANDIT_INSTALLED && process.env['GUARDIAN_REQUIRE_BANDIT'] === '1') {
  throw new Error('GUARDIAN_REQUIRE_BANDIT=1 but Bandit is not installed');
}

const NOSEC = ['no', 'sec'].join('');
const io = (): { reportDir: string; env: NodeJS.ProcessEnv; signal: AbortSignal } => ({
  reportDir: makeTempDir('bandit-restore-out-'),
  env: process.env,
  signal: new AbortController().signal,
});

function project(files: Record<string, string>): string {
  const dir = makeTempDir('bandit-restore-');
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return dir;
}

const nosecAt = (file: string, line: number, reasoned = false): AddedScannerDirective => ({ file, line, kind: 'bandit', label: '# nosec', coversNext: false, reasoned });

/** The normal run as review_pr (no ini) or scan_sast (an ini) makes it, as its trace. */
async function normalRun(dir: string, files: string[], ini?: string): Promise<BanditRunTrace> {
  const run = await banditOnFiles({ files, ...(ini !== undefined ? { ini } : {}), cwd: dir, ...io() });
  expect(run.toolRun.status, run.toolRun.reason).toBe('ok');
  return { ...(ini !== undefined ? { ini } : {}), cwd: dir, reports: run.reports };
}

describe.skipIf(!BANDIT_INSTALLED)('restoreBandit: the second run over the files holding a # nosec the change adds (real Bandit)', () => {
  it("no --ini (review_pr's run): an inline one and one on a statement's first line give their finding back", async () => {
    const files = {
      'app/b01.py': `import subprocess\n\ndef f(x):\n    return subprocess.call(x, shell=True)  # ${NOSEC}\n`,
      'app/b08.py': `import subprocess\n\ndef f(x):\n    return subprocess.call(  # ${NOSEC}\n        x, shell=True)\n`,
    };
    const dir = project(files);
    const trace = await normalRun(dir, Object.keys(files));
    const handOff: DirectiveHandOff = { directives: [nosecAt('app/b01.py', 4), nosecAt('app/b08.py', 4)], notJudged: [] };
    const r = await restoreBandit(trace, handOff, io());
    expect(r.gap).toBe(false);
    expect(r.toolRun?.reason).toContain('--ignore-nosec');
    expect(r.restored.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} by ${String(f.hidden_by_added_directive?.line)}`).sort()).toEqual([
      'B602 app/b01.py:4 by 4',
      'B602 app/b08.py:5 by 4',
    ]);
  });

  it("the project's --ini (scan_sast's run): a test it skips is not restored — a second run without it would read it as hidden", async () => {
    const dir = project({ 'app/cfg.py': `def g(y):\n    return eval(y)  # ${NOSEC}\n`, '.bandit': '[bandit]\nskips: B307\n' });
    const ini = join(dir, '.bandit');
    const trace = await normalRun(dir, ['app/cfg.py'], ini);
    const handOff: DirectiveHandOff = { directives: [nosecAt('app/cfg.py', 2)], notJudged: [] };
    const same = await restoreBandit(trace, handOff, io());
    expect(same.toolRun?.status).toBe('ok');
    expect([...same.restored, ...same.reasoned]).toEqual([]);
    // The control: the same normal run, the second one without the project's configuration — the false high.
    const without = await restoreBandit({ cwd: trace.cwd, reports: trace.reports }, handOff, io());
    expect(without.restored.map((f) => f.rule_id)).toEqual(['B307']);
  });

  it('a file the normal run did not analyse is not run again: no run, nothing restored', async () => {
    const dir = project({ 'app/a.py': 'X = 1\n', 'app/other.py': `import subprocess\nsubprocess.call(input(), shell=True)  # ${NOSEC}\n` });
    const trace = await normalRun(dir, ['app/a.py']);
    const r = await restoreBandit(trace, { directives: [nosecAt('app/other.py', 2)], notJudged: [] }, io());
    expect(r.toolRun).toBeNull();
    expect(r.restored).toEqual([]);
  });
});
