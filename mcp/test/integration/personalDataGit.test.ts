/**
 * The personal-data pass on real git repositories (`runPersonalDataCheck`, `testintegrity/gitChanges.ts`, 3.21.0):
 * the machine's values from its seams (an invented home and temporary folder, a private list in the row's folder) and
 * git's own configured address in the row's repository — never this machine's —, the listing's prefix, every path
 * read, the bound on the pickaxe, and no reason or note holding a value. Every row's git is isolated
 * (`test/helpers/attributeRepos.ts`).
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { git as realGit, type GitResult } from '../../src/runners/git.js';
import { runPersonalDataCheck } from '../../src/testintegrity/gitChanges.js';
import { folded, VALUE_LEFT_OUT } from '../../src/testintegrity/personalData.js';
import { findingRows, inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

const BS = String.fromCharCode(92);
const HOME = `C:${BS}Users${BS}fixture-person`;
const TMP = `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp`;
const IN_HOME = `C:${BS}Users${BS}fixture-person${BS}proj${BS}a.js`;

/** The row's private list (its folder, never the data directory), and the machine seams pointing at it. */
function seams(row: GitRow, list: string | null): { home: string; tmp: string; termsFile: string | null } {
  if (list === null) return { home: HOME, tmp: TMP, termsFile: null };
  const file = join(row.root, 'personal-terms.txt');
  writeFileSync(file, list);
  return { home: HOME, tmp: TMP, termsFile: file };
}

const base12 = (row: GitRow): string => row.sh('rev-parse', 'main').slice(0, 12);

describe('runPersonalDataCheck: the values, the listing, the reason', () => {
  it('Q1 the home path, the configured address and a private term added: each reported, the reason exact', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'user.email', 'person@example.net');
      row.put('README.md', 'x\n');
      row.branch();
      row.put('README.md', `x\nsee ${IN_HOME}\nmail person@example.net\nhost build.acme.corp\n`);
      return { r: await runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, '# mine\nacme.corp\n') }), from: base12(row) };
    });
    expect(findingRows(got.r)).toEqual(['git-email-added README.md:3', 'home-path-added README.md:2', 'private-term-added README.md:4']);
    expect(got.r?.toolRun).toEqual({
      name: 'guardian-personal-data',
      status: 'ok',
      reason: `read 1 changed file(s) that may hold your personal data from ${got.from} to the working tree (looked for: your home path, your git email, 1 term(s) of your private list): 3 added value(s) reported`,
    });
    expect(got.r?.findings.find((f) => f.rule_id === 'private-term-added')?.title).toBe('README.md:4 adds the term on line 2 of your private list');
  });

  it("Q1b the home path in capitals, the 8.3 name: git's folded listing holds them", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.log', 'x\n');
      row.branch();
      row.put('a.log', `x\nC:${BS}USERS${BS}FIXTURE-PERSON${BS}x\n${TMP}${BS}y\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('commit'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.log:2', 'home-path-added a.log:3']);
  });

  it("Q2 a listing git refuses with its trace's argv (the folded values): the reason and the note are the fixed sentence", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('-G') ? { exitCode: 128, stdout: '', stderr: `trace: built-in: git diff -G ${args[args.indexOf('-G') + 1] ?? ''}\n` } : realGit(cwd, args);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: refusing, machine: seams(row, null) });
    });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: VALUE_LEFT_OUT }, findings: [], notes: [VALUE_LEFT_OUT] });
    expect(JSON.stringify(r)).not.toContain(folded('fixture-person'));
  });

  it("Q2b a reader note quoting git's trace (the --numstat listing refused) is the fixed sentence; the findings still made", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('--numstat') ? { exitCode: 128, stdout: '', stderr: `trace: run_command: git diff --numstat ${folded('fixture-person')}\n` } : realGit(cwd, args);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: refusing, machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
    expect(r?.notes).toEqual([VALUE_LEFT_OUT, 'the changed files git converts on their way in could not be listed either (--numstat failed): none was read as its bytes for personal data']);
    expect(JSON.stringify(r)).not.toContain(folded('fixture-person'));
  });

  it('Q3 a machine with no value (a home elsewhere, no configured address, no list): null — the pass does not apply', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: '/root', tmp: '/tmp', termsFile: null } });
    });
    expect(r).toBeNull();
  });

  it('Q4 a file git judges binary (-diff) holding the path: reported (the reader reads it as text)', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'dist/** -diff linguist-generated\n');
      row.put('dist/bundle.js', 'x\n');
      row.branch();
      row.put('dist/bundle.js', `x\nconst root = "C:${BS}${BS}Users${BS}${BS}fixture-person${BS}${BS}build";\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added dist/bundle.js:2']);
  });

  it('Q5 git with no configured address: none looked for, and no note holds git’s own words', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(r?.toolRun.reason).toMatch(/\(looked for: your home path\): 1 added value\(s\) reported$/);
    expect(r?.notes).toEqual([]);
    expect(JSON.stringify(r)).not.toMatch(/auto-detect|identity unknown/i);
  });

  it("Q5b the committer's own address (committer.email) is looked for too", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'committer.email', 'builder@example.net');
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', 'x\nby builder@example.net\n');
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: '/root', tmp: '/tmp', termsFile: null } });
    });
    expect(findingRows(r)).toEqual(['git-email-added a.txt:2']);
  });

  it('Q6 every path: a notebook, a fixture, a lockfile', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const p of ['notebook.ipynb', 'test/fixtures/a.json', 'package-lock.json']) row.put(p, '{}\n');
      row.branch();
      for (const p of ['notebook.ipynb', 'test/fixtures/a.json', 'package-lock.json']) row.put(p, `{}\n"/home/fixture-person/x"\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('index'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added notebook.ipynb:2', 'home-path-added package-lock.json:2', 'home-path-added test/fixtures/a.json:2']);
  });

  it('Q7 a private list too long for one git call: the home and the address still found, the rest counted in a note', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'user.email', 'person@example.net');
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\nperson@example.net\n`);
      const list = Array.from({ length: 2000 }, (_, i) => `term-${String(i).padStart(4, '0')}-of-the-private-l`).join('\n');
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, list) });
    });
    expect(findingRows(got)).toEqual(['git-email-added a.txt:3', 'home-path-added a.txt:2']);
    const looked = /looked for: your home path, your git email, (\d+) term\(s\) of your private list/.exec(got?.toolRun.reason ?? '');
    const kept = Number(looked?.[1] ?? 'NaN');
    expect(kept).toBeGreaterThan(0);
    expect(got?.notes).toEqual([`${String(2000 - kept)} term(s) of your private list were not looked for: the list is longer than one git call holds`]);
  });

  it('Q8 an untracked file holding the path: reported', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('README.md', 'x\n');
      row.branch();
      row.put('settings/local.json', `{"root": "/Users/fixture-person/proj"}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added settings/local.json:1']);
  });

  it('Q9 a private list over 64 KiB: not read, a note that never names its folder', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, `${'acme.corp\n'.repeat(7000)}`) });
    });
    expect(r?.notes).toEqual(['your private list (personal-terms.txt) was not read (over 64 KiB): none of its terms was looked for']);
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
  });

  it('Q10 an untracked file over 2 MiB: a note, never a gap', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      mkdirSync(join(row.dir, 'out'), { recursive: true });
      writeFileSync(join(row.dir, 'out', 'big.log'), 'y\n'.repeat(1_200_000));
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.notes).toEqual(['1 changed file(s) over 2 MiB or unreadable were not read for personal data']);
  });

  it('Q10b a changed tracked file over 2 MiB holding the path: read on its diff, whatever its size', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('out/big.log', 'y\n');
      row.branch();
      row.put('out/big.log', `y\n${IN_HOME}\n${'y\n'.repeat(1_200_000)}`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added out/big.log:2']);
    expect(r?.notes).toEqual([]);
  });

  it('Q11 a base that names no commit: skipped, no note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', `${IN_HOME}\n`);
      row.branch();
      return runPersonalDataCheck(row.dir, { base: 'no-such-ref', target: { kind: 'worktree', untracked: true }, machine: seams(row, null) });
    });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: 'no-such-ref names no commit: the change was not read for personal data' }, findings: [], notes: [] });
  });

  it('Q11b a base whose name holds a value: the skip reason is the fixed sentence', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', `${IN_HOME}\n`);
      row.branch();
      return runPersonalDataCheck(row.dir, { base: 'fixture-person/gone', target: { kind: 'worktree', untracked: true }, machine: seams(row, null) });
    });
    expect(r?.toolRun).toEqual({ name: 'guardian-personal-data', status: 'skipped', reason: VALUE_LEFT_OUT });
  });
});
