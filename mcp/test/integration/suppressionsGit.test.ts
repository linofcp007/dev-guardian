/**
 * The suppressions pass on real git repositories (`runSuppressionCheck`,
 * `testintegrity/gitChanges.ts`): every case of the fixture table committed
 * in one repository and read on the commit, index and worktree targets — the
 * `-G` listing equal to what the JS reader predicts (git's POSIX ERE and V8
 * read the tokens alike), the findings equal to the table's — a move without
 * `git mv`, a subdirectory project, the null rule, the git calls counted
 * (the property is a count), and the bounds and failures as notes, never a
 * gap.
 *
 * What must STILL hold: `testIntegrityGit.test.ts` — the test-integrity pass
 * is unchanged, its null rule included.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, renameSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { parseNameStatus, git as realGit, type GitResult } from '../../src/runners/git.js';
import { parseNumstat, runSuppressionCheck } from '../../src/testintegrity/gitChanges.js';
import { mayHoldSuppression } from '../../src/testintegrity/suppressions.js';
import { ATTR_SOURCES, attributedChange, findingRows, inIsolatedRepo, onEachTarget, type AttrSource, type AttrTarget, type GitRow } from '../helpers/attributeRepos.js';
import { caseText, SUPPRESSION_CASES, suppressionCase, type SuppressionCase } from '../helpers/suppressionCases.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], {
    cwd,
    encoding: 'utf8',
  });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function write(dir: string, rel: string, text: string): void {
  const abs = join(dir, ...rel.split('/'));
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, text);
}

/** A git runner that records every call. */
function counting(): { run: (cwd: string, args: readonly string[]) => Promise<GitResult>; calls: string[][] } {
  const calls: string[][] = [];
  return {
    calls,
    run: async (cwd, args) => {
      calls.push([...args]);
      return realGit(cwd, args);
    },
  };
}

/** A repository on main, `feature` checked out. */
function newRepo(prefix: string): string {
  const dir = makeTempDir(prefix);
  git(dir, 'init', '-q');
  git(dir, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  write(dir, 'README.md', 'x\n');
  return dir;
}

function branch(dir: string): void {
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'base');
  git(dir, 'checkout', '-q', '-b', 'feature');
}

const addedOf = (c: SuppressionCase): number[] => c.added ?? c.lines.map((_, i) => i + 1);

/** Each case's file under `c<i>/`: its base (the lines not added) on main, all its lines on `feature`, uncommitted. */
function tableRepo(cases: readonly SuppressionCase[]): { dir: string; paths: Map<string, SuppressionCase> } {
  const dir = newRepo('suppressions-table-');
  const paths = new Map<string, SuppressionCase>();
  cases.forEach((c, i) => {
    const path = `c${String(i)}/${c.path}`;
    paths.set(path, c);
    const added = new Set(addedOf(c));
    const base = c.lines.filter((_, k) => !added.has(k + 1));
    if (base.length > 0) write(dir, path, `${base.join('\n')}\n`);
  });
  branch(dir);
  for (const [path, c] of paths) write(dir, path, caseText(c));
  return { dir, paths };
}

/** The `-G` listing's paths (`--name-status -z`: a status, then one path — two for a rename or a copy). */
function listedByPickaxe(calls: readonly string[][], stdout: string | undefined): string[] {
  expect(calls.filter((a) => a.includes('-G'))).toHaveLength(1);
  const parts = (stdout ?? '').split('\0').filter((s) => s !== '');
  const out: string[] = [];
  for (let i = 0; i < parts.length; ) {
    const two = /^[RC]/.test(parts[i] ?? '');
    out.push(parts[i + (two ? 2 : 1)] ?? '');
    i += two ? 3 : 2;
  }
  return out.sort();
}

const letters = (fs: ReadonlyArray<{ severity: string }>): string =>
  fs
    .map((f) => (f.severity === 'medium' ? 'M' : 'L'))
    .sort()
    .join('');

// The cases that remove a line carry directives across the change: read on their own (below), never in the shared repository.
const SHARED = SUPPRESSION_CASES.filter((c) => (c.removed ?? []).length === 0);

/** Each file's findings as `path letters`, and the table's. */
function findingsByFile(findings: ReadonlyArray<{ file_path?: string; severity: string }>, paths: ReadonlyMap<string, SuppressionCase>): { got: string[]; want: string[] } {
  const want = [...paths].map(([path, c]) => `${path} ${[...c.out].filter((l) => l === 'M' || l === 'L').sort().join('')}`).filter((s) => !s.endsWith(' '));
  const byFile = new Map<string, Array<{ severity: string }>>();
  for (const f of findings) byFile.set(f.file_path ?? '', [...(byFile.get(f.file_path ?? '') ?? []), f]);
  return { got: [...byFile].map(([path, fs]) => `${path} ${letters(fs)}`).sort(), want: want.sort() };
}

/** The files whose diff holds a token on an added line, by the JS reader: what git's -G must list. */
function predicted(paths: ReadonlyMap<string, SuppressionCase>, tracked: (c: SuppressionCase) => boolean): string[] {
  return [...paths]
    .filter(([, c]) => tracked(c) && addedOf(c).some((n) => mayHoldSuppression(c.lines[n - 1] ?? '')))
    .map(([path]) => path)
    .sort();
}

describe('runSuppressionCheck over every case of the table', () => {
  it("the working tree (untracked files included): the -G listing is the JS reader's, each file's findings its case's", async () => {
    const { dir, paths } = tableRepo(SHARED);
    let pickaxeOut: string | undefined;
    const { run, calls } = counting();
    const recording = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
      const r = await run(cwd, args);
      if (args.includes('-G')) pickaxeOut = r.stdout;
      return r;
    };
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true }, git: recording });
    expect(r?.toolRun).toMatchObject({ name: 'guardian-suppressions', status: 'ok' });
    expect(r?.notes).toEqual([]);
    // Git lists the tracked files; the cases with no base are untracked, read from disk.
    expect(listedByPickaxe(calls, pickaxeOut)).toEqual(predicted(paths, (c) => addedOf(c).length < c.lines.length));
    const { got, want } = findingsByFile(r?.findings ?? [], paths);
    expect(got).toEqual(want);
    // And the counts, over the whole change.
    const count = (l: string): number => SHARED.reduce((n, c) => n + [...c.out].filter((x) => x === l).length, 0);
    expect(r?.toolRun.reason).toContain(`${String(count('N'))} naming the rule(s) they silence`);
    expect(r?.toolRun.reason).toContain(`${String(count('R'))} with a reason`);
  });

  // The listing alone on the two other targets: the per-file calls are answered without git (each file then counts as
  // unread) — what is held is that git's ERE lists exactly what V8 reads, every file being tracked here.
  for (const target of ['commit', 'index'] as const) {
    it(`${target}: the -G listing is the JS reader's`, async () => {
      const { dir, paths } = tableRepo(SHARED);
      git(dir, 'add', '-A');
      let head: string | undefined;
      if (target === 'commit') {
        git(dir, 'commit', '-qm', 'the cases');
        head = git(dir, 'rev-parse', 'HEAD');
      }
      let pickaxeOut: string | undefined;
      const { run, calls } = counting();
      const listingOnly = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
        if (args[0] === 'diff' && !args.includes('-G')) return { exitCode: 1, stdout: '', stderr: 'not run here' };
        const r = await run(cwd, args);
        if (args.includes('-G')) pickaxeOut = r.stdout;
        return r;
      };
      await runSuppressionCheck(dir, {
        base: 'main',
        ...(head !== undefined ? { head, target: { kind: 'commit', sha: head } } : { target: { kind: 'index' } }),
        git: listingOnly,
      });
      expect(listedByPickaxe(calls, pickaxeOut)).toEqual(predicted(paths, () => true));
    });
  }

  it("a commit target, one case per row: each file's findings are its case's", async () => {
    const one = [...new Map(SHARED.filter((c) => c.out !== '').map((c) => [c.row, c])).values()];
    const { dir, paths } = tableRepo(one);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'the cases');
    const head = git(dir, 'rev-parse', 'HEAD');
    git(dir, 'checkout', '-q', 'main');
    const r = await runSuppressionCheck(dir, { base: 'main', head, target: { kind: 'commit', sha: head } });
    expect(r?.notes).toEqual([]);
    const { got, want } = findingsByFile(r?.findings ?? [], paths);
    expect(got).toEqual(want);
  });
});

describe('runSuppressionCheck: moves, scope, the null rule', () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');

  it('a file moved without git mv (deleted, its copy untracked): its directive is carried, not new', async () => {
    const dir = newRepo('suppressions-move-');
    write(dir, 'src/old.ts', `${caseText(BLANKET)}export const x = 1;\n`);
    branch(dir);
    renameSync(join(dir, 'src', 'old.ts'), join(dir, 'src', 'new.ts'));
    const moved = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(moved?.findings).toEqual([]);
    expect(moved?.toolRun.reason).toMatch(/no suppression added; 1 kept or moved from a removed line/);
    // A copy, the old file kept: the copy's directive is new.
    git(dir, 'checkout', '-q', '--', 'src/old.ts');
    const copied = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(copied?.findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} ${f.severity}`)).toEqual([
      'suppression-added src/new.ts:1 medium',
    ]);
  });

  it('a project in a subdirectory of its repository: only its files, paths relative to it', async () => {
    const root = newRepo('suppressions-mono-');
    write(root, 'apps/web/src/a.ts', 'export const a = 1;\n');
    write(root, 'apps/api/src/b.ts', 'export const b = 1;\n');
    branch(root);
    write(root, 'apps/web/src/a.ts', `${caseText(BLANKET)}export const a = 1;\n`);
    write(root, 'apps/api/src/b.ts', `${caseText(BLANKET)}export const b = 1;\n`);
    const r = await runSuppressionCheck(join(root, 'apps', 'web'), { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(r?.findings.map((f) => f.file_path)).toEqual(['src/a.ts']);
  });

  // 3.21.0 (HD-3): a changed file the pass does not read is no longer nothing — the `-G` listing hands it on whole, prose
  // included (gitleaks reads every file; suppressionsHandOff.test.ts): the pass applies, with no finding. An untracked
  // one is handed on only when it may hold a Semgrep or gitleaks directive. Null stays the rule when nothing is judged
  // and nothing handed on.
  it('null when no changed file holds a token to judge or hand on: code with none; prose naming a directive handed on', async () => {
    const dir = newRepo('suppressions-null-');
    write(dir, 'src/a.ts', 'export const a = 1;\n');
    branch(dir);
    write(dir, 'src/a.ts', 'export const a = 2;\n');
    expect(await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } })).toBeNull();
    // A fixture folder is not read either, nor an untracked file that holds no token — nor handed on: neither holds a
    // Semgrep or gitleaks token.
    write(dir, 'test/fixtures/bad.ts', caseText(BLANKET));
    write(dir, 'src/new.ts', 'export const b = 1;\n');
    expect(await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } })).toBeNull();
    // The README (tracked) naming a directive: in the `-G` listing, not read, handed on whole.
    write(dir, 'README.md', `x\n${suppressionCase('Semgrep: a comment').lines.join('\n')}\n`);
    const handed = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(handed?.findings).toEqual([]);
    expect(handed?.handOff).toEqual({ directives: [], notJudged: ['README.md'] });
  });

  it("a scope's member filter: only its files are read", async () => {
    const dir = newRepo('suppressions-scope-');
    branch(dir);
    write(dir, 'src/a.ts', caseText(BLANKET));
    write(dir, 'src/b.ts', caseText(BLANKET));
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true }, member: (p) => p === 'src/a.ts' });
    expect(r?.findings.map((f) => f.file_path)).toEqual(['src/a.ts']);
  });

  // Review 1 of 3.17.0, R1-DG-D-7: a byte-order mark before line 1. git's -U0 diff keeps it on the added line; the
  // worktree's text is read with it stripped, a commit's (git show) with it kept — and the C# pragma's grammar is
  // anchored at the line's start. Each target reads both files' first lines.
  for (const target of ['worktree', 'commit'] as const) {
    it(`a byte-order mark before line 1, ${target} target: the line is read`, async () => {
      const BOM = String.fromCharCode(0xfeff);
      const dir = newRepo('suppressions-bom-');
      write(dir, 'src/gen.ts', 'export const x = 1;\n');
      write(dir, 'src/A.cs', 'class A {}\n');
      branch(dir);
      write(dir, 'src/gen.ts', `${BOM}${caseText(BLANKET)}export const x = 1;\n`);
      write(dir, 'src/A.cs', `${BOM}${caseText(suppressionCase('C# pragma: bare'))}class A {}\n`);
      let head: string | undefined;
      if (target === 'commit') {
        git(dir, 'add', '-A');
        git(dir, 'commit', '-qm', 'generated');
        head = git(dir, 'rev-parse', 'HEAD');
        git(dir, 'checkout', '-q', 'main');
      }
      const r = await runSuppressionCheck(dir, {
        base: 'main',
        ...(head !== undefined ? { head, target: { kind: 'commit', sha: head } } : { target: { kind: 'worktree', untracked: true } }),
      });
      expect((r?.findings ?? []).map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} ${f.severity}`).sort()).toEqual([
        'scanner-suppression-added src/A.cs:1 medium',
        'suppression-added src/gen.ts:1 medium',
      ]);
    });

    // Review 2 of 3.17.0, R2-DG-D-2: the removed side too — a change that only strips the mark from a file whose
    // line 1 already held a directive adds none. git's diff keeps the mark on the removed line, and the C# pragma's
    // grammar is anchored at the line's start: read with the mark, the removed pragma carried nothing.
    it(`a byte-order mark removed from line 1, ${target} target: nothing is added`, async () => {
      const BOM = String.fromCharCode(0xfeff);
      const dir = newRepo('suppressions-bom-removed-');
      write(dir, 'src/A.cs', `${BOM}${caseText(suppressionCase('C# pragma: bare'))}class A {}\n`);
      write(dir, 'src/gen.ts', `${BOM}${caseText(BLANKET)}export const x = 1;\n`);
      branch(dir);
      write(dir, 'src/A.cs', `${caseText(suppressionCase('C# pragma: bare'))}class A {}\n`);
      write(dir, 'src/gen.ts', `${caseText(BLANKET)}export const x = 1;\n`);
      let head: string | undefined;
      if (target === 'commit') {
        git(dir, 'add', '-A');
        git(dir, 'commit', '-qm', 'no mark');
        head = git(dir, 'rev-parse', 'HEAD');
        git(dir, 'checkout', '-q', 'main');
      }
      const r = await runSuppressionCheck(dir, {
        base: 'main',
        ...(head !== undefined ? { head, target: { kind: 'commit', sha: head } } : { target: { kind: 'worktree', untracked: true } }),
      });
      expect(r?.findings).toEqual([]);
      expect(r?.toolRun.reason).toMatch(/no suppression added; 2 kept or moved from a removed line \(not new\)/);
    });
  }
});

describe('runSuppressionCheck: its git calls, counted', () => {
  // 300 changed source files, two of them adding a directive, one removing one, one under a fixture folder and one
  // README naming one: the pass diffs and reads only the three it must.
  function costRepo(): string {
    const dir = newRepo('suppressions-cost-');
    for (let i = 0; i < 300; i += 1) write(dir, `src/f${String(i).padStart(3, '0')}.ts`, `export const x${String(i)} = 0;\n`);
    write(dir, 'src/gone.ts', `${suppressionCase('ESLint: the next line, a rule').lines.join('\n')}\n`);
    branch(dir);
    for (let i = 0; i < 300; i += 1) write(dir, `src/f${String(i).padStart(3, '0')}.ts`, `export const x${String(i)} = 1;\n`);
    write(dir, 'src/f000.ts', `${caseText(BLANKET)}export const x0 = 1;\n`);
    write(dir, 'src/f001.ts', `${caseText(BLANKET)}export const x1 = 1;\n`);
    write(dir, 'src/gone.ts', 'console.log(x);\n');
    write(dir, 'src/fixtures/f.ts', caseText(BLANKET));
    write(dir, 'README.md', `x\n${suppressionCase('Semgrep: a comment').lines.join('\n')}\n`);
    git(dir, 'add', '-A');
    return dir;
  }
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  const kinds = (calls: readonly string[][]): Record<string, number> => {
    const out: Record<string, number> = {};
    for (const a of calls) {
      const listing = a.includes('-G') ? (a.includes('--text') ? 'binary listing' : 'listing') : 'diff';
      const k = a[0] === 'diff' ? (a.includes('--numstat') ? 'numstat' : listing) : a[0] === 'ls-files' && a.includes('-v') ? 'flags' : (a[0] ?? '');
      out[k] = (out[k] ?? 0) + 1;
    }
    return out;
  };

  // 3.19.0, on purpose: one --numstat listing (the files git judges binary: none here, so no -G --text listing).
  it('a commit target: the merge base, one listing, one --numstat, and per candidate a diff — and its text only when an added line holds a token', async () => {
    const dir = costRepo();
    git(dir, 'commit', '-qm', 'change');
    const head = git(dir, 'rev-parse', 'HEAD');
    const { run, calls } = counting();
    const r = await runSuppressionCheck(dir, { base: 'main', head, target: { kind: 'commit', sha: head }, git: run });
    expect(r?.findings.map((f) => f.file_path).sort()).toEqual(['src/f000.ts', 'src/f001.ts']);
    expect(kinds(calls)).toEqual({ 'merge-base': 1, listing: 1, numstat: 1, diff: 3, show: 2 });
    const named = calls.filter((a) => a.includes('-U0')).map((a) => a[a.length - 1]);
    expect(named.sort()).toEqual(['src/f000.ts', 'src/f001.ts', 'src/gone.ts']);
  });

  // 3.19.0, on purpose: on the working tree, one `ls-files ':(attr:ident)'` and one `check-attr` per 100 of the 301
  // changed files of a read language (the 300 sources and gone.ts; the fixture folder's file is not read). 3.20.0: and
  // exactly one `ls-files -z -v -s` (the index's flags; none set here, so nothing more is asked or read).
  it('a worktree target: no show (the text is read from disk); the files git converts, asked of git; untracked files add one listing', async () => {
    const dir = costRepo();
    const tracked = counting();
    await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: false }, git: tracked.run });
    expect(kinds(tracked.calls)).toEqual({ 'merge-base': 1, listing: 1, numstat: 1, diff: 3, 'ls-files': 1, flags: 1, 'check-attr': 4 });
    const all = counting();
    await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true }, git: all.run });
    expect(kinds(all.calls)).toEqual({ 'merge-base': 1, listing: 1, numstat: 1, diff: 3, 'ls-files': 2, flags: 1, 'check-attr': 4 });
  });
});

describe('runSuppressionCheck: bounds and failures are notes, never a gap', () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  function threeFiles(): string {
    const dir = newRepo('suppressions-bound-');
    for (const n of ['a', 'b', 'c']) write(dir, `src/${n}.ts`, 'export {};\n');
    branch(dir);
    for (const n of ['a', 'b', 'c']) write(dir, `src/${n}.ts`, `${caseText(BLANKET)}export {};\n`);
    return dir;
  }

  it('past the bound: the files read are judged, the rest counted in a note; status ok', async () => {
    const dir = threeFiles();
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: false }, maxFiles: 2 });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.findings).toHaveLength(2);
    expect(r?.notes).toEqual(['1 more changed file(s) with a suppression token past the first 2 were not read']);
    expect(r?.toolRun.reason).toContain(r?.notes[0] ?? '-');
  });

  it('untracked files past the bound: a note, the reads stop', async () => {
    const dir = newRepo('suppressions-untracked-');
    branch(dir);
    for (const n of ['a', 'b', 'c']) write(dir, `src/${n}.ts`, caseText(BLANKET));
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true }, maxFiles: 2 });
    expect(r?.findings).toHaveLength(2);
    expect(r?.notes).toEqual(['1 more untracked file(s) past the first 2 were not read for suppressions']);
  });

  it('a file over the text bound: not judged, counted in a note', async () => {
    const dir = newRepo('suppressions-big-');
    write(dir, 'src/big.ts', 'export {};\n');
    branch(dir);
    write(dir, 'src/big.ts', `${caseText(BLANKET)}${'// x\n'.repeat(450_000)}`);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'big');
    const head = git(dir, 'rev-parse', 'HEAD');
    for (const target of [{ kind: 'commit', sha: head } as const, { kind: 'worktree', untracked: false } as const]) {
      const r = await runSuppressionCheck(dir, { base: 'main', head, target });
      expect(r?.findings).toEqual([]);
      expect(r?.notes).toEqual(['1 changed file(s) over 2 MiB or unreadable were not read for suppressions']);
    }
  });

  it('a -G listing git refuses: skipped with the reason, the same note — no finding, no gap', async () => {
    const dir = threeFiles();
    const failing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
      args.includes('-G') ? { exitCode: 128, stdout: '', stderr: 'fatal: invalid regular expression\n' } : realGit(cwd, args);
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true }, git: failing });
    expect(r?.toolRun).toMatchObject({ name: 'guardian-suppressions', status: 'skipped' });
    expect(r?.findings).toEqual([]);
    expect(r?.notes).toEqual(['the change could not be listed for suppressions (fatal: invalid regular expression): no file was read for them']);
  });

  // 3.21.0 (the shared token-pass reader, `readTokenChanges`): a parity row — it holds on 3.20.0 as well — for the one
  // note of the reader no other row pinned. The tracked files are still read; the untracked one is not.
  it('the untracked files cannot be listed: a note, the tracked files still read — no gap', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, 'export {};\n');
      row.branch();
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, `${caseText(BLANKET)}export {};\n`);
      row.put('src/new.ts', caseText(BLANKET));
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args[0] === 'ls-files' && args.includes('--others') ? { exitCode: 128, stdout: '', stderr: 'fatal: refused\n' } : realGit(cwd, args);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.findings.map((f) => f.file_path).sort()).toEqual(['src/a.ts', 'src/b.ts', 'src/c.ts']);
    expect(r?.notes).toEqual(['the untracked files could not be listed (fatal: refused): none was read for suppressions']);
    expect(r?.toolRun.reason).toContain(r?.notes[0] ?? '-');
  });

  it('a base that names no commit: skipped, no note (the test-integrity pass says it, as its gap)', async () => {
    const dir = threeFiles();
    const r = await runSuppressionCheck(dir, { base: 'no-such-ref', target: { kind: 'worktree', untracked: true } });
    expect(r?.toolRun).toMatchObject({ status: 'skipped', reason: 'no-such-ref names no commit: the change was not read for suppressions' });
    expect(r?.notes).toEqual([]);
  });
});

// 3.19.0: the attribute class. A file of the pass's languages git judges binary — `binary` / `-diff` from any
// attributes file, a driver's `binary = true`, a macro, a NUL byte — was never listed (`-G` does not search it): its
// directive was silent. One `--numstat` listing picks those files (`-\t-`), a `-G --text` listing of their paths alone
// lists the ones whose diff holds a token, and their removed lines carry only their own added ones (`removedOwn`).
// Every row's git is isolated (test/helpers/attributeRepos.ts). The commit target's change / nested rows hold on
// 3.18.0 too (git reads the checked-out tree's attributes there); every other one fails on it.
describe('the attribute class (3.19.0): a file git judges binary is read', () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  const S_BASE = 'export const b = 1;\n';
  const ADDED = ['suppression-added src/b.ts:1'];
  const NUL = String.fromCharCode(0);
  const onAll = <T>(v: T): Record<AttrTarget, T> => ({ worktree: v, index: v, commit: v });
  interface Row {
    id: string;
    line: string;
    source: AttrSource;
    config?: [string, string];
  }
  const ROWS: Row[] = [
    ...ATTR_SOURCES.map((source): Row => ({ id: 'binary', line: '*.ts binary\n', source })),
    ...(
      [
        { id: '-diff', line: '*.ts -diff\n' },
        { id: 'a diff driver whose binary = true', line: '*.ts diff=drv\n', config: ['diff.drv.binary', 'true'] },
        { id: 'a macro that sets binary', line: '[attr]hide binary\n*.ts hide\n' },
      ] as Array<Omit<Row, 'source'>>
    ).flatMap((a) => (['change', 'info'] as const).map((source): Row => ({ ...a, source }))),
  ];
  it.each(ROWS)('$id from $source: the directive is read on every target', async (r) => {
    const got = await inIsolatedRepo(async (row) => {
      if (r.config !== undefined) row.sh('config', ...r.config);
      attributedChange(row, r.source, r.line, [{ path: 'src/b.ts', base: S_BASE, next: caseText(BLANKET) + S_BASE }]);
      return onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));
    });
    expect(got).toEqual(onAll(ADDED));
  });

  // 3.22.0 review 1 (R1-DGHD-05): an inherited GIT_LITERAL_PATHSPECS=1 read the `-G --text` listing's `:(literal)<path>`
  // as a file of that name, so a directive added to a binary-judged file was never read (no finding, nothing handed on).
  it.each(['GIT_LITERAL_PATHSPECS', 'GIT_GLOB_PATHSPECS', 'GIT_NOGLOB_PATHSPECS', 'GIT_ICASE_PATHSPECS'])(
    'with %s=1 inherited: a directive added to a file a base .gitattributes marks binary is read on every target',
    async (name) => {
      const got = await inIsolatedRepo(async (row) => {
        attributedChange(row, 'base', '*.ts binary\n', [{ path: 'src/b.ts', base: S_BASE, next: caseText(BLANKET) + S_BASE }]);
        process.env[name] = '1';
        try {
          return await onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));
        } finally {
          delete process.env[name];
        }
      });
      expect(got).toEqual(onAll(ADDED));
    },
  );

  it('a NUL byte in the file, no attribute: the directive is read on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', `// ${NUL}\n${S_BASE}`);
      row.branch();
      row.put('src/b.ts', `${caseText(BLANKET)}// ${NUL}\n${S_BASE}`);
      return onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));
    });
    expect(got).toEqual(onAll(ADDED));
  });

  // git's -G skips a pair binary on EITHER side — exactly the pairs --numstat reports `-\t-` — so no file is listed
  // by both: a text file the change makes binary is read once.
  it('a NUL byte added to a text file with a directive: read once', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', `${caseText(BLANKET)}// ${NUL}\n${S_BASE}`);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(ADDED);
  });

  it('a binary-judged file renamed with a directive added: only the added line is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/gen/** binary\n');
      row.put('src/gen/old.ts', `${caseText(suppressionCase('ESLint: the whole file, one rule'))}${'export const x = 1;\n'.repeat(20)}`);
      row.branch();
      row.sh('mv', 'src/gen/old.ts', 'src/gen/new.ts');
      row.put('src/gen/new.ts', `${caseText(suppressionCase('ESLint: the whole file, one rule'))}${'export const x = 1;\n'.repeat(20)}${caseText(BLANKET)}`);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['suppression-added src/gen/new.ts:22']);
  });

  // The namesakes: carries the new reading must never bring in, and the carries of its own file it keeps.
  it("N1: a directive renamed out of the languages, the same one added elsewhere: still reported (holds on 3.18.0)", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', caseText(BLANKET) + S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.sh('mv', 'src/a.ts', 'src/a.txt');
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(ADDED);
  });

  it('N2: a -diff file holding a directive deleted, the same one added elsewhere: still reported, the deleted file never diffed', async () => {
    const { run, calls } = counting();
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/gen/** -diff\n');
      row.put('src/gen/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.sh('rm', '-q', 'src/gen/x.ts');
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      return findingRows(await runSuppressionCheck(row.dir, { ...row.at('worktree'), git: run }));
    });
    expect(got).toEqual(ADDED);
    expect(calls.filter((a) => a.includes('-U0')).map((a) => a[a.length - 1])).toEqual(['src/b.ts']);
  });

  for (const target of ['worktree', 'commit'] as const) {
    it(`N2b: a -diff file MODIFIED so its directive goes, the same one added in a text file, ${target}: still reported (holds on 3.18.0)`, async () => {
      const got = await inIsolatedRepo(async (row) => {
        row.put('.gitattributes', 'src/gen/** -diff\n');
        row.put('src/gen/x.ts', caseText(BLANKET) + S_BASE);
        row.put('src/b.ts', S_BASE);
        row.branch();
        row.put('src/gen/x.ts', 'export const b = 2;\n');
        row.put('src/b.ts', caseText(BLANKET) + S_BASE);
        return findingRows(await runSuppressionCheck(row.dir, row.at(target)));
      });
      expect(got).toEqual(ADDED);
    });

    it(`N3c: a -diff bundle rebuilt, a line holding a vendor directive edited in place, ${target}: carried in its own file`, async () => {
      const r = await inIsolatedRepo(async (row) => {
        row.put('.gitattributes', 'dist/** -diff\n');
        row.put('dist/bundle.js', `var a = 1;\n${BLANKET.lines.join('')} var v = 1;\nvar b = 1;\n`);
        row.branch();
        row.put('dist/bundle.js', `var a = 2;\n${BLANKET.lines.join('')} var v = 2;\nvar b = 2;\n`);
        return runSuppressionCheck(row.dir, row.at(target));
      });
      expect(r?.findings).toEqual([]);
      expect(r?.toolRun.reason).toMatch(/no suppression added; 1 kept or moved from a removed line/);
    });
  }

  it('N2c (louder, stated): both files binary-judged, the directive moved between them: reported — a move across two such files is not recognised', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts binary\n');
      row.put('src/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/x.ts', 'export const b = 2;\n');
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(ADDED);
  });

  it('N3: a generated -diff bundle gains a vendor directive: reported (louder); N3b: its tree left out by member: not', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'dist/** -diff linguist-generated=true\n');
      row.put('dist/bundle.js', 'var v = 1;\n');
      row.branch();
      row.put('dist/bundle.js', `${caseText(BLANKET)}var v = 2;\n`);
      expect(findingRows(await runSuppressionCheck(row.dir, row.at('worktree')))).toEqual(['suppression-added dist/bundle.js:1']);
      expect(await runSuppressionCheck(row.dir, { ...row.at('worktree'), member: (p) => !p.startsWith('dist/') })).toBeNull();
    });
  });

  // The cost guard is a count: the -G --text listing runs only when --numstat found a binary-judged file of a read
  // language, restricted to those paths.
  it('a change with no binary-judged file of a read language runs no -G --text listing (a binary asset changed too)', async () => {
    const { run, calls } = counting();
    await inIsolatedRepo(async (row) => {
      row.put('assets/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3]));
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('assets/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 4, 5, 6]));
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      await runSuppressionCheck(row.dir, { ...row.at('worktree'), git: run });
    });
    expect(calls.filter((a) => a.includes('--numstat'))).toHaveLength(1);
    expect(calls.filter((a) => a.includes('-G') && a.includes('--text'))).toEqual([]);
  });

  it('two binary-judged files: one -G --text listing, of their two paths alone (:(literal))', async () => {
    const { run, calls } = counting();
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/gen/** binary\n');
      row.put('src/gen/x.ts', S_BASE);
      row.put('src/gen/y.ts', S_BASE);
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('src/gen/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/gen/y.ts', 'export const b = 2;\n');
      row.put('src/c.ts', 'export const b = 2;\n');
      return findingRows(await runSuppressionCheck(row.dir, { ...row.at('worktree'), git: run }));
    });
    expect(got).toEqual(['suppression-added src/gen/x.ts:1']);
    const asText = calls.filter((a) => a.includes('-G') && a.includes('--text'));
    expect(asText).toHaveLength(1);
    expect(asText[0]?.slice(asText[0].indexOf('--') + 1).sort()).toEqual([':(literal)src/gen/x.ts', ':(literal)src/gen/y.ts']);
  });

  it('a --numstat listing git refuses: a note, the -G listing still read', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('--numstat') ? { exitCode: 128, stdout: '', stderr: 'fatal: refused\n' } : realGit(cwd, args);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    expect(findingRows(r)).toEqual(ADDED);
    expect(r?.notes).toEqual([
      'the files git reads as binary could not be listed (fatal: refused): none of them was read for suppressions',
      'the changed files git converts on their way in could not be listed either (--numstat failed): none was read as its bytes for suppressions',
    ]);
  });

  it('a -G --text listing git refuses: a note, nothing else lost', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/gen/** binary\n');
      row.put('src/gen/x.ts', S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/gen/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('-G') && args.includes('--text') ? { exitCode: 124, stdout: '', stderr: 'git was stopped after 60000 ms\n' } : realGit(cwd, args);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    expect(findingRows(r)).toEqual(ADDED);
    expect(r?.notes).toEqual(['the files git reads as binary could not be listed (git was stopped after 60000 ms): none of them was read for suppressions']);
  });

  // Two readers of one listing (lesson 7): --numstat and --name-status over the same range give the same entries.
  it('parseNumstat reads a range as parseNameStatus does: the same paths, renames included', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/bin/** binary\n');
      row.put('src/keep.ts', S_BASE);
      // Every text distinct: git pairs a deletion and an addition of the same text as a rename.
      row.put('src/gone.ts', 'export const gone = 1;\n');
      row.put('src/moved.ts', `${'export const m = 1;\n'.repeat(20)}`);
      row.put('src/bin/moved.ts', `${'export const k = 1;\n'.repeat(20)}`);
      row.put('src/a name with spaces.ts', S_BASE);
      row.branch();
      row.put('src/keep.ts', 'export const b = 2;\n');
      row.sh('rm', '-q', 'src/gone.ts');
      row.sh('mv', 'src/moved.ts', 'src/renamed.ts');
      row.sh('mv', 'src/bin/moved.ts', 'src/bin/renamed.ts');
      row.put('src/bin/renamed.ts', `${'export const k = 1;\n'.repeat(20)}export const n = 2;\n`);
      row.put('src/new.ts', 'export const fresh = 1;\n');
      row.put('src/a name with spaces.ts', 'export const b = 2;\n');
      row.sh('add', '-A');
      const range = ['--cached', row.sh('rev-parse', 'main')];
      const ns = parseNumstat((await realGit(row.dir, ['diff', '-z', '--numstat', '-M', '--relative', ...range, '--'])).stdout);
      const st = parseNameStatus((await realGit(row.dir, ['diff', '-z', '--name-status', '-M', '--relative', ...range, '--'])).stdout);
      const shape = (e: { path: string; oldPath?: string }): string => `${e.oldPath ?? ''}>${e.path}`;
      expect(ns.map(shape)).toEqual(st.map(shape));
      expect(ns.length).toBe(6);
      expect(ns.filter((e) => e.binary).map(shape)).toEqual(['src/bin/moved.ts>src/bin/renamed.ts']);
    });
  });
});

// 3.19.0: on the working tree, a file git converts on its way in with `ident` or a `filter` is read as its bytes too
// (a token the conversion hides is in no -G listing), its byte-only removed lines carrying only its own added
// directives; an `ident` file git shows unchanged is listed by `ls-files ':(attr:ident)'`. A file in UTF-16 is read
// decoded, and a line where git's diff and the text disagree is judged by itself (M7), never skipped.
describe("the working tree's bytes and the text's encoding (3.19.0)", () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  const S_BASE = 'export const b = 1;\n';
  const ADDED = ['suppression-added src/b.ts:1'];
  const FAKE_FILTER = '[filter "fake"]\n\tclean = git hash-object --stdin | sed -e s/^/oid-/\n\tsmudge = cat\n';
  const worktree = async (row: GitRow): Promise<string[] | null> => findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
  const spanned = `/* $Id: */ ${BLANKET.lines.join('')} /* $ */\n${S_BASE}`;

  it.each(['change', 'info'] as const)('a directive inside an ident span only (attribute from %s): git lists nothing, the bytes are read', async (source) => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, source, '*.ts ident\n', [{ path: 'src/b.ts', base: `/* $Id$ */\n${S_BASE}`, next: spanned }]);
      return worktree(row);
    });
    expect(got).toEqual(ADDED);
  });

  it('a user-global filter (an LFS-like clean): git diffs the pointer, the bytes are read', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.setGlobal(FAKE_FILTER);
      attributedChange(row, 'change', '*.ts filter=fake\n', [{ path: 'src/b.ts', base: S_BASE, next: caseText(BLANKET) + S_BASE }]);
      return worktree(row);
    });
    expect(got).toEqual(ADDED);
  });

  // The namesake of N2b for the bytes: a line only the bytes remove (a span re-written on a line holding a directive)
  // carries its own file's re-added directive, never one another file adds. Holds on 3.18.0.
  it('namesake: an ident span re-written on a directive line, the same directive added in another file: that one is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts ident\n');
      row.put('src/x.ts', `${BLANKET.lines.join('')} // $Id$\nexport const x = 1;\n`);
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('src/x.ts', `${BLANKET.lines.join('')} // $Id: rewritten $\nexport const x = 1;\n`);
      row.put('src/c.ts', caseText(BLANKET) + S_BASE);
      return worktree(row);
    });
    expect(got).toEqual(['suppression-added src/c.ts:1']);
  });

  it('ISO-8859-1 working-tree-encoding, a directive added on a non-ASCII line: reported once (the line the text disagrees on is judged by itself)', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts working-tree-encoding=ISO-8859-1\n');
      row.put('src/b.ts', Buffer.from(S_BASE, 'latin1'));
      row.branch();
      row.put('src/b.ts', Buffer.from(`${S_BASE}${BLANKET.lines.join('')} // caf${String.fromCharCode(0xe9)}\n`, 'latin1'));
      return worktree(row);
    });
    expect(got).toEqual(['suppression-added src/b.ts:2']);
  });

  // 3.20.0 (fix round 1): such a file's bytes are read too, whatever they are — both texts of that line hold the
  // directive; the step's reason counts it once, as it reports it once.
  it('ISO-8859-1 working-tree-encoding, a directive added on a non-ASCII line: counted once in the reason', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts working-tree-encoding=ISO-8859-1\n');
      row.put('src/b.ts', Buffer.from(S_BASE, 'latin1'));
      row.branch();
      row.put('src/b.ts', Buffer.from(`${S_BASE}${BLANKET.lines.join('')} // caf${String.fromCharCode(0xe9)}\n`, 'latin1'));
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(r?.toolRun.reason).toMatch(/: 1 suppression\(s\) added — 1 with no reason reported/);
  });

  // Changed on purpose (review 1 of 3.19.0, R1-ATTR-01): a working-tree-encoding file with no byte-order mark is read
  // as 3.18.0 read it, its bytes as UTF-8 (a declaration a change can make for a UTF-8 file is never decoded). git's
  // lines are its conversion's, so each directive is judged by itself (M7): the reason above b.ts's is not read — louder.
  it('UTF-16LE working-tree-encoding (no mark): each directive git shows judged by itself, the reason above not read', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('.gitattributes', '*.ts working-tree-encoding=UTF-16LE\n');
      row.put('src/b.ts', Buffer.from(`// generated by the build step\n${caseText(BLANKET)}${S_BASE}`, 'utf16le'));
      row.put('src/c.ts', Buffer.from(caseText(BLANKET) + S_BASE, 'utf16le'));
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/b.ts:2', 'suppression-added src/c.ts:1']);
  });

  // Changed on purpose (fix round 2 of 3.19.0, the union): the files are decoded by their mark, so they are also read
  // as 3.18.0 read them — git's lines (its conversion) beside the disk's UTF-16 bytes as UTF-8, which disagree on every
  // line: each directive judged by itself, the reason above b.ts's not read, as in the no-mark row above. c.ts's, which
  // both readings report on its line, once. Changed on purpose again (fix round 3, R3-ATTR-03): b.ts's directive, reasoned
  // in one reading and reported in the other, is counted once, as reported (the louder) — the reason read "2 with no
  // reason reported, 1 with a reason" for 2 directives.
  it('UTF-16 working-tree-encoding (a mark): the decoded reading reads the reason above b.ts, 3.18.0\'s does not; c.ts once', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('.gitattributes', '*.ts working-tree-encoding=UTF-16\n');
      const marked = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
      row.put('src/b.ts', marked(`// generated by the build step\n${caseText(BLANKET)}${S_BASE}`));
      row.put('src/c.ts', marked(caseText(BLANKET) + S_BASE));
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/b.ts:2', 'suppression-added src/c.ts:1']);
    expect(r?.toolRun.reason).toMatch(/^read 2 changed file\(s\) with a suppression token from \w+ to the working tree: 2 suppression\(s\) added — 2 with no reason reported$/);
  });

  it('UTF-16 working-tree-encoding (a mark), one bare directive: both readings report it on its line, reported and counted once', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('.gitattributes', '*.ts working-tree-encoding=UTF-16\n');
      row.put('src/c.ts', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(caseText(BLANKET) + S_BASE, 'utf16le')]));
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/c.ts:1']);
    expect(r?.toolRun.reason).toContain(': 1 suppression(s) added — 1 with no reason reported');
  });

  it('the files git converts could not be listed: a note, nothing else lost', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args[0] === 'check-attr' ? { exitCode: 128, stdout: '', stderr: 'fatal: refused\n' } : realGit(cwd, args);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    expect(findingRows(r)).toEqual(ADDED);
    expect(r?.notes).toEqual(['the files git converts on their way in could not be listed (fatal: refused): none was read as its bytes for suppressions']);
  });
});

// Review 1 of 3.19.0 (R1-ATTR-01, -02, -03) in the suppressions pass: no UTF-16 guess; a pair with a UTF-16 side git
// does not convert compared decoded in place of git's lines (its lines are the side's bytes), the decoded removed
// lines carrying only the file's own directives; a file decoded by its mark read as 3.18.0 read it too, whatever its
// language's tools do with the mark (a shell runs on after a failed first line, a Svelte file's markup is rendered —
// fix round 2: the union, no list of languages); the ident files git shows unchanged their own bound.
describe('review 1 of 3.19.0: the suppressions pass reads what the tools read', () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  const LINE = suppressionCase('ESLint: a line, every rule').lines[0] ?? '';
  const S_BASE = 'export const b = 1;\n';
  const marked = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
  const onAll = (v: string[]): Record<AttrTarget, string[]> => ({ worktree: v, index: v, commit: v });
  const onTargets = (row: GitRow): Promise<Record<AttrTarget, string[] | null>> => onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));

  it('a NUL-interleaved first line no longer makes the file read as UTF-16: a top-of-file directive under `*.ts diff` is reported', async () => {
    const top = suppressionCase('TypeScript: @ts-nocheck at the top');
    const comment = Buffer.concat([Buffer.from('//'), Buffer.from('x'.padEnd(2047, ' '), 'utf16le'), Buffer.from('\n')]);
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts diff\n');
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', Buffer.concat([comment, Buffer.from(caseText(top))]));
      return onTargets(row);
    });
    expect(got).toEqual(onAll(['suppression-added src/b.ts:2']));
  });

  it('UTF-16LE to UTF-8, the content unchanged: nothing added, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', marked(caseText(BLANKET) + S_BASE));
      row.branch();
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      return onTargets(row);
    });
    expect(got).toEqual(onAll([]));
  });

  it('the same with a directive line edited in place and one directive added: that one, once', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', marked(`${caseText(BLANKET)}${LINE}\n${S_BASE}`));
      row.branch();
      row.put('src/b.ts', `${caseText(BLANKET)}${LINE.replace('(x)', '(y)')}\n${S_BASE}${LINE.replace('(x)', '(z)')}\n`);
      return onTargets(row);
    });
    expect(got).toEqual(onAll(['suppression-added src/b.ts:4']));
  });

  // The namesake of N2b for the re-encoding: the lines only the decoded comparison removes carry only their own file's
  // directives. A file re-saved from UTF-8 to UTF-16 under `*.ts diff` (forced text: in git's own listing) kept its
  // directive, and c.ts adding the same one read as moved — 3.18.0 too; reported now.
  it('UTF-8 to UTF-16LE under `*.ts diff`, its directive kept, the same directive added in c.ts: c.ts is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts diff\n');
      row.put('src/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('src/x.ts', marked(caseText(BLANKET) + S_BASE));
      row.put('src/c.ts', caseText(BLANKET) + S_BASE);
      return onTargets(row);
    });
    expect(got).toEqual(onAll(['suppression-added src/c.ts:1']));
  });

  // Fix round 2 of 3.19.0 (the union, in place of a list of the languages whose tools run past a mark): such a file is
  // decoded by its mark AND read as 3.18.0 read it — git's lines, its text in UTF-8 — and its findings are both
  // readings'. Decoded, its UTF-8 content is garbage; 3.18.0's reading reports the directive after the mark, in a
  // language the old list named (a shell, Svelte, PHP) or not (Python, TypeScript). Each holds on 3.18.0.
  it.each([
    ['a shell script (it runs on after a failed first line)', 'scripts/a.sh', 'ShellCheck: all', 'echo hi\n', 'suppression-added scripts/a.sh:3'],
    ['a Svelte file (its markup is rendered)', 'src/A.svelte', 'ESLint: a Svelte HTML comment, every rule', '<div></div>\n', 'suppression-added src/A.svelte:3'],
    ['a PHP file (PHP prints the bytes before its open tag)', 'src/A.php', 'phpcs: disable', '<?php\n', 'suppression-added src/A.php:3'],
    ['a Python file (not on the old list)', 'pkg/a.py', 'noqa: every code', 'x = 1\n', 'suppression-added pkg/a.py:3'],
    ['a TypeScript file (not on the old list)', 'src/b.ts', 'ESLint: the whole file, every rule', S_BASE, 'suppression-added src/b.ts:3'],
  ])("%s led by a UTF-16 mark, its content UTF-8 (no NUL): 3.18.0's reading, the directive after the mark reported on every target", async (_name, path, name, base, want) => {
    const c = suppressionCase(name);
    const lines = c.lines.filter((l) => !base.startsWith(l));
    const got = await inIsolatedRepo(async (row) => {
      row.put(path, base);
      row.branch();
      row.put(path, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\n${base}${lines.join('\n')}\n`)]));
      return onTargets(row);
    });
    expect(got).toEqual(onAll([want]));
  });

  // 3.18.0's reading judges each line with its context (git's line and the UTF-8 text agree): the reason above one
  // directive is read, the bare one is reported and counted.
  it("a TypeScript file led by a UTF-16 mark, its content UTF-8: 3.18.0's reading reads the reason above one directive, reports the bare one", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\n${S_BASE}// generated by the build step\n${caseText(BLANKET)}${LINE}\n`)]));
      return runSuppressionCheck(row.dir, row.at('commit'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/b.ts:5']);
    // The larger reading's counts: 3.18.0's reason, word for word.
    expect(r?.toolRun.reason).toContain(': 2 suppression(s) added — 1 with no reason reported, 1 with a reason');
  });

  it('a mark-led file and a plain one add the same directive on the same line: one finding each', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/a.ts', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\n${S_BASE}${caseText(BLANKET)}`)]));
      row.put('src/b.ts', `\n${S_BASE}${caseText(BLANKET)}`);
      return runSuppressionCheck(row.dir, row.at('commit'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/a.ts:3', 'suppression-added src/b.ts:3']);
  });

  // The namesake of N2b for the union: 3.18.0's reading carries what the change's other files remove.
  it('a directive moved from a plain file into a mark-led one: carried, nothing reported, the reason counting it, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/x.ts', caseText(BLANKET) + S_BASE);
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/x.ts', S_BASE);
      row.put('src/b.ts', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\n${S_BASE}${caseText(BLANKET)}`)]));
      return onEachTarget(row, async (o) => {
        const r = await runSuppressionCheck(row.dir, o);
        // 3.18.0's reading is the one that sees the move: its count is the reason's (3.18.0's words).
        return { rows: findingRows(r), carried: (r?.toolRun.reason ?? '').endsWith(': no suppression added; 1 kept or moved from a removed line (not new)') };
      });
    });
    const none = { rows: [], carried: true };
    expect(got).toEqual({ worktree: none, index: none, commit: none });
  });

  // Under a forced `diff` attribute git judges a UTF-16 pair as text and lists it: 3.18.0 read its UTF-16 side's bytes
  // as lines, so a re-save from UTF-16 reads every directive of the UTF-8 side as added — the floor reports what 3.18.0
  // reported. The decoded reading alone (the default, a pair git judges binary: the rows above) reports nothing.
  it('UTF-16LE to UTF-8 under `*.ts diff`, the content unchanged: 3.18.0\'s finding, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts diff\n');
      row.put('src/b.ts', marked(caseText(BLANKET) + S_BASE));
      row.branch();
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      return onTargets(row);
    });
    expect(got).toEqual(onAll(['suppression-added src/b.ts:1']));
  });

  it('the same re-save adding a @ts-ignore beside the kept directive: the decoded reading\'s one and 3.18.0\'s two, two findings', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts diff\n');
      row.put('src/b.ts', marked(`${BLANKET.lines[0] ?? ''}\n${S_BASE}`));
      row.branch();
      row.put('src/b.ts', `${BLANKET.lines[0] ?? ''} ${suppressionCase('TypeScript: @ts-ignore').lines[0] ?? ''}\n${S_BASE}`);
      return runSuppressionCheck(row.dir, row.at('commit'));
    });
    expect(r?.findings.map((f) => `${f.subcategory ?? ''} ${f.file_path ?? ''}:${String(f.line_start)}`).sort()).toEqual([
      'suppression:eslint-disable src/b.ts:1',
      'suppression:ts-ignore src/b.ts:1',
    ]);
  });

  // 3.18.0's reading carries what git's lines remove: a directive the change only moves inside such a file is no new one.
  it('a TypeScript file led by a UTF-16 mark, its content UTF-8, its directive moved down: nothing reported, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', caseText(BLANKET) + S_BASE);
      row.branch();
      row.put('src/b.ts', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\n${S_BASE}${caseText(BLANKET)}`)]));
      return onTargets(row);
    });
    expect(got).toEqual(onAll([]));
  });

  it('the ident files git shows unchanged never count toward the bound: 2 changed files and a span directive at maxFiles 2', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts ident\n');
      for (const n of ['b', 'c']) row.put(`src/${n}.ts`, S_BASE);
      row.put('src/d.ts', `/* $Id$ */\n${S_BASE}`);
      row.branch();
      for (const n of ['b', 'c']) row.put(`src/${n}.ts`, caseText(BLANKET) + S_BASE);
      row.put('src/d.ts', `/* $Id: */ ${BLANKET.lines.join('')} /* $ */\n${S_BASE}`);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(findingRows(r)).toEqual(['suppression-added src/b.ts:1', 'suppression-added src/c.ts:1', 'suppression-added src/d.ts:1']);
    expect(r?.notes).toEqual([]);
  });

  it("an imported history's foreign $Id spans (git shows the files unchanged): no note, no git show of them", async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of [0, 1]) row.put(`src/f${String(n)}.ts`, `// $Id: f${String(n)}.ts 1234 2010-01-01 12:00:00Z jdoe $\n${caseText(BLANKET)}${S_BASE}`);
      const past = new Date(Date.now() - 60_000);
      for (const n of [0, 1]) utimesSync(join(row.dir, 'src', `f${String(n)}.ts`), past, past);
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'import');
      row.put('.gitattributes', '*.ts ident\n');
      row.put('src/c.ts', S_BASE);
      row.branch();
      row.put('src/c.ts', caseText(BLANKET) + S_BASE);
      const calls: string[][] = [];
      const run = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
        calls.push([...args]);
        return realGit(cwd, args);
      };
      const out = await runSuppressionCheck(row.dir, { ...row.at('worktree'), git: run, maxFiles: 2 });
      // c.ts is an ident file too: its base is shown, as for any file git converts. The imported ones never are.
      return { out, shows: calls.filter((a) => a[0] === 'show' && a.some((x) => /src\/f\d\.ts$/.test(x))).length };
    });
    expect(findingRows(r.out)).toEqual(['suppression-added src/c.ts:1']);
    expect(r.out?.notes).toEqual([]);
    expect(r.shows).toBe(0);
  });
});

// Fix round 3 of 3.19.0 (R3-ATTR-01, R3-ATTR-03). A file whose after side carries a UTF-16 mark, a UTF-16 lead line,
// then UTF-8 code (PHP prints the bytes before its open tag, a shell runs on after the failed first line, a Svelte
// file's text outside its blocks is no code): git judges the pair binary (the lead's NULs), so 3.18.0's listing never
// holds it, and decoded its code is garbage — no reading read the directive, and the reason said "no suppression added".
// A third reading compares its two sides' UTF-8 texts line by line (no git call), the lines it removes carrying only its
// own added ones. Never for a mark on the base alone. And the reason counts each directive once, as the loudest
// reading judged it, under a finding's own identity (kind, file, line).
describe('fix round 3 of 3.19.0: a file whose after side carries the mark is read as its UTF-8 sides line by line too', () => {
  const markLead = (code: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('lead\n', 'utf16le'), Buffer.from(code)]);
  const marked = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
  const textMark = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s)]);
  const caseLines = (name: string, base: string): string => `${suppressionCase(name).lines.filter((l) => !base.startsWith(l)).join('\n')}\n`;
  const S_BASE = 'export const b = 1;\n';
  /** The rows and the reason on each target, and whether the reason's reported count is the rows'. */
  const onTargets = (row: GitRow): Promise<Record<AttrTarget, { rows: string[] | null; reason: string }>> =>
    onEachTarget(row, async (o) => {
      const r = await runSuppressionCheck(row.dir, o);
      return { rows: findingRows(r), reason: (r?.toolRun.reason ?? '').replace(/from \w+ to [^:]+:/, 'from <base> to <target>:') };
    });
  const each = <T>(v: T): Record<AttrTarget, T> => ({ worktree: v, index: v, commit: v });
  const ONE = 'read 1 changed file(s) with a suppression token from <base> to <target>: 1 suppression(s) added — 1 with no reason reported';

  it.each([
    ['a PHP file', 'src/b.php', 'phpcs: disable', '<?php\n$a = 1;\n', 'suppression-added src/b.php:4'],
    ['a shell script', 'scripts/a.sh', 'ShellCheck: all', '#!/bin/sh\necho a\n', 'suppression-added scripts/a.sh:5'],
    ['a Svelte file', 'src/A.svelte', 'ESLint: a Svelte HTML comment, every rule', '<div></div>\n', 'suppression-added src/A.svelte:3'],
    ['a Python file (no list of languages)', 'pkg/a.py', 'noqa: every code', 'x = 1\n', 'suppression-added pkg/a.py:3'],
  ])('%s gains a directive after a mark and a UTF-16 lead: reported on every target, the reason counting it', async (_name, path, name, base, want) => {
    const got = await inIsolatedRepo(async (row) => {
      row.put(path, base);
      row.branch();
      row.put(path, markLead(`${base}${caseLines(name, base)}`));
      return onTargets(row);
    });
    expect(got).toEqual(each({ rows: [want], reason: ONE }));
  });

  // A file new to git: staged or committed, every line of its UTF-8 reading is added; on the working tree it is
  // untracked, read from disk as UTF-8 (as 3.18.0 read it).
  it('a new PHP file led by the mark and a lead, a directive in its code: reported on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.php', '<?php\n');
      row.branch();
      row.put('src/b.php', markLead(`<?php\n${caseLines('phpcs: disable', '<?php\n')}`));
      return onTargets(row);
    });
    expect(got).toEqual(each({ rows: ['suppression-added src/b.php:3'], reason: ONE }));
  });

  // N2b's namesake for the third reading: x.php re-saved in UTF-16 keeps its directive, which its UTF-8 sides read as
  // removed — that carries only x.php's own added directives, never b.php's new one.
  it("a file re-saved in UTF-16 keeping a directive, another gaining the same one after a mark and a lead: the other's reported", async () => {
    const got = await inIsolatedRepo(async (row) => {
      const kept = `<?php\n${caseLines('phpcs: disable', '<?php\n')}`;
      row.put('src/x.php', kept);
      row.put('src/b.php', '<?php\n$a = 1;\n');
      row.branch();
      row.put('src/x.php', marked(kept));
      row.put('src/b.php', markLead(`<?php\n$a = 1;\n${caseLines('phpcs: disable', '<?php\n')}`));
      return onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));
    });
    expect(got).toEqual(each(['suppression-added src/b.php:4']));
  });

  // R3-ATTR-03: the maxima, each a reading's figure. A rule named in 3.18.0's reading (and the third), garbage decoded.
  it('a directive naming its rule after a mark (no NUL): counted once, as naming its rule', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', textMark(`\n${S_BASE}${caseLines('ESLint: the next line, a rule', S_BASE)}`));
      return onTargets(row);
    });
    expect(got).toEqual(each({ rows: [], reason: 'read 1 changed file(s) with a suppression token from <base> to <target>: 1 suppression(s) added — 1 naming the rule(s) they silence' }));
  });

  it('two directives of one kind on two lines after a mark: two, each counted once', async () => {
    const line = suppressionCase('ESLint: a line, every rule').lines[0] ?? '';
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/b.ts', S_BASE);
      row.branch();
      row.put('src/b.ts', textMark(`\n${S_BASE}${line}\n${line.replace('(x)', '(y)')}\n`));
      return onTargets(row);
    });
    expect(got).toEqual(
      each({
        rows: ['suppression-added src/b.ts:3', 'suppression-added src/b.ts:4'],
        reason: 'read 1 changed file(s) with a suppression token from <base> to <target>: 2 suppression(s) added — 2 with no reason reported',
      }),
    );
  });

  // `unread` is the decoded reading's (every reading reads a file's text alike): a file over the bound beside the mark-led one.
  it('a mark-led file beside one over 2 MiB: the directive reported, the big file in the note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/b.php', '<?php\n$a = 1;\n');
      row.put('src/big.ts', 'export {};\n');
      row.branch();
      row.put('src/b.php', markLead(`<?php\n$a = 1;\n${caseLines('phpcs: disable', '<?php\n')}`));
      row.put('src/big.ts', `${caseText(suppressionCase('ESLint: the whole file, every rule'))}${'// x\n'.repeat(450_000)}`);
      return runSuppressionCheck(row.dir, row.at('commit'));
    });
    expect(findingRows(r)).toEqual(['suppression-added src/b.php:4']);
    expect(r?.notes).toEqual(['1 changed file(s) over 2 MiB or unreadable were not read for suppressions']);
    expect(r?.toolRun.reason).toContain(': 1 suppression(s) added — 1 with no reason reported; 1 changed file(s) over 2 MiB');
  });
});

// 3.20.0: a comment ends at a lone CR (and U+2028, U+2029, NEL) for tsc, Roslyn, ESLint and CPython, while git's diff
// splits on LF only. The pieces reading is a SEPARATE reading merged as the others: findings a union (beyond keeps each
// key once, its second reading's too: two pieces of one git line hold one row twice), each directive's loudest
// judgement. All five fail on 3.19.0 but d.js, the union row (it holds there: the line reading reports it).
describe('the pieces reading (3.20.0): each piece after a lone CR read as a line of its own, on every target', () => {
  const CR = String.fromCharCode(0x0d);
  const LS = String.fromCharCode(0x2028);
  const first = (name: string): string => suppressionCase(name).lines[0] ?? '';
  const TS_IGNORE = first('TypeScript: @ts-ignore');
  const TS_EXPECT = first('TypeScript: @ts-expect-error outside a test');
  const NAMED_NEXT = first('ESLint: the next line, a rule');
  const ESLINT_NEXT = NAMED_NEXT.slice(0, NAMED_NEXT.indexOf(' no-console'));
  const each = <T>(v: T): Record<AttrTarget, T> => ({ worktree: v, index: v, commit: v });

  it('one finding per directive, at its git line; the union keeps what the line reading reports; the reason counts each once', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'const a = 1;\nconst b: string = 2;\n');
      row.put('src/c4.ts', 'a();\nb();\n');
      row.put('src/d.js', `x();\n// a${CR}/* b\n*/\n`);
      row.put('src/m.ts', ['a();', ESLINT_NEXT, 'b();'].join(CR));
      row.branch();
      // A directive after a lone CR in a comment (tsc obeys it).
      row.put('src/a.ts', `const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`);
      // Two of one row in two pieces of one git line: one finding.
      row.put('src/c4.ts', `a();\n// x${CR}${TS_IGNORE}${CR}${TS_IGNORE}\nb();\n`);
      // A new classic-Mac file (one git line) with two: one finding.
      row.put('src/c5.ts', ['a();', TS_IGNORE, 'b();', TS_IGNORE, 'c();', ''].join(CR));
      // The union: the pieces reading reads this directive inside the block `/* b` opens; the line reading reports it.
      row.put('src/d.js', `x();\n// a${CR}/* b\n${ESLINT_NEXT}\n*/\n`);
      // A classic-Mac file edited around the directive it keeps: only the new one.
      row.put('src/m.ts', ['a();', ESLINT_NEXT, 'b();', TS_IGNORE, 'c();'].join(CR));
      return onEachTarget(row, async (o) => {
        const r = await runSuppressionCheck(row.dir, o);
        return { rows: findingRows(r), reason: (r?.toolRun.reason ?? '').replace(/from \w+ to [^:]+:/, 'from <base> to <target>:') };
      });
    });
    expect(got).toEqual(
      each({
        rows: ['suppression-added src/a.ts:2', 'suppression-added src/c4.ts:2', 'suppression-added src/c5.ts:1', 'suppression-added src/d.js:3', 'suppression-added src/m.ts:1'],
        // m.ts's kept directive: the line reading reads the words after it in its one git line as a reason (3.19.0
        // says the same), the pieces reading carries it — the louder stands.
        reason: 'read 5 changed file(s) with a suppression token from <base> to <target>: 6 suppression(s) added — 5 with no reason reported, 1 with a reason',
      }),
    );
  });

  // Review 1 of 3.20.0, R1-DGX-01: a new directive in an earlier-sorted file took the removed piece a kept one of the
  // same text needed, so the merge reported both (the line reading the new one, the pieces reading the kept one) and
  // the reason lost "kept or moved" — on all three targets; with a module-wide `# type: ignore` kept, a medium where
  // 3.19.0 passes `--fail-on medium`. The split's carries go to the file's own pieces first: one finding, in both
  // path orders. The mirror (a kept BLOCK comment, the same key whole and split) keeps the line reading's attribution:
  // one finding, where the line reading puts it.
  const MYPY_LINE = (suppressionCase('mypy: # type: ignore on a line').lines[1] ?? '').replace('foo.bar', 'os.f');
  const MYPY_MODULE = suppressionCase('mypy: # type: ignore before any code (the whole module)').lines[0] ?? '';
  const ESLINT_FILE_ONE = first('ESLint: the whole file, one rule');
  const mac = (...lines: string[]): string => lines.join(CR);
  const KEPT_REASON = 'read 2 changed file(s) with a suppression token from <base> to <target>: 1 suppression(s) added — 1 with no reason reported; 1 kept or moved from a removed line (not new)';
  const stealShapes: ReadonlyArray<readonly [string, string, string, string, [string, string], string]> = [
    ['steal', 'ts', `x();\n${TS_IGNORE}\nfoo();\n`, 'x();\n', [mac('let x = 1;', TS_IGNORE, "const y: number = 's';"), mac('let x = 2;', TS_IGNORE, "const y: number = 's';")], 'new'],
    ['stealLS', 'ts', `x();\n${TS_IGNORE}\nfoo();\n`, 'x();\n', [`const y = f(); // note${LS}${TS_IGNORE}\nz();\n`, `const y = f(1); // note${LS}${TS_IGNORE}\nz();\n`], 'new'],
    ['stealSev', 'py', `import os\n${MYPY_LINE}\n`, 'import os\n', [mac('#!/usr/bin/env python', MYPY_MODULE, 'import os', ''), mac('#!/usr/bin/env python3', MYPY_MODULE, 'import os', '')], 'new'],
    ['the mirror', 'ts', `x();\n${ESLINT_FILE_ONE}\nfoo();\n`, 'x();\n', [mac('let x = 1;', ESLINT_FILE_ONE, 'console.log(x);'), mac('let x = 2;', ESLINT_FILE_ONE, 'console.log(x);')], 'first'],
  ];
  const stealCases = stealShapes.flatMap(([shape, ext, addedText, addedBase, kept, where]) =>
    (['a', 'z'] as const).map((order) => ({ name: `${shape}, the new directive in src/${order}.${ext} (b.${ext} keeps one)`, ext, addedText, addedBase, kept, where, order })),
  );
  it.each(stealCases)(
    '$name: one finding, the kept directive kept or moved, on every target',
    async ({ ext, addedText, addedBase, kept: [keptBase, keptNext], where, order }) => {
      const newPath = `src/${order}.${ext}`;
      const keptPath = `src/b.${ext}`;
      const got = await inIsolatedRepo(async (row) => {
        row.put(newPath, addedBase);
        row.put(keptPath, keptBase);
        row.branch();
        row.put(newPath, addedText);
        row.put(keptPath, keptNext);
        return onEachTarget(row, async (o) => {
          const r = await runSuppressionCheck(row.dir, o);
          return { rows: findingRows(r), sev: (r?.findings ?? []).map((f) => f.severity), reason: (r?.toolRun.reason ?? '').replace(/from \w+ to [^:]+:/, 'from <base> to <target>:') };
        });
      });
      // The new one, or — the mirror — whichever the line reading reports: the first file in path order takes the carry.
      const at = where === 'new' || order === 'z' ? `suppression-added ${newPath}:2` : `suppression-added ${keptPath}:1`;
      expect(got).toEqual(each({ rows: [at], sev: ['low'], reason: KEPT_REASON }));
    },
  );

  // Review 1 of 3.20.0, R1-DGMX-06: the three chains composed — a directive after a lone CR in the bytes of a
  // UTF-16LE-labelled UTF-8 file (ENC's reading) is read by the pieces reading. Holds on 3d0eb94a; 3.19.0 reads neither.
  it('composed: a directive after a lone CR in a working-tree-encoding file over UTF-8 bytes is reported on the working tree', async () => {
    const even = (s: string): Buffer => {
      const b = Buffer.from(s, 'utf8');
      return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from('\n')]);
    };
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', 'src/b.ts working-tree-encoding=UTF-16LE\n', [
        { path: 'src/b.ts', base: 'export const a = 1;\n', next: even(`export const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`) },
      ]);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['suppression-added src/b.ts:2']);
  });
});

// 3.20.0 (DGENC): a UTF-16 `working-tree-encoding` over a UTF-8 file made git store and diff it as CJK — no token in
// any `-G` listing — while a checkout writes the bytes back: a directive added there was read by no pass. On the working
// tree such a file is read as its bytes too, whatever they are (fix round 1: U8); its bytes add lines only (a stateful label — ISO-2022-JP's redundant
// escape, UTF-7's `+ACo-` — makes git's line a directive its bytes are not: such a line removed must carry nothing). The
// index and commit targets read the stored text: null, pinned (the stated limit).
describe('3.20.0: a working-tree-encoding over UTF-8 bytes, on the working tree', () => {
  const BLANKET = suppressionCase('ESLint: the whole file, every rule');
  const D = BLANKET.lines[0] ?? '';
  const even = (s: string): Buffer => {
    const b = Buffer.from(s, 'utf8');
    return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from('\n')]);
  };
  const LE = (s: string): Buffer => Buffer.from(s, 'utf16le');
  const onTargets = (row: GitRow): Promise<Record<AttrTarget, string[] | null>> => onEachTarget(row, async (o) => findingRows(await runSuppressionCheck(row.dir, o)));

  it('U1 the change declares UTF-16LE for b.ts and adds a bare directive: reported on the working tree; null on index and commit', async () => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', 'src/b.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/b.ts', base: 'export const a = 1;\n', next: even(`export const a = 1;\n${D}\nexport const b = 2;\n`) }]);
      return onTargets(row);
    });
    expect(got).toEqual({ worktree: ['suppression-added src/b.ts:2'], index: null, commit: null });
  });

  it('U2 a base-held UTF-16LE b.ts rewritten in UTF-8 with a bare directive: reported on the working tree', async () => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'base', '*.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/b.ts', base: LE('export const a = 1;\n'), next: even(`export const a = 1;\n${D}\nexport const b = 2;\n`) }]);
      return onTargets(row);
    });
    expect(got).toEqual({ worktree: ['suppression-added src/b.ts:2'], index: null, commit: null });
  });

  it('U3 control: a genuine base-held UTF-16LE b.ts holding the directive, the same directive added again: reported on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'base', '*.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/b.ts', base: LE(`${D}\nexport const a = 1;\n`), next: LE(`${D}\nexport const a = 1;\n${D}\nexport const b = 2;\n`) }]);
      return onTargets(row);
    });
    const added = ['suppression-added src/b.ts:3'];
    expect(got).toEqual({ worktree: added, index: added, commit: added });
  });

  // Holds on 3.19.0: its bytes read besides must not make it quieter. git reads each escaped line as the directive (two
  // in the base it stores), the runner reads none of them; the change adds one real directive on top.
  it.each([
    ['ISO-2022-JP', D.replace('disable', `dis${String.fromCharCode(0x1b)}(Bable`)],
    ['UTF-7', D.replace(/\*/g, '+ACo-')],
  ])('U5 a stateful label (%s): the directive the change adds is reported, never carried by a line only its bytes remove', async (label, escaped) => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'base', `src/b.ts working-tree-encoding=${label}\n`, [
        { path: 'src/b.ts', base: `${escaped}\n${escaped}\nexport const a = 1;\n`, next: `${D}\n${escaped}\n${escaped}\nexport const a = 1;\n` },
      ]);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['suppression-added src/b.ts:3']);
  });

  // R1-ENC-02: the byte shapes the 3.20.0 filter (well-formed UTF-8, no NUL) left unread — read as its bytes too now.
  it.each([
    ['one invalid byte in a comment', Buffer.concat([Buffer.from('// x', 'utf8'), Buffer.from([0xff]), Buffer.from(`\nexport const a = 1;\n${D}\nexport const b = 2;\n`, 'utf8')]), 3],
    ['a Windows-1252 comment', Buffer.from(`// configura${String.fromCharCode(0xe7)}${String.fromCharCode(0xe3)}o\nexport const a = 1;\n${D}\nexport const b = 2;\n`, 'latin1'), 3],
    ['a NUL pair at the end', Buffer.concat([even(`export const a = 1;\n${D}\nexport const b = 2;\n`), Buffer.from([0, 0])]), 2],
  ] as const)('U8 the change declares UTF-16LE for b.ts (%s) and adds a bare directive: reported on the working tree', async (_what, next, line) => {
    // An even length: git converts it as UTF-16 (an odd one it refuses to add).
    const bytes = next.length % 2 === 0 ? next : Buffer.concat([next, Buffer.from('\n')]);
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', 'src/b.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/b.ts', base: 'export const a = 1;\n', next: bytes }]);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual([`suppression-added src/b.ts:${String(line)}`]);
  });

  it('U7 a file over 2 MiB under such a declaration: not read as its bytes, named in a note (this pass never gates)', async () => {
    const pad = `// ${'x'.repeat(77)}\n`.repeat(27_000);
    const r = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', '*.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/b.ts', base: `export const a = 1;\n${pad}`, next: even(`export const a = 1;\n${D}\n${pad}`) }]);
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(r?.notes).toContain('src/b.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes for suppressions');
  });

  // 3.21.0 (the shared token-pass reader, `readTokenChanges`): a parity row — it holds on 3.20.0 as well — for the
  // counted form of U7's note, which no other row pinned: past the first three named, the rest are counted.
  it('U7b four files over 2 MiB under such a declaration: three named, the fourth counted in a note', async () => {
    const pad = `// ${'x'.repeat(77)}\n`.repeat(27_000);
    const r = await inIsolatedRepo(async (row) => {
      const big = ['a', 'b', 'c', 'd'].map((n) => ({ path: `src/${n}.ts`, base: `export const a = 1;\n${pad}`, next: even(`export const a = 1;\n${D}\n${pad}`) }));
      attributedChange(row, 'change', '*.ts working-tree-encoding=UTF-16LE\n', big);
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(r?.notes).toEqual([
      'src/a.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes for suppressions',
      'src/b.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes for suppressions',
      'src/c.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes for suppressions',
      '1 more file(s) with a working-tree-encoding over 2 MiB were not read as their bytes for suppressions',
    ]);
  });
});

describe('runSuppressionCheck: a carried directive across files', () => {
  it.each(SUPPRESSION_CASES.filter((c) => (c.removed ?? []).length > 0).map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const dir = newRepo('suppressions-carry-');
    write(dir, c.path, `${(c.removed ?? []).join('\n')}\n`);
    branch(dir);
    write(dir, c.path, caseText(c));
    const r = await runSuppressionCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(letters(r?.findings ?? [])).toBe([...c.out].filter((l) => l === 'M' || l === 'L').sort().join(''));
    rmSync(join(dir, c.path));
  });
});

// 3.20.0 (WTA): a source file git is told not to look at (`assume-unchanged`, `skip-worktree`, every file under
// `core.ignoreStat`) hid an added directive from git's diff, so from this pass. On the working tree such a file is read
// where its bytes are not the index's blob (`runners/git.ts#hiddenTracked`); the lines only its bytes remove carry only
// its own (N2b's namesake); one git converts on its way in is read as git shows it; the bound and a failed listing are
// notes (this pass never gates).
describe('3.20.0: a source file an index flag hides, on the working tree', () => {
  const D = suppressionCase('ESLint: the whole file, every rule').lines[0] ?? '';
  const REASONED = suppressionCase('TypeScript: @ts-ignore and a reason').lines[0] ?? '';
  const failingFlags = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
    args[0] === 'ls-files' && args.includes('-v') ? { exitCode: 128, stdout: '', stderr: 'fatal: index file corrupt\n' } : realGit(cwd, args);

  it.each(['--assume-unchanged', '--skip-worktree'])('%s: a bare directive added is reported, where git status shows nothing', async (flag) => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/c.ts', 'export const c = 1;\n');
      row.branch();
      row.sh('update-index', flag, '--', 'src/c.ts');
      row.put('src/c.ts', `${D}\nexport const c = 1;\n`);
      return { status: row.sh('status', '--porcelain'), r: findingRows(await runSuppressionCheck(row.dir, row.at('worktree'))) };
    });
    expect(got).toEqual({ status: '', r: ['suppression-added src/c.ts:1'] });
  });

  // Holds on 3.19.0 (it reads d.ts as git shows it): a directive a flagged file's bytes alone remove carries only
  // that file's own added ones, never b.ts's (d.ts adds a reasoned @ts-ignore, so its text is judged).
  it("a flagged file's bytes remove a directive another file adds: the other's is reported (never carried across files)", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/d.ts', `${D}\nexport const d = 1;\n`);
      row.put('src/b.ts', 'export const b = 1;\n');
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/d.ts');
      row.put('src/d.ts', `${REASONED}\nexport const d = 1;\n`);
      row.put('src/b.ts', `${D}\nexport const b = 1;\n`);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['suppression-added src/b.ts:1']);
  });

  // Holds on 3.19.0 (parity): a file the repository's own filter stores as another text is never its blob; read as its
  // bytes, unedited, its every line would read as added on every scan.
  it("parity: a flagged, unedited file under the repository's own filter, holding a directive, gives nothing", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M');
      row.sh('config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M');
      row.put('.gitattributes', 'src/c.ts filter=rot\n');
      row.put('src/c.ts', `${D}\nexport const c = 1;\n`);
      row.branch();
      row.sh('update-index', '--skip-worktree', '--', 'src/c.ts');
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(got).toBeNull();
  });

  it("git cannot list the flags: a note of its own, and every other reading still made (an ident file's bytes)", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/c.ts ident\n');
      row.put('src/c.ts', '/* $Id$ */\nexport const c = 1;\n');
      row.branch();
      // A line git lists beside a directive inside the span git's ident collapses: read as its bytes.
      row.put('src/c.ts', `/* $Id: */ ${D} /* $ */\nexport const c = 1;\n// edited\n`);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), git: failingFlags });
    });
    expect(findingRows(r)).toEqual(['suppression-added src/c.ts:1']);
    expect(r?.notes).toContain(
      "git could not list the index's flags (fatal: index file corrupt): a file git is told to assume unchanged or to skip was read as git shows it for suppressions",
    );
    expect(r?.notes.join('; ')).not.toContain('could not be listed');
  });

  it('the bound, a note: 3 flagged files adding a directive at maxFiles 2 — two read and reported, the third counted', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, `export const ${n} = 1;\n`);
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/a.ts', 'src/b.ts', 'src/c.ts');
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, `${D}\nexport const ${n} = 1;\n`);
      return runSuppressionCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(findingRows(r)).toEqual(['suppression-added src/a.ts:1', 'suppression-added src/b.ts:1']);
    expect(r?.notes).toEqual([
      '1 more file(s) git is told to assume unchanged or to skip (assume-unchanged, skip-worktree, core.ignoreStat) past the first 2 were not read for suppressions: clear the flags to have them read (git config core.ignoreStat false where it is set — git flags every file again otherwise —, then git update-index --no-assume-unchanged / --no-skip-worktree)',
    ]);
  });

  // Review 1 of 3.20.0, R1-WTA-01 / 03: a file renamed on the branch and edited behind a flag — every `git mv` under
  // core.ignoreStat flags the new entry — or, with no flag, under `ident` (3.19.0 too), was read as its bytes with no old
  // path: its base read at the new path (absent), every directive it already held reported as added. The `--numstat`
  // listing's old path is carried: what it held is not reported (git's own view, flags cleared, says nothing either), what
  // the edit adds is.
  const TS = suppressionCase('TypeScript: @ts-ignore').lines[0] ?? '';
  const BODY = `${D}\n${TS}\nexport const z: number = 'x';\n`;
  const renamed: ReadonlyArray<readonly [string, (row: GitRow) => void]> = [
    [
      'core.ignoreStat, the rename staged (git mv flags the new entry)',
      (row) => {
        row.sh('config', 'core.ignoreStat', 'true');
        row.branch();
        row.sh('mv', 'src/a.ts', 'src/b.ts');
      },
    ],
    ...(['--assume-unchanged', '--skip-worktree'] as const).map(
      (flag) =>
        [
          `${flag} after a committed rename`,
          (row: GitRow): void => {
            row.branch();
            row.sh('mv', 'src/a.ts', 'src/b.ts');
            row.sh('commit', '-qm', 'rename');
            row.sh('update-index', flag, '--', 'src/b.ts');
          },
        ] as const,
    ),
    [
      'no flag: a renamed ident file (the older half, 3.19.0 too)',
      (row) => {
        row.put('.gitattributes', '*.ts ident\n');
        row.branch();
        row.sh('mv', 'src/a.ts', 'src/b.ts');
        row.sh('commit', '-qm', 'rename');
      },
    ],
  ];
  it.each(renamed)('%s: the directives the renamed file already held are not reported; one the edit adds is', async (_shape, setup) => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', BODY);
      setup(row);
      row.put('src/b.ts', `${BODY}export const c = 3;\n`);
      const kept = await runSuppressionCheck(row.dir, row.at('worktree'));
      row.put('src/b.ts', `${BODY}export const c = 3;\n${D}\n`);
      return { kept, added: findingRows(await runSuppressionCheck(row.dir, row.at('worktree'))) };
    });
    expect(got.kept).toBeNull();
    expect(got.added).toEqual(['suppression-added src/b.ts:5']);
  });

  // Review 1 of 3.20.0, R1-DGMX-06: the three chains composed. A directive after a lone CR in the bytes of a file an
  // index flag hides is read by the pieces reading (holds on 3d0eb94a; 3.19.0 reads no flagged file). A flagged
  // working-tree-encoding file is read as git shows it — null, the stated limit (its bytes are never its blob).
  it('composed: a directive after a lone CR behind --assume-unchanged is reported; a flagged working-tree-encoding file is not read (the stated limit)', async () => {
    const CR = String.fromCharCode(0x0d);
    const TS_EXPECT = suppressionCase('TypeScript: @ts-expect-error outside a test').lines[0] ?? '';
    const even = (s: string): Buffer => {
      const b = Buffer.from(s, 'utf8');
      return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from('\n')]);
    };
    const pieces = await inIsolatedRepo(async (row) => {
      row.put('src/c.ts', 'export const a = 1;\nconst b: string = 2;\n');
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/c.ts');
      row.put('src/c.ts', `export const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`);
      return findingRows(await runSuppressionCheck(row.dir, row.at('worktree')));
    });
    expect(pieces).toEqual(['suppression-added src/c.ts:2']);
    const encoded = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/d.ts working-tree-encoding=UTF-16LE\n');
      row.put('src/d.ts', even('export const a = 1;\n'));
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/d.ts');
      row.put('src/d.ts', even(`export const a = 1;\n${TS_EXPECT}\nconst b: string = 2;\n`));
      return runSuppressionCheck(row.dir, row.at('worktree'));
    });
    expect(encoded).toBeNull();
  });
});
