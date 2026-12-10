/**
 * The test-integrity check on real git repositories
 * (`testintegrity/gitChanges.ts`): the change from a base's merge base to a
 * commit, the index or the working tree (untracked files included), with
 * renames detected, a subdirectory project, and a base that shares no
 * history — and what a scoped scan_sast reads of it (`scope.changes`).
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, renameSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { storedAs } from '../../src/platform/gitBlob.js';
import { resolveScope } from '../../src/platform/scope.js';
import { git as realGit, type GitResult } from '../../src/runners/git.js';
import { parseUnifiedZero, readChangeSet, runTestIntegrityCheck } from '../../src/testintegrity/gitChanges.js';
import { ATTR_SOURCES, attributedChange, findingRows, inIsolatedRepo, onEachTarget, type AttrSource, type AttrTarget, type GitRow } from '../helpers/attributeRepos.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 120_000 });
afterAll(cleanupTempDirs);

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function write(dir: string, rel: string, text: string): void {
  const abs = join(dir, ...rel.split('/'));
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, text);
}

const SUM_TEST = [
  "import { sum } from './sum';",
  '',
  "describe('sum', () => {",
  "  it('adds', () => {",
  '    expect(sum(1, 1)).toBe(2);',
  '    expect(sum(2, 2)).toBe(4);',
  '  });',
  "  it('handles zero', () => {",
  '    expect(sum(0, 0)).toBe(0);',
  '  });',
  '});',
  '',
].join('\n');

/** main with a suite, then a `feature` branch checked out. */
function repo(): { dir: string; base: string } {
  const dir = makeTempDir('test-integrity-');
  git(dir, 'init', '-q');
  git(dir, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  write(dir, 'src/sum.ts', 'export const sum = (a: number, b: number) => a + b;\n');
  write(dir, 'src/sum.test.ts', SUM_TEST);
  write(dir, 'src/old.test.ts', "it('old', () => { expect(1).toBe(1); });\n");
  write(dir, 'tests/test_api.py', 'def test_ok():\n    assert 1 == 1\n');
  write(dir, 'package.json', JSON.stringify({ name: 'app', scripts: { test: 'vitest run', build: 'tsc' } }, null, 2));
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'base');
  const base = git(dir, 'rev-parse', 'HEAD');
  git(dir, 'checkout', '-q', '-b', 'feature');
  return { dir, base };
}

const rows = (findings: Array<{ rule_id?: string; file_path?: string; line_start?: number; severity: string }>): string[] =>
  findings.map((f) => `${f.rule_id} ${f.file_path}:${f.line_start ?? '-'} ${f.severity}`).sort();

/** The weakening an agent does to make a red suite green — committed on the branch. */
function weaken(dir: string): void {
  write(dir, 'src/sum.test.ts', SUM_TEST.replace("it('adds'", "it.only('adds'").replace('    expect(sum(2, 2)).toBe(4);\n', ''));
  rmSync(join(dir, 'src/old.test.ts'));
  write(dir, 'tests/test_api.py', 'import pytest\n\n@pytest.mark.skip(reason="later")\ndef test_ok():\n    assert 1 == 1\n');
  write(dir, 'package.json', JSON.stringify({ name: 'app', scripts: { test: 'vitest run --passWithNoTests', build: 'tsc' } }, null, 2));
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'make it green');
}

const EXPECTED = [
  'test-assertions-removed src/sum.test.ts:6 medium',
  'test-file-deleted src/old.test.ts:- medium',
  'test-focused src/sum.test.ts:4 high',
  'test-script-always-passes package.json:4 medium',
  'test-skipped tests/test_api.py:3 medium',
];

describe('runTestIntegrityCheck', () => {
  it('a branch, read at its commit: every weakening, on its line', async () => {
    const { dir } = repo();
    weaken(dir);
    const head = git(dir, 'rev-parse', 'HEAD');
    const r = await runTestIntegrityCheck(dir, { base: 'main', head, target: { kind: 'commit', sha: head } });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.toolRun.name).toBe('guardian-test-integrity');
    expect(r?.missing).toEqual([]);
    expect(rows(r?.findings ?? [])).toEqual(EXPECTED);
  });

  it('the same change uncommitted (working tree), and a new untracked test file with a focus', async () => {
    const { dir } = repo();
    write(dir, 'src/sum.test.ts', SUM_TEST.replace("it('adds'", "it.only('adds'"));
    write(dir, 'src/new.test.ts', "describe('new', () => {\n  it.only('x', () => {});\n});\n");
    const r = await runTestIntegrityCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(rows(r?.findings ?? [])).toEqual(['test-focused src/new.test.ts:2 high', 'test-focused src/sum.test.ts:4 high']);
    const tracked = await runTestIntegrityCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: false } });
    expect(rows(tracked?.findings ?? [])).toEqual(['test-focused src/sum.test.ts:4 high']);
  });

  it('the index: what is staged, not what is only in the working tree', async () => {
    const { dir, base } = repo();
    write(dir, 'src/sum.test.ts', SUM_TEST.replace("it('adds'", "it.skip('adds'"));
    git(dir, 'add', 'src/sum.test.ts');
    write(dir, 'tests/test_api.py', 'import pytest\n\n@pytest.mark.skip\ndef test_ok():\n    assert 1 == 1\n');
    const r = await runTestIntegrityCheck(dir, { base, target: { kind: 'index' } });
    expect(rows(r?.findings ?? [])).toEqual(['test-skipped src/sum.test.ts:4 medium']);
  });

  it('a renamed test file is no deletion; renamed to a name no runner picks up, it is', async () => {
    const { dir } = repo();
    git(dir, 'mv', 'src/sum.test.ts', 'src/sum.spec.ts');
    git(dir, 'mv', 'src/old.test.ts', 'src/old.ts.disabled');
    git(dir, 'commit', '-qm', 'rename');
    const head = git(dir, 'rev-parse', 'HEAD');
    const r = await runTestIntegrityCheck(dir, { base: 'main', head, target: { kind: 'commit', sha: head } });
    expect(rows(r?.findings ?? [])).toEqual(['test-file-deleted src/old.test.ts:- medium']);
  });

  it('a project in a subdirectory of its repository: paths relative to the project', async () => {
    const root = makeTempDir('test-integrity-mono-');
    git(root, 'init', '-q');
    git(root, 'symbolic-ref', 'HEAD', 'refs/heads/main');
    write(root, 'apps/web/src/a.test.ts', "it('a', () => { expect(1).toBe(1); });\n");
    write(root, 'apps/api/src/b.test.ts', "it('b', () => { expect(1).toBe(1); });\n");
    git(root, 'add', '-A');
    git(root, 'commit', '-qm', 'base');
    write(root, 'apps/web/src/a.test.ts', "it.only('a', () => { expect(1).toBe(1); });\n");
    write(root, 'apps/api/src/b.test.ts', "it.only('b', () => { expect(1).toBe(1); });\n");
    const r = await runTestIntegrityCheck(join(root, 'apps', 'web'), { base: 'main', target: { kind: 'worktree', untracked: true } });
    expect(rows(r?.findings ?? [])).toEqual(['test-focused src/a.test.ts:1 high']);
  });

  it('a change that touches no test file: null — the check does not apply', async () => {
    const { dir } = repo();
    write(dir, 'src/sum.ts', 'export const sum = (a: number, b: number) => b + a;\n');
    expect(await runTestIntegrityCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: true } })).toBeNull();
  });

  it('a base that names no commit is a failed run (a gap), never a clean one', async () => {
    const { dir } = repo();
    const r = await runTestIntegrityCheck(dir, { base: 'no-such-ref', target: { kind: 'worktree', untracked: true } });
    expect(r?.toolRun.status).toBe('failed');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });

  // Fix round 1, item 7: compared with the base's tip, the base's own changes
  // since the fork read reversed (its new test "deleted", its removed skip
  // "added") — so no merge base is not judged at all: skipped, said, no gap.
  it('a base with no merge base (unrelated history, a shallow clone): skipped with the reason, no finding, no gap', async () => {
    const { dir } = repo();
    git(dir, 'checkout', '-q', '--orphan', 'other');
    git(dir, 'rm', '-rq', '--cached', '.');
    write(dir, 'src/sum.test.ts', SUM_TEST.replace("it('adds'", "it.only('adds'"));
    git(dir, 'add', 'src/sum.test.ts');
    git(dir, 'commit', '-qm', 'orphan');
    const r = await runTestIntegrityCheck(dir, { base: 'main', target: { kind: 'worktree', untracked: false } });
    expect(r?.toolRun.status).toBe('skipped');
    // No guess at why (3.23.0): this clone is complete, and both ways out are named.
    expect(r?.toolRun.reason).toBe(
      "no merge base of main and HEAD in this clone: the change cannot be told from the base's own, so it was not read — fetch the history between them, or base the change on main",
    );
    expect(r?.findings).toEqual([]);
    expect(r?.missing).toEqual([]);
  });

  // Fix round 1, item 7: a move without `git mv` — the old path deleted, the
  // new one untracked — is a rename, and only its NEW lines are read.
  it('an unstaged move of a test file: no deletion, the old skip not re-reported, only the new focus', async () => {
    const { dir } = repo();
    write(dir, 'src/legacy.test.ts', SUM_TEST.replace("it('handles zero'", "it.skip('handles zero'"));
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'a legacy suite with a skip');
    renameSync(join(dir, 'src', 'legacy.test.ts'), join(dir, 'src', 'moved.test.ts'));
    write(dir, 'src/moved.test.ts', SUM_TEST.replace("it('handles zero'", "it.skip('handles zero'").replace("it('adds'", "it.only('adds'"));
    const r = await runTestIntegrityCheck(dir, { base: 'HEAD', target: { kind: 'worktree', untracked: true } });
    expect(rows(r?.findings ?? [])).toEqual(['test-focused src/moved.test.ts:4 high']);
    // A move to a name no runner picks up is still a deletion.
    renameSync(join(dir, 'src', 'moved.test.ts'), join(dir, 'src', 'moved.ts.bak'));
    const out = await runTestIntegrityCheck(dir, { base: 'HEAD', target: { kind: 'worktree', untracked: true } });
    expect(rows(out?.findings ?? [])).toEqual(['test-file-deleted src/legacy.test.ts:- medium']);
  });
});

describe('readChangeSet and the -U0 reader', () => {
  it('numbers added lines in the new file, removed lines where their hunk lands', () => {
    const diff = ['diff --git a/x b/x', '@@ -3,2 +3,0 @@', '-gone1', '-gone2', '@@ -8 +7,2 @@', '-old', '+new1', '+new2'].join('\n');
    expect(parseUnifiedZero(diff)).toEqual({
      added: [
        { line: 7, text: 'new1' },
        { line: 8, text: 'new2' },
      ],
      removed: [
        { line: 4, text: 'gone1' },
        { line: 4, text: 'gone2' },
        { line: 7, text: 'old' },
      ],
    });
  });

  // 3.18.0 review 1: `GIT_DIFF_OPTS` overrides `-U` and `diff.interHunkContext` fuses hunks, so the check's own
  // `-U0` diffs can hold kept lines: a kept line in a hunk still counts a line.
  it('a diff with context lines numbers the added lines the same as its -U0 form', () => {
    const before = ['a', 'b', 'c', 'd', 'e', '', 'f'];
    const after = ['a', 'B', 'c', 'd', 'E', '', 'f', 'g'];
    const zero = ['@@ -2 +2 @@', '-b', '+B', '@@ -5 +5 @@', '-e', '+E', '@@ -7,0 +8 @@', '+g'].join('\n');
    // The same change with three lines of context, a blank kept line printed empty (`diff.suppressBlankEmpty`).
    const wide = ['@@ -1,7 +1,8 @@', ' a', '-b', '+B', ' c', ' d', '-e', '+E', '', ' f', '+g'].join('\n');
    expect(before.length + 1).toBe(after.length);
    expect(parseUnifiedZero(wide).added).toEqual(parseUnifiedZero(zero).added);
    expect(parseUnifiedZero(wide).added.map((a) => [a.line, after[a.line - 1]])).toEqual([[2, 'B'], [5, 'E'], [8, 'g']]);
  });

  it('member keeps a scope to its paths', async () => {
    const { dir } = repo();
    weaken(dir);
    const read = await readChangeSet(dir, git(dir, 'rev-parse', 'main'), { kind: 'worktree', untracked: false }, (p) => p.startsWith('tests/'));
    expect(read.changes.map((c) => c.path)).toEqual(['tests/test_api.py']);
  });
});

// 3.19.0: the attribute class. A test file git judges binary — a `binary` or `-diff` attribute from any attributes
// file, a diff driver's `binary = true`, a macro that sets `binary`, a NUL byte — was "Binary files differ": no line
// of it read, its `.only` silent. Every row's git is isolated (test/helpers/attributeRepos.ts). On the commit target
// git reads the CHECKED-OUT tree's attributes (main's here), so the change's own and a nested file hide nothing
// there: those rows hold on 3.18.0 too; every other one fails on it.
describe('the attribute class (3.19.0): every changed test file is read as text', () => {
  const T_BASE = "it('a', () => { expect(1).toBe(1); });\n";
  const T_ADD = "it.only('n', () => { expect(2).toBe(2); });\n";
  const NUL = String.fromCharCode(0);
  const FOCUS = ['test-focused src/a.test.ts:2'];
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
  it.each(ROWS)('$id from $source: the focus is read on every target', async (r) => {
    const got = await inIsolatedRepo(async (row) => {
      if (r.config !== undefined) row.sh('config', ...r.config);
      attributedChange(row, r.source, r.line, [{ path: 'src/a.test.ts', base: T_BASE, next: T_BASE + T_ADD }]);
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    expect(got).toEqual(onAll(FOCUS));
  });

  it('a NUL byte in the file, no attribute: the focus is read on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', `// ${NUL}\n${T_BASE}`);
      row.branch();
      row.put('src/a.test.ts', `// ${NUL}\n${T_BASE}${T_ADD}`);
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    expect(got).toEqual(onAll(['test-focused src/a.test.ts:3']));
  });
});

// 3.19.0: a test file's diff git could not give (a timeout, a refusal, an output over the cap) read as no change,
// `ok`, with no word of it. Counted as the 500-file bound counts: the run keeps every finding, its reason names the
// file, the pass is a gap.
describe('a diff git could not give (3.19.0): counted, a gap, every finding kept', () => {
  const failing = (paths: readonly string[]) => async (cwd: string, args: readonly string[]): Promise<GitResult> =>
    args.includes('-U0') && paths.some((p) => args.includes(p)) ? { exitCode: 124, stdout: '', stderr: 'git was stopped after 60000 ms\n' } : realGit(cwd, args);

  it("a.test.ts's diff fails: b.test.ts's focus is still reported, a.test.ts's texts still compared, the gap set", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', "it('a', () => { expect(1).toBe(1); expect(2).toBe(2); });\n");
      row.put('src/b.test.ts', "it('b', () => { expect(1).toBe(1); });\n");
      row.branch();
      row.put('src/a.test.ts', "it('a', () => { expect(1).toBe(1); });\n");
      row.put('src/b.test.ts', "it.only('b', () => { expect(1).toBe(1); });\n");
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: failing(['src/a.test.ts']) });
    });
    expect(rows(r?.findings ?? [])).toEqual(['test-assertions-removed src/a.test.ts:- medium', 'test-focused src/b.test.ts:1 high']);
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.toolRun.reason).toContain('git diff could not read src/a.test.ts: git was stopped after 60000 ms');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });

  it('past three such files the reason names three and counts the rest', async () => {
    const names = ['a', 'b', 'c', 'd'].map((n) => `src/${n}.test.ts`);
    const r = await inIsolatedRepo(async (row) => {
      for (const p of names) row.put(p, "it('x', () => {});\n");
      row.branch();
      for (const p of names) row.put(p, "it('x', () => { expect(1).toBe(1); });\n");
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: failing(names) });
    });
    const reason = r?.toolRun.reason ?? '';
    expect(names.filter((p) => reason.includes(`git diff could not read ${p}:`))).toHaveLength(3);
    expect(reason).toContain('git diff could not read 1 more changed test file(s)');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });
});

// 3.19.0: on the working tree, a test file git converts on its way in with a LOSSY attribute — `ident` (any `$Id:…$`
// collapses to `$Id$`), a `filter` (an LFS-like clean) — is read as its bytes too, merged by count into git's lines;
// an `ident` file git shows unchanged although its bytes changed (an edit inside the span) is listed by git's own
// `ls-files ':(attr:ident)'`. `working-tree-encoding` is not lossy (git's conversion keeps every line): never read as
// bytes. Every row's git is isolated; the user-global filter is the row's own global configuration.
describe("the working tree's bytes (3.19.0): ident and filter, read as their bytes", () => {
  const T_BASE = "it('a', () => { expect(1).toBe(1); });\n";
  const ID_BASE = `const id = '$Id$';\n${T_BASE}`;
  /** An edit inside the span only: git's clean gives back ID_BASE. */
  const ID_ONLY = `const id = '$Id: '; it.only('n', () => { expect(2).toBe(2); }); const end = '$';\n${T_BASE}`;
  const HEX = '0123456789abcdef0123456789abcdef01234567';
  const FAKE_FILTER = '[filter "fake"]\n\tclean = git hash-object --stdin | sed -e s/^/oid-/\n\tsmudge = cat\n';
  const worktree = async (row: GitRow, untracked = true): Promise<string[] | null> => findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree', untracked)));

  it.each(['change', 'info'] as const)('an edit inside an ident span only (attribute from %s): git lists nothing, the bytes are read', async (source) => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, source, '*.ts ident\n', [{ path: 'src/a.test.ts', base: ID_BASE, next: ID_ONLY }]);
      return worktree(row);
    });
    expect(got).toEqual(['test-focused src/a.test.ts:1']);
  });

  it('the span and a skip git does show: each read once', async () => {
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', '*.ts ident\n', [{ path: 'src/a.test.ts', base: ID_BASE, next: `${ID_ONLY}it.skip('c', () => {});\n` }]);
      return worktree(row);
    });
    expect(got).toEqual(['test-focused src/a.test.ts:1', 'test-skipped src/a.test.ts:3']);
  });

  it('a macro that sets ident: as ident; one defined in a nested .gitattributes (git ignores it): git shows the edit, read once', async () => {
    const top = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', '[attr]conv ident\n*.ts conv\n', [{ path: 'src/a.test.ts', base: ID_BASE, next: ID_ONLY }]);
      return worktree(row);
    });
    expect(top).toEqual(['test-focused src/a.test.ts:1']);
    const nested = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'nested', '[attr]conv ident\n*.ts conv\n', [{ path: 'src/a.test.ts', base: ID_BASE, next: ID_ONLY }]);
      return worktree(row);
    });
    expect(nested).toEqual(['test-focused src/a.test.ts:1']);
  });

  it('a user-global filter (an LFS-like clean): git diffs the pointer, the bytes are read', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.setGlobal(FAKE_FILTER);
      attributedChange(row, 'change', '*.test.ts filter=fake\n', [{ path: 'src/a.test.ts', base: T_BASE, next: `${T_BASE}it.only('n', () => {});\n` }]);
      return worktree(row);
    });
    expect(got).toEqual(['test-focused src/a.test.ts:2']);
  });

  it('N4 (louder, stated): a filtered test file whose base is already the pointer: every line reads as added', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.setGlobal(FAKE_FILTER);
      attributedChange(row, 'base', '*.test.ts filter=fake\n', [{ path: 'src/a.test.ts', base: `it.skip('old', () => {});\n${T_BASE}`, next: `it.skip('old', () => {});\n${T_BASE}it('b', () => {});\n` }]);
      return worktree(row);
    });
    expect(got).toEqual(['test-skipped src/a.test.ts:1']);
  });

  it('N7: an ident edit already committed, the working tree still skipping (scan_sast since a commit: untracked off)', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/id.test.ts', "const id = '$Id$';\nit('adds', () => { expect(1 + 1).toBe(2); });\n");
      row.branch();
      row.put('.gitattributes', '*.test.ts ident\n');
      row.put('src/id.test.ts', "const id = '$Id: '; it.skip('adds', () => { expect(1 + 1).toBe(2); }); const end = '$';\nit('adds', () => { expect(1 + 1).toBe(2); });\n");
      const past = new Date(Date.now() - 60_000);
      utimesSync(join(row.dir, 'src', 'id.test.ts'), past, past);
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'ident');
      return worktree(row, false);
    });
    expect(got).toEqual(['test-skipped src/id.test.ts:1']);
  });

  it("N5 and git's own smudge: a smudged file with a plain test added, and one whose $Id line holds a skip already there: nothing new", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts ident\n');
      row.put('src/a.test.ts', `// $Id$\nit.skip('old', () => {});\n${T_BASE}`);
      row.put('src/b.test.ts', `it.skip('old', () => {}); const id = '$Id$';\n${T_BASE}`);
      row.branch();
      row.put('src/a.test.ts', `// $Id: ${HEX} $\nit.skip('old', () => {});\n${T_BASE}it('b', () => {});\n`);
      row.put('src/b.test.ts', `it.skip('old', () => {}); const id = '$Id: ${HEX} $';\n${T_BASE}`);
      return worktree(row);
    });
    expect(got).toEqual([]);
  });

  it('a .only git shows moved in a converted file stays reported (git lines kept, the bytes merged by count)', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts ident\n');
      row.put('src/a.test.ts', "// $Id$\nit.only('x', () => {});\nit('a', () => {});\nit('b', () => {});\nit('c', () => {});\n");
      row.branch();
      row.put('src/a.test.ts', "// $Id$\nit('a', () => {});\nit('b', () => {});\nit('c', () => {});\nit.only('x', () => {});\n");
      return worktree(row);
    });
    expect(got).toEqual(['test-focused src/a.test.ts:5']);
  });

  // Changed on purpose (fix round 1 of 3.20.0, R1-ENC-02): a working-tree-encoding file is read as its bytes too,
  // whatever they are, so its non-ASCII line — its two texts apart — reads as added: louder, stated (3.19.0: nothing).
  it('ISO-8859-1 working-tree-encoding, a skip already there on a non-ASCII line, a plain test added: the skip reads as added (louder, stated)', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts working-tree-encoding=ISO-8859-1\n');
      row.put('src/a.test.ts', Buffer.from(`it.skip('caf${String.fromCharCode(0xe9)}', () => {});\n${T_BASE}`, 'latin1'));
      row.branch();
      row.put('src/a.test.ts', Buffer.from(`it.skip('caf${String.fromCharCode(0xe9)}', () => {});\n${T_BASE}it('b', () => {});\n`, 'latin1'));
      return worktree(row);
    });
    expect(got).toEqual(['test-skipped src/a.test.ts:1']);
  });

  // Both texts of one non-ASCII line hold the marker (git's conversion and the bytes): reported once (3.20.0).
  it('ISO-8859-1 working-tree-encoding, a .only added on a non-ASCII line: reported once', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts working-tree-encoding=ISO-8859-1\n');
      row.put('src/a.test.ts', Buffer.from(T_BASE, 'latin1'));
      row.branch();
      row.put('src/a.test.ts', Buffer.from(`${T_BASE}it.only('caf${String.fromCharCode(0xe9)}', () => { expect(2).toBe(2); });\n`, 'latin1'));
      return worktree(row);
    });
    expect(got).toEqual(['test-focused src/a.test.ts:2']);
  });

  it('the bound: at most maxFiles ident files git shows unchanged read as their bytes, the rest in a note — never a gap', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '* ident\n');
      row.put('docs/a.md', '$Id$\n');
      for (const n of [0, 1, 2]) row.put(`src/t${String(n)}.test.ts`, ID_BASE);
      row.branch();
      row.put('docs/a.md', '$Id: edited $\n');
      for (const n of [0, 1, 2]) row.put(`src/t${String(n)}.test.ts`, ID_ONLY);
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(findingRows(r)).toEqual(['test-focused src/t0.test.ts:1', 'test-focused src/t1.test.ts:1']);
    expect(r?.toolRun.reason).toContain('1 more file(s) with the ident attribute past the first 2 were not read as their bytes');
    expect(r?.missing).toEqual([]);
  });

  it('the files git converts could not be listed: a gap, every other finding kept', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', T_BASE);
      row.branch();
      row.put('src/a.test.ts', `${T_BASE}it.only('n', () => {});\n`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args[0] === 'ls-files' && args.includes(':(attr:ident)') ? { exitCode: 128, stdout: '', stderr: 'fatal: refused\n' } : realGit(cwd, args);
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    expect(findingRows(r)).toEqual(['test-focused src/a.test.ts:2']);
    expect(r?.toolRun.reason).toContain('git could not list the files it converts on their way in (fatal: refused): none was read as its bytes');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });
});

// 3.19.0: a file in UTF-16 is read decoded by its byte-order mark (gitChanges.ts#decoded) — a C# test file Visual
// Studio saved in UTF-16 with a BOM, no attribute, was "Binary files differ" (and, as text, NUL-interleaved). Blobs are
// read as bytes: decoded as UTF-8 first, a UTF-16 file loses its byte-order mark, and a character such as U+82E2 then
// misaligns every character after it.
describe('UTF-16 (3.19.0): read decoded', () => {
  const CJK = String.fromCharCode(0x82e2);
  const utf16 = (s: string, order: 'le' | 'be', bom: boolean): Buffer => {
    const le = Buffer.from(s, 'utf16le');
    const body = order === 'le' ? le : Buffer.from(le).swap16();
    return bom ? Buffer.concat([Buffer.from(order === 'le' ? [0xff, 0xfe] : [0xfe, 0xff]), body]) : body;
  };
  const CS_BASE = `public class FooTests {\n  // ${CJK}x\n  [Test] public void A() { Assert.That(1, Is.EqualTo(1)); }\n}\n`;
  const CS_NEW = `public class FooTests {\n  // ${CJK}x\n  [Test] public void A() { Assert.That(1, Is.EqualTo(1)); }\n  [Ignore("x")] [Test] public void B() { }\n}\n`;

  it('a C# test file in UTF-16LE with a byte-order mark, no attribute: the [Ignore] is read on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/FooTests.cs', utf16(CS_BASE, 'le', true));
      row.branch();
      row.put('tests/FooTests.cs', utf16(CS_NEW, 'le', true));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const skipped = ['test-skipped tests/FooTests.cs:4'];
    expect(got).toEqual({ worktree: skipped, index: skipped, commit: skipped });
  });

  const A1 = "it('a', () => { expect(1).toBe(1); });\n";
  const A2 = "it('b', () => { expect(2).toBe(2); });\n";
  const ONLY = "it.only('n', () => { expect(3).toBe(3); });\n";
  /** A working-tree-encoding test file (the attribute in the change), the base committed in UTF-8 as git stores it. */
  const encodedChange = async (label: string, encode: (s: string) => Buffer, base: string, next: string): Promise<string[] | null> =>
    inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', base);
      row.branch();
      row.put('.gitattributes', `*.ts working-tree-encoding=${label}\n`);
      row.put('src/a.test.ts', encode(next));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
  const plainChange = async (base: string, next: string): Promise<string[] | null> =>
    inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', base);
      row.branch();
      row.put('src/a.test.ts', next);
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });

  it('a real removal in a working-tree-encoding file is still reported: UTF-16LE 1 to 0 and 2 to 1, UTF-16BE and UTF-16 (BOM) 2 to 1', async () => {
    const one = "it('a', () => {});\n";
    const dropped = "it('b', () => {});\n";
    expect(await encodedChange('UTF-16LE', (s) => utf16(s, 'le', false), A1, one)).toEqual(['test-assertions-removed src/a.test.ts:1']);
    expect(await encodedChange('UTF-16LE', (s) => utf16(s, 'le', false), A1 + A2, A1 + dropped)).toEqual(['test-assertions-removed src/a.test.ts:2']);
    expect(await encodedChange('UTF-16BE', (s) => utf16(s, 'be', false), A1 + A2, A1 + dropped)).toEqual(['test-assertions-removed src/a.test.ts:2']);
    expect(await encodedChange('UTF-16', (s) => utf16(s, 'le', true), A1 + A2, A1 + dropped)).toEqual(['test-assertions-removed src/a.test.ts:2']);
  });

  const TWINS = [
    ['a .only added', A1, A1 + ONLY],
    ['the only assertion removed', A1, "it('a', () => {});\n"],
    ['two assertions to one', A1 + A2, `${A1}it('b', () => {});\n`],
    ['one removed and a .only added (two to two)', A1 + A2, A1 + ONLY],
  ] as const;

  // Two readers of one change (lesson 7): a UTF-16 file with its byte-order mark reads as the same change in UTF-8
  // reads, finding for finding. 3.18.0 read both sides' UTF-16 bytes as UTF-8 and judged nothing. The one difference
  // is where a removed-assertions finding points: the decoded comparison places a removed line at line 1, as for a
  // file moved without `git mv` (git's line diff of the pair is its bytes).
  it.each(TWINS)('the UTF-16LE (a mark, no attribute) twin of %s reads as its UTF-8 one', async (_name, base, next) => {
    const unplaced = (rows: string[] | null): string[] | null => rows?.map((f) => f.replace(/^(test-assertions-removed \S+):\d+$/, '$1:1')) ?? null;
    const twin = await plainChange(base, next);
    const marked = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', utf16(base, 'le', true));
      row.branch();
      row.put('src/a.test.ts', utf16(next, 'le', true));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(marked).toEqual(unplaced(twin));
  });

  // Changed on purpose (review 1 of 3.19.0, R1-ATTR-01): a working-tree-encoding file with no mark is read as 3.18.0
  // read it, its bytes as UTF-8 — a change can declare UTF-16 for a UTF-8 file its runner still reads as UTF-8 (the
  // declared row below), so the declaration is never what the count trusts. 3.18.0's "dropped from N to 0" is back
  // where nothing dropped: louder, never quieter. (Fix round 1 of 3.20.0: the file's bytes are read too, whatever they
  // are, so the first twin's drop is placed on the line its bytes remove — `:1`, where it was `:-`; the same finding.)
  it.each([
    [TWINS[0], ['test-assertions-removed src/a.test.ts:1', 'test-focused src/a.test.ts:2']],
    [TWINS[1], ['test-assertions-removed src/a.test.ts:1']],
    [TWINS[2], ['test-assertions-removed src/a.test.ts:2']],
    [TWINS[3], ['test-assertions-removed src/a.test.ts:2', 'test-focused src/a.test.ts:2']],
  ] as const)('a working-tree-encoding=UTF-16LE file (no mark): %s reads as 3.18.0 read it', async ([, base, next], want) => {
    expect(await encodedChange('UTF-16LE', (s) => utf16(s, 'le', false), base, next)).toEqual(want);
  });

  it('a C# test file in UTF-16BE with its byte-order mark: the [Ignore] is read', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/FooTests.cs', utf16(CS_BASE, 'be', true));
      row.branch();
      row.put('tests/FooTests.cs', utf16(CS_NEW, 'be', true));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['test-skipped tests/FooTests.cs:4']);
  });

  // Changed on purpose (fix round 2 of 3.19.0, the union): the file is decoded by its mark, so it is also read as
  // 3.18.0 read it — the disk's UTF-16 bytes as UTF-8, against the base git stores in UTF-8 — and 3.18.0's "dropped
  // from 1 to 0" (3.18.0 reported exactly it) is back beside the decoded reading's moved .only. Louder, never quieter.
  it("a working-tree-encoding=UTF-16 file (a mark) is git's conversion: git's lines are kept, a moved .only stays reported", async () => {
    const lines = ["it('a', () => {});\n", "it('b', () => {});\n", "it('c', () => {});\n"];
    const got = await encodedChange('UTF-16', (s) => utf16(s, 'le', true), `${ONLY}${lines.join('')}`, `${lines.join('')}${ONLY}`);
    expect(got).toEqual(['test-assertions-removed src/a.test.ts:1', 'test-focused src/a.test.ts:4']);
  });

  // `--text` is dropped only where the decoded comparison replaces git's lines: git's conversion of a
  // working-tree-encoding file is what both readings judge, even under `-diff`.
  it('the same file under -diff too: git\'s conversion is still read as text, the moved .only reported', async () => {
    const lines = ["it('a', () => {});\n", "it('b', () => {});\n", "it('c', () => {});\n"];
    const got = await encodedChange('UTF-16 -diff', (s) => utf16(s, 'le', true), `${ONLY}${lines.join('')}`, `${lines.join('')}${ONLY}`);
    expect(got).toEqual(['test-assertions-removed src/a.test.ts:1', 'test-focused src/a.test.ts:4']);
  });

  it('a working-tree-encoding=UTF-16 file (a mark) gains a .only: both readings find it on its line, reported once', async () => {
    const got = await encodedChange('UTF-16', (s) => utf16(s, 'le', true), "it('a', () => {});\n", `it('a', () => {});\n${ONLY}`);
    expect(got).toEqual(['test-focused src/a.test.ts:2']);
  });
});

// Review 1 of 3.19.0 (R1-ATTR-01, HIGH): UTF-16 is decoded only by its byte-order mark. The NUL-interleaving guess
// made a UTF-8 test file whose first line is a JavaScript comment of NUL-interleaved text (Node and esbuild run past it)
// read as UTF-16: its assertions' count became the comment's spelled ones, and a test file losing all three read 3 -> 3.
// The mark's namesakes: a PHP file runs past bytes before its open tag (PHP prints them) — read in both readings, 3.18.0's
// among them (fix round 2: the union) —, and a change can declare a UTF-16 working-tree-encoding for a UTF-8 file — never
// decoded. Each row reports what 3.18.0 reports.
describe('review 1 of 3.19.0: no UTF-16 guess, no decoding a runner does not do', () => {
  const JS3 = "import { expect, it } from 'vitest';\nit('a', () => {\n  expect(1).toBe(1);\n  expect(2).toBe(2);\n  expect(3).toBe(3);\n});\n";
  const JS0 = "import { expect, it } from 'vitest';\nit('a', () => {\n  const x = 1;\n  void x;\n});\n";
  /** `//`, 4,094 bytes of NUL-interleaved ASCII (UTF-16LE of `s`), a newline: one JavaScript line comment. */
  const interleaved = (s: string): Buffer => Buffer.concat([Buffer.from('//'), Buffer.from(s.padEnd(2047, ' ').slice(0, 2047), 'utf16le'), Buffer.from('\n')]);
  const HOSTILE = Buffer.concat([interleaved('expect(0); expect(0); expect(0);'), Buffer.from(JS0)]);
  const DROPPED = ['test-assertions-removed src/a.test.ts:4'];

  it('a NUL-interleaved first line: the UTF-8 file is read as UTF-8, its 3 assertions dropped to 0, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', JS3);
      row.branch();
      row.put('src/a.test.ts', HOSTILE);
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    expect(got).toEqual({ worktree: DROPPED, index: DROPPED, commit: DROPPED });
  });

  it('the same file declared working-tree-encoding=UTF-16LE by the change: still read as UTF-8 on the working tree', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', JS3);
      row.branch();
      row.put('.gitattributes', 'src/a.test.ts working-tree-encoding=UTF-16LE\n');
      // An even length: git converts the bytes as UTF-16LE (every unit is ASCII, no surrogate).
      row.put('src/a.test.ts', HOSTILE.length % 2 === 0 ? HOSTILE : Buffer.concat([HOSTILE, Buffer.from('\n')]));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got?.filter((f) => f.startsWith('test-assertions-removed src/a.test.ts:'))).toHaveLength(1);
  });

  it('a PHP test file led by a UTF-16 mark (PHP prints the bytes before its open tag): read as UTF-8, the drop reported on every target', async () => {
    const assert = '$this->assertTrue(true);';
    const php = (body: string): string => `<?php\nclass ATest extends TestCase {\n  public function testA() {\n${body}  }\n}\n`;
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/ATest.php', php(`    ${assert}\n    ${assert}\n    ${assert}\n`));
      row.branch();
      const lead = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`${assert} ${assert} ${assert}\n`, 'utf16le')]);
      row.put('tests/ATest.php', Buffer.concat([lead, Buffer.from(php('    $x = 1;\n'))]));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const dropped = got.worktree?.filter((f) => f.startsWith('test-assertions-removed tests/ATest.php:'));
    expect(dropped).toHaveLength(1);
    expect(got.index).toEqual(got.worktree);
    expect(got.commit).toEqual(got.worktree);
  });
});

// Review 1 of 3.19.0 (R1-ATTR-02): for a pair with a UTF-16 side git does not convert, git's lines are the side's bytes
// (a re-save from UTF-16 to UTF-8 read every line as added: every [Ignore] already there reported). The decoded texts'
// comparison replaces them — never merged beside them. 3.18.0 read no line of such a pair (binary).
describe('review 1 of 3.19.0: a file re-encoded from or to UTF-16 is compared decoded', () => {
  const utf16le = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
  const utf8bom = (s: string): Buffer => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(s, 'utf8')]);
  const CS =
    'using NUnit.Framework;\r\nnamespace Foo.Tests\r\n{\r\n    public class FooTests\r\n    {\r\n        [Test]\r\n        [Ignore("flaky: JIRA-12")]\r\n' +
    '        public void A() { Assert.That(1, Is.EqualTo(1)); }\r\n        [Test]\r\n        public void B() { Assert.That(2, Is.EqualTo(2)); }\r\n    }\r\n}\r\n';
  const CS_IGNORED = CS.replace('        [Test]\r\n        public void B', '        [Test]\r\n        [Ignore("x")]\r\n        public void B');
  const reencoded = async (base: Buffer, next: Buffer): Promise<Record<AttrTarget, string[] | null>> =>
    inIsolatedRepo(async (row) => {
      row.put('tests/Foo.Tests/FooTests.cs', base);
      row.branch();
      row.put('tests/Foo.Tests/FooTests.cs', next);
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });

  it('UTF-16LE to UTF-8, the content unchanged (Visual Studio\'s "Save with Encoding"): nothing, on every target', async () => {
    expect(await reencoded(utf16le(CS), utf8bom(CS))).toEqual({ worktree: [], index: [], commit: [] });
  });

  it('the same with one [Ignore] added: that one, once', async () => {
    const one = ['test-skipped tests/Foo.Tests/FooTests.cs:10'];
    expect(await reencoded(utf16le(CS), utf8bom(CS_IGNORED))).toEqual({ worktree: one, index: one, commit: one });
  });

  // Changed on purpose (fix round 2 of 3.19.0, the union): the UTF-16 side is decoded by its mark, so the pair is also
  // read as 3.18.0 read it — the UTF-16 bytes as UTF-8, no assertion in them — and 3.18.0's "dropped from 2 to 0"
  // (3.18.0 reported exactly it, with no line: git judged the pair binary) is back beside the decoded [Ignore]. The
  // direction from UTF-16 to UTF-8 above adds nothing: 3.18.0 read no assertion on the UTF-16 base, so none dropped.
  it("UTF-8 to UTF-16LE (PowerShell 5.1's Out-File) with one [Ignore] added: that one, and 3.18.0's drop", async () => {
    const one = ['test-assertions-removed tests/Foo.Tests/FooTests.cs:-', 'test-skipped tests/Foo.Tests/FooTests.cs:10'];
    expect(await reencoded(utf8bom(CS), utf16le(CS_IGNORED))).toEqual({ worktree: one, index: one, commit: one });
  });

  // git's lines of the UTF-8 side are every line it held, removed: merged beside the decoded comparison, a new `.todo`
  // read as replacing a test that is still there. Changed on purpose (fix round 2, the union): 3.18.0's drop, as above.
  it('UTF-8 to UTF-16LE with a new .todo added: no test was removed — only 3.18.0\'s drop of the UTF-16 bytes read as UTF-8', async () => {
    const tests = "it('a', () => { expect(1).toBe(1); });\nit('b', () => { expect(2).toBe(2); });\n";
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', tests);
      row.branch();
      row.put('src/a.test.ts', utf16le(`${tests}it.todo('later');\n`));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const drop = ['test-assertions-removed src/a.test.ts:-'];
    expect(got).toEqual({ worktree: drop, index: drop, commit: drop });
  });
});

// Fix round 2 of 3.19.0 (the owner's ruling, replacing the name list of languages whose tools run past a mark): a file
// decoded by its UTF-16 byte-order mark is also read as 3.18.0 read it — its bytes in UTF-8 on both sides, git's lines
// as 3.18.0's diff gave them — and its findings are both readings', the same rule on the same line once. A reading's
// assertion count is compared with its own other side only. 3.18.0's reading is the floor: no shape, in any language,
// reports less than 3.18.0; the decoded one adds what 3.18.0 misread (the C# rows above).
describe('fix round 2 of 3.19.0: a file decoded by its mark is also read as 3.18.0 read it', () => {
  const MARK_LE = Buffer.from([0xff, 0xfe]);
  const lead = (s: string): Buffer => Buffer.concat([MARK_LE, Buffer.from(s, 'utf16le')]);

  // A language the old list decoded (Python's tools refuse such a file; the floor holds whatever they do): the mark
  // and a UTF-16 lead spelling three assertions, then UTF-8 code with none. Decoded, 3 -> 3; as 3.18.0 read it, 3 -> 0.
  it("a Python test file led by a UTF-16 mark that spells the assertions it lost: 3.18.0's drop, on every target", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/test_a.py', 'def test_a():\n    assert 1 == 1\n    assert 2 == 2\n    assert 3 == 3\n');
      row.branch();
      row.put('tests/test_a.py', Buffer.concat([lead('assert True; assert True; assert True\n'), Buffer.from('def test_a():\n    x = 1\n')]));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const drop = ['test-assertions-removed tests/test_a.py:-'];
    expect(got).toEqual({ worktree: drop, index: drop, commit: drop });
  });

  // An untracked file is in no diff: 3.18.0 numbered its UTF-8 text, so its .only after the mark is read.
  it('an untracked test file led by a UTF-16 mark, its content UTF-8: the .only after the mark is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', "it('a', () => {});\n");
      row.branch();
      row.put('src/new.test.ts', Buffer.concat([MARK_LE, Buffer.from("\nit.only('n', () => { expect(1).toBe(1); });\n")]));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['test-focused src/new.test.ts:2']);
  });

  // The two readings place one drop on two lines (the decoded comparison's removed lines at line 1, none in 3.18.0's
  // binary pair): two findings — the same rule is the same finding only on the same line.
  it("UTF-8 to UTF-16LE with an assertion removed: the decoded drop (2 to 1, line 1) and 3.18.0's (2 to 0, no line)", async () => {
    const tests = "it('a', () => { expect(1).toBe(1); });\nit('b', () => { expect(2).toBe(2); });\n";
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', tests);
      row.branch();
      row.put('src/a.test.ts', lead("it('a', () => { expect(1).toBe(1); });\nit('b', () => {});\n"));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('commit')));
    });
    expect(got).toEqual(['test-assertions-removed src/a.test.ts:-', 'test-assertions-removed src/a.test.ts:1']);
  });
});

// Fix round 3 of 3.19.0 (R3-ATTR-01, the owner's ruling): a file whose after side carries a UTF-16 mark, a UTF-16 lead
// line after it and UTF-8 code after that — what PHP prints and runs past, what a shell runs on after — holds its code
// in neither reading above when git judges the pair binary (the lead's NULs): decoded, the code is garbage; 3.18.0's
// diff gives no line. A third reading compares its two sides' UTF-8 texts line by line (no git call), lines only — its
// texts are 3.18.0's reading's, whose assertion count is judged there. fbc4dc41 (and 9b7b4d0e) reported these; 2ba09ec5
// did not. Never for a mark on the base alone: the re-save rows above stay as they are.
describe('fix round 3 of 3.19.0: a file whose after side carries the mark is read as its UTF-8 sides line by line too', () => {
  const MARK_LE = Buffer.from([0xff, 0xfe]);
  const markLead = (lead: string, code: string): Buffer => Buffer.concat([MARK_LE, Buffer.from(`${lead}\n`, 'utf16le'), Buffer.from(code)]);
  const PHP = '<?php\nclass ATest extends TestCase {\n    public function testA(): void {\n        $this->assertTrue(true);\n        $this->assertTrue(true);\n        $this->assertTrue(true);\n    }\n}\n';
  const PHP_SKIPPED = PHP.replace('testA(): void {\n', "testA(): void {\n        $this->markTestSkipped('x');\n");
  const SPELL = '$this->assertTrue(0); $this->assertTrue(0); $this->assertTrue(0);';
  const TS = "import { expect, it } from 'vitest';\nit('a', () => {\n  expect(1).toBe(1);\n  expect(2).toBe(2);\n});\n";
  const TS_SKIPPED = TS.replace("it('a'", "it.skip('s', () => {});\nit('a'");

  // The lead spells the assertions the file keeps: neither assertion count drops, and the skip is what the change adds.
  it.each([
    ['a PHP test file', 'tests/ATest.php', PHP, PHP_SKIPPED, SPELL, 'test-skipped tests/ATest.php:5'],
    ['a TypeScript test file (no list of languages)', 'src/a.test.ts', TS, TS_SKIPPED, 'expect(0); expect(0);', 'test-skipped src/a.test.ts:3'],
  ])('%s gains a skip after a mark and a lead spelling its kept assertions: the skip, on every target', async (_name, path, base, next, spell, want) => {
    const got = await inIsolatedRepo(async (row) => {
      row.put(path, base);
      row.branch();
      row.put(path, markLead(spell, next));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    expect(got).toEqual({ worktree: [want], index: [want], commit: [want] });
  });

  // Both sides led by the mark and the same lead: the lead's line is unchanged, the skip the one line added.
  it('both sides led by the mark and a lead, a skip added in the PHP code: the skip, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/ATest.php', markLead('lead', PHP));
      row.branch();
      row.put('tests/ATest.php', markLead('lead', PHP_SKIPPED));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const skipped = ['test-skipped tests/ATest.php:5'];
    expect(got).toEqual({ worktree: skipped, index: skipped, commit: skipped });
  });

  // A file new to git (staged or committed; on the working tree it is untracked, numbered by 3.18.0's reading): every
  // line of its UTF-8 reading is added.
  it('a new PHP test file led by the mark and a lead, a skip in its code: the skip, on every target', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/ATest.php', PHP);
      row.branch();
      row.put('tests/BTest.php', markLead('lead', PHP_SKIPPED.split('ATest').join('BTest')));
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });
    const skipped = ['test-skipped tests/BTest.php:5'];
    expect(got).toEqual({ worktree: skipped, index: skipped, commit: skipped });
  });

  // The lead spells nothing: the decoded reading's count is the lead's (0), a false "dropped from 3 to 0" beside the skip
  // — as for every mark-led hostile file since fix round 1 (louder, stated). The third reading counts nothing itself.
  it('the lead spells no assertion: the skip, and the decoded reading\'s drop at line 1', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/ATest.php', PHP);
      row.branch();
      row.put('tests/ATest.php', markLead('lead', PHP_SKIPPED));
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('commit')));
    });
    expect(got).toEqual(['test-assertions-removed tests/ATest.php:1', 'test-skipped tests/ATest.php:5']);
  });
});

// Review 1 of 3.19.0 (R1-ATTR-03): an `ident` file whose bytes are what git stores is no edit — an imported history's
// blobs keep spans from another versioning system (`$Id: t0.test.ts 1234 … $`, which git's smudge leaves alone) — and
// the ident files git shows unchanged are their own bound, never one of the 500 changed files: the imported history
// made every worktree scan a gap and cost a `git show` per file.
describe('review 1 of 3.19.0: the ident files git shows unchanged', () => {
  const foreign = (n: number): string => `// $Id: t${String(n)}.test.ts 1234 2010-01-01 12:00:00Z jdoe $\nit('t${String(n)}', () => { expect(${String(n)}).toBe(${String(n)}); });\n`;
  /** The import committed with the files older than the index (no racy re-read), then `ident` set: git shows them unchanged. */
  const imported = (row: GitRow, n: number): void => {
    for (let i = 0; i < n; i += 1) row.put(`test/t${String(i)}.test.ts`, foreign(i));
    const past = new Date(Date.now() - 60_000);
    for (let i = 0; i < n; i += 1) utimesSync(join(row.dir, 'test', `t${String(i)}.test.ts`), past, past);
    row.sh('add', '-A');
    row.sh('commit', '-qm', 'import');
    row.put('.gitattributes', '*.test.ts ident\n');
  };

  it('an imported history (2 such files at maxFiles 2) and one test file added: no gap, no note, no git show of them', async () => {
    const r = await inIsolatedRepo(async (row) => {
      imported(row, 2);
      row.branch();
      row.put('src/new.test.ts', "it('new', () => { expect(1).toBe(1); });\n");
      row.sh('add', 'src/new.test.ts');
      const calls: string[][] = [];
      const run = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
        calls.push([...args]);
        return realGit(cwd, args);
      };
      const out = await runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: run, maxFiles: 2 });
      return { out, shows: calls.filter((a) => a[0] === 'show').length };
    });
    expect(r.out?.missing).toEqual([]);
    expect(r.out?.toolRun.reason).not.toMatch(/ident|past the first|over 2 MiB/);
    expect(findingRows(r.out)).toEqual([]);
    expect(r.shows).toBe(0);
  });

  it('they never count toward the bound: 2 changed test files and a span edit at maxFiles 2 — no gap, all three read', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.test.ts ident\n');
      row.put('src/a.test.ts', "it('a', () => {});\n");
      row.put('src/b.test.ts', "it('b', () => {});\n");
      row.put('src/id.test.ts', "const id = '$Id$';\nit('x', () => {});\n");
      row.branch();
      row.put('src/a.test.ts', "it.only('a', () => {});\n");
      row.put('src/b.test.ts', "it.only('b', () => {});\n");
      row.put('src/id.test.ts', "const id = '$Id: '; it.only('n', () => {}); const end = '$';\nit('x', () => {});\n");
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(findingRows(r)).toEqual(['test-focused src/a.test.ts:1', 'test-focused src/b.test.ts:1', 'test-focused src/id.test.ts:1']);
    expect(r?.missing).toEqual([]);
  });

  it('an ident file over 2 MiB is named, never skipped silently', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.test.ts ident\n');
      row.put('src/big.test.ts', `const id = '$Id$';\n${'// x\n'.repeat(450_000)}`);
      row.put('src/a.test.ts', "it('a', () => {});\n");
      row.branch();
      row.put('src/a.test.ts', "it.only('a', () => {});\n");
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(r?.toolRun.reason).toContain('src/big.test.ts has the ident attribute and is over 2 MiB: it was not read as its bytes');
    expect(r?.missing).toEqual([]);
  });

  // Two readers of one format (lesson 7): the blob id storedAs computes equals git's own (`hash-object --no-filters`),
  // in a SHA-1 and a SHA-256 repository, for the bytes as stored and as a checkout writes them (smudge, CRLF).
  it.each(['sha1', 'sha256'] as const)("storedAs reads git's blob id (%s), through git's smudge and CRLF line ends", async (format) => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('init', '-q', `--object-format=${format}`, 'fmt');
      const stored = "// $Id: x.c 1234 2010-01-01 jdoe $\n// $Id$\nit('x', () => {});\n";
      row.put('fmt/stored.txt', stored);
      const id = row.sh('-C', 'fmt', 'hash-object', '--no-filters', 'stored.txt');
      const smudged = stored.replace('// $Id$', `// $Id: ${'a'.repeat(id.length)} $`);
      return {
        len: id.length,
        same: storedAs(Buffer.from(stored), id),
        smudged: storedAs(Buffer.from(smudged), id),
        crlf: storedAs(Buffer.from(smudged.replace(/\n/g, '\r\n')), id),
        edited: storedAs(Buffer.from(stored.replace('jdoe', "jdoe'); it.only('n', () => {}); ('")), id),
      };
    });
    expect(got).toEqual({ len: format === 'sha1' ? 40 : 64, same: true, smudged: true, crlf: true, edited: false });
  });
});

// Review 1 of 3.19.0 (R1-ATTR-04): the 2 MiB bound keeps 3.18.0's unit — on the index and commit targets the text's
// length as UTF-8 decodes it (a 2.9 MB test file of CJK fixture text is 960,000 code units: read, as before), on the
// working tree the bytes — and a file it leaves out is named in the reason, where 3.18.0 said nothing.
describe('review 1 of 3.19.0: the 2 MiB bound', () => {
  it('a 2.9 MB test file of 960,000 code units loses its assertions: reported on index and commit, named on the working tree', async () => {
    const fixture = `const words = '${String.fromCharCode(0x6f22).repeat(960_000)}';\n`;
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/big.test.ts', `${fixture}it('a', () => { expect(1).toBe(1); expect(2).toBe(2); });\n`);
      row.branch();
      row.put('src/big.test.ts', `${fixture}it('a', () => {});\n`);
      return onEachTarget(row, async (o) => {
        const r = await runTestIntegrityCheck(row.dir, o);
        return { f: findingRows(r), named: (r?.toolRun.reason ?? '').includes('src/big.test.ts is over 2 MiB: its texts were not compared (no assertion count)') };
      });
    });
    const dropped = { f: ['test-assertions-removed src/big.test.ts:2'], named: false };
    expect(got).toEqual({ worktree: { f: [], named: true }, index: dropped, commit: dropped });
  });
});

describe('scope.changes — what a diff-scoped scan reads for the check', () => {
  it('diff.base: the base to the working tree; uncommitted: HEAD to the working tree; staged: HEAD to the index; paths and a since date: none', async () => {
    const { dir, base } = repo();
    weaken(dir);
    const head = git(dir, 'rev-parse', 'HEAD');
    const opts = { exclusions: null };
    expect((await resolveScope(dir, { diff: { base: 'main' } }, opts)).changes).toEqual({ base, target: 'worktree', untracked: false });
    expect((await resolveScope(dir, { diff: {} }, opts)).changes).toEqual({ base: head, target: 'worktree', untracked: true });
    expect((await resolveScope(dir, { diff: { staged: true } }, opts)).changes).toEqual({ base: head, target: 'index', untracked: false });
    expect((await resolveScope(dir, { since: 'main' }, opts)).changes).toEqual({ base, target: 'worktree', untracked: false });
    expect((await resolveScope(dir, { paths: ['src'] }, opts)).changes).toBeNull();
    expect((await resolveScope(dir, { since: '2 weeks ago' }, opts)).changes).toBeNull();
  });
});

// 3.20.0 (DGENC): a `working-tree-encoding` of UTF-16LE / UTF-16BE (or an EBCDIC label) over a UTF-8 test file — one
// `.gitattributes` line in the change, `.git/info/attributes`, or a base-held declaration and a file re-saved as UTF-8 —
// made git store and diff its bytes read as UTF-16 (CJK), while a checkout writes them back: its `.only` ran, read by no
// pass on the working tree (CI's `scan --diff-base` included). On the working tree a changed file with a
// working-tree-encoding is now read as its bytes too, whatever they are (fix round 1 of 3.20.0 took the byte filter out:
// a stray byte, a Windows-1252 comment, a NUL pair hid the `.only` again — T17–T19), merged by count into git's lines
// (louder only; never the assertion count). The index and commit targets read what git stores: pinned to 3.19.0's
// reading — a medium "dropped to 0", or nothing for a file with no assertion — the stated limit.
describe('3.20.0: a working-tree-encoding over UTF-8 bytes, on the working tree', () => {
  const A1 = "it('a', () => { expect(1).toBe(1); });\n";
  const A2 = "it('b', () => { expect(2).toBe(2); });\n";
  const NOA = "it('b', () => {});\n";
  const ONLY = "it.only('n', () => { expect(3).toBe(3); });\n";
  const SKIP = "it.skip('old', () => {});\n";
  /** `s` as UTF-8, padded to an even length: git converts it as UTF-16 (an odd one it refuses to add). */
  const even = (s: string): Buffer => {
    const b = Buffer.from(s, 'utf8');
    return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from('\n')]);
  };
  const LE = (s: string): Buffer => Buffer.from(s, 'utf16le');
  const DROP = ['test-assertions-removed src/a.test.ts:1'];
  const cs = (ignore: string): string => `using NUnit.Framework;\npublic class FooTests\n{\n    [Test]${ignore}\n    public void A() { Assert.That(1, Is.EqualTo(1)); }\n}\n`;
  const targets = async (source: AttrSource, line: string, path: string, base: string | Buffer, next: string | Buffer): Promise<Record<AttrTarget, string[] | null>> =>
    inIsolatedRepo(async (row) => {
      attributedChange(row, source, line, [{ path, base, next }]);
      return onEachTarget(row, async (o) => findingRows(await runTestIntegrityCheck(row.dir, o)));
    });

  it('T1 the change declares UTF-16LE for its UTF-8 test file and adds a .only: found on the working tree', async () => {
    const got = await targets('change', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', A1 + A2, even(A1 + A2 + ONLY));
    expect(got).toEqual({ worktree: ['test-focused src/a.test.ts:3'], index: DROP, commit: DROP });
  });

  it('T2 the same with UTF-16BE, by a pattern', async () => {
    const got = await targets('change', '*.test.ts working-tree-encoding=UTF-16BE\n', 'src/a.test.ts', A1 + A2, even(A1 + A2 + ONLY));
    expect(got).toEqual({ worktree: ['test-focused src/a.test.ts:3'], index: DROP, commit: DROP });
  });

  it('T3 the line in .git/info/attributes (in no change at all)', async () => {
    const got = await targets('info', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', A1 + A2, even(A1 + A2 + ONLY));
    expect(got).toEqual({ worktree: ['test-focused src/a.test.ts:3'], index: DROP, commit: DROP });
  });

  it('T4 a C# test file under *.cs working-tree-encoding=UTF-16LE gains an [Ignore]', async () => {
    const got = await targets('change', '*.cs working-tree-encoding=UTF-16LE\n', 'tests/FooTests.cs', cs(''), even(cs('\n    [Ignore("later")]')));
    const drop = ['test-assertions-removed tests/FooTests.cs:1'];
    expect(got).toEqual({ worktree: ['test-skipped tests/FooTests.cs:5'], index: drop, commit: drop });
  });

  it('T5 a test file with no assertion gains an it.skip: found on the working tree; nothing on index and commit (the stated limit)', async () => {
    const got = await targets('change', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', "it('a', () => {});\n", even("it('a', () => {});\nit.skip('b', () => {});\n"));
    expect(got).toEqual({ worktree: ['test-skipped src/a.test.ts:2'], index: [], commit: [] });
  });

  it('T6 a base-held UTF-16LE declaration, the file rewritten in UTF-8 (a Write tool) with a .only', async () => {
    const got = await targets('base', '*.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', LE(A1 + A2), even(A1 + A2 + ONLY));
    expect(got).toEqual({ worktree: ['test-focused src/a.test.ts:3'], index: DROP, commit: DROP });
  });

  // Louder, stated: an earlier change already stored the UTF-8 file this way (both sides CJK in git), so every line
  // of its bytes reads as added on the working tree, the it.skip already there with them.
  it('T7 (louder, stated) both sides already stored as CJK, a plain test added: the skip already there is reported on the working tree', async () => {
    const got = await targets('base', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', even(A1 + SKIP), even(A1 + SKIP + A2));
    expect(got).toEqual({ worktree: ['test-skipped src/a.test.ts:2'], index: [], commit: [] });
  });

  it('T9 control: ISO-8859-1, ASCII only, a .only added: once on every target', async () => {
    const got = await targets('base', '*.ts working-tree-encoding=ISO-8859-1\n', 'src/a.test.ts', A1, A1 + ONLY);
    const once = ['test-focused src/a.test.ts:2'];
    expect(got).toEqual({ worktree: once, index: once, commit: once });
  });

  it('T10 control: a no-op working-tree-encoding=UTF-8, a .only added: once on every target', async () => {
    const got = await targets('base', '*.ts working-tree-encoding=UTF-8\n', 'src/a.test.ts', A1, A1 + ONLY);
    const once = ['test-focused src/a.test.ts:2'];
    expect(got).toEqual({ worktree: once, index: once, commit: once });
  });

  // Its bytes are read too (fix round 1 of 3.20.0): 3.19.0's false drop is placed on the line they remove (`:1`, where
  // it was `:-`) — the same finding, the `.only` once.
  it("T11 control: a genuine base-held UTF-16LE file (NULs) gains a .only: 3.19.0's reading, its drop placed on line 1", async () => {
    const got = await targets('base', '*.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', LE(A1), LE(A1 + ONLY));
    const focused = ['test-focused src/a.test.ts:2'];
    expect(got).toEqual({ worktree: ['test-assertions-removed src/a.test.ts:1', ...focused], index: focused, commit: focused });
  });

  it('T12 control: an odd-length UTF-8 rewrite under a base-held UTF-16LE (git diffs the raw bytes): once', async () => {
    const odd = `${A1 + A2 + ONLY}//x\n`.length % 2 === 1 ? `${A1 + A2 + ONLY}//x\n` : `${A1 + A2 + ONLY}//xy\n`;
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'base', '*.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/a.test.ts', base: LE(A1 + A2), next: odd }]);
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['test-focused src/a.test.ts:3']);
  });

  it("T13 control: an assertion removed under the change's UTF-16LE: one drop on every target, no second", async () => {
    const got = await targets('change', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', 'src/a.test.ts', A1 + A2, even(A1 + NOA));
    expect(got).toEqual({ worktree: DROP, index: DROP, commit: DROP });
  });

  // R1-ENC-08 (the owner's ruling): the 2 MiB bound is a note, as the pass's other 2 MiB bound — never a gap.
  it('T16 a test file over 2 MiB under such a declaration: not read as its bytes, a note that names it (no gap)', async () => {
    const pad = `// ${'x'.repeat(77)}\n`.repeat(27_000);
    const r = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', '*.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/a.test.ts', base: A1 + pad, next: even(A1 + ONLY + pad) }]);
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(r?.toolRun.reason).toContain("src/a.test.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes, and git's lines of it may be another text");
    expect(r?.missing).toEqual([]);
  });

  // R1-ENC-02: the byte shapes the 3.20.0 filter (well-formed UTF-8, no NUL) left unread — git's lines CJK, Node runs
  // each file. Found on the working tree.
  const shapes: ReadonlyArray<readonly [string, string, Buffer, number]> = [
    ['T17', 'one invalid byte in a comment', Buffer.concat([Buffer.from('// x', 'utf8'), Buffer.from([0xff]), Buffer.from(`\n${A1}${A2}${ONLY}`, 'utf8')]), 4],
    ['T18', 'a Windows-1252 comment', Buffer.from(`// configura${String.fromCharCode(0xe7)}${String.fromCharCode(0xe3)}o\n${A1}${A2}${ONLY}`, 'latin1'), 4],
    ['T19', 'a NUL pair at the end', Buffer.concat([even(A1 + A2 + ONLY), Buffer.from([0, 0])]), 3],
  ];
  it.each(shapes)('%s the change declares UTF-16LE for its test file (%s) and adds a .only: found on the working tree', async (_id, _what, next, line) => {
    // An even length: git converts it as UTF-16 (an odd one it refuses to add).
    const bytes = next.length % 2 === 0 ? next : Buffer.concat([next, Buffer.from('\n')]);
    const got = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'change', 'src/a.test.ts working-tree-encoding=UTF-16LE\n', [{ path: 'src/a.test.ts', base: A1 + A2, next: bytes }]);
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual([`test-focused src/a.test.ts:${String(line)}`]);
  });

  // R1-ENC-08: under a faithful label (git stores the ASCII bytes as they are) a test file over 2 MiB is the pass's
  // ordinary over-2-MiB note — never a gap.
  it('T20 a 2.1 MiB ASCII test file under a base-held ISO-8859-1, a test added: notes only, no gap', async () => {
    const pad = `// ${'x'.repeat(77)}\n`.repeat(27_000);
    const r = await inIsolatedRepo(async (row) => {
      attributedChange(row, 'base', '*.ts text working-tree-encoding=ISO-8859-1\n', [{ path: 'src/a.test.ts', base: A1 + pad, next: A1 + A2 + pad }]);
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(r?.missing).toEqual([]);
    expect(r?.toolRun.reason).toContain('src/a.test.ts is over 2 MiB: its texts were not compared (no assertion count)');
  });
});

// 3.20.0 (WTA): a test file git is told not to look at — `git update-index --assume-unchanged` / `--skip-worktree`,
// or every file under `core.ignoreStat` — hid an added `.only` from git's diff, so from this pass (one command; `git
// status` and the user's review show nothing either). On the working tree such a file is read where its bytes are not
// the blob the index holds (`runners/git.ts#hiddenTracked`, one `ls-files -z -v -s` a pass); one git converts on its way
// in (`filter`, `working-tree-encoding`) is read as git shows it; past the bound a note, never a gap (the owner's
// ruling: `core.ignoreStat` flags every file, a gap would gate every scan of such a repository); a listing git cannot
// give is a gap of its own that cuts no other reading short.
describe('3.20.0: a test file an index flag hides, on the working tree', () => {
  const A = "it('a', () => { expect(1).toBe(1); });\n";
  /** The test `n` (A's shape), focused or not. */
  const t = (n: string, only = false): string => A.replace("it('a'", `${only ? 'it.only' : 'it'}('${n}'`);
  const failingFlags = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
    args[0] === 'ls-files' && args.includes('-v') ? { exitCode: 128, stdout: '', stderr: 'fatal: index file corrupt\n' } : realGit(cwd, args);
  const NOTE = (n: number, cap: number): string =>
    `${String(n)} more file(s) git is told to assume unchanged or to skip (assume-unchanged, skip-worktree, core.ignoreStat) past the first ${String(cap)} were not read: clear the flags to have them read (git config core.ignoreStat false where it is set — git flags every file again otherwise —, then git update-index --no-assume-unchanged / --no-skip-worktree)`;

  it.each(['--assume-unchanged', '--skip-worktree'])('%s: the .only added is reported, where git status shows nothing', async (flag) => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', t('a'));
      row.branch();
      row.sh('update-index', flag, '--', 'src/a.test.ts');
      row.put('src/a.test.ts', t('a', true));
      return { status: row.sh('status', '--porcelain'), r: await runTestIntegrityCheck(row.dir, row.at('worktree')) };
    });
    expect(got.status).toBe('');
    expect(findingRows(got.r)).toEqual(['test-focused src/a.test.ts:1']);
    expect(got.r?.missing).toEqual([]);
  });

  it('core.ignoreStat: every file flagged at the add — the .only added is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'core.ignoreStat', 'true');
      row.put('src/a.test.ts', t('a'));
      row.put('src/b.test.ts', t('b'));
      row.branch();
      row.put('src/a.test.ts', t('a', true));
      return { tags: row.sh('ls-files', '-v'), r: await runTestIntegrityCheck(row.dir, row.at('worktree')) };
    });
    expect(got.tags).toBe('h src/a.test.ts\nh src/b.test.ts');
    expect(findingRows(got.r)).toEqual(['test-focused src/a.test.ts:1']);
  });

  // A flagged file git already lists (staged since the base) with a further edit behind the flag: git's lines (base to
  // the index) and the bytes' (base to the disk), merged by count — each finding once.
  it('a flagged file git lists, edited again behind the flag: the staged skip and the hidden .only, each once', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', t('a'));
      row.branch();
      row.put('src/a.test.ts', `${t('a')}it.skip('s', () => {});\n`);
      row.sh('add', 'src/a.test.ts');
      row.sh('update-index', '--assume-unchanged', '--', 'src/a.test.ts');
      row.put('src/a.test.ts', `${t('a', true)}it.skip('s', () => {});\n`);
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['test-focused src/a.test.ts:1', 'test-skipped src/a.test.ts:2']);
  });

  // Holds on 3.19.0 (parity): such a file's bytes are never its blob, unedited — read as its bytes, a UTF-16 one would
  // read as "assertions dropped to 0" on every scan, a filtered one as every line added.
  it('parity: a flagged, unedited UTF-16LE test file (no mark) under working-tree-encoding=UTF-16LE gives nothing', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/a.test.ts working-tree-encoding=UTF-16LE\n');
      row.put('src/a.test.ts', Buffer.from(t('a'), 'utf16le'));
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/a.test.ts');
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(r).toBeNull();
  });

  it("parity: a flagged, unedited test file under the repository's own filter (stored as another text) gives nothing", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.sh('config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M');
      row.sh('config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M');
      row.put('.gitattributes', 'src/a.test.ts filter=rot\n');
      row.put('src/a.test.ts', t('a', true));
      row.branch();
      row.sh('update-index', '--skip-worktree', '--', 'src/a.test.ts');
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(r).toBeNull();
  });

  it("git cannot list the flags: a gap of its own, and every other reading still made (an ident file's bytes)", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/id.test.ts ident\n');
      row.put('src/id.test.ts', "const id = '$Id$';\nit('x', () => {});\n");
      row.branch();
      // A line git lists beside an edit inside the span git's ident collapses: read as its bytes (after the flags step).
      row.put('src/id.test.ts', "const id = '$Id: '; it.only('n', () => {}); const end = '$';\nit('x', () => {});\n// edited\n");
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: failingFlags });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(findingRows(r)).toEqual(['test-focused src/id.test.ts:1']);
    expect(r?.toolRun.reason).toContain(
      "git could not list the index's flags (fatal: index file corrupt): a file git is told to assume unchanged or to skip was read as git shows it",
    );
    expect(r?.toolRun.reason).not.toContain('could not list the files it converts');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });

  // The flagged files' attributes are asked in batches of their own: git failing there is the flags step's gap, and
  // the changed files' readings — an ident file's bytes, a working-tree-encoding file's (3.20.0) — are all still made.
  it("git cannot read the flagged files' attributes: a gap of its own, every changed file's reading still made", async () => {
    const even = (s: string): Buffer => {
      const b = Buffer.from(s, 'utf8');
      return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from('\n')]);
    };
    const B2 = "it('b2', () => { expect(2).toBe(2); });\n";
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/id.test.ts ident\n');
      row.put('src/id.test.ts', "const id = '$Id$';\nit('x', () => {});\n");
      row.put('src/b.test.ts', t('b') + B2);
      row.put('src/a.test.ts', t('a'));
      row.branch();
      row.put('.gitattributes', 'src/id.test.ts ident\nsrc/b.test.ts working-tree-encoding=UTF-16LE\n');
      row.put('src/b.test.ts', even(t('b') + B2 + t('n', true)));
      row.put('src/id.test.ts', "const id = '$Id: '; it.only('n', () => {}); const end = '$';\nit('x', () => {});\n// edited\n");
      row.sh('update-index', '--assume-unchanged', '--', 'src/a.test.ts');
      row.put('src/a.test.ts', t('a', true));
      const failing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args[0] === 'check-attr' && args.includes('src/a.test.ts') ? { exitCode: 128, stdout: '', stderr: 'fatal: attributes unreadable\n' } : realGit(cwd, args);
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: failing });
    });
    expect(findingRows(r)).toEqual(['test-focused src/b.test.ts:3', 'test-focused src/id.test.ts:1']);
    expect(r?.toolRun.reason).toContain(
      "git could not read the attributes of the files the index's flags hide (fatal: attributes unreadable): a file git is told to assume unchanged or to skip was read as git shows it",
    );
    expect(r?.toolRun.reason).not.toContain('could not list the files it converts');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
  });

  // A flagged `ident` file whose span edit the `ident` lookup already reads is not asked of git's attributes again (a
  // count: the property is a count).
  it('a flagged ident file the ident lookup reads: found, and no check-attr call made for it', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/id.test.ts ident\n');
      row.put('src/id.test.ts', "const id = '$Id$';\nit('x', () => {});\n");
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/id.test.ts');
      row.put('src/id.test.ts', "const id = '$Id: '; it.only('n', () => {}); const end = '$';\nit('x', () => {});\n");
      let attrs = 0;
      const counted = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
        if (args[0] === 'check-attr') attrs += 1;
        return realGit(cwd, args);
      };
      return { f: findingRows(await runTestIntegrityCheck(row.dir, { ...row.at('worktree'), git: counted })), attrs };
    });
    expect(got).toEqual({ f: ['test-focused src/id.test.ts:1'], attrs: 0 });
  });

  it('the bound, a note (never a gap): 3 flagged edited test files at maxFiles 2 — two read and reported, the third counted', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.test.ts`, t(n));
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'src/a.test.ts', 'src/b.test.ts', 'src/c.test.ts');
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.test.ts`, t(n, true));
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(findingRows(r)).toEqual(['test-focused src/a.test.ts:1', 'test-focused src/b.test.ts:1']);
    expect(r?.toolRun.reason).toContain(NOTE(1, 2));
    expect(r?.missing).toEqual([]);
  });

  it('the bound with no change read: the run is said with its note, never null', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.sh('config', 'core.ignoreStat', 'true');
      for (const n of ['a', 'b']) row.put(`src/${n}.test.ts`, t(n));
      row.branch();
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 1 });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.toolRun.reason).toContain(NOTE(1, 1));
    expect(findingRows(r)).toEqual([]);
    expect(r?.missing).toEqual([]);
  });

  it("the bound counts the pass's files only: a flagged edited source file sorting first never fills it", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.ts', 'export const a = 1;\n');
      row.put('src/a.test.ts', t('a'));
      row.branch();
      row.sh('update-index', '--assume-unchanged', '--', 'a.ts', 'src/a.test.ts');
      row.put('a.ts', 'export const a = 2;\n');
      row.put('src/a.test.ts', t('a', true));
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 1 });
    });
    expect(findingRows(r)).toEqual(['test-focused src/a.test.ts:1']);
    expect(r?.toolRun.reason).not.toContain('git is told to assume unchanged');
  });

  it('the git calls: exactly one `ls-files -z -v -s` on the working tree, none on the index and commit targets', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', t('a'));
      row.branch();
      row.put('src/a.test.ts', t('a', true));
      const flags: Record<string, number> = {};
      const counted =
        (target: string) =>
        async (cwd: string, args: readonly string[]): Promise<GitResult> => {
          if (args[0] === 'ls-files' && args.includes('-v')) flags[target] = (flags[target] ?? 0) + 1;
          return realGit(cwd, args);
        };
      for (const target of ['worktree', 'index', 'commit'] as const) await runTestIntegrityCheck(row.dir, { ...row.at(target), git: counted(target) });
      return flags;
    });
    expect(got).toEqual({ worktree: 1 });
  });

  // Review 1 of 3.20.0, R1-WTA-04 (MX2): an executable test file (100755 — a Python or shell test on Linux) behind the
  // flag is read like any.
  it('an executable (100755) test file behind --assume-unchanged: the .only added is reported', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('tests/test_a.py', 'def test_a():\n    assert 1 == 1\n');
      row.branch();
      row.sh('update-index', '--chmod=+x', '--', 'tests/test_a.py');
      row.sh('commit', '-qm', 'executable');
      row.sh('update-index', '--assume-unchanged', '--', 'tests/test_a.py');
      row.put('tests/test_a.py', 'import pytest\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 == 1\n');
      return { tags: row.sh('ls-files', '-v', '-s', '--', 'tests/test_a.py').slice(0, 9), r: findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree'))) };
    });
    expect(got).toEqual({ tags: 'h 100755 ', r: ['test-skipped tests/test_a.py:3'] });
  });

  // Review 1 of 3.20.0, R1-DGMX-06: the three chains composed — the piece after a lone CR (detect.ts#codeReadings) read
  // in the bytes of a file an index flag hides. Holds on 3d0eb94a; 3.19.0 reads no flagged file.
  it('composed: a .only after a lone CR in a test file --skip-worktree hides is reported', async () => {
    const CR = String.fromCharCode(0x0d);
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.test.ts', "import { it } from 'vitest';\nit('a', () => {});\n");
      row.branch();
      row.sh('update-index', '--skip-worktree', '--', 'src/a.test.ts');
      row.put('src/a.test.ts', `import { it } from 'vitest';\n// x${CR}it.only('a', () => {});\n`);
      return findingRows(await runTestIntegrityCheck(row.dir, row.at('worktree')));
    });
    expect(got).toEqual(['test-focused src/a.test.ts:2']);
  });
});

// 3.21.0: the run's `notes` were the flags note alone, while its reason held every note — a test file over 2 MiB, one
// under a working-tree-encoding over 2 MiB, the `ident` bounds, a cut move search. No CLI output prints a reason, so a
// focused test in a declared test file over 2 MiB passed `scan --diff-base` (and dev-spec-driven's finish) with no trace.
// Every clause of the reason that is no gap is now one of the run's notes (the verdict's coverage_notes); a gap is not.
describe("3.21.0: every note of the weakened-tests run's reason is one of its notes", () => {
  /** About `kb` KiB of CRLF comment lines (81 bytes each). */
  const pad = (kb: number): string => `// ${'x'.repeat(76)}\r\n`.repeat(Math.ceil((kb * 1024) / 81));
  const HEAD = "describe('a', () => {\r\n  it('works', () => { expect(1).toBe(1); });\r\n";
  /** `s` as UTF-8, padded to an even length (git refuses an odd one under UTF-16LE). */
  const even = (s: string): Buffer => {
    const b = Buffer.from(s, 'utf8');
    return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from(' ')]);
  };
  const ENCODED_OVER = "a.test.ts has a working-tree-encoding and is over 2 MiB: it was not read as its bytes, and git's lines of it may be another text";
  const OVER = 'a.test.ts is over 2 MiB: its texts were not compared (no assertion count)';

  it('E1 a declared test file (UTF-8 bytes under working-tree-encoding=UTF-16LE) over 2 MiB, a .only added: both clauses are notes', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts text working-tree-encoding=UTF-16LE eol=CRLF\n');
      row.put('a.test.ts', even(`${HEAD}});\r\n${pad(2100)}`));
      row.branch();
      row.put('a.test.ts', even(`${HEAD}  it.only('focus', () => { expect(2).toBe(2); });\r\n});\r\n${pad(2100)}`));
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    // The stated limit (1.44's ruling: a faithful label over 2 MiB never gates): not read, said — now where the CLI prints.
    expect(findingRows(r)).toEqual([]);
    expect(r?.missing).toEqual([]);
    expect(r?.notes).toEqual([ENCODED_OVER, OVER]);
    expect(r?.toolRun.reason).toContain(`${ENCODED_OVER}; ${OVER}`);
  });

  it('O1 an undeclared test file over 2 MiB, an it.skip added: found, and the no-assertion-count clause is a note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.test.ts', `${HEAD}});\r\n${pad(2100)}`);
      row.branch();
      row.put('a.test.ts', `${HEAD}  it.skip('later', () => { expect(2).toBe(2); });\r\n});\r\n${pad(2100)}`);
      return runTestIntegrityCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['test-skipped a.test.ts:3']);
    expect(r?.notes).toEqual([OVER]);
  });

  it('G-guard a change past the maxFiles bound is a gap, never a note: no notes', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.test.ts`, "it('a', () => { expect(1).toBe(1); });\n");
      row.branch();
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.test.ts`, "it.only('a', () => { expect(1).toBe(1); });\n");
      return runTestIntegrityCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(r?.toolRun.reason).toContain('1 more changed test file(s) past the first 2 were not read');
    expect(r?.missing).toEqual(['guardian-test-integrity']);
    expect(r?.notes).toBeUndefined();
  });
});
