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
    expect(r?.toolRun.reason).toMatch(/no merge base of main and HEAD in this clone .*not read/);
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

  it('ISO-8859-1 working-tree-encoding, a skip already there on a non-ASCII line, a plain test added: nothing (never read as bytes)', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', '*.ts working-tree-encoding=ISO-8859-1\n');
      row.put('src/a.test.ts', Buffer.from(`it.skip('caf${String.fromCharCode(0xe9)}', () => {});\n${T_BASE}`, 'latin1'));
      row.branch();
      row.put('src/a.test.ts', Buffer.from(`it.skip('caf${String.fromCharCode(0xe9)}', () => {});\n${T_BASE}it('b', () => {});\n`, 'latin1'));
      return worktree(row);
    });
    expect(got).toEqual([]);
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

// 3.19.0: a file in UTF-16 is read decoded (hooks/textEncoding.ts#decodeText: its byte-order mark or NUL-interleaving),
// and compared decoded besides git's lines — a C# test file Visual Studio saved in UTF-16 with a BOM, no attribute, was
// "Binary files differ" (and, as text, NUL-interleaved). Blobs are read as bytes: decoded as UTF-8 first, a UTF-16
// file loses its byte-order mark, and a character such as U+82E2 then misaligns every character after it.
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

  // Two readers of one change (lesson 7): the UTF-16LE file reads exactly as the same change in UTF-8 reads. 3.18.0
  // counted the UTF-16 bytes as UTF-8 (no assertion) and reported "dropped from N to 0" where nothing dropped.
  it.each([
    ['a .only added', A1, A1 + ONLY],
    ['the only assertion removed', A1, "it('a', () => {});\n"],
    ['two assertions to one', A1 + A2, `${A1}it('b', () => {});\n`],
    ['one removed and a .only added (two to two)', A1 + A2, A1 + ONLY],
  ])('the UTF-16LE twin of %s reads as its UTF-8 one', async (_name, base, next) => {
    const twin = await plainChange(base, next);
    expect(await encodedChange('UTF-16LE', (s) => utf16(s, 'le', false), base, next)).toEqual(twin);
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
