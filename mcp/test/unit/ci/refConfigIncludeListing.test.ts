/**
 * HD-4 (3.22.0): the `.semgrepignore` files the configuration check reads at the merge base (`ci/refConfig.ts#semgrepIgnoresAt`)
 * and the ones `--reset-exclusions-from` puts back are listed with `git diff-tree` from the empty tree and a glob
 * pathspec — the output grows with the matches, never with the tree (3.21.0 listed the whole tree with `ls-tree -r`,
 * which past git's output bound, about 1.3 million paths, failed). The differential row: the same set as that listing,
 * from the root and from a project in a subfolder, links and gitlinks included; the count row: the bytes git prints do
 * not grow with the tree; a SHA-256 repository (its own empty tree); the reset's ref half.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { configChanges, resetExclusionsFromRef, resolveCiRef, semgrepIgnoresAt } from '../../../src/ci/refConfig.js';
import { resolveProjectPath } from '../../../src/platform/projectPath.js';
import { spawnGitPlain, useGitSpawner, type GitSpawner } from '../../../src/platform/gitSafety.js';
import { inIsolatedRepo, type GitRow } from '../../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../../helpers/tempDir.js';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

vi.setConfig({ testTimeout: 120_000 });
afterAll(cleanupTempDirs);

const commit = (row: GitRow, message: string): string => {
  row.sh('add', '-A');
  row.sh('commit', '-qm', message, '--allow-empty');
  return row.sh('rev-parse', 'HEAD');
};

/** 3.21.0's listing: every path of the tree (`ls-tree -r`, from `cwd`'s folder), then the name test. */
const byWholeTree = (row: GitRow, rev: string, sub = ''): string[] =>
  row
    .sh('-C', sub === '' ? '.' : sub, 'ls-tree', '-r', '-z', '--name-only', rev)
    .split('\0')
    .filter((p) => p !== '' && (p.split('/').pop() ?? '').toLowerCase() === '.semgrepignore')
    .sort();

/** Every git call `fn` makes, with the bytes it printed. */
async function recordGit<T>(fn: () => Promise<T>): Promise<{ value: T; calls: Array<{ args: string[]; bytes: number }> }> {
  const calls: Array<{ args: string[]; bytes: number }> = [];
  let inner: GitSpawner = spawnGitPlain;
  const spy: GitSpawner = async (command, args, opts) => {
    const r = await inner(command, args, opts);
    if (args[0] === '-C') calls.push({ args: args.slice(2), bytes: r.stdout.length });
    return r;
  };
  inner = useGitSpawner(spy);
  try {
    return { value: await fn(), calls };
  } finally {
    useGitSpawner(inner);
  }
}

/** A tree of `n` ordinary files under `wide/`, beside the fixture's own. */
function widen(row: GitRow, n: number): void {
  for (let i = 0; i < n; i += 1) row.put(`wide/d${String(i % 30).padStart(2, '0')}/f${String(i).padStart(5, '0')}.js`, 'x\n');
}

describe('HD-4: the .semgrepignore files of a tree, listed by a pathspec (3.22.0)', () => {
  it('differential: the set the whole-tree listing gave — root, a case variant, nested, a link, a gitlink; not a folder of that name — from the root and from a subfolder', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.semgrepignore', ':include .gitignore\n');
      row.put('a/.SemgrepIgnore', 'x\n');
      row.put('deep/x/y/.semgrepignore', 'y\n');
      row.put('dir/.semgrepignore/inner.txt', 'not an ignore file\n');
      row.put('sub/.semgrepignore', ':include local.ignore\n');
      row.put('sub/n/.SEMGREPIGNORE', 'z\n');
      row.put('sub/src/app.js', 'x\n');
      row.put('subx/.semgrepignore', 'w\n');
      widen(row, 40);
      const head = commit(row, 'files');
      // A link and a gitlink of that name, in the index only (no file-system link: Windows runs this too).
      const blob = row.sh('hash-object', '-w', '--stdin');
      row.sh('update-index', '--add', '--cacheinfo', `120000,${blob},lnk/.semgrepignore`);
      row.sh('update-index', '--add', '--cacheinfo', `160000,${head},mod/.semgrepignore`);
      row.sh('commit', '-qm', 'link and gitlink');
      const dir = resolveProjectPath(row.dir).path;
      const at = await resolveCiRef(dir, 'main', '--diff-base');
      const listed = (await semgrepIgnoresAt(dir, at)).sort();
      expect(listed).toEqual(byWholeTree(row, 'HEAD'));
      expect(listed).toEqual(['.semgrepignore', 'a/.SemgrepIgnore', 'deep/x/y/.semgrepignore', 'lnk/.semgrepignore', 'mod/.semgrepignore', 'sub/.semgrepignore', 'sub/n/.SEMGREPIGNORE', 'subx/.semgrepignore']);
      // A project in a subfolder: its own, relative to it — never its sibling `subx/`, nor the root's.
      const subDir = resolveProjectPath(join(row.dir, 'sub')).path;
      const fromSub = (await semgrepIgnoresAt(subDir, await resolveCiRef(subDir, 'main', '--diff-base'))).sort();
      expect(fromSub).toEqual(byWholeTree(row, 'HEAD', 'sub'));
      expect(fromSub).toEqual(['.semgrepignore', 'n/.SEMGREPIGNORE']);
    });
  });

  it("count: the bytes git prints for the configuration check do not grow with the tree (300 and 3,000 paths)", async () => {
    const printed = async (n: number): Promise<number> =>
      inIsolatedRepo(async (row) => {
        row.put('.semgrepignore', ':include extra.ignore\n');
        row.put('lib/.semgrepignore', 'b\n');
        row.put('extra.ignore', 'x\n');
        widen(row, n);
        commit(row, 'wide');
        row.sh('checkout', '-q', '-b', 'feature');
        row.put('extra.ignore', 'x\nsrc/\n');
        const dir = resolveProjectPath(row.dir).path;
        const at = await resolveCiRef(dir, 'main', '--diff-base');
        const { value, calls } = await recordGit(() => configChanges(dir, at, { copied: [], absent: [] }, { refApplied: false, against: 'worktree' }));
        // The include is read: the file it names is the configuration the change edits.
        expect(value.map((c) => `${c.path} ${c.change}`)).toEqual(['extra.ignore modified']);
        return calls.reduce((sum, c) => sum + c.bytes, 0);
      });
    const small = await printed(300);
    const large = await printed(3000);
    expect(small).toBeGreaterThan(0);
    expect(large).toBe(small);
  });

  it('a SHA-256 repository: its own empty tree (skipped where git cannot make one)', async (ctx) => {
    await inIsolatedRepo(async (row) => {
      try {
        row.sh('init', '-q', '--object-format=sha256', 'sha');
      } catch {
        ctx.skip();
        return;
      }
      const sha = join(row.dir, 'sha');
      row.put('sha/.semgrepignore', ':include .gitignore\n');
      row.put('sha/src/.SemgrepIgnore', 'x\n');
      row.sh('-C', 'sha', 'symbolic-ref', 'HEAD', 'refs/heads/main');
      row.sh('-C', 'sha', 'add', '-A');
      row.sh('-C', 'sha', 'commit', '-qm', 'sha256');
      expect(row.sh('-C', 'sha', 'rev-parse', 'HEAD')).toMatch(/^[0-9a-f]{64}$/);
      const dir = resolveProjectPath(sha).path;
      expect((await semgrepIgnoresAt(dir, await resolveCiRef(dir, 'main', '--diff-base'))).sort()).toEqual(['.semgrepignore', 'src/.SemgrepIgnore']);
    });
  });

  it("--reset-exclusions-from puts back the ref's .semgrepignore files a pull request deleted — at the root and nested; a case variant is not one (as before)", async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.semgrepignore', 'vendor/\n');
      row.put('src/.semgrepignore', 'gen/\n');
      row.put('lib/.SemgrepIgnore', 'old/\n');
      row.put('src/app.js', 'x\n');
      widen(row, 40);
      const base = commit(row, 'base');
      row.sh('rm', '-q', '.semgrepignore', 'src/.semgrepignore', 'lib/.SemgrepIgnore');
      commit(row, 'pr: drops the ignore files');
      const dir = resolveProjectPath(row.dir).path;
      const reset = await resetExclusionsFromRef(dir, await resolveCiRef(dir, base, '--reset-exclusions-from'), { CI: 'true' });
      expect(reset.restored).toEqual(['.semgrepignore', 'src/.semgrepignore']);
      expect(reset.removed).toEqual([]);
      expect(readFileSync(join(row.dir, 'src', '.semgrepignore'), 'utf8')).toBe('gen/\n');
      expect(existsSync(join(row.dir, 'lib', '.SemgrepIgnore'))).toBe(false);
    });
  });
});

/** `fn` with `name=1` in this process's environment (the passes' git inherits it), taken out after. */
async function withInherited<T>(name: string, fn: () => Promise<T>): Promise<T> {
  process.env[name] = '1';
  try {
    return await fn();
  } finally {
    delete process.env[name];
  }
}

const PATHSPEC_SWITCHES = ['GIT_LITERAL_PATHSPECS', 'GIT_GLOB_PATHSPECS', 'GIT_NOGLOB_PATHSPECS', 'GIT_ICASE_PATHSPECS'] as const;

/**
 * 3.22.0 review 1 (R1-DGHD-01 / -05): git's global pathspec switches come from the CI job's environment; every git
 * dev-guardian runs gets them at `0` (`platform/gitSafety.ts`). Before, `GIT_LITERAL_PATHSPECS=1` read each `:(glob)`
 * pathspec as a file of that name — the reset kept an edited or added nested `.semgrepignore`, the configuration check
 * named no widened one — and `GIT_GLOB_PATHSPECS=1` / `GIT_ICASE_PATHSPECS=1` made the reset's `ls-tree -- <path>` die.
 */
describe.each(PATHSPEC_SWITCHES)('with %s=1 inherited (3.22.0 review 1)', (name) => {
  it('--reset-exclusions-from puts back a nested .semgrepignore the pull request edits, and deletes one it adds', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.semgrepignore', 'vendor/\n');
      row.put('sub/.semgrepignore', 'fixtures/\n');
      row.put('sub/ok.js', 'x\n');
      const base = commit(row, 'base');
      row.put('sub/.semgrepignore', 'fixtures/\nevil.js\n');
      row.put('lib/.semgrepignore', 'evil.js\n');
      commit(row, 'pr: widens one, adds one');
      const dir = resolveProjectPath(row.dir).path;
      const reset = await withInherited(name, async () => resetExclusionsFromRef(dir, await resolveCiRef(dir, base, '--reset-exclusions-from'), { CI: 'true' }));
      expect(reset.restored).toEqual(['sub/.semgrepignore']);
      expect(reset.removed).toEqual(['lib/.semgrepignore']);
      expect(readFileSync(join(row.dir, 'sub', '.semgrepignore'), 'utf8')).toBe('fixtures/\n');
      expect(existsSync(join(row.dir, 'lib', '.semgrepignore'))).toBe(false);
    });
  });

  it('the configuration check names a .semgrepignore the change widens and one it adds, and the file a base .semgrepignore includes', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.semgrepignore', ':include extra.ignore\n');
      row.put('sub/.semgrepignore', 'a/\n');
      row.put('extra.ignore', 'x\n');
      row.put('src/app.js', 'x\n');
      commit(row, 'base');
      row.sh('checkout', '-q', '-b', 'feature');
      row.put('sub/.semgrepignore', 'a/\nsrc/\n');
      row.put('lib/.semgrepignore', 'evil.js\n');
      row.put('extra.ignore', 'x\nsrc/\n');
      const dir = resolveProjectPath(row.dir).path;
      const changes = await withInherited(name, async () =>
        configChanges(dir, await resolveCiRef(dir, 'main', '--diff-base'), { copied: [], absent: [] }, { refApplied: false, against: 'worktree' }),
      );
      expect(changes.map((c) => `${c.path} ${c.change}`).sort()).toEqual(['extra.ignore modified', 'lib/.semgrepignore added', 'sub/.semgrepignore modified']);
    });
  });
});
