/**
 * `resolveScope` — turning a `scope` input into the file set a scan reads,
 * on real git repositories.
 */

import { execa } from 'execa';
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadProjectExclusions, type ProjectExclusions } from '../../../src/platform/guardianIgnore.js';
import { resolveProjectPath } from '../../../src/platform/projectPath.js';
import { resolveScope, ScopeError, type ScanScope } from '../../../src/platform/scope.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

/**
 * Real repositories, a dozen git commands per test: measured at 10.0 s (the
 * default ceiling) under a loaded full-suite run. A file-level ceiling, not a
 * global one — see vitest.config.ts.
 */
vi.setConfig({ testTimeout: 120_000 });

afterAll(cleanupTempDirs);

async function git(cwd: string, ...args: string[]): Promise<string> {
  return (await execa('git', args, { cwd })).stdout;
}

function write(dir: string, rel: string, content = 'x = 1\n'): void {
  const abs = join(dir, rel);
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, content);
}

async function repo(files: Record<string, string>): Promise<string> {
  const dir = resolveProjectPath(makeTempDir('scope-')).path;
  await git(dir, 'init', '-q');
  await git(dir, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  await git(dir, 'config', 'user.email', 'guardian-test@example.com');
  await git(dir, 'config', 'user.name', 'Guardian Test');
  await git(dir, 'config', 'commit.gpgsign', 'false');
  for (const [p, c] of Object.entries(files)) write(dir, p, c);
  await git(dir, 'add', '-A');
  await git(dir, 'commit', '-q', '-m', 'base');
  return dir;
}

async function commitAll(dir: string, message = 'change'): Promise<void> {
  await git(dir, 'add', '-A');
  await git(dir, 'commit', '-q', '-m', message);
}

async function resolve(dir: string, scope: ScanScope, exclusions: ProjectExclusions | null = null) {
  return resolveScope(dir, scope, { exclusions });
}

async function refusal(dir: string, scope: ScanScope): Promise<ScopeError> {
  try {
    await resolve(dir, scope);
  } catch (e) {
    if (e instanceof ScopeError) return e;
    throw e;
  }
  throw new Error('expected a ScopeError');
}

describe('scope.paths', () => {
  it('takes files and directories relative to the project, directories expanded to their files', async () => {
    const dir = await repo({ 'a.py': '', 'src/b.py': '', 'src/deep/c.py': '', 'other/d.py': '' });
    const r = await resolve(dir, { paths: ['a.py', 'src'] });
    expect(r.kind).toBe('paths');
    expect(r.files).toEqual(['a.py', 'src/b.py', 'src/deep/c.py']);
    expect(r.member('src/new.py')).toBe(true);
    expect(r.member('other/d.py')).toBe(false);
    expect(r.history).toBeNull();
    expect(r.contentFiles).toEqual(r.files);
  });

  it('accepts an absolute path inside the project, `./` and backslashes', async () => {
    const dir = await repo({ 'src/b.py': '' });
    const r = await resolve(dir, { paths: [join(dir, 'src', 'b.py'), './src\\b.py'] });
    expect(r.files).toEqual(['src/b.py']);
  });

  it('expands a glob when no file has that literal name', async () => {
    const dir = await repo({ 'src/a.ts': '', 'src/b.py': '', 'lib/c.ts': '' });
    const r = await resolve(dir, { paths: ['**/*.ts'] });
    expect(r.files).toEqual(['lib/c.ts', 'src/a.ts']);
  });

  it('refuses a path that does not exist, and one outside the project', async () => {
    const dir = await repo({ 'a.py': '' });
    const missing = await refusal(dir, { paths: ['a.py', 'nope.py'] });
    expect(missing.code).toBe('target_not_found');
    expect(missing.message).toContain('nope.py');
    const outside = await refusal(dir, { paths: ['../elsewhere.py'] });
    expect(outside.code).toBe('unsupported_target');
    const absOutside = await refusal(dir, { paths: [join(dir, '..', 'x.py')] });
    expect(absOutside.code).toBe('unsupported_target');
  });

  describe('a link out of the project (a junction on Windows, a directory symlink on POSIX)', () => {
    /** A project holding `link` → a directory outside it with `secret.py` and `sub/x.py`. */
    function linked(): string {
      const outside = makeTempDir('scope-outside-');
      write(outside, 'secret.py');
      write(outside, 'sub/x.py');
      const dir = resolveProjectPath(makeTempDir('scope-link-')).path;
      write(dir, 'src/a.py');
      symlinkSync(outside, join(dir, 'link'), 'junction');
      write(dir, 'src/inner.py');
      symlinkSync(outside, join(dir, 'src', 'link2'), 'junction');
      return dir;
    }

    it('refuses the link itself, and any path THROUGH it — last component or mid-path', async () => {
      const dir = linked();
      for (const entry of ['link', 'link/secret.py', 'link/sub', 'link/sub/x.py', 'src/link2/secret.py']) {
        const e = await refusal(dir, { paths: [entry] });
        expect(e.code, entry).toBe('unsupported_target');
      }
    });

    it('never follows one while expanding a directory or a glob', async () => {
      const dir = linked();
      expect((await resolve(dir, { paths: ['.'] })).files).toEqual(['src/a.py', 'src/inner.py']);
      expect((await resolve(dir, { paths: ['src'] })).files).toEqual(['src/a.py', 'src/inner.py']);
      expect((await resolve(dir, { paths: ['**/*.py'] })).files).toEqual(['src/a.py', 'src/inner.py']);
    });
  });

  it('works without git', async () => {
    const dir = resolveProjectPath(makeTempDir('scope-nogit-')).path;
    write(dir, 'x.py');
    const r = await resolve(dir, { paths: ['x.py'] });
    expect(r.files).toEqual(['x.py']);
  });

  it('drops .guardianignore-d files from the set and counts them', async () => {
    const dir = await repo({ '.guardianignore': 'fixtures/\n', 'src/a.py': '', 'src/fixtures/b.py': '' });
    const ex = await loadProjectExclusions(dir);
    if (ex === null || 'error' in ex) throw new Error('expected exclusions');
    const r = await resolve(dir, { paths: ['src'] }, ex);
    expect(r.files).toEqual(['src/a.py']);
    expect(r.excludedByIgnore).toBe(1);
  });
});

describe('scope.diff', () => {
  it('without base: the uncommitted changes — staged, unstaged and (by default) untracked — never a deleted file', async () => {
    const dir = await repo({ 'a.py': '', 'b.py': '', 'c.py': '', 'gone.py': '' });
    write(dir, 'a.py', 'a = 2\n'); // unstaged
    write(dir, 'b.py', 'b = 2\n');
    await git(dir, 'add', 'b.py'); // staged
    write(dir, 'new dir/n é.py'); // untracked
    rmSync(join(dir, 'gone.py'));
    const r = await resolve(dir, { diff: {} });
    expect(r.kind).toBe('diff');
    expect(r.files).toEqual(['a.py', 'b.py', 'new dir/n é.py']);
    expect(r.history).toBeNull();
    const noUntracked = await resolve(dir, { diff: { include_untracked: false } });
    expect(noUntracked.files).toEqual(['a.py', 'b.py']);
  });

  it('staged: only what is in the index', async () => {
    const dir = await repo({ 'a.py': '', 'b.py': '' });
    write(dir, 'a.py', 'a = 2\n');
    write(dir, 'b.py', 'b = 2\n');
    write(dir, 'u.py');
    await git(dir, 'add', 'b.py');
    const r = await resolve(dir, { diff: { staged: true } });
    expect(r.files).toEqual(['b.py']);
  });

  // 3.22.0: the staged listing left a type change (T) out — a link or a submodule turned into a regular file holding a
  // key was read by no staged scan. It lists ACMRT now; `onDisk` still reads regular files only, and a T entry whose
  // disk copy differs from the index is the `staged-content` gap. git is isolated for the rows (an empty global
  // configuration, no inherited GIT_*), and every link / gitlink is made in the index, so no row needs a privilege
  // but S-T3's.
  describe('a staged type change', () => {
    beforeEach(() => {
      const home = makeTempDir('scope-git-home-');
      writeFileSync(join(home, 'empty.gitconfig'), '');
      for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
      const isolated = { GIT_CONFIG_GLOBAL: join(home, 'empty.gitconfig'), GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') };
      for (const [k, v] of Object.entries(isolated)) vi.stubEnv(k, v);
    });
    afterEach(() => {
      vi.unstubAllEnvs();
    });

    /** A repository whose HEAD holds `app.env` as a link (made in the index: no privilege needed). */
    async function linkCommitted(): Promise<string> {
      const dir = await repo({ 'README.md': '# x\n' });
      const target = (await execa('git', ['hash-object', '-w', '--stdin'], { cwd: dir, input: 'shared/app.env' })).stdout.trim();
      await git(dir, 'update-index', '--add', '--cacheinfo', `120000,${target},app.env`);
      await git(dir, 'commit', '-q', '-m', 'a link');
      return dir;
    }

    /** The link at `app.env` turned into a regular file and staged: `git diff --cached --raw HEAD` reads T. */
    async function linkToFileStaged(): Promise<string> {
      const dir = await linkCommitted();
      await git(dir, 'update-index', '--force-remove', 'app.env');
      write(dir, 'app.env', 'k=1\n');
      await git(dir, 'add', 'app.env');
      expect(await git(dir, 'diff', '--cached', '--name-status', '--no-renames', 'HEAD')).toBe('T\tapp.env');
      return dir;
    }

    it('S-T1 a link turned into a regular file and staged is a staged file', async () => {
      const dir = await linkToFileStaged();
      const r = await resolve(dir, { diff: { staged: true } });
      expect(r.files).toEqual(['app.env']);
      expect(r.notAsStaged).toEqual([]);
    });

    it('S-T2 a submodule (gitlink) turned into a regular file and staged is a staged file', async () => {
      const dir = await repo({ 'README.md': '# x\n' });
      await git(dir, 'update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},vendor/lib`);
      await git(dir, 'commit', '-q', '-m', 'a gitlink');
      await git(dir, 'update-index', '--force-remove', 'vendor/lib');
      write(dir, 'vendor/lib', 'k=1\n');
      await git(dir, 'add', 'vendor/lib');
      expect(await git(dir, 'diff', '--cached', '--name-status', '--no-renames', 'HEAD')).toBe('T\tvendor/lib');
      const r = await resolve(dir, { diff: { staged: true } });
      expect(r.files).toEqual(['vendor/lib']);
    });

    it('S-T3 a regular file turned into a link and staged is not read (nothing on disk but a link)', async (ctx) => {
      const dir = await repo({ 'app.env': 'k=1\n' });
      rmSync(join(dir, 'app.env'));
      try {
        symlinkSync('README.md', join(dir, 'app.env'), 'file');
      } catch {
        ctx.skip(); // no privilege to make a link here: S-T3b pins the same property on every host
      }
      await git(dir, 'config', 'core.symlinks', 'true');
      await git(dir, 'add', 'app.env');
      expect(await git(dir, 'diff', '--cached', '--name-status', '--no-renames', 'HEAD')).toBe('T\tapp.env');
      const r = await resolve(dir, { diff: { staged: true } });
      expect(r.files).toEqual([]);
    });

    it('S-T3b a regular file turned into a gitlink, a plain folder on disk: the folder is not read, no gap', async () => {
      const dir = await repo({ 'vendor/lib': 'k=1\n' });
      await git(dir, 'update-index', '--cacheinfo', `160000,${'1'.repeat(40)},vendor/lib`);
      rmSync(join(dir, 'vendor', 'lib'));
      write(dir, 'vendor/lib/inner.env', 'k=2\n');
      expect(await git(dir, 'diff', '--cached', '--name-status', '--no-renames', 'HEAD')).toBe('T\tvendor/lib');
      const r = await resolve(dir, { diff: { staged: true } });
      expect(r.files).toEqual([]);
      expect(r.notAsStaged).toEqual([]);
    });

    it('S-T5 a link turned into a file and staged, its disk copy then replaced by a folder: the staged-content gap names it', async () => {
      const dir = await linkToFileStaged();
      rmSync(join(dir, 'app.env'));
      write(dir, 'app.env/inner.env', 'k=2\n');
      const r = await resolve(dir, { diff: { staged: true } });
      expect(r.notAsStaged).toEqual(['app.env']);
      expect(r.files).toEqual([]);
    });
  });

  it('base: the files changed since the merge base, the commit range for history, refs resolved to ids', async () => {
    const dir = await repo({ 'a.py': '', 'b.py': '' });
    const mainSha = (await git(dir, 'rev-parse', 'HEAD')).trim();
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'a.py', 'a = 2\n');
    write(dir, 'tmp.py');
    await commitAll(dir, 'one');
    rmSync(join(dir, 'tmp.py'));
    await commitAll(dir, 'two');
    const headSha = (await git(dir, 'rev-parse', 'HEAD')).trim();

    const r = await resolve(dir, { diff: { base: 'main' } });
    expect(r.files).toEqual(['a.py']);
    expect(r.history).toEqual({ base: mainSha, head: headSha });
    // A file touched by a commit of the range is in scope for results (a
    // secret added then deleted is still in the history), untouched files not.
    expect(r.member('tmp.py')).toBe(true);
    expect(r.member('b.py')).toBe(false);
    expect(r.meta).toMatchObject({ kind: 'diff', diff: { base: 'main', base_sha: mainSha, head_sha: headSha } });
  });

  it('refuses a base that names no commit, a head that is not checked out, staged with base, and no git', async () => {
    const dir = await repo({ 'a.py': '' });
    expect((await refusal(dir, { diff: { base: 'nope' } })).code).toBe('target_not_found');
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'a.py', 'a = 2\n');
    await commitAll(dir);
    expect((await refusal(dir, { diff: { base: 'main', head: 'main' } })).code).toBe('unsupported_target');
    expect((await refusal(dir, { diff: { base: 'main', staged: true } })).code).toBe('unsupported_target');
    const plain = resolveProjectPath(makeTempDir('scope-plain-')).path;
    expect((await refusal(plain, { diff: {} })).code).toBe('not_a_git_repo');
  });

  it('an untracked link out of the project is never followed, and a refusal names the way out', async () => {
    const dir = await repo({ 'a.py': '' });
    write(dir, 'a.py', 'a = 2\n');
    const outside = makeTempDir('scope-outside-');
    write(outside, 'secret.py');
    symlinkSync(outside, join(dir, 'link'), 'junction');
    let refused: ScopeError | null = null;
    let files: string[] = [];
    try {
      files = (await resolve(dir, { diff: {} })).files;
    } catch (e) {
      if (!(e instanceof ScopeError)) throw e;
      refused = e;
    }
    if (process.platform === 'win32') {
      // git for Windows lists the files INSIDE an untracked junction as
      // untracked files of the project: the scope refuses, and says how to
      // get past it without deleting the junction.
      expect(refused?.code).toBe('unsupported_target');
      expect(refused?.message).toContain('link/secret.py');
      expect(refused?.message).toMatch(/\.gitignore/);
      expect(refused?.message).toMatch(/include_untracked: false/);
    } else {
      // POSIX git lists the link itself, which is no regular file.
      expect(refused).toBeNull();
      expect(files).toEqual(['a.py']);
    }
    // Both ways out work.
    expect((await resolve(dir, { diff: { include_untracked: false } })).files).toEqual(['a.py']);
    write(dir, '.gitignore', 'link\n');
    expect((await resolve(dir, { diff: {} })).files).toEqual(['.gitignore', 'a.py']);
  });

  it('a `--`-shaped ref is only ever a ref', async () => {
    const dir = await repo({ 'a.py': '' });
    expect((await refusal(dir, { diff: { base: '--output=/tmp/x' } })).code).toBe('target_not_found');
  });

  it('narrows to scope.paths when both are given', async () => {
    const dir = await repo({ 'src/a.py': '', 'lib/b.py': '' });
    write(dir, 'src/a.py', 'a = 2\n');
    write(dir, 'lib/b.py', 'b = 2\n');
    const r = await resolve(dir, { diff: {}, paths: ['src'] });
    expect(r.files).toEqual(['src/a.py']);
    expect(r.member('lib/b.py')).toBe(false);
  });
});

describe('scope.since', () => {
  it('a ref: the files changed since it, and exactly its commits for history', async () => {
    const dir = await repo({ 'a.py': '', 'b.py': '' });
    await git(dir, 'tag', 'v1');
    const tagSha = (await git(dir, 'rev-parse', 'HEAD')).trim();
    write(dir, 'b.py', 'b = 2\n');
    await commitAll(dir);
    const r = await resolve(dir, { since: 'v1' });
    expect(r.kind).toBe('since');
    expect(r.files).toEqual(['b.py']);
    expect(r.history).toMatchObject({ base: tagSha });
  });

  it('a date: the files of the commits since then, and --since for history', async () => {
    const dir = await repo({ 'a.py': '' });
    write(dir, 'b.py');
    await commitAll(dir);
    const r = await resolve(dir, { since: '2000-01-01' });
    expect(r.files).toEqual(['a.py', 'b.py']);
    expect(r.history).toEqual({ logOpts: '--since=2000-01-01' });
    const rel = await resolve(dir, { since: '2 weeks ago' });
    expect(rel.history).toEqual({ logOpts: '--since=2.weeks.ago' });
  });

  it('refuses something that is neither a commit nor a date, and a future date', async () => {
    const dir = await repo({ 'a.py': '' });
    expect((await refusal(dir, { since: 'banana' })).code).toBe('target_not_found');
    expect((await refusal(dir, { since: '2999-01-01' })).code).toBe('unsupported_target');
  });
});

describe('scope shape', () => {
  it('refuses an empty scope, and diff with since', async () => {
    const dir = await repo({ 'a.py': '' });
    expect((await refusal(dir, {})).code).toBe('unsupported_target');
    expect((await refusal(dir, { diff: {}, since: 'HEAD' })).code).toBe('unsupported_target');
  });
});
