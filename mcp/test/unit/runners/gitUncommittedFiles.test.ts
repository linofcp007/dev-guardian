/**
 * `runners/git.ts#uncommittedFiles` and `#trackedChangedFromHead` (3.19.0) —
 * the working-tree pass's listing, and a scope's every-uncommitted-change
 * listing — on real git: the same answer whatever the repository index's
 * stat cache says, and that index never written.
 *
 * Before 3.19.0 the listing was `git diff HEAD`, which compares HEAD with
 * the working tree THROUGH the index: an entry whose stat data matches is
 * taken as the index's blob and never read, so the same bytes were listed
 * after a `touch` and not after a `git status` (a high finding came and went
 * with them, `scan_secrets` end to end — `scanSecretsGitleaks.test.ts`).
 *
 * Every repository here is isolated: `GIT_CONFIG_GLOBAL` an empty file,
 * `GIT_CONFIG_NOSYSTEM=1`, `HOME` in the row's temp directory, and every
 * `GIT_*` variable of this machine unset (as `gitHardening.test.ts#isolate`).
 * "Settled" = every file's mtime 10 minutes back, then a refresh of the
 * repository's own index (its stat cache clean); "touched" = the same bytes
 * with a new mtime.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { forgetGitConfigReads } from '../../../src/platform/gitSafety.js';
import { resolveScope } from '../../../src/platform/scope.js';
import { trackedChangedFromHead, uncommittedFiles } from '../../../src/runners/git.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

// Real git, a few dozen calls a row; the sparse row builds a 20,000-entry index.
vi.setConfig({ testTimeout: 180_000 });
afterAll(cleanupTempDirs);
afterEach(() => {
  vi.unstubAllEnvs();
});

interface Repo {
  /** The repository's work tree. */
  root: string;
  /** The row's temp directory (the home, the empty global config). */
  base: string;
}

/** A new repository on `main`, with this process's environment isolated from the machine's git configuration. */
function newRepo(prefix: string): Repo {
  const base = makeTempDir(prefix);
  const home = join(base, 'home');
  const root = join(base, 'repo');
  mkdirSync(home, { recursive: true });
  mkdirSync(root, { recursive: true });
  const globalConfig = join(base, 'empty.gitconfig');
  writeFileSync(globalConfig, '');
  for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
  const env: Record<string, string> = {
    GIT_CONFIG_GLOBAL: globalConfig,
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_NAME: 'Fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
    GIT_COMMITTER_NAME: 'Fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
  };
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  forgetGitConfigReads();
  g(root, ['init', '-q']);
  g(root, ['symbolic-ref', 'HEAD', 'refs/heads/main']);
  g(root, ['config', 'core.autocrlf', 'false']);
  return { base, root };
}

/** Plain git (the setup, and the user's own git), under the isolated environment. */
function g(cwd: string, args: readonly string[], input?: string): string {
  const r = spawnSync('git', [...args], {
    cwd,
    env: { ...process.env },
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 256 * 1024 * 1024,
    ...(input !== undefined ? { input } : { stdio: ['ignore', 'pipe', 'pipe'] }),
  });
  if (r.status !== 0) throw new Error(`fixture: git ${args.join(' ')} failed: ${r.stderr}`);
  return r.stdout;
}

function write(root: string, rel: string, text: string): void {
  const abs = join(root, ...rel.split('/'));
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, text);
}

function commitAll(root: string): void {
  g(root, ['add', '-A']);
  g(root, ['commit', '-qm', 'base']);
}

/** Every file of the work tree (not `.git`), relative to `root`. */
function workFiles(root: string, dir = root): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.name === '.git' && dir === root) return [];
    const abs = join(dir, e.name);
    return e.isDirectory() ? workFiles(root, abs) : [relative(root, abs)];
  });
}

/** Every mtime 10 minutes back, then the repository's own index refreshed: its stat cache says "clean". */
function settle(root: string): void {
  const past = new Date(Date.now() - 600_000);
  for (const f of workFiles(root)) utimesSync(join(root, f), past, past);
  spawnSync('git', ['update-index', '-q', '--refresh'], { cwd: root, env: { ...process.env }, windowsHide: true });
}

/** The same bytes, a new mtime: the stat cache says "maybe changed". */
function touch(root: string): void {
  const now = new Date();
  for (const f of workFiles(root)) utimesSync(join(root, f), now, now);
}

async function listed(cwd: string): Promise<string[]> {
  return (await uncommittedFiles(cwd, true, [])).sort();
}

/**
 * Every path under `.git/`, a file with its size and mtime, sorted: a shared index written with the name of one
 * already there (the same content) replaces it, so a listing of names alone would miss that write.
 */
function gitDirState(root: string): string[] {
  const dir = join(root, '.git');
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .map((rel) => {
      const st = statSync(join(dir, rel));
      return st.isFile() ? `${rel} ${st.size} ${st.mtimeMs}` : rel;
    })
    .sort();
}

describe('uncommittedFiles: the tracked files whose content differs from HEAD, whatever the stat cache says', () => {
  it("R1 a filter of the repository's own configuration (git-crypt's shape, never run): listed settled, touched and after a git status", async () => {
    const { root } = newRepo('git-uncommitted-filter-');
    write(root, '.gitattributes', 'secret.env filter=rot\n');
    g(root, ['config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M']);
    g(root, ['config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M']);
    write(root, 'secret.env', 'note = plain text the filter would encode\n');
    write(root, 'app.js', 'const a = 1;\n');
    commitAll(root);
    settle(root);
    const keys: string[] = [];
    expect((await uncommittedFiles(root, true, [], (k) => keys.push(...k))).sort()).toEqual(['secret.env']);
    // The refresh's own GitResult: the pass names the filter it did not run.
    expect(keys).toEqual(expect.arrayContaining(['filter.rot.clean', 'filter.rot.smudge']));
    touch(root);
    expect(await listed(root)).toEqual(['secret.env']);
    // The user's git, which runs the filter, calls the tree clean — and refreshes its index.
    expect(g(root, ['status', '--porcelain'])).toBe('');
    expect(await listed(root)).toEqual(['secret.env']);
  });

  it('R2 control: a clean tree lists nothing, settled or touched', async () => {
    const { root } = newRepo('git-uncommitted-clean-');
    write(root, 'a.txt', 'one\n');
    write(root, 'src/b.ts', 'export const b = 2;\n');
    commitAll(root);
    settle(root);
    expect(await listed(root)).toEqual([]);
    touch(root);
    expect(await listed(root)).toEqual([]);
  });

  // On Linux git also compares the ctime, which the write changed: 3.18 caught this shape there, not on Windows.
  it('R3 a same-size edit with its mtime put back (cp -p, rsync -t, tar -x) is listed', async () => {
    const { root } = newRepo('git-uncommitted-samesize-');
    write(root, 'a.env', 'key=aaaa\n');
    write(root, 'b.txt', 'b\n');
    commitAll(root);
    settle(root);
    const before = statSync(join(root, 'a.env'));
    write(root, 'a.env', 'key=bbbb\n');
    utimesSync(join(root, 'a.env'), before.atime, before.mtime);
    expect(await listed(root)).toEqual(['a.env']);
  });

  it('R4 an assume-unchanged and a skip-worktree file, both edited, are listed', async () => {
    const { root } = newRepo('git-uncommitted-flags-');
    write(root, 'local.env', 'key=committed\n');
    write(root, 'over.env', 'key=committed\n');
    commitAll(root);
    g(root, ['update-index', '--assume-unchanged', 'local.env']);
    g(root, ['update-index', '--skip-worktree', 'over.env']);
    write(root, 'local.env', 'key=a-local-value\n');
    write(root, 'over.env', 'key=an-override-value\n');
    settle(root);
    expect(await listed(root)).toEqual(['local.env', 'over.env']);
  });

  // A refresh of the temporary index without `-c core.splitIndex=false` writes a `sharedindex.<id>` into `.git/`
  // (measured: git 2.56 in this shape and every other tried; git 2.39.5 only while the files are racily clean, so on
  // Linux this row shows that nothing is written, and pins the `-c` on Windows). `core.splitIndex` is set once the
  // index exists, as a user who just turned it on has it: git converts the index at its next write, and none is here.
  // (A split index's own `sharedindex` gets a new mtime whenever git reads it — 3.18 too — so it would hide a write.)
  it("R5 the repository's own index is never written, nor anything under .git — core.splitIndex=true, 2,000 files, one edited, one touched", async () => {
    const { root } = newRepo('git-uncommitted-split-');
    for (let i = 0; i < 2000; i += 1) write(root, `d/f${i}.txt`, `f${i}\n`);
    commitAll(root);
    settle(root);
    g(root, ['config', 'core.splitIndex', 'true']);
    expect(readdirSync(join(root, '.git')).filter((n) => n.startsWith('sharedindex.'))).toEqual([]);
    write(root, 'd/f1.txt', 'edited\n');
    const now = new Date();
    utimesSync(join(root, 'd', 'f2.txt'), now, now); // stat-dirty, same bytes: a refresh would rewrite the index
    const index = readFileSync(join(root, '.git', 'index'));
    const entries = gitDirState(root);
    expect(await listed(root)).toEqual(['d/f1.txt']);
    expect(readFileSync(join(root, '.git', 'index')).equals(index)).toBe(true);
    expect(gitDirState(root)).toEqual(entries);
  });

  it("R6 staged new, staged then reverted, edited (a spaced, non-ASCII name) and untracked are listed, a deleted file is not, and the index's staged entries stay", async () => {
    const { root } = newRepo('git-uncommitted-states-');
    write(root, 'kept é.txt', 'one\n');
    write(root, 'rev.txt', 'one\n');
    write(root, 'gone.txt', 'one\n');
    commitAll(root);
    write(root, 'staged-new.txt', 'new\n');
    g(root, ['add', 'staged-new.txt']);
    write(root, 'rev.txt', 'two\n');
    g(root, ['add', 'rev.txt']);
    write(root, 'rev.txt', 'one\n'); // the index holds "two", the work tree HEAD's "one"
    write(root, 'kept é.txt', 'one, edited\n');
    write(root, 'untracked.txt', 'u\n');
    rmSync(join(root, 'gone.txt')); // deleted on disk, not staged: nothing to read
    const stage = g(root, ['ls-files', '-z', '--stage']);
    expect(await listed(root)).toEqual(['kept é.txt', 'rev.txt', 'staged-new.txt', 'untracked.txt']);
    expect(g(root, ['ls-files', '-z', '--stage'])).toBe(stage);
  });

  it('R7 a project in a subdirectory: its own files, relative to it, nothing of the root', async () => {
    const { root } = newRepo('git-uncommitted-subdir-');
    write(root, 'root.txt', 'r\n');
    write(root, 'pkg/a.txt', 'a\n');
    write(root, 'pkg/b.txt', 'b\n');
    commitAll(root);
    write(root, 'root.txt', 'r2\n');
    write(root, 'pkg/a.txt', 'a2\n');
    settle(root);
    expect(await listed(join(root, 'pkg'))).toEqual(['a.txt']);
  });

  it('R8 the temporary index is removed', async () => {
    const { root, base } = newRepo('git-uncommitted-scratch-');
    write(root, 'a.txt', 'a\n');
    commitAll(root);
    write(root, 'a.txt', 'a2\n');
    const tmp = join(base, 'tmp');
    mkdirSync(tmp);
    for (const k of ['TMPDIR', 'TEMP', 'TMP']) vi.stubEnv(k, tmp);
    expect(await listed(root)).toEqual(['a.txt']);
    expect(readdirSync(tmp).filter((n) => n.startsWith('guardian-index-'))).toEqual([]);
  });

  it('R9 an intent-to-add file (git add -N) is listed in every stat state', async () => {
    const { root } = newRepo('git-uncommitted-ita-');
    write(root, 'a.txt', 'a\n');
    commitAll(root);
    write(root, 'new.env', 'note = an intent-to-add file\n');
    g(root, ['add', '-N', 'new.env']);
    expect(await listed(root)).toEqual(['new.env']);
    settle(root);
    expect(await listed(root)).toEqual(['new.env']);
    touch(root);
    expect(await listed(root)).toEqual(['new.env']);
    g(root, ['status', '--porcelain']);
    expect(await listed(root)).toEqual(['new.env']);
  });

  // The temporary index holds HEAD's `.gitattributes`; git reads one absent on disk from the index.
  it("R10 a staged removal of the root .gitattributes (`ident`) from a project in pkg/: the text inside $Id: … $ is read, settled and touched", async () => {
    const { root } = newRepo('git-uncommitted-attrs-');
    write(root, '.gitattributes', 'pkg/a.js ident\n');
    write(root, 'pkg/a.js', '// $Id$\nconst x = 1;\n');
    commitAll(root);
    g(root, ['rm', '-q', '.gitattributes']);
    write(root, 'pkg/a.js', '// $Id: changed text inside the ident span $\nconst x = 1;\n');
    settle(root);
    expect(await listed(join(root, 'pkg'))).toEqual(['a.js']);
    touch(root);
    expect(await listed(join(root, 'pkg'))).toEqual(['a.js']);
  });

  it('a sparse checkout: 20,000 entries outside the cone, absent on disk, are no change; the 2 edits and a skip-worktree file present on disk are', async () => {
    const { root } = newRepo('git-uncommitted-sparse-');
    // The tree through plumbing: one blob, 20,000 index entries, none of them written to disk.
    const blob = g(root, ['hash-object', '-w', '--stdin'], 'export const v = 1;\n').trim();
    const lines: string[] = [];
    for (let i = 0; i < 20_000; i += 1) lines.push(`100644 ${blob}\tpkgs/p${i % 200}/s${i % 5}/f${i}.ts`);
    g(root, ['update-index', '--index-info'], `${lines.join('\n')}\n`);
    for (let i = 0; i < 20; i += 1) write(root, `pkgs/mine/m${i}.ts`, `export const m${i} = ${i};\n`);
    g(root, ['add', 'pkgs/mine']);
    g(root, ['commit', '-qm', 'base']);
    // git 2.37+ drops the bit of a file present outside the cone unless told it is expected there.
    g(root, ['config', 'sparse.expectFilesOutsideOfPatterns', 'true']);
    g(root, ['sparse-checkout', 'set', '--cone', 'pkgs/mine']);
    settle(root);
    write(root, 'pkgs/mine/m1.ts', 'export const m1 = "edited";\n');
    write(root, 'pkgs/mine/m2.ts', 'export const m2 = "edited";\n');
    write(root, 'pkgs/p0/s0/f0.ts', 'export const outside = "changed, and present outside the cone";\n');
    expect(g(root, ['ls-files', '-t', '--', 'pkgs/p0/s0/f0.ts'])).toBe('S pkgs/p0/s0/f0.ts\n');
    expect(g(root, ['ls-files', '-t']).split('\n').filter((l) => l.startsWith('S ')).length).toBe(20_000);
    expect(await listed(root)).toEqual(['pkgs/mine/m1.ts', 'pkgs/mine/m2.ts', 'pkgs/p0/s0/f0.ts']);
  });
});

describe("trackedChangedFromHead is a scope's every-uncommitted-change listing too (scope.diff: {})", () => {
  it("R1's shape through resolveScope: the same files settled and touched, and the filter it did not run named", async () => {
    const { root } = newRepo('git-uncommitted-scope-');
    write(root, '.gitattributes', 'secret.env filter=rot\n');
    g(root, ['config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M']);
    g(root, ['config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M']);
    write(root, 'secret.env', 'note = plain text the filter would encode\n');
    commitAll(root);
    settle(root);
    const settled = await resolveScope(root, { diff: {} }, { exclusions: null });
    expect(settled.files).toEqual(['secret.env']);
    expect(settled.gitNotApplied).toEqual(expect.arrayContaining(['filter.rot.clean']));
    touch(root);
    expect((await resolveScope(root, { diff: {} }, { exclusions: null })).files).toEqual(['secret.env']);
    // The staged scope keeps its own listing (the index against HEAD): nothing staged, nothing listed.
    expect((await resolveScope(root, { diff: { staged: true } }, { exclusions: null })).files).toEqual([]);
  });

  it('answers what uncommittedFiles lists of the tracked files, the untracked ones left to the caller', async () => {
    const { root } = newRepo('git-uncommitted-shared-');
    write(root, 'a.txt', 'a\n');
    write(root, 'b.txt', 'b\n');
    commitAll(root);
    write(root, 'a.txt', 'a2\n');
    write(root, 'c.txt', 'untracked\n');
    expect((await trackedChangedFromHead(root)).files).toEqual(['a.txt']);
    expect(await listed(root)).toEqual(['a.txt', 'c.txt']);
  });
});
