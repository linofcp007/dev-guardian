/**
 * `runners/git.ts#uncommittedFiles` and `#trackedChangedFromHead` (3.19.0) —
 * the working-tree pass's listing, and a scope's every-uncommitted-change
 * listing — on real git: 3.18's `git diff HEAD`, plus the files whose
 * `filter` attribute names a driver dev-guardian does not run, compared with
 * HEAD by their bytes.
 *
 * 3.18's listing goes through the index's stat cache: an entry whose stat
 * data matches is taken as the index's blob and never read. A file a filter
 * of the repository's own configuration transforms (git-crypt's shape;
 * dev-guardian never runs such a driver) holds bytes that are not its blob,
 * so it was listed after a `touch` and not after a `git status` — a high
 * finding came and went with it (`scan_secrets` end to end:
 * `scanSecretsGitleaks.test.ts`). Every other file keeps 3.18's answer.
 *
 * Every repository here is isolated: `GIT_CONFIG_GLOBAL` a file of the row's
 * own (empty, or the user's filters a row needs), `GIT_CONFIG_NOSYSTEM=1`,
 * `HOME` in the row's temp directory, and every `GIT_*` variable of this
 * machine unset (as `gitHardening.test.ts#isolate`). "Settled" = every
 * file's mtime 10 minutes back, then a refresh of the repository's own index
 * (its stat cache clean); "touched" = the same bytes with a new mtime.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readdirSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { forgetGitConfigReads, spawnGitPlain, useGitSpawner, type GitSpawner } from '../../../src/platform/gitSafety.js';
import { resolveScope } from '../../../src/platform/scope.js';
import { trackedChangedFromHead, uncommittedFiles } from '../../../src/runners/git.js';
import { CAN_SYMLINK } from '../../helpers/fsCapabilities.js';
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
  /** The row's temp directory (the home, the global config, the markers). */
  base: string;
  /** The user's own git configuration (`GIT_CONFIG_GLOBAL`): empty until a row writes to it. */
  globalConfig: string;
  /** Where a filter of the row's writes the marker file named after it. */
  markers: string;
  /** `sh '<mark.sh>' <name>; cat`: a filter command that passes its input through and writes the marker `name`. */
  mark(name: string): string;
}

/** A path as git's shell reads it (forward slashes; Git for Windows' sh takes `C:/…`). */
const shPath = (p: string): string => p.replace(/\\/g, '/');

/** A new repository on `main`, with this process's environment isolated from the machine's git configuration. */
function newRepo(prefix: string): Repo {
  const base = makeTempDir(prefix);
  const home = join(base, 'home');
  const root = join(base, 'repo');
  const markers = join(base, 'markers');
  for (const d of [home, root, markers]) mkdirSync(d, { recursive: true });
  const globalConfig = join(base, 'user.gitconfig');
  writeFileSync(globalConfig, '');
  const markScript = join(base, 'mark.sh');
  writeFileSync(markScript, `#!/bin/sh\necho "$1" >> '${shPath(markers)}/'"$1"\n`);
  chmodSync(markScript, 0o755);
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
  return { base, root, globalConfig, markers, mark: (name) => `sh '${shPath(markScript)}' ${name}; cat` };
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

/** The repository's own filter `rot` (rot13 both ways): git-crypt's shape — dev-guardian never runs it. */
function repositoryFilter(root: string): void {
  g(root, ['config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M']);
  g(root, ['config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M']);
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

/** Every file under `dir`, relative, with its size — what a write there would change. */
function filesUnder(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter((rel) => statSync(join(dir, rel)).isFile())
    .map((rel) => `${rel} ${statSync(join(dir, rel)).size}`)
    .sort();
}

/** Every marker a filter of the row's wrote, then none: what ran is read once. */
function takeMarkers(repo: Repo): string[] {
  const names = readdirSync(repo.markers).sort();
  rmSync(repo.markers, { recursive: true, force: true });
  mkdirSync(repo.markers);
  return names;
}

/**
 * The git commands dev-guardian ran while `fn` ran — `-C <dir>` dropped; its
 * configuration probes (`-c safe.directory=* …`) left out — and, when `fail`
 * says so, git's failure (exit 128) in place of one of them.
 */
async function recordGit<T>(fn: () => Promise<T>, fail?: (args: readonly string[]) => boolean): Promise<{ value: T; calls: string[][] }> {
  const calls: string[][] = [];
  let inner: GitSpawner = spawnGitPlain;
  const spy: GitSpawner = (command, args, opts) => {
    if (args[0] === '-C') {
      const asked = args.slice(2);
      calls.push(asked);
      if (fail?.(asked) === true) {
        return Promise.resolve({ status: 128, stdout: Buffer.alloc(0), stderr: Buffer.from('fatal: failed for the test\n') });
      }
    }
    return inner(command, args, opts);
  };
  inner = useGitSpawner(spy);
  try {
    return { value: await fn(), calls };
  } finally {
    useGitSpawner(inner);
  }
}

const subcommands = (calls: readonly string[][]): string[] => calls.map((c) => c[0] ?? '');
/** The paths every `hash-object … -- <paths>` was handed, in order. */
const hashed = (calls: readonly string[][]): string[] => calls.filter((c) => c[0] === 'hash-object').flatMap((c) => c.slice(c.indexOf('--') + 1));

describe("uncommittedFiles: 3.18's listing, plus the files a filter dev-guardian does not run maps, by their bytes", () => {
  it("R1 a filter of the repository's own configuration (git-crypt's shape): listed settled, touched and after a git status, and named", async () => {
    const { root } = newRepo('git-uncommitted-filter-');
    write(root, '.gitattributes', 'secret.env filter=rot\n');
    repositoryFilter(root);
    write(root, 'secret.env', 'note = plain text the filter would encode\n');
    write(root, 'app.js', 'const a = 1;\n');
    commitAll(root);
    write(root, 'app.js', 'const a = 2;\n'); // an edit git's own diff lists: kept beside the comparison by bytes
    settle(root);
    const objects = filesUnder(join(root, '.git', 'objects'));
    const keys: string[] = [];
    expect((await uncommittedFiles(root, true, [], (k) => keys.push(...k))).sort()).toEqual(['app.js', 'secret.env']);
    // Exactly the repository's filter keys the user has no value for — never another command it names.
    expect(keys).toEqual(['filter.rot.clean', 'filter.rot.smudge']);
    touch(root);
    expect(await listed(root)).toEqual(['app.js', 'secret.env']);
    // The user's git, which runs the filter, calls secret.env unchanged — and refreshes its index.
    expect(g(root, ['status', '--porcelain'])).toBe(' M app.js\n');
    expect(await listed(root)).toEqual(['app.js', 'secret.env']);
    // Hashed, never stored: nothing written among the repository's objects.
    expect(filesUnder(join(root, '.git', 'objects'))).toEqual(objects);
  });

  it("F1 no false listing: a mapped file whose bytes are HEAD's blob, and one deleted on disk, are not listed — and only the first is hashed", async () => {
    const { root } = newRepo('git-uncommitted-equal-');
    write(root, '.gitattributes', '*.env filter=rot\n');
    write(root, 'same.env', 'note = committed before the filter was configured\n');
    write(root, 'gone.env', 'note = deleted on disk, not staged\n');
    commitAll(root);
    repositoryFilter(root); // the blobs are the bytes on disk
    rmSync(join(root, 'gone.env'));
    settle(root);
    const settled = await recordGit(() => listed(root));
    expect(settled.value).toEqual([]);
    expect(hashed(settled.calls)).toEqual(['same.env']);
    touch(root);
    expect(await listed(root)).toEqual([]);
    g(root, ['status', '--porcelain']);
    expect(await listed(root)).toEqual([]);
  });

  it("F2 a filter of the user's own configuration (Git LFS's shape: a global install and the repository's --local one): nothing new listed, no git call added, nothing run, nothing written", async () => {
    const repo = newRepo('git-uncommitted-userfilter-');
    const { root } = repo;
    const objects = join(root, '.git', 'lfs', 'objects');
    // Its clean writes a marker and stores what it read under .git/lfs/objects, as git-lfs does, and passes it through.
    const clean = join(repo.base, 'lfsx-clean.sh');
    writeFileSync(clean, `#!/bin/sh\necho clean >> '${shPath(repo.markers)}/lfsx'\nmkdir -p '${shPath(objects)}'\ntee '${shPath(objects)}'/obj-$$\n`);
    for (const where of [['--file', repo.globalConfig], ['--local']]) {
      g(root, ['config', ...where, 'filter.lfsx.clean', `sh '${shPath(clean)}'`]);
      g(root, ['config', ...where, 'filter.lfsx.smudge', 'cat']);
    }
    write(root, '.gitattributes', '*.bin filter=lfsx\n');
    for (let i = 0; i < 5; i += 1) write(root, `assets/a${i}.bin`, `asset ${i}\n`);
    write(root, 'app.js', 'const a = 1;\n');
    commitAll(root);
    settle(root);
    expect(takeMarkers(repo)).toEqual(['lfsx']); // the setup's own runs: the filter is live
    const stored = filesUnder(objects);
    const keys: string[] = [];
    const run = await recordGit(() => uncommittedFiles(root, true, [], (k) => keys.push(...k)));
    expect(run.value).toEqual([]);
    expect(keys).toEqual([]);
    // 3.18's two listings, nothing else: the untracked files and `git diff HEAD`.
    expect(subcommands(run.calls)).toEqual(['ls-files', 'diff']);
    expect(takeMarkers(repo)).toEqual([]);
    expect(filesUnder(objects)).toEqual(stored);
  });

  it("F3 the user's own filters beside the repository's: never compared by their bytes (one whose name no pathspec can hold is, and nothing of it runs)", async () => {
    const repo = newRepo('git-uncommitted-mixed-');
    const { root } = repo;
    // `up` changes the bytes it stores (its blob is the upper-case text); `up.dot` passes them through, writing a marker.
    const user = (key: string, value: string): string => g(root, ['config', '--file', repo.globalConfig, key, value]);
    user('filter.up.clean', 'tr a-z A-Z');
    user('filter.up.smudge', 'cat');
    user('filter.up.dot.clean', repo.mark('updot'));
    user('filter.up.dot.smudge', 'cat');
    write(root, '.gitattributes', 'secret.env filter=rot\n*.up filter=up\n*.ud filter=up.dot\n');
    repositoryFilter(root);
    write(root, 'secret.env', 'note = plain text the filter would encode\n');
    write(root, 'a.up', 'lower-case text the user filter stores in upper case\n');
    write(root, 'b.ud', 'text the dotted filter passes through\n');
    commitAll(root);
    settle(root);
    expect(takeMarkers(repo)).toEqual(['updot']);
    const keys: string[] = [];
    const run = await recordGit(() => uncommittedFiles(root, true, [], (k) => keys.push(...k)));
    expect(run.value.sort()).toEqual(['secret.env']);
    expect(keys).toEqual(['filter.rot.clean', 'filter.rot.smudge']);
    // `up` is left out by the attribute listing; `up.dot` cannot be, and is hashed as its bytes — no filter of any kind.
    expect(hashed(run.calls).sort()).toEqual(['b.ud', 'secret.env']);
    expect(takeMarkers(repo)).toEqual([]);
  });

  it('F4 the git calls: none added without a filter dev-guardian does not run; with one, one attribute listing, one ls-tree and one hash-object per command line, handed only the files it maps', async () => {
    const plain = newRepo('git-uncommitted-count-plain-');
    write(plain.root, 'a.txt', 'a\n');
    commitAll(plain.root);
    write(plain.root, 'a.txt', 'a2\n');
    const none = await recordGit(() => uncommittedFiles(plain.root, true, []));
    expect(none.value).toEqual(['a.txt']);
    expect(subcommands(none.calls)).toEqual(['ls-files', 'diff']);

    const repo = newRepo('git-uncommitted-count-');
    const { root } = repo;
    g(root, ['config', '--file', repo.globalConfig, 'filter.up.clean', 'tr a-z A-Z']);
    write(root, '.gitattributes', '*.env filter=rot\n*.raw -filter\n*.t filter\n*.up filter=up\n');
    // 300 mapped files of ~100 characters each: past one command line's 24,000 (runners/argBatches.ts).
    const mapped: string[] = [];
    for (let i = 0; i < 300; i += 1) mapped.push(`f/${'n'.repeat(90)}${String(i).padStart(3, '0')}.env`);
    for (const p of mapped) write(root, p, `${p}\n`);
    for (let i = 0; i < 50; i += 1) write(root, `u/u${i}.txt`, `u${i}\n`);
    write(root, 'x.raw', 'unset\n');
    write(root, 'x.t', 'set, no value\n');
    write(root, 'a.up', "the user's own filter\n");
    commitAll(root);
    repositoryFilter(root); // configured after the commit: every mapped file's bytes are its blob
    settle(root);
    const run = await recordGit(() => uncommittedFiles(root, true, []));
    expect(run.value).toEqual([]);
    expect(subcommands(run.calls)).toEqual(['ls-files', 'diff', 'ls-files', 'ls-tree', 'hash-object', 'hash-object']);
    expect(hashed(run.calls).sort()).toEqual([...mapped].sort());
  });

  it('F5 a file git cannot hash, or a HEAD it cannot list, leaves the mapped files listed; an attribute listing it cannot give throws', async () => {
    const { root } = newRepo('git-uncommitted-failures-');
    write(root, '.gitattributes', '*.env filter=rot\n');
    write(root, 'same.env', 'note = committed before the filter was configured\n');
    write(root, 'b.txt', 'b\n');
    commitAll(root);
    repositoryFilter(root);
    settle(root);
    expect(await listed(root)).toEqual([]);
    const noHash = await recordGit(() => listed(root), (a) => a[0] === 'hash-object');
    expect(noHash.value).toEqual(['same.env']);
    const noTree = await recordGit(() => listed(root), (a) => a[0] === 'ls-tree');
    expect(noTree.value).toEqual(['same.env']);
    await expect(recordGit(() => listed(root), (a) => a[0] === 'ls-files' && a.includes(':(exclude,attr:!filter)'))).rejects.toThrow(
      /git failed listing filtered files/,
    );
  });

  it("R11 the user's own process beside the repository's clean / smudge of the same driver: git runs the user's process, so the driver is not named, nothing is listed, no git call is added and nothing runs (3.19.0 review 2, R2-MISC-02)", async () => {
    const repo = newRepo('git-uncommitted-userprocess-');
    const { root } = repo;
    write(root, '.gitattributes', 'secret.env filter=rot\n');
    repositoryFilter(root);
    write(root, 'secret.env', 'note = plain text the filter would encode\n'); // its blob is the rot13 text
    commitAll(root);
    settle(root);
    // Git LFS's `filter-process` shape, of the user's own: git takes a `process` over any clean / smudge.
    g(root, ['config', '--file', repo.globalConfig, 'filter.rot.process', repo.mark('rotprocess')]);
    const keys: string[] = [];
    const run = await recordGit(() => uncommittedFiles(root, true, [], (k) => keys.push(...k)));
    expect(run.value).toEqual([]);
    expect(keys).toEqual([]);
    expect(subcommands(run.calls)).toEqual(['ls-files', 'diff']);
    expect(takeMarkers(repo)).toEqual([]);
  });

  /** A repository whose `info/attributes` maps every path (`* filter=rot`), the filter configured after the commits. */
  function mappedEverywhere(prefix: string, withLink: boolean): Repo {
    const repo = newRepo(prefix);
    const { root } = repo;
    const src = join(repo.base, 'sub-src');
    mkdirSync(src);
    g(src, ['init', '-q']);
    write(src, 's.txt', 's\n');
    commitAll(src);
    for (let i = 1; i <= 3; i += 1) write(root, `f${i}.env`, `same ${i}\n`);
    write(root, 'target.txt', 'what the link points at\n');
    commitAll(root);
    g(root, ['-c', 'protocol.file.allow=always', 'submodule', '-q', 'add', shPath(src), 'lib']);
    if (withLink) {
      g(root, ['config', 'core.symlinks', 'true']);
      symlinkSync('target.txt', join(root, 'link'));
      g(root, ['add', 'link']);
      expect(g(root, ['ls-files', '-s', 'link'])).toMatch(/^120000 /);
    }
    g(root, ['commit', '-qm', 'sub']);
    mkdirSync(join(root, '.git', 'info'), { recursive: true });
    writeFileSync(join(root, '.git', 'info', 'attributes'), '* filter=rot\n');
    repositoryFilter(root); // every mapped regular file's bytes are its blob
    settle(root);
    return repo;
  }

  it('F7 a mapped submodule gitlink is never handed to hash-object (a directory: git dies on it, and the whole batch would be listed) — only the regular files are hashed, nothing listed (3.19.0 review 2, R2-MISC-05)', async () => {
    const { root } = mappedEverywhere('git-uncommitted-gitlink-', false);
    expect(g(root, ['ls-files', '-s', 'lib'])).toMatch(/^160000 /);
    const run = await recordGit(() => listed(root));
    expect(run.value).toEqual([]);
    expect(hashed(run.calls).sort()).toEqual(['.gitmodules', 'f1.env', 'f2.env', 'f3.env', 'target.txt']);
  });

  it.skipIf(!CAN_SYMLINK)('F7b a mapped symlink is never followed: not hashed (through its target), not listed (3.19.0 review 2, R2-MISC-05)', async () => {
    const { root } = mappedEverywhere('git-uncommitted-symlink-', true);
    const run = await recordGit(() => listed(root));
    expect(run.value).toEqual([]);
    expect(hashed(run.calls).sort()).toEqual(['.gitmodules', 'f1.env', 'f2.env', 'f3.env', 'target.txt']);
  });

  it('F6 a project in a subdirectory: its own mapped files, relative to it — a spaced, non-ASCII name and one two levels down', async () => {
    const { root } = newRepo('git-uncommitted-filter-subdir-');
    write(root, '.gitattributes', '*.env filter=rot\n');
    write(root, 'pkg/deep/sub/x.env', 'note = committed before the filter was configured\n');
    commitAll(root);
    repositoryFilter(root);
    write(root, 'pkg/secret é.env', 'note = plain text the filter would encode\n');
    write(root, 'root.env', 'note = outside the project\n');
    // These two only: an `add -A` could hash x.env again (racily clean), through the filter now configured.
    g(root, ['add', '--', 'pkg/secret é.env', 'root.env']);
    g(root, ['commit', '-qm', 'filtered']);
    settle(root);
    expect(await listed(join(root, 'pkg'))).toEqual(['secret é.env']);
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

  it('R6 staged new, edited (a spaced, non-ASCII name) and untracked are listed, a deleted file is not, and the staged entries stay', async () => {
    const { root } = newRepo('git-uncommitted-states-');
    write(root, 'kept é.txt', 'one\n');
    write(root, 'gone.txt', 'one\n');
    commitAll(root);
    write(root, 'staged-new.txt', 'new\n');
    g(root, ['add', 'staged-new.txt']);
    write(root, 'kept é.txt', 'one, edited\n');
    write(root, 'untracked.txt', 'u\n');
    rmSync(join(root, 'gone.txt')); // deleted on disk, not staged: nothing to read
    const stage = g(root, ['ls-files', '-z', '--stage']);
    expect(await listed(root)).toEqual(['kept é.txt', 'staged-new.txt', 'untracked.txt']);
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

  it('a sparse checkout: 20,000 entries outside the cone, absent on disk, are no change; the 2 edits are', async () => {
    const { root } = newRepo('git-uncommitted-sparse-');
    // The tree through plumbing: one blob, 20,000 index entries, none of them written to disk.
    const blob = g(root, ['hash-object', '-w', '--stdin'], 'export const v = 1;\n').trim();
    const lines: string[] = [];
    for (let i = 0; i < 20_000; i += 1) lines.push(`100644 ${blob}\tpkgs/p${i % 200}/s${i % 5}/f${i}.ts`);
    g(root, ['update-index', '--index-info'], `${lines.join('\n')}\n`);
    for (let i = 0; i < 20; i += 1) write(root, `pkgs/mine/m${i}.ts`, `export const m${i} = ${i};\n`);
    g(root, ['add', 'pkgs/mine']);
    g(root, ['commit', '-qm', 'base']);
    g(root, ['sparse-checkout', 'set', '--cone', 'pkgs/mine']);
    settle(root);
    write(root, 'pkgs/mine/m1.ts', 'export const m1 = "edited";\n');
    write(root, 'pkgs/mine/m2.ts', 'export const m2 = "edited";\n');
    expect(g(root, ['ls-files', '-t']).split('\n').filter((l) => l.startsWith('S ')).length).toBe(20_000);
    expect(await listed(root)).toEqual(['pkgs/mine/m1.ts', 'pkgs/mine/m2.ts']);
  });
});

describe("trackedChangedFromHead is a scope's every-uncommitted-change listing too (scope.diff: {})", () => {
  it("R1's shape through resolveScope: the same files settled and touched, and the filter it did not run named", async () => {
    const { root } = newRepo('git-uncommitted-scope-');
    write(root, '.gitattributes', 'secret.env filter=rot\n');
    repositoryFilter(root);
    write(root, 'secret.env', 'note = plain text the filter would encode\n');
    commitAll(root);
    settle(root);
    const settled = await resolveScope(root, { diff: {} }, { exclusions: null });
    expect(settled.files).toEqual(['secret.env']);
    expect(settled.filtersNotRun).toEqual(['filter.rot.clean', 'filter.rot.smudge']);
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
