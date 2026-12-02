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
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';

// The files `runners/git.ts` reads through `readProjectBytes`, by path (the staged scope's count row: the property is
// a count). The wrapper calls the real function: every other row reads as it would.
const { bytesRead } = vi.hoisted(() => ({ bytesRead: [] as string[] }));
vi.mock('../../../src/platform/projectFs.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/platform/projectFs.js')>();
  return {
    ...real,
    readProjectBytes: (root: string, path: string, maxBytes?: number) => {
      bytesRead.push(path);
      return real.readProjectBytes(root, path, maxBytes);
    },
  };
});
import { forgetGitConfigReads, spawnGitPlain, useGitSpawner, type GitSpawner } from '../../../src/platform/gitSafety.js';
import type { ProjectExclusions } from '../../../src/platform/guardianIgnore.js';
import { resolveScope, ScopeError } from '../../../src/platform/scope.js';
import { hiddenTracked, trackedChangedFromHead, uncommittedFiles } from '../../../src/runners/git.js';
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

/** The `ls-files … -v` calls among recorded ones: the index's flags listing. */
const flagListings = (calls: readonly string[][]): number => calls.filter((c) => c[0] === 'ls-files' && c.includes('-v')).length;
/** git-lfs on PATH (the Windows install ships it; the Linux toolchain image does not). */
const HAS_LFS = spawnSync('git', ['lfs', 'version'], { windowsHide: true }).status === 0;
/** A generated key shape (no provider's prefix). */
const KEY_LINE = 'SERVICE_TOKEN = 9f8e7d6c5b4a39281706f5e4d3c2b1a0\n';

// 3.20.0 (WTA): `hiddenTracked` — the files an index flag hides from git's diff (`assume-unchanged`, `skip-worktree`,
// every file under `core.ignoreStat`), read where their bytes are not the blob the index holds: one `ls-files -z -v -s`
// (the index alone), then a read of each flagged regular file the caller reads, at most `cap`. Its readers are the
// diff's own passes (`testIntegrityGit.test.ts`, `suppressionsGit.test.ts`) and the staged scope's `notAsStaged`
// (below). The secrets listing reads such a file as git shows it, as it reads an ignored one — git's everyday commands
// commit no such edit: pinned here (nothing listed, no flags listing).
describe("hiddenTracked (3.20.0): the files an index flag hides, compared with the index's blob", () => {
  it.each(['--assume-unchanged', '--skip-worktree'])('%s: an edited file is changed, an unedited one is not — the secrets listing keeps git\'s answer', async (flag) => {
    const { root } = newRepo('git-hidden-flag-');
    write(root, 'a.env', 'note = committed\n');
    write(root, 'src/b.ts', 'export const b = 1;\n');
    write(root, 'README.md', 'r\n');
    commitAll(root);
    write(root, 'a.env', `note = committed\n${KEY_LINE}`);
    write(root, 'src/b.ts', '/* eslint-disable */\nexport const b = 1;\n');
    g(root, ['update-index', flag, '--', 'a.env', 'src/b.ts', 'README.md']);
    expect(g(root, ['status', '--porcelain'])).toBe('');
    expect(await hiddenTracked(root)).toEqual({ changed: ['a.env', 'src/b.ts'], over: [], unread: 0, read: 3, dirLookups: 1 });
    const secrets = await recordGit(() => uncommittedFiles(root, true, []));
    expect(secrets.value).toEqual([]);
    expect(flagListings(secrets.calls)).toBe(0);
  });

  it('core.ignoreStat: every file is flagged at the add, the edited one is changed', async () => {
    const { root } = newRepo('git-hidden-ignorestat-');
    g(root, ['config', 'core.ignoreStat', 'true']);
    write(root, 'a.txt', 'a\n');
    write(root, 'b.txt', 'b\n');
    commitAll(root);
    write(root, 'b.txt', 'b edited\n');
    expect(g(root, ['ls-files', '-v'])).toBe('h a.txt\nh b.txt\n');
    expect(g(root, ['status', '--porcelain'])).toBe('');
    expect(await hiddenTracked(root)).toEqual({ changed: ['b.txt'], over: [], unread: 0, read: 2, dirLookups: 0 });
  });

  it('no flag: one listing, nothing read', async () => {
    const { root } = newRepo('git-hidden-none-');
    write(root, 'src/a.txt', 'a\n');
    commitAll(root);
    write(root, 'src/a.txt', 'a2\n');
    const run = await recordGit(() => hiddenTracked(root));
    expect(run.value).toEqual({ changed: [], over: [], unread: 0, read: 0, dirLookups: 0 });
    expect(run.calls).toEqual([['ls-files', '-z', '-v', '-s']]);
  });

  it("a checkout's CRLF line ends (core.autocrlf=true in the repository): a flagged unedited file is its blob", async () => {
    const { root } = newRepo('git-hidden-crlf-');
    g(root, ['config', 'core.autocrlf', 'true']);
    write(root, 'a.txt', 'one\ntwo\n');
    commitAll(root);
    rmSync(join(root, 'a.txt'));
    g(root, ['checkout', '--', 'a.txt']);
    expect(readFileSync(join(root, 'a.txt'), 'latin1')).toBe('one\r\ntwo\r\n');
    g(root, ['update-index', '--skip-worktree', 'a.txt']);
    expect(await hiddenTracked(root)).toEqual({ changed: [], over: [], unread: 0, read: 1, dirLookups: 0 });
  });

  it("git's own smudge of $Id$ (ident) is its blob; so is a literal $Id: <object id> $ with no ident; an edit beside the span is not", async () => {
    const { root } = newRepo('git-hidden-ident-');
    write(root, '.gitattributes', 'a.txt ident\n');
    write(root, 'a.txt', '// $Id$\nconst a = 1;\n');
    write(root, 'b.txt', `// $Id: ${'0123456789abcdef'.repeat(2)}01234567 $\nconst b = 1;\n`);
    commitAll(root);
    rmSync(join(root, 'a.txt'));
    g(root, ['checkout', '--', 'a.txt']);
    const smudged = readFileSync(join(root, 'a.txt'), 'latin1');
    expect(smudged).toMatch(/^\/\/ \$Id: [0-9a-f]{40} \$\n/);
    g(root, ['update-index', '--assume-unchanged', 'a.txt', 'b.txt']);
    expect(await hiddenTracked(root)).toEqual({ changed: [], over: [], unread: 0, read: 2, dirLookups: 0 });
    write(root, 'a.txt', smudged.replace('const a = 1;', 'const a = 2;'));
    expect((await hiddenTracked(root)).changed).toEqual(['a.txt']);
  });

  it('a sparse checkout: 2,000 flagged entries under 20 absent directories — none read, each directory looked up once', async () => {
    const { root } = newRepo('git-hidden-sparse-');
    const blob = g(root, ['hash-object', '-w', '--stdin'], 'export const v = 1;\n').trim();
    const lines: string[] = [];
    for (let i = 0; i < 2000; i += 1) lines.push(`100644 ${blob}\tpkgs/p${i % 20}/s${i % 5}/f${i}.ts`);
    g(root, ['update-index', '--index-info'], `${lines.join('\n')}\n`);
    write(root, 'pkgs/mine/m.ts', 'export const m = 1;\n');
    g(root, ['add', 'pkgs/mine']);
    g(root, ['commit', '-qm', 'base']);
    g(root, ['sparse-checkout', 'set', '--cone', 'pkgs/mine']);
    expect(g(root, ['ls-files', '-t']).split('\n').filter((l) => l.startsWith('S ')).length).toBe(2000);
    // `pkgs` (on disk) once, then `pkgs/p0` … `pkgs/p19` (absent) once each: 21 lookups for 2,000 entries.
    expect(await hiddenTracked(root)).toEqual({ changed: [], over: [], unread: 0, read: 0, dirLookups: 21 });
  });

  it('a link entry checked out as a plain file (core.symlinks=false), and a gitlink, are never read; a regular file is', async () => {
    const { root } = newRepo('git-hidden-nonregular-');
    g(root, ['config', 'core.symlinks', 'false']);
    write(root, 'target.txt', 't\n');
    g(root, ['add', 'target.txt']);
    const blob = g(root, ['hash-object', '-w', '--stdin'], 'target.txt').trim();
    g(root, ['update-index', '--add', '--cacheinfo', `120000,${blob},link.test.ts`]);
    g(root, ['commit', '-qm', 'base']);
    g(root, ['update-index', '--add', '--cacheinfo', `160000,${g(root, ['rev-parse', 'HEAD']).trim()},lib`]);
    g(root, ['commit', '-qm', 'gitlink']);
    g(root, ['checkout', '--', 'link.test.ts']);
    mkdirSync(join(root, 'lib'));
    write(root, 'link.test.ts', "it.only('x', () => {});\n");
    write(root, 'target.txt', 't edited\n');
    g(root, ['update-index', '--assume-unchanged', '--', 'link.test.ts', 'lib', 'target.txt']);
    expect(g(root, ['ls-files', '-v'])).toBe('h lib\nh link.test.ts\nh target.txt\n');
    expect(await hiddenTracked(root)).toEqual({ changed: ['target.txt'], over: [], unread: 0, read: 1, dirLookups: 0 });
  });

  it('a project in a subdirectory: its flagged files, relative to it; none of the root', async () => {
    const { root } = newRepo('git-hidden-subdir-');
    write(root, 'root.env', 'r\n');
    write(root, 'pkg/a.env', 'a\n');
    write(root, 'pkg/deep/b.env', 'b\n');
    commitAll(root);
    for (const p of ['root.env', 'pkg/a.env', 'pkg/deep/b.env']) write(root, p, `${p} edited\n`);
    g(root, ['update-index', '--assume-unchanged', '--', 'root.env', 'pkg/a.env', 'pkg/deep/b.env']);
    expect(await hiddenTracked(join(root, 'pkg'))).toEqual({ changed: ['a.env', 'deep/b.env'], over: [], unread: 0, read: 2, dirLookups: 1 });
  });

  // The bound comes after the caller's filter and before any look at the file: past it every entry is counted, an
  // absent one too (`gone.txt`), never looked at; below it an absent flagged file is skipped (no change, not counted).
  it('the bound: at cap 3 three read, the rest counted unlooked; the caller\'s filter comes first', async () => {
    const { root } = newRepo('git-hidden-bound-');
    const names = ['a.txt', 'b.test.ts', 'c.txt', 'd.test.ts', 'e.test.ts', 'gone.txt'];
    for (const n of names) write(root, n, `${n}\n`);
    commitAll(root);
    for (const n of names) write(root, n, `${n} edited\n`);
    rmSync(join(root, 'gone.txt'));
    g(root, ['update-index', '--assume-unchanged', '--', ...names]);
    expect(await hiddenTracked(root, { cap: 3 })).toEqual({ changed: ['a.txt', 'b.test.ts', 'c.txt'], over: [], unread: 3, read: 3, dirLookups: 0 });
    expect(await hiddenTracked(root, { cap: 1, inPass: (p) => p.endsWith('.test.ts') })).toEqual({ changed: ['b.test.ts'], over: [], unread: 2, read: 1, dirLookups: 0 });
    expect(await hiddenTracked(root)).toEqual({ changed: names.slice(0, 5), over: [], unread: 0, read: 5, dirLookups: 0 });
  });

  // Review 1 of 3.20.0, R1-WTA-04: the three acceptances no row could fail — the tag `s` (both flags on one file), an
  // executable (100755: a Python or shell test on Linux), and the read bound against a realistic size (every flagged
  // fixture above is under 64 bytes).
  it('both flags on one file (tag s) and an executable (100755) flagged file: read, the edited ones changed', async () => {
    const { root } = newRepo('git-hidden-tags-');
    write(root, 'both.txt', 'b\n');
    write(root, 'run.sh', '#!/bin/sh\necho 1\n');
    write(root, 'same.sh', '#!/bin/sh\necho 2\n');
    commitAll(root);
    g(root, ['update-index', '--chmod=+x', '--', 'run.sh', 'same.sh']);
    g(root, ['commit', '-qm', 'executable']);
    write(root, 'both.txt', 'b edited\n');
    write(root, 'run.sh', '#!/bin/sh\necho 1 edited\n');
    // Two calls: one `update-index` given both options applies the last alone (measured, git 2.56).
    g(root, ['update-index', '--skip-worktree', '--', 'both.txt']);
    g(root, ['update-index', '--assume-unchanged', '--', 'both.txt']);
    g(root, ['update-index', '--assume-unchanged', '--', 'run.sh', 'same.sh']);
    expect(g(root, ['ls-files', '-v', '-s'])).toMatch(/^s 100644 [0-9a-f]+ 0\tboth\.txt\nh 100755 [0-9a-f]+ 0\trun\.sh\nh 100755 [0-9a-f]+ 0\tsame\.sh\n$/);
    expect(await hiddenTracked(root)).toEqual({ changed: ['both.txt', 'run.sh'], over: [], unread: 0, read: 3, dirLookups: 0 });
  });

  it('the 25 MiB read bound: a 4 KiB flagged file unedited is its blob, edited is changed; one over the bound is changed and in over, not read', async () => {
    const { root } = newRepo('git-hidden-size-');
    const kib4 = `${'x'.repeat(63)}\n`.repeat(64);
    write(root, 'a.txt', kib4);
    write(root, 'b.txt', kib4);
    writeFileSync(join(root, 'big.bin'), Buffer.alloc(26 * 1024 * 1024, 0x61));
    commitAll(root);
    write(root, 'b.txt', `${kib4}edited\n`);
    g(root, ['update-index', '--assume-unchanged', '--', 'a.txt', 'b.txt', 'big.bin']);
    bytesRead.length = 0;
    expect(await hiddenTracked(root)).toEqual({ changed: ['b.txt', 'big.bin'], over: ['big.bin'], unread: 0, read: 3, dirLookups: 0 });
    expect(bytesRead).toEqual(['a.txt', 'b.txt', 'big.bin']);
  });

  it('git cannot list the flags: it throws (its callers say so), never an empty answer', async () => {
    const { root } = newRepo('git-hidden-fail-');
    write(root, 'a.txt', 'a\n');
    commitAll(root);
    await expect(recordGit(() => hiddenTracked(root), (a) => a[0] === 'ls-files' && a.includes('-v'))).rejects.toThrow(
      "git could not list the index's flags (fatal: failed for the test)",
    );
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)('a flagged file it cannot read is changed (its reader names it), never left out', async () => {
    const { root } = newRepo('git-hidden-unreadable-');
    write(root, 'a.txt', 'a\n');
    commitAll(root);
    g(root, ['update-index', '--assume-unchanged', 'a.txt']);
    chmodSync(join(root, 'a.txt'), 0o000);
    try {
      expect(await hiddenTracked(root)).toEqual({ changed: ['a.txt'], over: [], unread: 0, read: 1, dirLookups: 0 });
    } finally {
      chmodSync(join(root, 'a.txt'), 0o644);
    }
  });
});

// 3.20.0 (WTA): the staged scope says which staged files the scan does not read as staged (`notAsStaged`, the
// `staged-content` gap): a key staged, the file flagged, its disk copy put back was not among them — git's diff of the
// index against the disk skips a flagged file. Only the staged files are read: a count (every file is flagged under
// `core.ignoreStat`). `diff: {}` keeps git's answer (the secrets side, as git shows it).
describe("the staged scope's notAsStaged (3.20.0): a staged file whose disk copy an index flag hides", () => {
  /** config/local.env staged with a key, flagged, its disk copy put back; b.txt staged; c.txt and d.txt flagged, edited, not staged. */
  function stagedBehindFlag(prefix: string): string {
    const { root } = newRepo(prefix);
    for (const p of ['config/local.env', 'b.txt', 'c.txt', 'd.txt']) write(root, p, `${p}\n`);
    commitAll(root);
    write(root, 'config/local.env', `config/local.env\n${KEY_LINE}`);
    write(root, 'b.txt', 'b staged\n');
    g(root, ['add', '--', 'config/local.env', 'b.txt']);
    g(root, ['update-index', '--assume-unchanged', '--', 'config/local.env', 'c.txt', 'd.txt']);
    write(root, 'config/local.env', 'config/local.env\n');
    write(root, 'c.txt', 'c edited\n');
    write(root, 'd.txt', 'd edited\n');
    return root;
  }

  it('the staged key behind the flag is named; only the staged files are read; diff: {} keeps git\'s answer', async () => {
    const root = stagedBehindFlag('git-hidden-staged-');
    bytesRead.length = 0;
    const run = await recordGit(() => resolveScope(root, { diff: { staged: true } }, { exclusions: null }));
    expect(run.value.files).toEqual(['b.txt', 'config/local.env']);
    expect(run.value.notAsStaged).toEqual(['config/local.env']);
    expect(flagListings(run.calls)).toBe(1);
    // The one flagged file among the staged ones, read once; c.txt and d.txt (flagged, not staged) never.
    expect(bytesRead).toEqual(['config/local.env']);
    const all = await recordGit(() => resolveScope(root, { diff: {} }, { exclusions: null }));
    expect(all.value.files).toEqual(['b.txt', 'config/local.env']); // git's diff of HEAD takes a flagged file as the index's copy
    expect(flagListings(all.calls)).toBe(0);
  });

  // No bound to say: the staged files alone are read, which every scanner of the scope reads whole anyway. A bound of
  // 500 there would leave the 501st staged file unread with no word of it, on a gap the scope reports.
  it('no bound: 501 flagged staged files, the last changed again on disk behind the flag — named, each read once', async () => {
    const { root } = newRepo('git-hidden-staged-many-');
    write(root, 'README.md', 'r\n');
    commitAll(root);
    const files = Array.from({ length: 501 }, (_, i) => `s/f${String(i).padStart(3, '0')}.txt`);
    for (const f of files) write(root, f, `${f}\n`);
    g(root, ['add', 's']);
    g(root, ['update-index', '--assume-unchanged', '--', ...files]);
    write(root, 's/f500.txt', 'changed again behind the flag\n');
    bytesRead.length = 0;
    const r = await resolveScope(root, { diff: { staged: true } }, { exclusions: null });
    expect(r.notAsStaged).toEqual(['s/f500.txt']);
    expect(bytesRead.filter((p) => p.startsWith('s/')).length).toBe(501);
  });

  // Review 1 of 3.20.0, R1-WTA-02: under core.ignoreStat every `git add` flags the staged entry, so every staged file is
  // compared with its blob. One git converts on its way in is never its blob (a filter, a working-tree-encoding, Git LFS)
  // and one over the read bound was counted changed unread: each was named "changed again since git add" on every staged
  // scan, a gap no re-stage clears. Read as git shows them (3.19.0's answer, git's own index-against-disk diff with the
  // flags cleared says nothing either); the bound's file counted in a note. A `-filter` (unset) file is no conversion,
  // and a 4 KiB file is compared, unedited and edited (the bound against a realistic size).
  it('core.ignoreStat: staged filter, working-tree-encoding and 26 MiB files, unedited, are not named — the big one counted in a note; an edit since the add still is', async () => {
    const { root } = newRepo('git-hidden-staged-converted-');
    g(root, ['config', 'core.ignoreStat', 'true']);
    repositoryFilter(root);
    write(root, '.gitattributes', 'data/*.dat filter=rot\nnotes/*.txt working-tree-encoding=UTF-16LE-BOM\nsrc/u.txt -filter\n');
    write(root, 'README.md', 'r\n');
    commitAll(root);
    const kib4 = `${'x'.repeat(63)}\n`.repeat(64);
    write(root, 'data/x.dat', 'hello world\n');
    mkdirSync(join(root, 'notes'));
    writeFileSync(join(root, 'notes', 'a.txt'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('hello\n', 'utf16le')]));
    writeFileSync(join(root, 'big.bin'), Buffer.alloc(26 * 1024 * 1024, 0x61));
    write(root, 'src/k.txt', kib4);
    write(root, 'src/e.txt', kib4);
    write(root, 'src/u.txt', 'u\n');
    g(root, ['add', '--', 'data/x.dat', 'notes/a.txt', 'big.bin', 'src/k.txt', 'src/e.txt', 'src/u.txt']);
    write(root, 'src/e.txt', `${kib4}changed again\n`);
    write(root, 'src/u.txt', 'u changed again\n');
    expect(g(root, ['ls-files', '-v']).split('\n').filter((l) => l.startsWith('h ')).length).toBe(8);
    const r = await resolveScope(root, { diff: { staged: true } }, { exclusions: null });
    expect(r.notAsStaged).toEqual(['src/e.txt', 'src/u.txt']);
    expect(r.meta['staged_not_compared']).toBe(1);
    // The same tree with the flags cleared: git's own diff of the index against the disk names the two edits alone.
    g(root, ['config', 'core.ignoreStat', 'false']);
    g(root, ['update-index', '--no-assume-unchanged', '--', 'data/x.dat', 'notes/a.txt', 'big.bin', 'src/k.txt', 'src/e.txt', 'src/u.txt']);
    expect(g(root, ['diff', '--name-only']).trim().split('\n')).toEqual(['src/e.txt', 'src/u.txt']);
    // Left out by .guardianignore, the big file is not counted either (notAsStaged's own filter).
    const ignoring = { ignores: (p: string): boolean => p === 'big.bin' } as unknown as ProjectExclusions;
    g(root, ['config', 'core.ignoreStat', 'true']);
    g(root, ['update-index', '--assume-unchanged', '--', 'big.bin']);
    expect((await resolveScope(root, { diff: { staged: true } }, { exclusions: ignoring })).meta['staged_not_compared']).toBeUndefined();
  });

  // Review 2 of 3.20.0, R2-DGW-02: `convertedOnTheWayIn` asks git 100 paths a `check-attr` call, of the flagged files
  // that are not their blob. Past the first batch, the 101st — under a filter, unedited — is read as git shows it too.
  it('core.ignoreStat: 101 staged files under a filter, unedited — none named (the 101st past the first check-attr batch)', async () => {
    const { root } = newRepo('git-hidden-staged-batches-');
    g(root, ['config', 'core.ignoreStat', 'true']);
    repositoryFilter(root);
    write(root, '.gitattributes', 's/*.dat filter=rot\n');
    write(root, 'README.md', 'r\n');
    commitAll(root);
    const files = Array.from({ length: 101 }, (_, i) => `s/f${String(i).padStart(3, '0')}.dat`);
    for (const f of files) write(root, f, `${f}\n`);
    g(root, ['add', '--', ...files]);
    expect(g(root, ['ls-files', '-v', '--', 's']).split('\n').filter((l) => l.startsWith('h '))).toHaveLength(101);
    const run = await recordGit(() => resolveScope(root, { diff: { staged: true } }, { exclusions: null }));
    expect(run.value.notAsStaged).toEqual([]);
    // Two batches: the 101st alone in the second.
    const batches = run.calls.filter((c) => c[0] === 'check-attr' && c.includes('s/f000.dat') !== c.includes('s/f100.dat'));
    expect(batches.map((c) => c.filter((a) => a.startsWith('s/')).length)).toEqual([100, 1]);
  });

  it.skipIf(!HAS_LFS)('core.ignoreStat: a staged Git LFS file (a real git-lfs), unedited, is not named', async () => {
    const { root } = newRepo('git-hidden-staged-lfs-');
    g(root, ['config', 'core.ignoreStat', 'true']);
    g(root, ['lfs', 'install', '--local']);
    write(root, '.gitattributes', '*.psd filter=lfs diff=lfs merge=lfs -text\n');
    write(root, 'README.md', 'r\n');
    commitAll(root);
    write(root, 'art/a.psd', 'PSD-binary-content-0123456789\n'.repeat(50));
    g(root, ['add', '--', 'art/a.psd']);
    expect(g(root, ['ls-files', '-v', '--', 'art/a.psd'])).toBe('h art/a.psd\n');
    expect((await resolveScope(root, { diff: { staged: true } }, { exclusions: null })).notAsStaged).toEqual([]);
  });

  it("git cannot read the flagged staged files' attributes: the staged scope is refused (a ScopeError)", async () => {
    const root = stagedBehindFlag('git-hidden-staged-attr-fail-');
    const refused = await recordGit(() => resolveScope(root, { diff: { staged: true } }, { exclusions: null }), (a) => a[0] === 'check-attr').catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(ScopeError);
    expect(String(refused)).toContain("git could not read the attributes of the files the index's flags hide (fatal: failed for the test)");
  });

  it('git cannot list the flags: the staged scope is refused (a ScopeError), never a shorter notAsStaged', async () => {
    const root = stagedBehindFlag('git-hidden-staged-fail-');
    const refused = await recordGit(() => resolveScope(root, { diff: { staged: true } }, { exclusions: null }), (a) => a[0] === 'ls-files' && a.includes('-v')).catch(
      (e: unknown) => e,
    );
    expect(refused).toBeInstanceOf(ScopeError);
    expect(String(refused)).toContain("git could not list the index's flags (fatal: failed for the test)");
  });
});
