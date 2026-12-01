/**
 * SX (3.20.0): the files git stores re-encoded, on real git with gitleaks faked at `runProcess` — which files the
 * working-tree copy holds in each pass that reads the project's working tree, the pass's reason, and the git calls
 * (the property is a count). The real-gitleaks rows (the key found, or not) are `e2e/secretHistoryView.test.ts`.
 *
 * A `working-tree-encoding` over bytes that are UTF-8 (git's own documented `*.ps1 … UTF-16LE` line and a new `.ps1`
 * saved as UTF-8, or a change that declares the attribute) makes git store the file as another text (CJK), which the
 * history pass reads, while a checkout writes the UTF-8 bytes back. `runners/git.ts#encodedUnlikeHead` lists such
 * files; `runners/gitleaksScan.ts#reencodedBeyond` joins them to each pass: all of them for the project, those the
 * range changes for a review whose head is checked out, those of the scope's files for a scoped scan.
 *
 * Every repository is isolated: `GIT_CONFIG_GLOBAL` an empty file of the row's own, `GIT_CONFIG_NOSYSTEM=1`, `HOME` /
 * `USERPROFILE` in the row's temp directory, every inherited `GIT_*` unset.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.setConfig({ testTimeout: 180_000 });

vi.mock('../../src/runners/processRunner.js', () => ({ runProcess: vi.fn() }));
vi.mock('../../src/tools/scanHelpers.js', async () => {
  const actual = await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>('../../src/tools/scanHelpers.js');
  return { ...actual, scannerAvailable: vi.fn() };
});

import type { PluginContext } from '../../src/context.js';
import { forgetGitConfigReads, spawnGitPlain, useGitSpawner, type GitSpawner } from '../../src/platform/gitSafety.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { encodedUnlikeHead } from '../../src/runners/git.js';
import { runGitleaksScan, type GitleaksScanResult, type SecretScanScope } from '../../src/runners/gitleaksScan.js';
import { runProcess, type ProcessRunOptions, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { Storage } from '../../src/storage/index.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import { TOOLS } from '../../src/tools/index.js';
import { CAN_SYMLINK } from '../helpers/fsCapabilities.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/scanSecrets.js');
});

/** What the fake gitleaks saw in each `--no-git -s .` copy, in order. */
let saw: string[][] = [];

function listRel(root: string, rel = ''): string[] {
  const out: string[] = [];
  for (const e of readdirSync(join(root, rel), { withFileTypes: true })) {
    const r = rel === '' ? e.name : `${rel}/${e.name}`;
    if (e.isDirectory()) out.push(...listRel(root, r));
    else out.push(r);
  }
  return out.sort();
}

/** gitleaks, faked: an empty report, the copy's files recorded, one commit "scanned". */
async function fakeGitleaks(opts: ProcessRunOptions): Promise<ProcessRunResult> {
  const a = opts.args ?? [];
  const report = a.find((x) => x.startsWith('--report-path='));
  if (report !== undefined) writeFileSync(report.slice('--report-path='.length), '[]');
  if (opts.command === 'gitleaks' && a.includes('--no-git') && opts.cwd !== undefined) saw.push(listRel(opts.cwd));
  return { outcome: 'completed', exitCode: 0, stdout: '', stderr: 'INF 1 commits scanned.', truncated: false };
}

beforeEach(() => {
  saw = [];
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockImplementation(async (name: string) => (name === 'gitleaks' ? '/fake/bin/gitleaks' : null));
  vi.mocked(runProcess).mockReset();
  vi.mocked(runProcess).mockImplementation(fakeGitleaks);
});
afterEach(() => {
  vi.unstubAllEnvs();
});

/** A new repository on `main`, this process's git isolated from the machine's configuration. */
function newRepo(prefix: string): string {
  const base = makeTempDir(prefix);
  const home = join(base, 'home');
  const root = join(base, 'repo');
  mkdirSync(home, { recursive: true });
  mkdirSync(root, { recursive: true });
  const globalConfig = join(base, 'user.gitconfig');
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
  g(root, 'init', '-q');
  g(root, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  g(root, 'config', 'core.autocrlf', 'false');
  g(root, 'config', 'commit.gpgsign', 'false');
  return resolveProjectPath(root).path;
}

function g(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, env: { ...process.env }, encoding: 'utf8', windowsHide: true });
  if (r.status !== 0) throw new Error(`fixture: git ${args.join(' ')} failed: ${r.stderr}`);
  return r.stdout.trim();
}

function put(root: string, rel: string, data: string | Buffer): void {
  const abs = join(root, ...rel.split('/'));
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, data);
}

function commit(root: string, message: string): string {
  g(root, 'add', '-A');
  g(root, 'commit', '-qm', message);
  return g(root, 'rev-parse', 'HEAD');
}

/** git's documented line for PowerShell scripts saved by Windows PowerShell 5.1 (UTF-16LE). */
const DOC = '*.ps1 text working-tree-encoding=UTF-16LE eol=CRLF\n';
/** `s` as UTF-8, padded to an even length (an odd one is refused by `git add` under UTF-16LE: loud). */
const even = (s: string): Buffer => {
  const b = Buffer.from(s, 'utf8');
  return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from(' ')]);
};
/** A genuine UTF-16LE file with CRLF line ends, as Windows PowerShell 5.1 writes one. */
const genuine = (s: string): Buffer => Buffer.from(s.replace(/\n/g, '\r\n'), 'utf16le');

/**
 * The shape the HIGH was measured on: git's documented `.ps1` line in the base with a genuine UTF-16LE script and
 * `old.ps1`, saved as UTF-8 (stored as CJK); then a commit adding `deploy.ps1`, saved as UTF-8 too.
 */
function reencodedRepo(prefix: string): { root: string; base: string; head: string } {
  const root = newRepo(prefix);
  put(root, '.gitattributes', DOC);
  put(root, 'genuine.ps1', genuine('Write-Host "genuine"\n'));
  put(root, 'old.ps1', even('# old script\nWrite-Host "old"\n'));
  put(root, 'README.md', 'readme\n');
  const base = commit(root, 'base');
  put(root, 'deploy.ps1', even('# deploy script\n$apiToken = "not a key, the fake reads none"\nWrite-Host "deploy"\n'));
  const head = commit(root, 'deploy');
  return { root, base, head };
}

/** The git commands the engine ran while `fn` ran (`-C <dir>` dropped; its configuration probes left out). */
async function recordGit<T>(fn: () => Promise<T>): Promise<{ value: T; calls: string[][] }> {
  const calls: string[][] = [];
  let inner: GitSpawner = spawnGitPlain;
  const spy: GitSpawner = (command, args, opts) => {
    if (args[0] === '-C') calls.push(args.slice(2));
    return inner(command, args, opts);
  };
  inner = useGitSpawner(spy);
  try {
    return { value: await fn(), calls };
  } finally {
    useGitSpawner(inner);
  }
}

/** The one listing of the files git stores re-encoded, by its pathspec. */
const encodingListings = (calls: readonly string[][]): number => calls.filter((c) => c.includes(':(exclude,attr:working-tree-encoding)')).length;

async function scan(root: string, scope: SecretScanScope, limits?: { maxFileBytes?: number }): Promise<GitleaksScanResult> {
  const reportDir = makeTempDir('secrets-reencoded-report-');
  return runGitleaksScan({ projectPath: root, reportDir, scope, env: process.env, signal: new AbortController().signal, ...(limits !== undefined ? { limits } : {}) });
}

const workingTree = (r: GitleaksScanResult): { status: string; reason: string } | undefined => {
  const t = r.tools_run.find((x) => x.name === 'gitleaks-working-tree');
  return t === undefined ? undefined : { status: t.status, reason: t.reason ?? '' };
};

function plugin(): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return { storage: new Storage(db), shell: null, scriptsDir: '.', progressNotifier: { send: () => {} } };
}

/** scan_secrets through its handler (what `/guardian-scan` and the CLI call), with `input`. */
async function scanSecrets(root: string, input: Record<string, unknown>): Promise<{ tools_run: Array<{ name: string; status: string; reason?: string }> }> {
  const tool = TOOLS.find((t) => t.name === 'scan_secrets');
  if (tool === undefined) throw new Error('scan_secrets is not registered');
  const r = await tool.handler({ project_path: root, force: true, ...input }, plugin());
  if (!r.ok) throw new Error(`scan_secrets failed: ${JSON.stringify(r.error)}`);
  return r as unknown as { tools_run: Array<{ name: string; status: string; reason?: string }> };
}

const NOTE = (files: string): string =>
  `file(s) git stores re-encoded (a working-tree-encoding over UTF-8 bytes: ${files}): read from the working tree as a checkout writes them; ` +
  'a secret their history held and HEAD no longer holds is read by no pass';

describe('encodedUnlikeHead (3.20.0): the tracked files git stores re-encoded from UTF-8 bytes', () => {
  it('L1 lists a UTF-8 file under UTF-16LE, and none of the files whose stored text is their real one', async () => {
    const root = newRepo('reencoded-listing-');
    const attributes = [DOC.trim(), '*.cfg text working-tree-encoding=ISO-8859-1', 'same.txt working-tree-encoding=UTF-8', 'unset.env -working-tree-encoding'];
    put(root, '.gitattributes', `${attributes.join('\n')}\n`);
    put(root, 'deploy.ps1', even('# deploy\nWrite-Host "deploy"\n'));
    put(root, 'genuine.ps1', genuine('Write-Host "genuine"\n'));
    put(root, 'gone.ps1', even('# deleted on disk\nWrite-Host "gone"\n'));
    put(root, 'app.cfg', '# app\nname = value\n');
    put(root, 'latin.cfg', Buffer.from(`# caf${String.fromCharCode(0xe9)}\nname = value\n`, 'latin1'));
    put(root, 'same.txt', 'declared UTF-8\n');
    put(root, 'plain.txt', 'no attribute\n');
    put(root, 'unset.env', 'unset\n');
    put(root, 'novalue.env', 'set with no value\n');
    put(root, 'sub/deep.ps1', even('# below a directory\nWrite-Host "deep"\n'));
    commit(root, 'base');
    // Set with no value (git refuses to add such a file: declared after the commit) converts nothing.
    put(root, '.gitattributes', `${[...attributes, 'novalue.env working-tree-encoding'].join('\n')}\n`);
    rmSync(join(root, 'gone.ps1'));
    // A checkout's CRLF line ends (core.autocrlf=true, Git for Windows' default): bytes the blob is, up to CRLF.
    put(root, 'app.cfg', '# app\r\nname = value\r\n');
    // Edited on disk, uncommitted, with no conversion: the uncommitted listing's, never this one's.
    for (const p of ['plain.txt', 'unset.env', 'novalue.env']) put(root, p, `${p} edited\n`);
    const { value, calls } = await recordGit(() => encodedUnlikeHead(root, 25 * 1024 * 1024));
    expect(value.sort()).toEqual(['deploy.ps1', 'sub/deep.ps1']);
    // One git call, whatever is declared: the ids are compared in Node.
    expect(calls.map((c) => c[0])).toEqual(['ls-files']);
  });

  it('L2 a file over the bound is listed unread (the copy names it); one git cannot list throws', async () => {
    const root = newRepo('reencoded-bound-');
    put(root, '.gitattributes', DOC);
    put(root, 'genuine.ps1', genuine('Write-Host "genuine, longer than the bound"\n'));
    put(root, 'small.ps1', even('# s\n'));
    commit(root, 'base');
    // genuine.ps1 is over 16 bytes: it cannot be told from a re-encoded one unread. small.ps1 is re-encoded.
    expect(await encodedUnlikeHead(root, 16)).toEqual(['genuine.ps1', 'small.ps1']);
    await expect(encodedUnlikeHead(makeTempDir('reencoded-norepo-'), 16)).rejects.toThrow(/git failed listing re-encoded files/);
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)('L3 a file it cannot read is listed unread (the copy names it)', async () => {
    const root = newRepo('reencoded-unreadable-');
    put(root, '.gitattributes', DOC);
    put(root, 'genuine.ps1', genuine('Write-Host "genuine"\n'));
    commit(root, 'base');
    chmodSync(join(root, 'genuine.ps1'), 0o000);
    try {
      expect(await encodedUnlikeHead(root, 1024)).toEqual(['genuine.ps1']);
    } finally {
      chmodSync(join(root, 'genuine.ps1'), 0o644);
    }
  });

  it.skipIf(!CAN_SYMLINK)('L4 a link is never read through', async () => {
    const root = newRepo('reencoded-link-');
    g(root, 'config', 'core.symlinks', 'true');
    put(root, '.gitattributes', DOC);
    put(root, 'target.txt', even('# a target\n'));
    symlinkSync('target.txt', join(root, 'link.ps1'));
    commit(root, 'base');
    expect(g(root, 'ls-files', '-s', 'link.ps1')).toMatch(/^120000 /);
    expect(await encodedUnlikeHead(root, 1024)).toEqual([]);
  });
});

describe('SX: which files each pass that reads the working tree copies', () => {
  it('P1 the project: every file git stores re-encoded, counted apart, named with the stated limit — one listing, no per-file call', async () => {
    const { root } = reencodedRepo('reencoded-project-');
    const { value: r, calls } = await recordGit(() => scan(root, { kind: 'project' }));
    expect(saw).toEqual([['deploy.ps1', 'old.ps1']]);
    expect(workingTree(r)).toEqual({ status: 'ok', reason: `working tree: 2 file(s) git stores re-encoded scanned; 2 ${NOTE('deploy.ps1, old.ps1')}` });
    expect(encodingListings(calls)).toBe(1);
  });

  it('P2 a review whose head is checked out: those the range changes only; the range diff asked only when one is listed', async () => {
    const { root, base, head } = reencodedRepo('reencoded-range-');
    const range = `${base}...${head}`;
    const listed = await recordGit(() => scan(root, { kind: 'range', base, head, workingTree: true }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(workingTree(listed.value)?.reason).toBe(`working tree: 1 file(s) git stores re-encoded scanned; 1 ${NOTE('deploy.ps1')}`);
    expect(encodingListings(listed.calls)).toBe(1);
    // The range's diff twice: the submodule gap's, and SX's (something was listed).
    expect(listed.calls.filter((c) => c.includes(range))).toHaveLength(2);
    // Nothing declared: the one listing, and no second range diff.
    const plain = newRepo('reencoded-range-plain-');
    put(plain, 'a.txt', 'a\n');
    const b = commit(plain, 'base');
    put(plain, 'b.txt', 'b\n');
    const h = commit(plain, 'b');
    const none = await recordGit(() => scan(plain, { kind: 'range', base: b, head: h, workingTree: true }));
    expect(encodingListings(none.calls)).toBe(1);
    expect(none.calls.filter((c) => c.includes(`${b}...${h}`))).toHaveLength(1);
    expect(workingTree(none.value)?.reason).toBe('no uncommitted or untracked files');
  });

  it('P3 a review whose head is not checked out reads no working tree: the stated limit', async () => {
    const { root, base, head } = reencodedRepo('reencoded-range-away-');
    const r = await scan(root, { kind: 'range', base, head });
    expect(saw).toEqual([]);
    expect(workingTree(r)).toBeUndefined();
  });

  it('P4 scope.diff.base and scope.since (a commit): the scope\'s re-encoded files, through scan_secrets', async () => {
    const { root, base } = reencodedRepo('reencoded-scoped-');
    const unpushed = await recordGit(() => scanSecrets(root, { scope: { diff: { base } } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(unpushed.value.tools_run.find((t) => t.name === 'gitleaks-working-tree')?.reason).toBe(
      `scope: 1 file(s) git stores re-encoded scanned, read from the working tree; 1 ${NOTE('deploy.ps1')}`,
    );
    expect(encodingListings(unpushed.calls)).toBe(1);
    saw = [];
    await scanSecrets(root, { scope: { since: base } });
    expect(saw).toEqual([['deploy.ps1']]);
  });

  it('P5 a scope with no history pass (paths, staged, every uncommitted change) reads its files from the working tree already: no listing', async () => {
    const { root } = reencodedRepo('reencoded-nohistory-');
    const paths = await recordGit(() => scanSecrets(root, { scope: { paths: ['deploy.ps1'] } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(paths.calls)).toBe(0);
    put(root, 'deploy.ps1', even('# deploy script, edited\nWrite-Host "deploy"\n'));
    g(root, 'add', 'deploy.ps1');
    saw = [];
    const staged = await recordGit(() => scanSecrets(root, { scope: { diff: { staged: true } } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(staged.calls)).toBe(0);
    saw = [];
    const uncommitted = await recordGit(() => scanSecrets(root, { scope: { diff: {} } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(uncommitted.calls)).toBe(0);
  });

  it('P6 a re-encoded file also edited is the uncommitted listing\'s: copied and counted once, the other one named', async () => {
    const { root } = reencodedRepo('reencoded-edited-');
    put(root, 'deploy.ps1', even('# deploy script, edited\nWrite-Host "deploy"\n'));
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['deploy.ps1', 'old.ps1']]);
    expect(workingTree(r)?.reason).toBe(`working tree: 1 uncommitted or untracked file(s) and 1 file(s) git stores re-encoded scanned; 1 ${NOTE('old.ps1')}`);
  });

  it('P7 over the copy\'s bound: listed unread, the copy names the gap', async () => {
    const { root } = reencodedRepo('reencoded-over-');
    const r = await scan(root, { kind: 'project' }, { maxFileBytes: 16 });
    expect(saw).toEqual([]);
    expect(workingTree(r)).toEqual({ status: 'failed', reason: `working tree: no file to scan; 3 file(s) not scanned: over 0 MB each; 3 ${NOTE('deploy.ps1, genuine.ps1, old.ps1')}` });
  });

  it('P8 a repository with no commits: no history to read a stored text, no listing', async () => {
    const root = newRepo('reencoded-nocommits-');
    put(root, '.gitattributes', DOC);
    put(root, 'deploy.ps1', even('# deploy\nWrite-Host "deploy"\n'));
    g(root, 'add', '-A');
    const { calls } = await recordGit(() => scan(root, { kind: 'project' }));
    expect(saw).toEqual([['.gitattributes', 'deploy.ps1']]);
    expect(encodingListings(calls)).toBe(0);
  });

  it('P9 nothing declared: the project pass adds the one listing and nothing else', async () => {
    const root = newRepo('reencoded-plain-');
    put(root, 'a.txt', 'a\n');
    commit(root, 'base');
    const { value: r, calls } = await recordGit(() => scan(root, { kind: 'project' }));
    expect(encodingListings(calls)).toBe(1);
    expect(workingTree(r)?.reason).toBe('no uncommitted or untracked files');
  });
});
