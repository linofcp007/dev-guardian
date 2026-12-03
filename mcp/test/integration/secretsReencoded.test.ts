/**
 * SX (3.20.0): the tracked files under a `working-tree-encoding` attribute, on real git with gitleaks faked at
 * `runProcess` — which files the working-tree copy holds in each pass that reads the project's working tree, the pass's
 * reason, its bounds, the git calls (the property is a count), and the working-tree items a history pass also reports
 * (the dedupe, on the real value reader `ci/secretValues.ts`). The real-gitleaks rows (the key found, or not, and once)
 * are `e2e/secretHistoryView.test.ts`.
 *
 * git converts such a file on its way in, and what it stores — what the history pass reads — can be another text than
 * the one a checkout writes back. `runners/git.ts#encodedTracked` lists them (whatever their bytes: fix round 1 of
 * 3.20.0 took the byte filter and the blob compare out); `runners/gitleaksScan.ts#encodedBeyond` joins them to each
 * pass: all of them for the project, those the range changes for a review whose head is checked out, those of the
 * scope's files for a scoped scan — however many (fix round 3 took the count bound out), none over the copy's size
 * bounds or not on disk: a note, in the reason and the run's `notes` (the CI gate's `coverage_notes`).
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

import { readInHistoryHunks } from '../../src/ci/historyHunks.js';
import type { PluginContext } from '../../src/context.js';
import { forgetGitConfigReads, spawnGitPlain, useGitSpawner, type GitSpawner } from '../../src/platform/gitSafety.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { encodedTracked } from '../../src/runners/git.js';
import { runGitleaksScan, type GitleaksScanResult, type SecretScanScope } from '../../src/runners/gitleaksScan.js';
import { runProcess, type ProcessRunOptions, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { Storage } from '../../src/storage/index.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import { TOOLS } from '../../src/tools/index.js';
import type { Finding } from '../../src/types.js';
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

/**
 * What the fake gitleaks reports: the commits' pass, the working-tree pass (the merges' pass reports none);
 * `historyFails`: the commits' pass logs "0 commits scanned" (a failed history pass).
 */
let reports: { history: unknown[]; working: unknown[]; historyFails?: boolean } = { history: [], working: [] };

/** gitleaks, faked: `reports`' items (none by default), the copy's files recorded, one commit "scanned". */
async function fakeGitleaks(opts: ProcessRunOptions): Promise<ProcessRunResult> {
  const a = opts.args ?? [];
  const report = a.find((x) => x.startsWith('--report-path='));
  const working = a.includes('--no-git');
  const merges = a.some((x) => x.startsWith('--log-opts=') && x.includes('--merges'));
  const items = working ? reports.working : merges ? [] : reports.history;
  if (report !== undefined) writeFileSync(report.slice('--report-path='.length), JSON.stringify(items));
  if (opts.command === 'gitleaks' && working && opts.cwd !== undefined) saw.push(listRel(opts.cwd));
  const scanned = !working && !merges && reports.historyFails === true ? 0 : 1;
  return { outcome: 'completed', exitCode: 0, stdout: '', stderr: `INF ${String(scanned)} commits scanned.`, truncated: false };
}

beforeEach(() => {
  saw = [];
  reports = { history: [], working: [] };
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

/** The one listing of the tracked files under a working-tree-encoding, by its pathspec. */
const encodingListings = (calls: readonly string[][]): number => calls.filter((c) => c.includes(':(exclude,attr:working-tree-encoding)')).length;

async function scan(
  root: string,
  scope: SecretScanScope,
  limits?: { maxFileBytes?: number; maxTotalBytes?: number },
  captureSecrets?: (rule: string) => boolean,
): Promise<GitleaksScanResult> {
  const reportDir = makeTempDir('secrets-reencoded-report-');
  return runGitleaksScan({
    projectPath: root,
    reportDir,
    scope,
    env: process.env,
    signal: new AbortController().signal,
    ...(limits !== undefined ? { limits } : {}),
    ...(captureSecrets !== undefined ? { captureSecrets } : {}),
  });
}

const workingTree = (r: GitleaksScanResult): { status: string; reason: string } | undefined => {
  const t = r.tools_run.find((x) => x.name === 'gitleaks-working-tree');
  return t === undefined ? undefined : { status: t.status, reason: t.reason ?? '' };
};
/** The working-tree run's `notes` (fix round 3, R3-SEC-05: what the CI gate prints in `coverage_notes`). */
const notesOf = (r: GitleaksScanResult): string[] | undefined => r.tools_run.find((x) => x.name === 'gitleaks-working-tree')?.notes;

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

/** The working-tree pass's clause naming the tracked files under a working-tree-encoding it read. */
const NOTE = (files: string): string =>
  `tracked file(s) under a working-tree-encoding attribute (${files}): also read from the working tree, as a checkout writes them; ` +
  'a secret one held in a commit and no longer holds may be read by no pass';
/** The note for declared files not on disk (fix round 2, R2-SEC-06). */
const notOnDisk = (n: number): string =>
  `${String(n)} tracked file(s) under a working-tree-encoding attribute not read from the working tree: not on disk ` +
  '(deleted, outside a sparse checkout, a link), so a key their HEAD copy holds is read by no pass';

describe('encodedTracked (3.20.0): the tracked files under a working-tree-encoding attribute', () => {
  it('L1 lists every index entry the attribute is set on, whatever its bytes or its blob; none it is not set on — one git call', async () => {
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
    // An executable one (a script committed from Linux, a +x file): mode 100755, listed too (R2-SEC-08, M1).
    put(root, 'run.ps1', even('# executable\nWrite-Host "run"\n'));
    chmodSync(join(root, 'run.ps1'), 0o755);
    g(root, 'add', '-A');
    g(root, 'update-index', '--chmod=+x', 'run.ps1');
    commit(root, 'base');
    expect(g(root, 'ls-files', '-s', 'run.ps1')).toMatch(/^100755 /);
    // Set with no value (git refuses to add such a file: declared after the commit) converts nothing.
    put(root, '.gitattributes', `${[...attributes, 'novalue.env working-tree-encoding'].join('\n')}\n`);
    // Still in the index, gone from disk: listed (the copy finds nothing to read).
    rmSync(join(root, 'gone.ps1'));
    // A checkout's CRLF line ends: listed all the same (no blob compare).
    put(root, 'app.cfg', '# app\r\nname = value\r\n');
    for (const p of ['plain.txt', 'unset.env', 'novalue.env']) put(root, p, `${p} edited\n`);
    const { value, calls } = await recordGit(() => encodedTracked(root));
    expect(value.sort()).toEqual(['app.cfg', 'deploy.ps1', 'genuine.ps1', 'gone.ps1', 'latin.cfg', 'run.ps1', 'same.txt', 'sub/deep.ps1']);
    expect(calls.map((c) => c[0])).toEqual(['ls-files']);
  });

  it('L2 git that cannot give the listing throws (a failed pass, never a shorter list)', async () => {
    await expect(encodedTracked(makeTempDir('reencoded-norepo-'))).rejects.toThrow(/git failed listing the files under a working-tree-encoding/);
  });

  it.skipIf(!CAN_SYMLINK)('L4 a link is not listed (git converts no link)', async () => {
    const root = newRepo('reencoded-link-');
    g(root, 'config', 'core.symlinks', 'true');
    put(root, '.gitattributes', DOC);
    put(root, 'target.txt', even('# a target\n'));
    symlinkSync('target.txt', join(root, 'link.ps1'));
    commit(root, 'base');
    expect(g(root, 'ls-files', '-s', 'link.ps1')).toMatch(/^120000 /);
    expect(await encodedTracked(root)).toEqual([]);
  });
});

describe('SX: which files each pass that reads the working tree copies', () => {
  it('P1 the project: every tracked file under the attribute, counted apart, named with the stated limit — one listing, no per-file call', async () => {
    const { root } = reencodedRepo('reencoded-project-');
    const { value: r, calls } = await recordGit(() => scan(root, { kind: 'project' }));
    expect(saw).toEqual([['deploy.ps1', 'genuine.ps1', 'old.ps1']]);
    expect(workingTree(r)).toEqual({ status: 'ok', reason: `working tree: 3 file(s) under a working-tree-encoding scanned; 3 ${NOTE('deploy.ps1, genuine.ps1, old.ps1')}` });
    expect(encodingListings(calls)).toBe(1);
    // No git call per declared file: the listing, then the project's own calls (none names a declared file).
    expect(calls.filter((c) => c.some((a) => /(?:deploy|genuine|old)\.ps1/.test(a)))).toEqual([]);
  });

  it('P2 a review whose head is checked out: those the range changes only; the range diff asked only when one is beyond', async () => {
    const { root, base, head } = reencodedRepo('reencoded-range-');
    const range = `${base}...${head}`;
    const listed = await recordGit(() => scan(root, { kind: 'range', base, head, workingTree: true }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(workingTree(listed.value)?.reason).toBe(`working tree: 1 file(s) under a working-tree-encoding scanned; 1 ${NOTE('deploy.ps1')}`);
    expect(encodingListings(listed.calls)).toBe(1);
    // The range's diff twice: the submodule gap's, and SX's (something was beyond).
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

  it("P4 scope.diff.base and scope.since (a commit): the scope's files under the attribute, through scan_secrets", async () => {
    const { root, base } = reencodedRepo('reencoded-scoped-');
    const unpushed = await recordGit(() => scanSecrets(root, { scope: { diff: { base } } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(unpushed.value.tools_run.find((t) => t.name === 'gitleaks-working-tree')?.reason).toBe(
      `scope: 1 file(s) under a working-tree-encoding scanned, read from the working tree; 1 ${NOTE('deploy.ps1')}`,
    );
    expect(encodingListings(unpushed.calls)).toBe(1);
    saw = [];
    await scanSecrets(root, { scope: { since: base } });
    expect(saw).toEqual([['deploy.ps1']]);
  });

  it('P5 a scope with no history pass (paths, staged, every uncommitted change) reads its own files only — one listing, for where a finding is', async () => {
    const { root } = reencodedRepo('reencoded-nohistory-');
    const paths = await recordGit(() => scanSecrets(root, { scope: { paths: ['deploy.ps1'] } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(paths.calls)).toBe(1);
    put(root, 'deploy.ps1', even('# deploy script, edited\nWrite-Host "deploy"\n'));
    g(root, 'add', 'deploy.ps1');
    saw = [];
    const staged = await recordGit(() => scanSecrets(root, { scope: { diff: { staged: true } } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(staged.calls)).toBe(1);
    saw = [];
    const uncommitted = await recordGit(() => scanSecrets(root, { scope: { diff: {} } }));
    expect(saw).toEqual([['deploy.ps1']]);
    expect(encodingListings(uncommitted.calls)).toBe(1);
  });

  it("P6 a declared file also edited is the uncommitted listing's: copied and counted once, the others named", async () => {
    const { root } = reencodedRepo('reencoded-edited-');
    put(root, 'deploy.ps1', even('# deploy script, edited\nWrite-Host "deploy"\n'));
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['deploy.ps1', 'genuine.ps1', 'old.ps1']]);
    expect(workingTree(r)?.reason).toBe(`working tree: 1 uncommitted or untracked file(s) and 2 file(s) under a working-tree-encoding scanned; 2 ${NOTE('genuine.ps1, old.ps1')}`);
  });

  it("P7 over the copy's size bound: a declared file is a note, never a gap (an uncommitted one stays a gap)", async () => {
    const { root } = reencodedRepo('reencoded-over-');
    // Every declared file over the bound: nothing to scan, skipped with the note — not failed, not missing.
    const r = await scan(root, { kind: 'project' }, { maxFileBytes: 16 });
    expect(saw).toEqual([]);
    const over = '3 tracked file(s) under a working-tree-encoding attribute not read from the working tree: over 0 MB each';
    expect(workingTree(r)).toEqual({ status: 'skipped', reason: `working tree: no file to scan; ${over}` });
    expect(r.missing_tools).toEqual([]);
    // Fix round 3 (R3-SEC-05): the note is the run's `notes` too, which the CI gate prints (a skipped run included).
    expect(notesOf(r)).toEqual([over]);
    // An untracked file over it beside them: its gap, as before; the declared ones still a note — a failed run's
    // reason is its gap's line already, so no `notes` (never said twice).
    put(root, 'new.txt', 'an untracked file longer than the bound\n');
    const both = await scan(root, { kind: 'project' }, { maxFileBytes: 16 });
    expect(workingTree(both)).toEqual({
      status: 'failed',
      reason: `working tree: no file to scan; 1 file(s) not scanned: over 0 MB each; ${over}`,
    });
    expect(notesOf(both)).toBeUndefined();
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

  // Fix round 3 (R3-SEC-01, the owner's ruling): no count bound. The 2,000-file bound of fix rounds 1 and 2 left a key
  // past it read by no pass on a push of several commits, a fast-forward or a pull-merge (coverage full, exit 0).
  it('P10 a push of several commits: the earlier commit\'s declared file is read like the others — nothing is keyed on the last commit', async () => {
    const { root } = reencodedRepo('reencoded-earlier-');
    put(root, 'README.md', 'readme, edited\n');
    commit(root, 'a trivial last commit');
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['deploy.ps1', 'genuine.ps1', 'old.ps1']]);
    expect(workingTree(r)).toEqual({ status: 'ok', reason: `working tree: 3 file(s) under a working-tree-encoding scanned; 3 ${NOTE('deploy.ps1, genuine.ps1, old.ps1')}` });
    expect(notesOf(r)).toBeUndefined();
  });

  // A COUNT (lesson 6): the reads a pass makes — every one of 2,001 declared files of a repository's first commit.
  it('P11 every declared file read, counted: all 2,001 of a first commit (no parent), no note', async () => {
    const root = newRepo('reencoded-count-');
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    for (let i = 0; i < 2001; i += 1) put(root, `c/${String(i).padStart(4, '0')}.cfg`, `n = ${String(i)}\n`);
    commit(root, 'base');
    const r = await scan(root, { kind: 'project' });
    expect(saw).toHaveLength(1);
    expect(saw[0]).toHaveLength(2001);
    expect(saw[0]?.at(-1)).toBe('c/2000.cfg');
    expect(workingTree(r)?.reason).toBe(`working tree: 2001 file(s) under a working-tree-encoding scanned; 2001 ${NOTE('c/0000.cfg, c/0001.cfg, c/0002.cfg and 1998 more')}`);
    expect(notesOf(r)).toBeUndefined();
  });

  // The reviewer's B4, counted: 2,001 unchanged declared files and the one a later commit adds — 2,002 read.
  it('P18 every declared file read, counted: 2,001 unchanged ones and the one the last commit adds (2,002)', async () => {
    const root = newRepo('reencoded-count-change-');
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    for (let i = 0; i < 2001; i += 1) put(root, `c/${String(i).padStart(4, '0')}.cfg`, `n = ${String(i)}\n`);
    commit(root, 'legacy tree');
    put(root, 'zz/new.cfg', 'n = new\n');
    commit(root, 'change');
    const r = await scan(root, { kind: 'project' });
    expect(saw).toHaveLength(1);
    expect(saw[0]).toHaveLength(2002);
    expect(saw[0]).toContain('zz/new.cfg');
    expect(saw[0]).toContain('c/2000.cfg');
    expect(workingTree(r)?.reason).toBe(`working tree: 2002 file(s) under a working-tree-encoding scanned; 2002 ${NOTE('c/0000.cfg, c/0001.cfg, c/0002.cfg and 1999 more')}`);
  });

  it("P16 a scope's files under the attribute: every one read", async () => {
    const { root, base, head } = reencodedRepo('reencoded-scope-unbounded-');
    const r = await scan(root, { kind: 'scoped', history: { base, head }, files: [], scopeFiles: ['deploy.ps1', 'genuine.ps1', 'old.ps1'] });
    expect(saw).toEqual([['deploy.ps1', 'genuine.ps1', 'old.ps1']]);
    expect(workingTree(r)?.reason).toBe(`scope: 3 file(s) under a working-tree-encoding scanned, read from the working tree; 3 ${NOTE('deploy.ps1, genuine.ps1, old.ps1')}`);
  });

  it("P17 a review range's files under the attribute: every one read", async () => {
    const root = newRepo('reencoded-range-unbounded-');
    put(root, '.gitattributes', DOC);
    put(root, 'README.md', 'readme\n');
    const base = commit(root, 'base');
    for (const n of ['a', 'b', 'c']) put(root, `${n}.ps1`, even(`# ${n}\n`));
    const head = commit(root, 'three scripts');
    const r = await scan(root, { kind: 'range', base, head, workingTree: true });
    expect(saw).toEqual([['a.ps1', 'b.ps1', 'c.ps1']]);
    expect(workingTree(r)?.reason).toBe(`working tree: 3 file(s) under a working-tree-encoding scanned; 3 ${NOTE('a.ps1, b.ps1, c.ps1')}`);
  });

  // A COUNT: the project pass asks git for no last commit's parent (fix round 3: nothing is keyed on it).
  it('P19 the project pass looks up no last commit', async () => {
    const { root } = reencodedRepo('reencoded-lookup-');
    const parentLookups = (calls: readonly string[][]): number => calls.filter((c) => c.some((a) => a.startsWith('HEAD^1'))).length;
    const { calls } = await recordGit(() => scan(root, { kind: 'project' }));
    expect(parentLookups(calls)).toBe(0);
  });

  // R2-SEC-06: a declared file not on disk as a regular file — deleted, outside a sparse checkout — is counted, never
  // skipped unsaid (the text its commits hold re-encoded is read by no pass).
  it('P21 a declared file deleted on disk, and one outside a sparse checkout: counted in a note', async () => {
    const { root } = reencodedRepo('reencoded-not-on-disk-');
    rmSync(join(root, 'deploy.ps1'));
    g(root, 'sparse-checkout', 'set', '--no-cone', '/*', '!/genuine.ps1');
    expect(g(root, 'ls-files', '-v', 'genuine.ps1')).toBe('S genuine.ps1');
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['old.ps1']]);
    expect(workingTree(r)).toEqual({ status: 'ok', reason: `working tree: 1 file(s) under a working-tree-encoding scanned; ${notOnDisk(2)}; 1 ${NOTE('old.ps1')}` });
    expect(r.missing_tools).toEqual([]);
    // Fix round 3 (R3-SEC-05): the run's `notes`, which the CI gate prints in `coverage_notes`.
    expect(notesOf(r)).toEqual([notOnDisk(2)]);
  });

  it.skipIf(!CAN_SYMLINK)('P21b a declared file replaced by a link is counted; an undeclared one is not', async () => {
    const { root } = reencodedRepo('reencoded-link-on-disk-');
    g(root, 'config', 'core.symlinks', 'true');
    put(root, 'elsewhere.txt', 'nothing\n');
    rmSync(join(root, 'deploy.ps1'));
    symlinkSync('elsewhere.txt', join(root, 'deploy.ps1'));
    rmSync(join(root, 'README.md'));
    symlinkSync('elsewhere.txt', join(root, 'README.md'));
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['elsewhere.txt', 'genuine.ps1', 'old.ps1']]);
    expect(workingTree(r)?.reason).toBe(
      `working tree: 1 uncommitted or untracked file(s) and 2 file(s) under a working-tree-encoding scanned; ${notOnDisk(1)}; 2 ${NOTE('genuine.ps1, old.ps1')}`,
    );
  });

  it("P12 a declared file the copy never reads (the root .guardian/'s output) is not read", async () => {
    const root = newRepo('reencoded-excluded-');
    put(root, '.gitattributes', DOC);
    put(root, '.guardian/reports/a.ps1', even('# generated\n'));
    put(root, 'z.ps1', even('# z\n'));
    commit(root, 'base');
    const r = await scan(root, { kind: 'project' });
    expect(saw).toEqual([['z.ps1']]);
    expect(workingTree(r)?.reason).toBe(`working tree: 1 file(s) under a working-tree-encoding scanned; 1 ${NOTE('z.ps1')}`);
  });

  it("P12b a commit-range scope whose one declared file is the root .guardian/'s output: nothing to read, no working-tree run", async () => {
    const root = newRepo('reencoded-excluded-scope-');
    put(root, '.gitattributes', DOC);
    const base = commit(root, 'base');
    put(root, '.guardian/reports/a.ps1', even('# generated\n'));
    const head = commit(root, 'generated');
    const r = await scan(root, { kind: 'scoped', history: { base, head }, files: [], scopeFiles: ['.guardian/reports/a.ps1'] });
    expect(saw).toEqual([]);
    expect(workingTree(r)).toBeUndefined();
  });

  it('P13 a scope that can read no file at all asks git for no listing', async () => {
    const { root, base, head } = reencodedRepo('reencoded-empty-scope-');
    const { value: r, calls } = await recordGit(() => scan(root, { kind: 'scoped', history: { base, head }, files: [], scopeFiles: [] }));
    expect(encodingListings(calls)).toBe(0);
    expect(workingTree(r)).toBeUndefined();
  });

  it("P14 past the copy's total: a declared file is a note, the uncommitted file before it still read", async () => {
    const { root } = reencodedRepo('reencoded-total-');
    put(root, 'new.txt', 'untracked\n');
    const r = await scan(root, { kind: 'project' }, { maxTotalBytes: 12 });
    expect(saw).toEqual([['new.txt']]);
    expect(workingTree(r)).toEqual({
      status: 'ok',
      reason:
        'working tree: 1 uncommitted or untracked file(s) scanned; ' +
        '3 tracked file(s) under a working-tree-encoding attribute not read from the working tree: over the 12-byte total',
    });
    expect(r.missing_tools).toEqual([]);
    expect(notesOf(r)).toEqual(['3 tracked file(s) under a working-tree-encoding attribute not read from the working tree: over the 12-byte total']);
  });

  it('P15 (R1-ENC-09) more than three read: the first three named, and how many more', async () => {
    const root = newRepo('reencoded-more-');
    put(root, '.gitattributes', DOC);
    for (const n of ['a', 'b', 'c', 'd', 'e']) put(root, `${n}.ps1`, even(`# ${n}\n`));
    commit(root, 'base');
    const r = await scan(root, { kind: 'project' });
    expect(workingTree(r)?.reason).toBe(`working tree: 5 file(s) under a working-tree-encoding scanned; 5 ${NOTE('a.ps1, b.ps1, c.ps1 and 2 more')}`);
  });
});

// R1-ENC-03: a working-tree finding of a declared file that a history pass of the same scan also reports — the same
// rule, file and secret, read back by `ci/secretValues.ts` (here its whole-line form: the fake's items carry no column)
// — is the history's, once. The fake reports `reports`' items; the values are the real files' and blobs' lines.
describe("SX: a declared file's working-tree finding the history also reports", () => {
  const RULE = 'generic-api-key';
  /** The two lines' values (fixtures: no provider's shape). */
  const FIRST = ['first', 'fixture', 'value'].join('-');
  const SECOND = ['second', 'fixture', 'value'].join('-');
  /** A committed declared file holding two lines a rule matches; the history reports the first at its commit. */
  function twoKeys(prefix: string): { root: string; commit: string } {
    const root = newRepo(prefix);
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(root, 'app.cfg', `# app\ntoken = ${FIRST}\ntoken = ${SECOND}\n`);
    return { root, commit: commit(root, 'base') };
  }
  const item = (file: string, line: number, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
    RuleID: RULE,
    Description: 'fixture',
    File: file,
    StartLine: line,
    EndLine: line,
    ...extra,
  });
  const parsed = (r: GitleaksScanResult): Array<[string | undefined, number | undefined, boolean]> =>
    r.parser_inputs
      .flatMap((p) => p.parser.parse(p.input, {}).findings)
      .map((f) => [f.file_path, f.line_start, /;commit=/.test(f.snippet ?? '')] as [string | undefined, number | undefined, boolean])
      .sort((a, b) => String(a).localeCompare(String(b)));

  it('V1 the same secret the history reports: the working-tree item leaves, the history finding stays; another line stays', async () => {
    const { root, commit: c } = twoKeys('reencoded-repeat-');
    reports = { history: [item('app.cfg', 2, { Commit: c })], working: [item('app.cfg', 2), item('app.cfg', 3)] };
    const r = await scan(root, { kind: 'project' });
    expect(parsed(r)).toEqual([
      ['app.cfg', 2, true],
      ['app.cfg', 3, false],
    ]);
  });

  // R2-SEC-08 (M2): the file is part of the key — one value committed in a.cfg, and in b.cfg's working tree, is two.
  it('V6 one value in two declared files (committed in a.cfg, in the working tree of b.cfg): both reported', async () => {
    const root = newRepo('reencoded-two-files-');
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(root, 'a.cfg', `# app\ntoken = ${FIRST}\n`);
    put(root, 'b.cfg', '# app\n');
    const c = commit(root, 'base');
    put(root, 'b.cfg', `# app\ntoken = ${FIRST}\n`);
    // The working-tree pass reads both (every declared file): a.cfg's item is the history's, b.cfg's is not.
    reports = { history: [item('a.cfg', 2, { Commit: c })], working: [item('a.cfg', 2), item('b.cfg', 2)] };
    const r = await scan(root, { kind: 'project' });
    expect(parsed(r)).toEqual([
      ['a.cfg', 2, true],
      ['b.cfg', 2, false],
    ]);
  });

  it('V2 a working-tree item whose value cannot be read is kept (never a silent drop)', async () => {
    const { root, commit: c } = twoKeys('reencoded-unread-');
    // Line 99 is past the file's end: no value.
    reports = { history: [item('app.cfg', 2, { Commit: c })], working: [item('app.cfg', 99)] };
    const r = await scan(root, { kind: 'project' });
    expect(parsed(r)).toEqual([
      ['app.cfg', 2, true],
      ['app.cfg', 99, false],
    ]);
  });

  it("V5 a scoped --since leaves a working-tree item to the scope's own history pass the same way", async () => {
    const { root, commit: c } = twoKeys('reencoded-repeat-scoped-');
    reports = { history: [item('app.cfg', 2, { Commit: c })], working: [item('app.cfg', 2), item('app.cfg', 3)] };
    const r = await scan(root, { kind: 'scoped', history: { logOpts: '--since=2000-01-01' }, files: [], scopeFiles: ['app.cfg'] });
    expect(parsed(r)).toEqual([
      ['app.cfg', 2, true],
      ['app.cfg', 3, false],
    ]);
  });

  it('V3 only a declared file: an edited undeclared file keeps both findings, as 3.19.0 (beside a declared one)', async () => {
    const root = newRepo('reencoded-undeclared-');
    // Something declared, so the dedupe runs: the undeclared file is still left alone.
    put(root, '.gitattributes', DOC);
    put(root, 'old.ps1', even('# old script\n'));
    put(root, 'plain.cfg', `# app\ntoken = ${FIRST}\n`);
    const c = commit(root, 'base');
    put(root, 'plain.cfg', `# app, edited\ntoken = ${FIRST}\n`);
    reports = { history: [item('plain.cfg', 2, { Commit: c })], working: [item('plain.cfg', 2)] };
    const r = await scan(root, { kind: 'project' });
    expect(parsed(r)).toEqual([
      ['plain.cfg', 2, false],
      ['plain.cfg', 2, true],
    ]);
  });

  it("V4 verify_live's captured values leave with their item (one per report item, in order)", async () => {
    const { root, commit: c } = twoKeys('reencoded-captured-');
    reports = {
      history: [item('app.cfg', 2, { Commit: c, Secret: FIRST })],
      working: [item('app.cfg', 2, { Secret: FIRST }), item('app.cfg', 3, { Secret: SECOND })],
    };
    const r = await scan(root, { kind: 'project' }, undefined, () => true);
    try {
      const working = r.parser_inputs.find((p) => p.parser.parse(p.input, {}).findings.some((f) => !/;commit=/.test(f.snippet ?? '')));
      expect(working).toBeDefined();
      if (working === undefined) return;
      expect(working.parser.parse(working.input, {}).findings.map((f) => f.line_start)).toEqual([3]);
      expect(r.captured?.get(working)).toEqual([SECOND]);
    } finally {
      r.captured?.clear();
    }
  });
});

/** A fixture value (no provider's shape). */
const HELD = ['held', 'fixture', 'value', '0001'].join('-');
/**
 * A gitleaks report item locating `secret` after `before` on line `line` of `bytes` (the file's bytes): its columns as
 * gitleaks counts them — in bytes, exact on a file's first line, one late on every other (it counts from the newline
 * before the line) — and its redacted match.
 */
function locatedItem(file: string, bytes: Buffer, line: number, before: string, secret: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  let start = 0;
  for (let at = 1; at < line; at += 1) start = bytes.indexOf(0x0a, start) + 1;
  const off = bytes.indexOf(Buffer.from(`${before}${secret}`, 'utf8'), start) - start;
  if (off < 0) throw new Error(`fixture: ${before}… is not on line ${String(line)}`);
  const length = Buffer.byteLength(`${before}${secret}`);
  const first = line === 1 ? 1 : 2;
  return { RuleID: 'generic-api-key', Description: 'fixture', File: file, StartLine: line, EndLine: line, StartColumn: off + first, EndColumn: off + first + length - 1, Match: `${before}REDACTED`, ...extra };
}
/** A report directory holding `items` as the working-tree pass's report. */
function reportWith(items: unknown[]): string {
  const dir = makeTempDir('hunks-report-');
  writeFileSync(join(dir, 'secrets-working-tree.json'), JSON.stringify(items));
  return dir;
}

// Under --baseline-ref the full-content step's one-line findings are dropped where the history pass read their line
// in a hunk (`ci/historyHunks.ts`). git stores a declared file converted, so its hunk can hold another text: a key on
// its first line, which blame finds in the commit, was dropped (B4r1, fix round 2: no such line read). Fix round 3
// (R3-SEC-02): read only where the hunk held the same secret — cut where the report locates it, from the bytes gitleaks
// counted — so a key the project accepted in the history (a commit allowlist) stays accepted, and B4r1 stays closed.
describe('readInHistoryHunks: a line of a tracked file under a working-tree-encoding is read only where its hunk held the secret', () => {
  const finding = (file: string, line: number): Finding => ({
    fingerprint: `${file}:${String(line)}`,
    tool: 'gitleaks',
    rule_id: 'generic-api-key',
    subcategory: 'secret',
    severity: 'high',
    category: 'security',
    title: 'fixture',
    file_path: file,
    line_start: line,
    line_end: line,
    snippet: 'rule=generic-api-key',
    fix_available: false,
  });
  /** A declared script and an undeclared file, each with a line 1, added by one commit. */
  function added(prefix: string): string {
    const root = newRepo(prefix);
    put(root, '.gitattributes', DOC);
    put(root, 'README.md', 'readme\n');
    commit(root, 'base');
    put(root, 'deploy.ps1', even('$apiToken = "line one"\nWrite-Host "deploy"\n'));
    put(root, 'plain.txt', 'token = line one\n');
    commit(root, 'add');
    return root;
  }

  it("H1 the declared file's line 1 is not read; the undeclared file's is (as before)", async () => {
    const root = added('hunks-declared-');
    const declared = finding('deploy.ps1', 1);
    const plain = finding('plain.txt', 1);
    expect([...(await readInHistoryHunks(root, [declared, plain]))]).toEqual([plain]);
  });

  it('H2 git failing to list the declared files: no line is read (every finding kept)', async () => {
    const root = added('hunks-unlisted-');
    let inner: GitSpawner = spawnGitPlain;
    // The listing alone made to fail (an unknown option): blame and the rest still answer.
    inner = useGitSpawner((command, args, opts) => {
      const at = args.indexOf('ls-files');
      const failing = at >= 0 && args.includes(':(exclude,attr:working-tree-encoding)');
      return inner(command, failing ? [...args.slice(0, at + 1), '--no-such-option', ...args.slice(at + 1)] : args, opts);
    });
    try {
      expect([...(await readInHistoryHunks(root, [finding('deploy.ps1', 1), finding('plain.txt', 1)]))]).toEqual([]);
    } finally {
      useGitSpawner(inner);
    }
  });

  it('H3 nothing to judge: no git call', async () => {
    const root = added('hunks-none-');
    const { value, calls } = await recordGit(() => readInHistoryHunks(root, []));
    expect([...value]).toEqual([]);
    expect(calls).toEqual([]);
  });

  /** A committed declared `.cfg` (ISO-8859-1) holding `text`. */
  function cfg(prefix: string, text: Buffer): string {
    const root = newRepo(prefix);
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(root, 'app.cfg', text);
    commit(root, 'the key');
    return root;
  }

  it("H4 a faithful declared file's line whose hunk held the secret: read; with no report locating it, not", async () => {
    const text = Buffer.from(`# app\ntoken = ${HELD}\n`);
    const root = cfg('hunks-held-', text);
    const f = finding('app.cfg', 2);
    const reportDirs = [reportWith([locatedItem('app.cfg', text, 2, 'token = ', HELD)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([f]);
    expect([...(await readInHistoryHunks(root, [f]))]).toEqual([]);
  });

  it('H1b an R1 line the report locates: its hunk (the UTF-8 script git stored as CJK) holds no secret — not read', async () => {
    const root = added('hunks-r1-');
    const bytes = even('$apiToken = "line one"\nWrite-Host "deploy"\n');
    const f = finding('deploy.ps1', 1);
    const reportDirs = [reportWith([locatedItem('deploy.ps1', bytes, 1, '$apiToken = "', 'line one')])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([]);
  });

  it('H7 two secrets matched on one line, the hunk holds one (SHIFT_JIS stores a backslash as a yen sign): not read', async () => {
    const root = newRepo('hunks-two-');
    put(root, '.gitattributes', '*.c text working-tree-encoding=SHIFT_JIS\n');
    const withBackslash = `aaaa${String.fromCharCode(92)}bbbb-fixture`;
    const plain = 'cccc-dddd-fixture';
    const bytes = Buffer.from(`/* cfg */\na = ${withBackslash} b = ${plain}\n`);
    put(root, 'cfg.c', bytes);
    commit(root, 'two');
    const f = finding('cfg.c', 2);
    const both = [reportWith([locatedItem('cfg.c', bytes, 2, 'a = ', withBackslash), locatedItem('cfg.c', bytes, 2, 'b = ', plain)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs: both }))]).toEqual([]);
    // The control: the one the hunk holds, alone, is read.
    const one = [reportWith([locatedItem('cfg.c', bytes, 2, 'b = ', plain)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs: one }))]).toEqual([f]);
  });

  it("H8 the file renamed since the key's commit: its hunk is read at blame's path", async () => {
    const text = Buffer.from(`# app\ntoken = ${HELD}\n`);
    const root = cfg('hunks-renamed-', text);
    mkdirSync(join(root, 'conf'), { recursive: true });
    g(root, 'mv', 'app.cfg', 'conf/app2.cfg');
    commit(root, 'move');
    const f = finding('conf/app2.cfg', 2);
    const reportDirs = [reportWith([locatedItem('conf/app2.cfg', text, 2, 'token = ', HELD)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([f]);
  });

  it("H9 the key moved down a line by a later commit: its hunk is blame's line of the key's commit", async () => {
    const root = cfg('hunks-moved-', Buffer.from(`# app\ntoken = ${HELD}\n`));
    const now = Buffer.from(`# app\n# a note\ntoken = ${HELD}\n`);
    put(root, 'app.cfg', now);
    commit(root, 'a line above');
    const f = finding('app.cfg', 3);
    const reportDirs = [reportWith([locatedItem('app.cfg', now, 3, 'token = ', HELD)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([f]);
  });

  it('H10 a Latin-1 line with an accent before the key: the secret is cut from the bytes gitleaks counted', async () => {
    const bytes = Buffer.from(`# app\n/* configura${String.fromCharCode(0xe7, 0xe3)}o */ token = ${HELD}\n`, 'latin1');
    const root = cfg('hunks-latin1-', bytes);
    const f = finding('app.cfg', 2);
    const reportDirs = [reportWith([locatedItem('app.cfg', bytes, 2, 'token = ', HELD)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([f]);
  });

  // 3.21.0: held is the stored line holding what the rule MATCHED, the secret in it — never the secret alone. A rule
  // whose match holds a non-ASCII character, in a file whose bytes its declaration does not hold (UTF-8 under
  // ISO-8859-1: git stores `ç` as `Ã§`), matched nothing in history although the stored line kept the ASCII key.
  const CEDILLA = String.fromCharCode(0xe7);
  /** {@link locatedItem} with what the match holds after the secret (`after`), counted in the columns too. */
  const locatedAround = (file: string, bytes: Buffer, line: number, before: string, secret: string, after: string): Record<string, unknown> => {
    const item = locatedItem(file, bytes, line, before, secret);
    const end = Number(item['EndColumn']) + Buffer.byteLength(after);
    return { ...item, EndColumn: end, Match: `${before}REDACTED${after}` };
  };

  it("H11 the match's part before the secret holds a character the stored text converted: not read (the history matched nothing)", async () => {
    const before = `senha_${CEDILLA} = `;
    const bytes = Buffer.from(`# app\n${before}${HELD}\n`, 'utf8');
    const root = cfg('hunks-match-before-', bytes);
    expect(g(root, 'cat-file', 'blob', 'HEAD:app.cfg')).toContain(`${HELD}`);
    const f = finding('app.cfg', 2);
    const reportDirs = [reportWith([locatedItem('app.cfg', bytes, 2, before, HELD)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([]);
  });

  it("H12 an unquoted key at a CRLF line end (the match took the CR): read — the CR comes off the match, the stored text has none", async () => {
    const bytes = Buffer.from(`# app\r\ntoken = ${HELD}\r\n`);
    const root = cfg('hunks-match-cr-', bytes);
    expect(g(root, 'cat-file', 'blob', 'HEAD:app.cfg')).toBe(`# app\ntoken = ${HELD}`);
    const f = finding('app.cfg', 2);
    const reportDirs = [reportWith([locatedAround('app.cfg', bytes, 2, 'token = ', HELD, '\r')])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([f]);
  });

  it("H13 the match's part after the secret holds a character the stored text converted: not read", async () => {
    const after = ` ${CEDILLA}`;
    const bytes = Buffer.from(`# app\ntoken = ${HELD}${after}\n`, 'utf8');
    const root = cfg('hunks-match-after-', bytes);
    const f = finding('app.cfg', 2);
    const reportDirs = [reportWith([locatedAround('app.cfg', bytes, 2, 'token = ', HELD, after)])];
    expect([...(await readInHistoryHunks(root, [f], { reportDirs }))]).toEqual([]);
  });
});

// Fix round 3 (R3-SEC-02): a working-tree finding of a declared file goes through the accepts the history pass applies —
// a `.gitleaksignore` history fingerprint (every scope), and, where the history pass read every commit (the project,
// no log_opts, the pass ok), a line whose hunk held the same secret, which that pass judged (a commit allowlist).
describe('SX: a working-tree finding the history pass accepted', () => {
  const at = (file: string, line: number, isHistory: boolean): [string, number, boolean] => [file, line, isHistory];
  const parsed = (r: GitleaksScanResult): Array<[string | undefined, number | undefined, boolean]> =>
    r.parser_inputs
      .flatMap((p) => p.parser.parse(p.input, {}).findings)
      .map((f) => [f.file_path, f.line_start, /;commit=/.test(f.snippet ?? '')] as [string | undefined, number | undefined, boolean]);
  const TEXT = Buffer.from(`# app\ntoken = ${HELD}\n`);
  /** A committed declared `.cfg` holding the key, and the fake's working-tree item locating it. */
  function accepted(prefix: string): { root: string; c1: string } {
    const root = newRepo(prefix);
    put(root, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(root, 'app.cfg', TEXT);
    const c1 = commit(root, 'the key');
    reports = { history: [], working: [locatedItem('app.cfg', TEXT, 2, 'token = ', HELD)] };
    return { root, c1 };
  }

  it('A1 the project: the history pass read the key in its hunk and reported nothing (an allowlist) — the item leaves', async () => {
    const { root } = accepted('accept-judged-');
    expect(parsed(await scan(root, { kind: 'project' }))).toEqual([]);
  });

  it('A2 the history pass failed: nothing judged it — the item stays', async () => {
    const { root } = accepted('accept-failed-');
    reports.historyFails = true;
    expect(parsed(await scan(root, { kind: 'project' }))).toEqual([at('app.cfg', 2, false)]);
  });

  it("A3 the project under log_opts: the history pass's walk is not every commit — the item stays", async () => {
    const { root } = accepted('accept-logopts-');
    expect(parsed(await scan(root, { kind: 'project', logOpts: '--since=2000-01-01' }))).toEqual([at('app.cfg', 2, false)]);
  });

  it('A4 a scoped --since: the item stays (its walk is the scope\'s); a history fingerprint of it accepts it', async () => {
    const { root, c1 } = accepted('accept-since-');
    const since = { kind: 'scoped', history: { logOpts: '--since=2000-01-01' }, files: [], scopeFiles: ['app.cfg'] } as const;
    expect(parsed(await scan(root, since))).toEqual([at('app.cfg', 2, false)]);
    put(root, '.gitleaksignore', `${c1}:app.cfg:generic-api-key:2\n`);
    expect(parsed(await scan(root, since))).toEqual([]);
  });

  it("A5 a review whose range starts after the key's commit, editing the file elsewhere: the item stays", async () => {
    const { root, c1 } = accepted('accept-range-');
    const now = Buffer.from(`# app, edited\ntoken = ${HELD}\n`);
    put(root, 'app.cfg', now);
    const head = commit(root, 'edit another line');
    reports.working = [locatedItem('app.cfg', now, 2, 'token = ', HELD)];
    expect(parsed(await scan(root, { kind: 'range', base: c1, head, workingTree: true }))).toEqual([at('app.cfg', 2, false)]);
  });
});
