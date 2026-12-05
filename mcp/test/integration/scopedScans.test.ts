/**
 * Scoped scans and `.guardianignore`, tool by tool, with every scanner mocked
 * at `runProcess` so the arguments each one would receive can be inspected.
 *
 * What these reproduce: the seven scoped commands (`guardian-diff`, `-file`,
 * `-branch`, `-since`, `-prepush`, `-incoming`, `-postinstall`) had no way to
 * ask a scan tool for less than a whole directory — a file path was
 * `not_a_directory` — so they ran whole-project scans; and a self-scan of
 * dev-guardian reported its own deliberately vulnerable fixtures.
 */

import { execa } from 'execa';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, sep } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

/** Real git repositories under a loaded suite: a file-level ceiling (see vitest.config.ts). */
vi.setConfig({ testTimeout: 120_000 });

vi.mock('../../src/runners/processRunner.js', () => ({ runProcess: vi.fn() }));
vi.mock('../../src/runners/shellRunner.js', () => ({ runShellScript: vi.fn() }));
vi.mock('../../src/tools/scanHelpers.js', async () => {
  const actual = await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>(
    '../../src/tools/scanHelpers.js',
  );
  return { ...actual, scannerAvailable: vi.fn() };
});

import { runProcess, type ProcessRunOptions, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import type { PluginContext } from '../../src/context.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import type { Finding, ToolRun } from '../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

afterAll(cleanupTempDirs);

const GITLEAKS = await isInstalled('gitleaks');

/** A 32-character token from a seed, with no provider's prefix: gitleaks' generic-api-key reads it. */
function token(seed: string): string {
  const alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const digest = createHash('sha256').update(`dg-scoped-${seed}`).digest();
  const s = Array.from({ length: 32 }, (_, i) => alphabet[(digest[i] ?? 0) % alphabet.length]).join('');
  return /[0-9]/.test(s) ? s : `${s.slice(0, 31)}7`;
}
beforeAll(async () => {
  await import('../../src/tools/scanSast.js');
  await import('../../src/tools/scanSecrets.js');
  await import('../../src/tools/bugHunt.js');
  await import('../../src/tools/qualityCheck.js');
  await import('../../src/tools/scanDeps.js');
  await import('../../src/tools/reviewPr.js');
});

type Call = ProcessRunOptions & { args: string[] };
let calls: Call[] = [];
/** What the fake gitleaks saw in its `-s .` directory, per call. */
let gitleaksSaw: string[][] = [];
let available: Set<string>;

function done(exitCode = 0, stderr = ''): ProcessRunResult {
  return { outcome: exitCode === 0 ? 'completed' : 'failed', exitCode, stdout: '', stderr, truncated: false };
}

function after(args: readonly string[], flag: string): string {
  return args[args.indexOf(flag) + 1] ?? '';
}

/** The explicit targets after `--`. */
function targets(args: readonly string[]): string[] {
  const i = args.indexOf('--');
  return i >= 0 ? args.slice(i + 1) : [];
}

function listRel(root: string, rel = ''): string[] {
  const out: string[] = [];
  for (const e of readdirSync(join(root, rel), { withFileTypes: true })) {
    const r = rel === '' ? e.name : `${rel}/${e.name}`;
    if (e.isDirectory()) out.push(...listRel(root, r));
    else out.push(r);
  }
  return out.sort();
}

/** One ERROR result per target, so every scanned file produces a finding. */
function semgrepReport(files: readonly string[]): string {
  return JSON.stringify({
    results: files.map((f) => ({
      check_id: 'test.rule',
      path: f,
      start: { line: 1, col: 1 },
      end: { line: 1, col: 2 },
      extra: { severity: 'ERROR', message: 'bad', lines: 'eval(x)' },
    })),
    errors: [],
    paths: { scanned: files },
  });
}

async function fake(opts: ProcessRunOptions): Promise<ProcessRunResult> {
  const call: Call = { ...opts, args: opts.args ?? [] };
  calls.push(call);
  const a = call.args;
  if (opts.command === 'semgrep') {
    const t = targets(a);
    writeFileSync(after(a, '--output'), semgrepReport(t.length > 0 ? t : ['whole.py']));
    return done(1);
  }
  if (opts.command === 'bandit') {
    // As Bandit writes it: one `metrics` entry per file it analysed.
    const metrics = Object.fromEntries(a.slice(a.indexOf('--') + 1).map((f) => [f, { loc: 1 }]));
    writeFileSync(after(a, '-o'), JSON.stringify({ results: [], errors: [], metrics }));
    return done(0);
  }
  if (opts.command === 'gitleaks') {
    const report = a.find((x) => x.startsWith('--report-path='));
    if (report) writeFileSync(report.slice('--report-path='.length), '[]');
    if (a.includes('--no-git') && opts.cwd !== undefined) gitleaksSaw.push(listRel(opts.cwd));
    return done(0, 'INF 1 commits scanned.');
  }
  if (opts.command === 'trivy') {
    writeFileSync(after(a, '--output'), JSON.stringify({ Results: [] }));
    return done(0);
  }
  if (opts.command === 'jscpd') {
    const dir = after(a, '--output');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'jscpd-report.json'), JSON.stringify({ statistics: { total: { lines: 10, duplicatedLines: 0 } }, duplicates: [] }));
    return done(0);
  }
  if (opts.command === 'ruff') {
    writeFileSync(after(a, '--output-file'), '[]');
    return done(0);
  }
  if (opts.command === 'radon') {
    writeFileSync(after(a, '-O'), '{}');
    return done(0);
  }
  return done(0);
}

beforeEach(() => {
  calls = [];
  gitleaksSaw = [];
  available = new Set(['semgrep', 'bandit', 'gitleaks', 'trivy', 'jscpd', 'ruff', 'radon', 'dotnet', 'docker']);
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockImplementation(async (name: string) => (available.has(name) ? `/fake/bin/${name}` : null));
  vi.mocked(runProcess).mockReset();
  vi.mocked(runProcess).mockImplementation(fake);
});

function plugin(project: string): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return { storage: new Storage(db), shell: null, scriptsDir: project, progressNotifier: { send: () => {} } };
}

interface ScanPayload {
  scan_id: string;
  coverage: string;
  tools_run: ToolRun[];
  missing_tools: string[];
  warnings: string[];
  top_findings: Finding[];
  findings_count_by_severity: Record<string, number>;
  scope?: Record<string, unknown>;
  exclusions?: Record<string, unknown>;
  package_filter?: Record<string, unknown>;
  nothing_in_scope?: boolean;
  cached?: boolean;
}

async function run(name: string, project: string, input: Record<string, unknown> = {}) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`${name} not registered`);
  const p = plugin(project);
  const r = await tool.handler({ project_path: project, force: true, ...input }, p);
  return { r, p };
}

async function ok(name: string, project: string, input: Record<string, unknown> = {}): Promise<ScanPayload> {
  const { r } = await run(name, project, input);
  if (!r.ok) throw new Error(`${name} failed: ${JSON.stringify(r.error)}`);
  return r as unknown as ScanPayload;
}

function write(dir: string, rel: string, content = 'eval(x)\n'): void {
  const abs = join(dir, rel);
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, content);
}

function project(prefix = 'scoped-'): string {
  return resolveProjectPath(makeTempDir(prefix)).path;
}

async function git(cwd: string, ...args: string[]): Promise<string> {
  return (await execa('git', args, { cwd })).stdout;
}

async function repo(files: Record<string, string>): Promise<string> {
  const dir = project('scoped-git-');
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

async function commitAll(dir: string): Promise<void> {
  await git(dir, 'add', '-A');
  await git(dir, 'commit', '-q', '-m', 'change');
}

const byCommand = (command: string): Call[] => calls.filter((c) => c.command === command);

// ---------------------------------------------------------------------------

describe('scan_sast — scope', () => {
  it('hands Semgrep and Bandit exactly the scoped files, as explicit targets after `--`', async () => {
    const dir = project();
    for (const f of ['src/a.py', 'src/sub dir/héllo.py', 'src/-dash.py', 'src/app.js', 'other/b.py']) write(dir, f);
    const r = await ok('scan_sast', dir, { scope: { paths: ['src'] } });

    const semgrep = byCommand('semgrep');
    expect(semgrep).toHaveLength(1);
    expect([...targets(semgrep[0]?.args ?? [])].sort()).toEqual(['src/-dash.py', 'src/a.py', 'src/app.js', 'src/sub dir/héllo.py']);
    expect(semgrep[0]?.args).not.toContain(dir);
    const bandit = byCommand('bandit');
    expect(bandit).toHaveLength(1);
    expect([...targets(bandit[0]?.args ?? [])].sort()).toEqual(['src/-dash.py', 'src/a.py', 'src/sub dir/héllo.py']);
    expect(bandit[0]?.args).not.toContain('-r');

    expect(r.coverage).toBe('full');
    expect(r.scope).toMatchObject({ kind: 'paths', files: 4 });
    expect(r.findings_count_by_severity.high).toBe(4);
  });

  // Review 3.0, wave 2 (a): Bandit given explicit files never looks for a
  // `.bandit` (it searches below directory targets only), so a scoped run
  // ignored the project's root one — the same a.py read 14 findings
  // whole-project and 9 scoped. A scoped run now gets the SAME `--ini` as a
  // whole-project run, and names the file the same way.
  it("hands a scoped Bandit the same --ini as a whole-project run: the project's root .bandit, named", async () => {
    const dir = project();
    write(dir, 'src/a.py');
    write(dir, '.bandit', '[bandit]\nskips: B101\n');
    write(dir, 'sub/.bandit', '[bandit]\nskips: B101,B602,B404\n');
    const whole = await ok('scan_sast', dir);
    const scoped = await ok('scan_sast', dir, { scope: { paths: ['src'] } });

    const [wholeCall, scopedCall] = byCommand('bandit');
    expect(after(wholeCall?.args ?? [], '--ini')).toBe(join(dir, '.bandit'));
    expect(after(scopedCall?.args ?? [], '--ini')).toBe(join(dir, '.bandit'));
    expect(targets(scopedCall?.args ?? [])).toEqual(['src/a.py']);

    const wholeRun = whole.tools_run.find((t) => t.name === 'bandit');
    const scopedRun = scoped.tools_run.find((t) => t.name === 'bandit');
    expect(scopedRun?.honoured_config).toEqual(['.bandit']);
    expect(scopedRun?.honoured_config).toEqual(wholeRun?.honoured_config);
    expect(scopedRun?.reason).toMatch(/honoured the project's \.bandit \(its skips and tests decide what is reported\)/);
  });

  // The CI gate's --rules-ref reads the project's configuration from a ref's
  // copy: the whole-project Bandit took the ref's .bandit, a scoped one the
  // scanned tree's — on a pull request, the pull request's own.
  it("a scoped Bandit under --rules-ref reads the ref's .bandit, as the whole-project run does", async () => {
    const dir = project();
    write(dir, 'src/a.py');
    write(dir, '.bandit', '[bandit]\nskips: B101,B602,B404\n');
    const ref = project('scoped-ref-');
    write(ref, '.bandit', '[bandit]\nskips: B101\n');
    const tool = TOOLS.find((t) => t.name === 'scan_sast');
    if (!tool) throw new Error('scan_sast not registered');
    const p: PluginContext = { ...plugin(dir), repoConfigFromRef: { root: ref, ref: 'origin/main', commit: 'a'.repeat(40) } };
    for (const scope of [undefined, { paths: ['src'] }]) {
      const r = await tool.handler({ project_path: dir, force: true, ...(scope !== undefined ? { scope } : {}) }, p);
      if (!r.ok) throw new Error(JSON.stringify(r.error));
    }
    const [wholeCall, scopedCall] = byCommand('bandit');
    expect(after(wholeCall?.args ?? [], '--ini')).toBe(join(ref, '.bandit'));
    expect(after(scopedCall?.args ?? [], '--ini')).toBe(join(ref, '.bandit'));
  });

  it('without a root .bandit, a scoped Bandit gets the neutral --ini too, and names nothing', async () => {
    const dir = project();
    write(dir, 'src/a.py');
    write(dir, 'src/.bandit', '[bandit]\nskips: B101,B602,B404\n');
    const scoped = await ok('scan_sast', dir, { scope: { paths: ['src/a.py'] } });
    const ini = after(byCommand('bandit')[0]?.args ?? [], '--ini');
    expect(ini).toMatch(/bandit-neutral\.ini$/);
    expect(ini.startsWith(dir)).toBe(true);
    expect(ini).not.toBe(join(dir, 'src', '.bandit'));
    expect(scoped.tools_run.find((t) => t.name === 'bandit')?.honoured_config).toBeUndefined();
  });

  it('a file as project_path is refused with the scoped call to make', async () => {
    const dir = project();
    write(dir, 'app.py');
    const { r } = await run('scan_sast', join(dir, 'app.py'));
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error('expected failure');
    expect(r.error.code).toBe('unsupported_target');
    expect(r.error.retry_with).toEqual({ project_path: dir, scope: { paths: ['app.py'] } });
    expect(calls).toHaveLength(0);
  });

  it('reports .NET build analysis as not applicable to a scope — never runs dotnet, never pretends', async () => {
    const dir = project();
    write(dir, 'App.csproj', '<Project Sdk="Microsoft.NET.Sdk"></Project>\n');
    write(dir, 'Program.cs', 'class P {}\n');
    const r = await ok('scan_sast', dir, { scope: { paths: ['Program.cs'] } });
    expect(byCommand('dotnet')).toHaveLength(0);
    const entry = r.tools_run.find((t) => t.name === 'dotnet-analyzers');
    expect(entry?.status).toBe('skipped');
    expect(entry?.reason).toMatch(/project-level/);
    // A C# file in scope that the analyzers did not see is a gap.
    expect(r.missing_tools).toContain('dotnet-analyzers');
    expect(r.coverage).toBe('partial');
  });

  it('without Semgrep on PATH, a scoped scan is a named gap — the Docker fallback takes no file list', async () => {
    available.delete('semgrep');
    const dir = project();
    write(dir, 'a.py');
    const r = await ok('scan_sast', dir, { scope: { paths: ['a.py'] } });
    expect(byCommand('docker')).toHaveLength(0);
    const entry = r.tools_run.find((t) => t.name === 'semgrep');
    expect(entry?.status).toBe('skipped');
    expect(r.missing_tools).toContain('semgrep');
  });

  it('an empty change set runs nothing, says so, is coverage none — never a clean result — and is never served from the cache', async () => {
    const dir = await repo({ 'a.py': 'x = 1\n' });
    const tool = TOOLS.find((t) => t.name === 'scan_sast');
    if (!tool) throw new Error('scan_sast not registered');
    const p = plugin(dir);
    const first = await tool.handler({ project_path: dir, scope: { diff: {} } }, p);
    if (!first.ok) throw new Error(JSON.stringify(first.error));
    const r = first as unknown as ScanPayload;
    expect(byCommand('semgrep')).toHaveLength(0);
    expect(r.tools_run.find((t) => t.name === 'semgrep')?.reason).toMatch(/no file/);
    expect(r.coverage).toBe('none');
    expect(r.nothing_in_scope).toBe(true);
    expect(r.warnings.some((w) => w.includes('nothing was scanned'))).toBe(true);
    const again = await tool.handler({ project_path: dir, scope: { diff: {} } }, p);
    if (!again.ok) throw new Error(JSON.stringify(again.error));
    expect((again as unknown as ScanPayload).cached).toBeUndefined();
  });

  it.each(['bug_hunt', 'quality_check', 'scan_secrets'])('%s: an empty change set is coverage none too', async (name) => {
    const dir = await repo({ 'a.py': 'x = 1\n' });
    const r = await ok(name, dir, { scope: { diff: {} } });
    expect(r.coverage).toBe('none');
    expect(r.nothing_in_scope).toBe(true);
  });

  it('refuses a scope path that runs through a link out of the project, before any scanner runs', async () => {
    const outside = makeTempDir('scoped-outside-');
    write(outside, 'secret.py');
    const dir = project();
    write(dir, 'a.py');
    symlinkSync(outside, join(dir, 'link'), 'junction');
    const { r } = await run('scan_sast', dir, { scope: { paths: ['link/secret.py'] }, auto_fix: true, allow_dirty: true });
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error('expected failure');
    expect(r.error.code).toBe('unsupported_target');
    expect(calls).toHaveLength(0);
  });

  it('scope.diff scans the uncommitted files only', async () => {
    const dir = await repo({ 'a.py': 'x = 1\n', 'b.py': 'y = 1\n' });
    write(dir, 'b.py', 'eval(y)\n');
    write(dir, 'new.py');
    await ok('scan_sast', dir, { scope: { diff: {} } });
    expect(targets(byCommand('semgrep')[0]?.args ?? [])).toEqual(['b.py', 'new.py']);
  });
});

describe('scan_sast — .guardianignore', () => {
  it('passes the excluded paths to Semgrep (--exclude) and Bandit (-x), and drops what they would still report', async () => {
    const dir = project();
    write(dir, '.guardianignore', 'mcp/test/fixtures/\n');
    write(dir, 'mcp/test/fixtures/vuln.py');
    write(dir, 'app.py');
    const r = await ok('scan_sast', dir);
    const semgrep = byCommand('semgrep')[0]?.args ?? [];
    expect(semgrep).toContain('--exclude=/mcp/test/fixtures');
    const bandit = byCommand('bandit')[0]?.args ?? [];
    expect(after(bandit, '-x').split(',')).toContain(`${join(dir, 'mcp', 'test', 'fixtures')}${sep}`);
    expect(r.exclusions).toEqual({ file: '.guardianignore', patterns: 1, excluded_files: 1, findings_excluded: 0 });
  });
});

describe('scan_secrets — scope', () => {
  it('scope.paths: gitleaks reads a copy holding exactly those files, and no history', async () => {
    const dir = await repo({ 'a.env': 'k=1\n', 'src/b.env': 'k=2\n', 'other/c.env': 'k=3\n' });
    const r = await ok('scan_secrets', dir, { scope: { paths: ['src', 'a.env'] } });
    const leaks = byCommand('gitleaks');
    expect(leaks).toHaveLength(1);
    expect(leaks[0]?.args).toContain('--no-git');
    expect(gitleaksSaw[0]).toEqual(['a.env', 'src/b.env']);
    expect(leaks.some((c) => c.args.some((x) => x.startsWith('--log-opts')))).toBe(false);
    expect(r.scope).toMatchObject({ kind: 'paths', files: 2 });
  });

  it('scope.diff.base: exactly the range for history, no working-tree pass', async () => {
    const dir = await repo({ 'a.env': 'k=1\n' });
    const base = (await git(dir, 'rev-parse', 'HEAD')).trim();
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'b.env', 'k=2\n');
    await commitAll(dir);
    const head = (await git(dir, 'rev-parse', 'HEAD')).trim();
    write(dir, 'untracked.env', 'k=3\n');
    await ok('scan_secrets', dir, { scope: { diff: { base: 'main' } } });
    const leaks = byCommand('gitleaks');
    expect(leaks).toHaveLength(1);
    expect(leaks[0]?.args).toContain(`--log-opts=${base}..${head}`);
    expect(leaks[0]?.args).not.toContain('--no-git');
  });

  it('a range whose files were all deleted still read its history: not "nothing scanned", not coverage none', async () => {
    const dir = await repo({ 'a.env': 'k=1\n' });
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'leak.env', 'k=2\n');
    await commitAll(dir);
    rmSync(join(dir, 'leak.env'));
    await commitAll(dir);
    const r = await ok('scan_secrets', dir, { scope: { diff: { base: 'main' } } });
    expect(byCommand('gitleaks')).toHaveLength(1);
    expect(r.scope).toMatchObject({ files: 0 });
    expect(r.coverage).toBe('full');
    expect(r.nothing_in_scope).toBeUndefined();
    expect(r.warnings.some((w) => w.includes('nothing was scanned'))).toBe(false);
  });

  it('scope.since as a date narrows history with --since', async () => {
    const dir = await repo({ 'a.env': 'k=1\n' });
    await ok('scan_secrets', dir, { scope: { since: '2000-01-01' } });
    const leaks = byCommand('gitleaks');
    expect(leaks.map((c) => c.args.find((x) => x.startsWith('--log-opts=')))).toEqual(['--log-opts=--since=2000-01-01']);
  });

  it('scope.diff {} is the working-tree pass over the uncommitted files', async () => {
    const dir = await repo({ 'a.env': 'k=1\n', 'b.env': 'k=2\n' });
    write(dir, 'b.env', 'k=22\n');
    write(dir, 'new.env', 'k=3\n');
    await ok('scan_secrets', dir, { scope: { diff: {} } });
    expect(byCommand('gitleaks')).toHaveLength(1);
    expect(gitleaksSaw[0]).toEqual(['b.env', 'new.env']);
  });

  // The scanners read the working tree, and `staged` took only the file list
  // from the index: a key staged with `git add`, then deleted unstaged, read
  // clean while the commit carried it. The files whose working-tree content
  // is not what is staged are a named gap, never a clean `full`.
  it('scope.diff.staged: a staged file with unstaged changes on top is a named gap', async () => {
    const dir = await repo({ 'a.env': 'k=1\n', 'b.env': 'k=2\n' });
    write(dir, 'a.env', 'k=1\nGITHUB_TOKEN=ghp_000000000000000000000000000000000000\n');
    write(dir, 'c.env', 'k=3\n');
    write(dir, 'd.env', 'GITHUB_TOKEN=ghp_000000000000000000000000000000000000\n');
    await git(dir, 'add', 'a.env', 'c.env', 'd.env');
    write(dir, 'a.env', 'k=1\n');
    rmSync(join(dir, 'd.env'));
    const r = await ok('scan_secrets', dir, { scope: { diff: { staged: true } } });
    expect(gitleaksSaw[0]).toEqual(['a.env', 'c.env']);
    expect(r.coverage).toBe('partial');
    const gap = r.tools_run.find((t) => t.name === 'staged-content');
    expect(gap).toMatchObject({ status: 'failed' });
    // Changed since `git add`, or deleted (nothing on disk was read at all).
    expect(gap?.reason).toContain('(a.env, d.env)');
    expect(gap?.reason).not.toContain('c.env');
    // Review 2 of 3.20.0, R2-DGW-06: a flagged file takes neither a re-add nor a stash — its way out clears the flag first.
    expect(gap?.reason).toContain(
      'for one git is told to assume unchanged or to skip, clear the flag first (git update-index --no-assume-unchanged / --no-skip-worktree <file>, ' +
        'and git config core.ignoreStat false where it is set), then git add it',
    );
    expect(r.missing_tools).toContain('staged-content');
  });

  it('scope.diff.staged: nothing unstaged on top of the staged files, no gap', async () => {
    const dir = await repo({ 'a.env': 'k=1\n', 'b.env': 'k=2\n' });
    write(dir, 'a.env', 'k=11\n');
    await git(dir, 'add', 'a.env');
    write(dir, 'b.env', 'k=22\n');
    const r = await ok('scan_secrets', dir, { scope: { diff: { staged: true } } });
    expect(gitleaksSaw[0]).toEqual(['a.env']);
    expect(r.coverage).toBe('full');
    expect(r.tools_run.some((t) => t.name === 'staged-content')).toBe(false);
  });

  // 3.22.0: a link turned into a regular file holding a key and staged — a type change (T) — was read by no staged
  // scan (the scope held no file, the working-tree pass was skipped). The REAL gitleaks for the row (the runner and the
  // lookup unmocked; missing, it skips — `GUARDIAN_REQUIRE_GITLEAKS=1` makes it a failure). git is isolated, the key a
  // 32-character token with no provider prefix, the link made in the index (no privilege needed).
  it.skipIf(!GITLEAKS && process.env['GUARDIAN_REQUIRE_GITLEAKS'] !== '1')(
    'scope.diff.staged: a link turned into a file holding a key and staged is read — real gitleaks, one finding, no gap',
    async () => {
      const home = makeTempDir('scoped-git-home-');
      writeFileSync(join(home, 'empty.gitconfig'), '');
      for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
      for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: join(home, 'empty.gitconfig'), GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
      const runner = await vi.importActual<typeof import('../../src/runners/processRunner.js')>('../../src/runners/processRunner.js');
      const helpers = await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>('../../src/tools/scanHelpers.js');
      vi.mocked(runProcess).mockImplementation(runner.runProcess);
      vi.mocked(scannerAvailable).mockImplementation(helpers.scannerAvailable);
      try {
        const dir = await repo({ 'README.md': '# x\n' });
        const target = (await execa('git', ['hash-object', '-w', '--stdin'], { cwd: dir, input: 'shared/app.env' })).stdout.trim();
        await git(dir, 'update-index', '--add', '--cacheinfo', `120000,${target},app.env`);
        await git(dir, 'commit', '-q', '-m', 'a link');
        await git(dir, 'update-index', '--force-remove', 'app.env');
        write(dir, 'app.env', `API_TOKEN="${token('staged-type-change')}"\n`);
        await git(dir, 'add', 'app.env');
        expect(await git(dir, 'diff', '--cached', '--name-status', '--no-renames', 'HEAD')).toBe('T\tapp.env');
        const r = await ok('scan_secrets', dir, { scope: { diff: { staged: true } } });
        expect(r.top_findings.map((f) => [f.rule_id, f.file_path, f.line_start])).toEqual([['generic-api-key', 'app.env', 1]]);
        expect(r.tools_run.some((t) => t.name === 'staged-content')).toBe(false);
      } finally {
        vi.unstubAllEnvs();
      }
    },
  );

  // Review 1 of 3.20.0, R1-WTA-02: under core.ignoreStat every `git add` flags the staged entry, and a staged file over
  // the 25 MiB read bound was named in the staged-content gap unread — on every staged scan. It is not compared: the
  // scan's warning says how many, never the gap. git is isolated for the row (an empty global configuration).
  it('scope.diff.staged under core.ignoreStat: a staged 26 MiB file is not called changed — a warning counts it, no gap', async () => {
    const home = makeTempDir('scoped-git-home-');
    writeFileSync(join(home, 'empty.gitconfig'), '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: join(home, 'empty.gitconfig'), GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
    try {
      const dir = await repo({ 'a.env': 'k=1\n' });
      await git(dir, 'config', 'core.ignoreStat', 'true');
      writeFileSync(join(dir, 'big.bin'), Buffer.alloc(26 * 1024 * 1024, 0x61));
      write(dir, 'b.env', 'k=2\n');
      await git(dir, 'add', 'big.bin', 'b.env');
      expect(await git(dir, 'ls-files', '-v', 'big.bin', 'b.env')).toBe('h b.env\nh big.bin');
      const r = await ok('scan_secrets', dir, { scope: { diff: { staged: true } } });
      expect(r.tools_run.some((t) => t.name === 'staged-content')).toBe(false);
      expect(r.warnings).toContain(
        '1 staged file(s) git is told to assume unchanged or to skip (assume-unchanged, skip-worktree, core.ignoreStat) are over 25 MiB and were not compared with their staged copy: a change made to them since git add is not named in the staged-content gap.',
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('scope and log_opts together are refused', async () => {
    const dir = await repo({ 'a.env': 'k=1\n' });
    const { r } = await run('scan_secrets', dir, { scope: { paths: ['a.env'] }, log_opts: '--all' });
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error('expected failure');
    expect(r.error.code).toBe('unsupported_target');
    expect(calls).toHaveLength(0);
  });
});

describe('bug_hunt — scope', () => {
  it('runs its packs over exactly the scoped files', async () => {
    const dir = project();
    write(dir, 'src/a.py');
    write(dir, 'lib/b.py');
    const r = await ok('bug_hunt', dir, { scope: { paths: ['src/a.py'] } });
    const semgrep = byCommand('semgrep');
    expect(semgrep).toHaveLength(1);
    expect(targets(semgrep[0]?.args ?? [])).toEqual(['src/a.py']);
    expect(semgrep[0]?.args.some((x) => x.startsWith('--config='))).toBe(true);
    expect(r.scope).toMatchObject({ files: 1 });
    expect(r.top_findings.every((f) => f.category === 'bug')).toBe(true);
  });

  // Follow-up X1: a batch Semgrep only partly parsed is partial coverage —
  // the shared judge's verdict — not a failed bug hunt.
  it('a file Semgrep only partly parsed: ok, listed missing, the file named', async () => {
    const dir = project();
    write(dir, 'src/a.php');
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const call: Call = { ...opts, args: opts.args ?? [] };
      calls.push(call);
      if (opts.command !== 'semgrep') return done(0);
      writeFileSync(
        after(call.args, '--output'),
        JSON.stringify({
          results: [],
          errors: [{ level: 'warn', type: ['PartialParsing', []], message: 'Syntax error at line src/a.php:2', path: 'src/a.php' }],
          paths: { scanned: ['src/a.php'] },
        }),
      );
      return done(0);
    });
    const r = await ok('bug_hunt', dir, { scope: { paths: ['src/a.php'] } });
    const entry = r.tools_run.find((t) => t.name === 'semgrep') as
      | { status: string; reason?: string; partially_parsed?: Array<{ file: string }> }
      | undefined;
    expect(entry?.status).toBe('ok');
    expect(entry?.reason).toMatch(/only partly parsed/);
    expect(entry?.partially_parsed?.map((p) => p.file)).toEqual(['src/a.php']);
    expect(r.missing_tools).toContain('semgrep');
  });

  it('re-runs the surviving packs over the scoped files when a registry pack is gone, and names the gap', async () => {
    const dir = project();
    write(dir, 'a.py');
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const call: Call = { ...opts, args: opts.args ?? [] };
      calls.push(call);
      if (opts.command !== 'semgrep') return done(0);
      const out = after(call.args, '--output');
      if (call.args.includes('--config=p/r2c-bug-scan')) {
        writeFileSync(
          out,
          JSON.stringify({
            results: [],
            errors: [{ type: 'SemgrepError', message: 'Failed to download configuration from https://semgrep.dev/c/p/r2c-bug-scan HTTP 404.' }],
            paths: { scanned: [] },
          }),
        );
        return done(7);
      }
      writeFileSync(out, semgrepReport(targets(call.args)));
      return done(1);
    });
    const r = await ok('bug_hunt', dir, { scope: { paths: ['a.py'] } });
    const semgrep = byCommand('semgrep');
    expect(semgrep).toHaveLength(2);
    expect(semgrep[1]?.args).not.toContain('--config=p/r2c-bug-scan');
    expect(targets(semgrep[1]?.args ?? [])).toEqual(['a.py']);
    const entry = r.tools_run.find((t) => t.name === 'semgrep');
    expect(entry?.status).toBe('ok');
    expect(entry?.reason).toMatch(/p\/r2c-bug-scan/);
    expect(r.missing_tools).toContain('semgrep');
    expect(r.findings_count_by_severity.high).toBe(1);
  });

  it('passes .guardianignore to Semgrep on a whole-project run', async () => {
    const dir = project();
    write(dir, '.guardianignore', 'fixtures/\n');
    write(dir, 'fixtures/x.py');
    write(dir, 'a.py');
    await ok('bug_hunt', dir);
    expect(byCommand('semgrep')[0]?.args).toContain('--exclude=/fixtures');
  });
});

describe('quality_check — scope', () => {
  it('hands jscpd the scoped files and ruff/radon the scoped Python files; budgets are project-level', async () => {
    const dir = project();
    write(dir, 'src/a.py', 'x = 1\n');
    write(dir, 'src/b.ts', 'let x = 1\n');
    write(dir, 'other/c.py', 'y = 1\n');
    write(dir, '.guardian/budgets.yml', 'quality:\n  duplication_pct: 5\n');
    const r = await ok('quality_check', dir, { scope: { paths: ['src'] } });
    expect(targets(byCommand('jscpd')[0]?.args ?? []).sort()).toEqual(['src/a.py', 'src/b.ts']);
    expect(targets(byCommand('ruff')[0]?.args ?? [])).toEqual(['src/a.py']);
    expect(targets(byCommand('radon')[0]?.args ?? [])).toEqual(['src/a.py']);
    const budgets = r.tools_run.find((t) => t.name === 'budgets');
    expect(budgets?.status).toBe('skipped');
    expect(budgets?.reason).toMatch(/project-level/);
    expect(r.scope).toMatchObject({ files: 2 });
  });
});

describe('scan_deps — packages and .guardianignore', () => {
  function trivyWith(vulns: Array<{ id: string; pkg: string; target: string }>): void {
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const call: Call = { ...opts, args: opts.args ?? [] };
      calls.push(call);
      if (opts.command !== 'trivy') return done(0);
      const byTarget = new Map<string, Array<Record<string, string>>>();
      for (const v of vulns) {
        const list = byTarget.get(v.target) ?? [];
        list.push({ VulnerabilityID: v.id, PkgName: v.pkg, InstalledVersion: '1.0.0', FixedVersion: '1.0.1', Severity: 'HIGH' });
        byTarget.set(v.target, list);
      }
      writeFileSync(
        after(call.args, '--output'),
        JSON.stringify({ Results: [...byTarget].map(([Target, Vulnerabilities]) => ({ Target, Type: 'npm', Vulnerabilities })) }),
      );
      return done(0);
    });
  }

  it('`packages` narrows the response, never the stored scan, and names requested packages it did not find', async () => {
    const dir = project();
    write(dir, 'package-lock.json', '{}\n');
    trivyWith([
      { id: 'CVE-1', pkg: 'lodash', target: 'package-lock.json' },
      { id: 'CVE-2', pkg: 'minimist', target: 'package-lock.json' },
    ]);
    const { r, p } = await run('scan_deps', dir, { packages: ['lodash', 'left-pad'] });
    if (!r.ok) throw new Error(JSON.stringify(r.error));
    const res = r as unknown as ScanPayload;
    expect(res.top_findings.map((f) => f.rule_id)).toEqual(['CVE-1']);
    expect(res.package_filter).toMatchObject({ packages: ['lodash', 'left-pad'], withheld: 1, not_found: ['left-pad'] });
    expect(p.storage.findings.listByScan(res.scan_id)).toHaveLength(2);
  });

  it('skips excluded manifests natively and keeps their CVEs out of the stored scan', async () => {
    const dir = project();
    write(dir, '.guardianignore', 'mcp/test/fixtures/\n');
    write(dir, 'package-lock.json', '{}\n');
    write(dir, 'mcp/test/fixtures/deps/package-lock.json', '{}\n');
    trivyWith([
      { id: 'CVE-1', pkg: 'lodash', target: 'package-lock.json' },
      { id: 'CVE-9', pkg: 'evil', target: 'mcp/test/fixtures/deps/package-lock.json' },
    ]);
    const { r, p } = await run('scan_deps', dir);
    if (!r.ok) throw new Error(JSON.stringify(r.error));
    const res = r as unknown as ScanPayload;
    const trivy = byCommand('trivy')[0]?.args ?? [];
    expect(after(trivy, '--skip-dirs')).toBe(join(dir, 'mcp', 'test', 'fixtures'));
    expect(p.storage.findings.listByScan(res.scan_id).map((f) => f.rule_id)).toEqual(['CVE-1']);
    expect(p.storage.cves.listActive(res.scan_id).map((c) => c.cve_id)).toEqual(['CVE-1']);
    expect(res.exclusions).toMatchObject({ findings_excluded: 1 });
  });
});

describe('review_pr — a diff that edits .guardianignore', () => {
  it('warns: the pull request changes what every scan of the project leaves out — also on a cache hit', async () => {
    const dir = await repo({ 'a.py': 'x = 1\n', '.guardianignore': 'fixtures/\n' });
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, '.guardianignore', 'fixtures/\nsrc/\n');
    write(dir, 'src/b.py', 'eval(x)\n');
    await commitAll(dir);
    const tool = TOOLS.find((t) => t.name === 'review_pr');
    if (!tool) throw new Error('review_pr not registered');
    const p = plugin(dir);
    for (const attempt of ['fresh', 'cached']) {
      const r = await tool.handler({ project_path: dir, base_ref: 'main' }, p);
      if (!r.ok) throw new Error(JSON.stringify(r.error));
      const res = r as unknown as ScanPayload;
      expect(res.cached === true, attempt).toBe(attempt === 'cached');
      expect(res.warnings.some((w) => w.includes('.guardianignore') && w.includes('This diff')), JSON.stringify(res.warnings)).toBe(true);
    }
  });

  it('says nothing when the diff leaves it alone', async () => {
    const dir = await repo({ 'a.py': 'x = 1\n', '.guardianignore': 'fixtures/\n' });
    await git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'a.py', 'eval(x)\n');
    await commitAll(dir);
    const r = await ok('review_pr', dir, { base_ref: 'main' });
    expect(r.warnings.some((w) => w.includes('This diff'))).toBe(false);
  });
});

describe('the cache key covers what a scan reads outside the tree hash', () => {
  /** Two calls of `name` on one database, the cache in play (no `force`). */
  async function twice(name: string, dir: string, input: Record<string, unknown>, between: () => void) {
    const tool = TOOLS.find((t) => t.name === name);
    if (!tool) throw new Error(`${name} not registered`);
    const p = plugin(dir);
    const call = async (): Promise<ScanPayload> => {
      const r = await tool.handler({ project_path: dir, ...input }, p);
      if (!r.ok) throw new Error(JSON.stringify(r.error));
      return r as unknown as ScanPayload;
    };
    const first = await call();
    between();
    return { first, second: await call(), third: await call() };
  }

  // The tree hash lists what git does: a git-ignored `.env` is not in it, and
  // `scope.paths` takes it as named. A token pasted into it was answered from
  // the clean scan of the file before.
  it('a git-ignored file named in scope.paths: an edit of it misses the cache', async () => {
    const dir = await repo({ '.gitignore': '.env\n', 'a.py': 'x = 1\n' });
    write(dir, '.env', 'k=1\n');
    const { first, second, third } = await twice('scan_secrets', dir, { scope: { paths: ['.env'] } }, () =>
      write(dir, '.env', 'k=1\nGITHUB_TOKEN=ghp_000000000000000000000000000000000000\n'),
    );
    expect(first.cached).toBeUndefined();
    expect(second.cached).toBeUndefined();
    expect(third.cached).toBe(true);
    expect(byCommand('gitleaks')).toHaveLength(2);
  });

  // SpotBugs reads `target/classes`, which the tree hash leaves out: the skip
  // of an unbuilt project ("no compiled classes", no gap) was served again
  // after the build, inside the cache window.
  it('a build that leaves classes misses the cache of the run that found none', async () => {
    const dir = await repo({ 'src/main/java/A.java': 'class A {}\n' });
    const { first, second } = await twice('scan_sast', dir, {}, () =>
      write(dir, 'target/classes/A.class', 'cafebabe'),
    );
    const spotbugs = (r: ScanPayload) => r.tools_run.find((t) => t.name === 'spotbugs');
    expect(spotbugs(first)?.reason).toMatch(/no compiled classes/);
    expect(second.cached).toBeUndefined();
    expect(spotbugs(second)?.reason ?? '').not.toMatch(/no compiled classes/);
  });
});

describe('tool descriptions', () => {
  // Claude Code truncates at 2048; this repo keeps a 1500 margin (Global Constraint 11).
  it.each(['scan_sast', 'scan_secrets', 'quality_check', 'scan_deps'])('%s stays within 1500 characters', (name) => {
    const tool = TOOLS.find((t) => t.name === name);
    expect(tool?.description.length).toBeLessThanOrEqual(1500);
  });
});
