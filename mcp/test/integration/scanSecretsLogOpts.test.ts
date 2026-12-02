/**
 * `scan_secrets { log_opts }` narrows the HISTORY pass to a window of
 * commits, so its silence about every commit outside that window is not
 * evidence: such a run is recorded as scoped (`meta.scope`), exactly like
 * `scope.since`. Recorded as a whole-project scan, it became the secrets
 * slot's source at coverage full, and every secret found before the window
 * vanished from findings/open, risk_score and the dashboard — and a diff
 * counted them resolved.
 *
 * gitleaks is faked (a mocked `runProcess`: a history pass without
 * `--log-opts` finds one secret in an old commit, one with it finds none);
 * git is real, because `log_opts` refs are resolved against the repository.
 */

import { execa } from 'execa';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.setConfig({ testTimeout: 60_000 });

vi.mock('../../src/runners/processRunner.js', () => ({ runProcess: vi.fn() }));
vi.mock('../../src/tools/scanHelpers.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/tools/scanHelpers.js')>();
  return { ...actual, scannerAvailable: vi.fn() };
});

import type { PluginContext } from '../../src/context.js';
import { openSetForProject } from '../../src/history/openSet.js';
import { forgetGitConfigReads } from '../../src/platform/gitSafety.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { GITLEAKS_WALK } from '../../src/runners/gitleaksScan.js';
import { runProcess, type ProcessRunOptions, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { okResult } from '../helpers/toolResult.js';

afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/scanSecrets.js');
});

const OLD_COMMIT = 'a'.repeat(40);

/**
 * gitleaks: the full history holds one secret, in an old commit; a narrowed one holds none. Since 3.21.0 the project
 * scope passes the history pass's own walk as `--log-opts` (`GITLEAKS_WALK`, type changes kept): narrowed is any
 * other value — a `log_opts` window, or the merges pass's walk.
 */
async function fakeGitleaks(opts: ProcessRunOptions): Promise<ProcessRunResult> {
  const args = opts.args ?? [];
  const reportPath = args.find((a) => a.startsWith('--report-path='))?.slice('--report-path='.length);
  const history = !args.includes('--no-git');
  const walk = args.find((a) => a.startsWith('--log-opts='))?.slice('--log-opts='.length);
  const narrowed = walk !== undefined && walk !== GITLEAKS_WALK.join(' ');
  const items =
    history && !narrowed
      ? [
          {
            RuleID: 'generic-api-key',
            Description: 'Generic API Key',
            StartLine: 3,
            EndLine: 3,
            StartColumn: 1,
            EndColumn: 30,
            Match: 'REDACTED',
            Secret: 'REDACTED',
            File: 'config/old.env',
            Commit: OLD_COMMIT,
            Fingerprint: `${OLD_COMMIT}:config/old.env:generic-api-key:3`,
          },
        ]
      : [];
  if (reportPath !== undefined) writeFileSync(reportPath, JSON.stringify(items));
  return {
    outcome: 'completed',
    exitCode: items.length > 0 ? 1 : 0,
    stdout: '',
    stderr: history ? `INF ${narrowed ? 1 : 2} commits scanned.` : 'INF scanned ~10 bytes',
    truncated: false,
  };
}

async function git(cwd: string, ...args: string[]): Promise<void> {
  await execa('git', args, { cwd });
}

async function rev(cwd: string, ref: string): Promise<string> {
  return (await execa('git', ['rev-parse', ref], { cwd })).stdout.trim();
}

async function repoWithTwoCommits(): Promise<string> {
  const dir = makeTempDir('secrets-logopts-');
  await git(dir, 'init', '-q');
  await git(dir, 'config', 'user.email', 'guardian-test@example.com');
  await git(dir, 'config', 'user.name', 'Guardian Test');
  await git(dir, 'config', 'commit.gpgsign', 'false');
  writeFileSync(join(dir, 'README.md'), '# fixture\n');
  await git(dir, 'add', '-A');
  await git(dir, 'commit', '-q', '-m', 'first');
  writeFileSync(join(dir, 'README.md'), '# fixture, again\n');
  await git(dir, 'add', '-A');
  await git(dir, 'commit', '-q', '-m', 'second');
  return resolveProjectPath(dir).path;
}

function plugin(): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return { storage: new Storage(db), shell: null, scriptsDir: '', progressNotifier: { send: () => {} } };
}

async function scanSecrets(p: PluginContext, project: string, extra: Record<string, unknown> = {}): Promise<{ scan_id: string }> {
  const t = TOOLS.find((x) => x.name === 'scan_secrets');
  if (t === undefined) throw new Error('scan_secrets not registered');
  return okResult<{ scan_id: string }>(await t.handler({ project_path: project, force: true, ...extra }, p));
}

beforeEach(() => {
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/gitleaks');
  vi.mocked(runProcess).mockReset();
  vi.mocked(runProcess).mockImplementation(fakeGitleaks);
});

describe('scan_secrets log_opts is a scoped run', () => {
  it('a narrowed history pass never hides the secrets an earlier full scan found before its window', async () => {
    const project = await repoWithTwoCommits();
    const p = plugin();
    const full = await scanSecrets(p, project);
    expect(openSetForProject(p.storage, project).findings).toHaveLength(1);

    const narrowed = await scanSecrets(p, project, { log_opts: 'HEAD~1..HEAD' });
    expect(p.storage.scans.getById(narrowed.scan_id)?.meta?.['scope']).toMatchObject({ kind: 'log_opts' });
    // It says what it narrowed, and never reads as a scope of "paths, 0 file(s)".
    const warnings = (narrowed as { warnings?: string[] }).warnings ?? [];
    expect(warnings).toContainEqual(expect.stringContaining('narrowed the history pass'));
    expect(warnings.some((w) => w.includes('0 file(s)'))).toBe(false);
    const set = openSetForProject(p.storage, project);
    expect(set.findings.map((f) => f.file_path)).toEqual(['config/old.env']);
    expect(set.sources.map((s) => s.scan_id)).toEqual([full.scan_id]);
  });

  it('--all alone narrows nothing: the run stays a whole-project scan', async () => {
    const project = await repoWithTwoCommits();
    const p = plugin();
    const all = await scanSecrets(p, project, { log_opts: '--all' });
    expect(p.storage.scans.getById(all.scan_id)?.meta?.['scope']).toBeUndefined();
    expect(openSetForProject(p.storage, project).sources.map((s) => s.scan_id)).toEqual([all.scan_id]);
  });
});

// 3.21.0: gitleaks' own walk (`--diff-filter=tuxdb`, `sources/git.go`) leaves out type changes, so a key a commit added
// by turning a link into a file was read by no pass. The project scope's history pass now passes its own walk, type
// changes kept, to the commits' run and to the merges' run (the rows with a real gitleaks: secretHistoryView.test.ts,
// "a type change").
describe('the history pass walks type changes (3.21.0)', () => {
  beforeEach(() => {
    const home = makeTempDir('secrets-logopts-home-');
    const global = join(home, 'global.gitconfig');
    writeFileSync(global, '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
    forgetGitConfigReads();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    forgetGitConfigReads();
  });

  /** Each history run's `--log-opts` argument, in call order (the files pass, `--no-git`, left out). */
  const walks = (): string[][] =>
    vi
      .mocked(runProcess)
      .mock.calls.map(([o]) => o.args ?? [])
      .filter((a) => !a.includes('--no-git'))
      .map((a) => a.filter((x) => x.startsWith('--log-opts=')));

  it("the project scope's commits run and merges run both pass the walk with type changes kept; a log_opts window keeps its own", async () => {
    const project = await repoWithTwoCommits();
    await git(project, 'checkout', '-q', '-b', 'side');
    writeFileSync(join(project, 'side.txt'), 'side\n');
    await git(project, 'add', '-A');
    await git(project, 'commit', '-q', '-m', 'side');
    await git(project, 'checkout', '-q', '-');
    await git(project, 'merge', '-q', '--no-ff', '--no-edit', 'side');
    const p = plugin();
    await scanSecrets(p, project);
    expect(walks()).toEqual([
      ['--log-opts=--full-history --all --diff-filter=uxdb'],
      ['--log-opts=--full-history --all --diff-filter=uxdb --merges --diff-merges=remerge'],
    ]);

    vi.mocked(runProcess).mockClear();
    await scanSecrets(p, project, { log_opts: 'HEAD~1..HEAD' });
    // The window as resolveLogOpts resolves it (commit ids), no walk of the pass's own added.
    expect(walks()[0]).toEqual([`--log-opts=${await rev(project, 'HEAD~1')}..${await rev(project, 'HEAD')}`]);
  });
});
