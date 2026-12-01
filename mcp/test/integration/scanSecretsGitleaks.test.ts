/**
 * `scan_secrets` against REAL gitleaks, on real git repositories.
 *
 * `gitleaks detect` reads commits and nothing else. Each case below was
 * reproduced against the 2.0 tool before it was fixed:
 *
 *   - an uncommitted `.env` in a repository with history → 0 findings, `ok`;
 *   - a directory that is not a git repository → "0 commits scanned", `ok`;
 *   - a repository with no commits yet → likewise.
 *
 * gitleaks is found on PATH; without it every test here is SKIPPED (visibly),
 * never passed.
 */

import { execa } from 'execa';
import { mkdirSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { resetScannerCache } from '../../src/tools/scanHelpers.js';
import type { Finding, ToolRun } from '../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

/**
 * Real repositories and real gitleaks: a file-level ceiling for a loaded
 * full-suite run, not a global one — see vitest.config.ts.
 */
vi.setConfig({ testTimeout: 120_000 });

const GITLEAKS = await isInstalled('gitleaks');

// Built at runtime so this file itself never holds a key-shaped literal.
const AWS_KEY_ID = ['AKIA', 'IOSFODNN7', 'ABCDEFG'].join('');
const SECRET_LINE = `aws_access_key_id = ${AWS_KEY_ID}\n`;
// A generic high-entropy key gitleaks' default rules report, no provider's prefix (built at runtime too).
const GENERIC_LINE = `api_key = "${['q7Zt4Lw9', 'Xp2Rk8Vn', '3Bc6Hm1J', 'd5Fs0Ga'].join('')}"\n`;

afterAll(cleanupTempDirs);

beforeAll(async () => {
  await import('../../src/tools/scanSecrets.js');
  resetScannerCache();
});

interface SecretsResult {
  ok: true;
  scan_id: string;
  coverage: string;
  tools_run: ToolRun[];
  missing_tools: string[];
  findings_count_by_severity: Record<string, number>;
}

function plugin(project: string): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return {
    storage: new Storage(db),
    shell: { command: 'bash', args_prefix: [], needs_wsl_path_translate: false, label: 'fake' },
    scriptsDir: project,
    progressNotifier: { send: () => {} },
  };
}

async function git(cwd: string, ...args: string[]): Promise<string> {
  const r = await execa('git', args, { cwd });
  return r.stdout;
}

async function repoWithCleanCommit(prefix: string): Promise<string> {
  const dir = makeTempDir(prefix);
  await git(dir, 'init', '-q');
  await git(dir, 'config', 'user.email', 'guardian-test@example.com');
  await git(dir, 'config', 'user.name', 'Guardian Test');
  await git(dir, 'config', 'commit.gpgsign', 'false');
  writeFileSync(join(dir, 'README.md'), '# fixture\n');
  await git(dir, 'add', 'README.md');
  await git(dir, 'commit', '-q', '-m', 'initial');
  return dir;
}

async function scan(project: string, input: Record<string, unknown> = {}) {
  const tool = TOOLS.find((t) => t.name === 'scan_secrets');
  if (!tool) throw new Error('scan_secrets not registered');
  const p = plugin(project);
  const r = await tool.handler({ project_path: project, force: true, ...input }, p);
  return { r, p };
}

function findings(p: PluginContext, scanId: string): Finding[] {
  return p.storage.findings.listByScan(scanId);
}

describe.skipIf(!GITLEAKS)('scan_secrets with real gitleaks', () => {
  it('finds a secret in an UNCOMMITTED .env of a repository that has history', async () => {
    const dir = await repoWithCleanCommit('secrets-uncommitted-');
    writeFileSync(join(dir, '.env'), SECRET_LINE);

    const { r, p } = await scan(dir);
    expect(r.ok).toBe(true);
    const res = r as unknown as SecretsResult;
    const found = findings(p, res.scan_id);
    expect(found.map((f) => f.file_path)).toEqual(['.env']);
    expect(found[0]?.message).toMatch(/working_tree/);
    const history = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(history?.status).toBe('ok');
    expect(history?.reason).toMatch(/1 commit/);
    expect(res.tools_run.find((t) => t.name === 'gitleaks-working-tree')?.status).toBe('ok');
    expect(res.coverage).toBe('full');
  });

  it('finds a secret in a modified TRACKED file, a staged file, and a path with spaces and accents', async () => {
    const dir = await repoWithCleanCommit('secrets-modified-');
    writeFileSync(join(dir, 'README.md'), `# fixture\n${SECRET_LINE}`);
    mkdirSync(join(dir, 'sub dir'), { recursive: true });
    writeFileSync(join(dir, 'sub dir', 'héllo wörld.cfg'), SECRET_LINE);
    writeFileSync(join(dir, 'staged.txt'), SECRET_LINE);
    await git(dir, 'add', 'staged.txt');

    const { r, p } = await scan(dir);
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path).sort()).toEqual([
      'README.md',
      'staged.txt',
      'sub dir/héllo wörld.cfg',
    ]);
  });

  it('still finds a secret that was committed and later deleted — in history', async () => {
    const dir = await repoWithCleanCommit('secrets-history-');
    writeFileSync(join(dir, 'creds.txt'), SECRET_LINE);
    await git(dir, 'add', 'creds.txt');
    await git(dir, 'commit', '-q', '-m', 'oops');
    await git(dir, 'rm', '-q', 'creds.txt');
    await git(dir, 'commit', '-q', '-m', 'remove');

    const { r, p } = await scan(dir);
    const res = r as unknown as SecretsResult;
    const found = findings(p, res.scan_id);
    expect(found.map((f) => f.file_path)).toEqual(['creds.txt']);
    expect(found[0]?.message).toMatch(/history/);
    // gitleaks counts the commits it read a patch from; the exact number is
    // its business, a non-zero count is ours.
    expect(res.tools_run.find((t) => t.name === 'gitleaks')?.reason).toMatch(/history: [1-9]\d* commit/);
  });

  // History is the whole repository's (`git log --all`, no pathspec). For a
  // project below the repository's root, a secret committed in a sibling
  // directory was reported as this project's — `api/creds.txt` of `repo/`
  // stored for project `repo/web` as its own `api/creds.txt`.
  it("a project below its repository's root: its own history secrets, never a sibling directory's", async () => {
    const repo = await repoWithCleanCommit('secrets-subdir-');
    mkdirSync(join(repo, 'api'));
    mkdirSync(join(repo, 'web'));
    writeFileSync(join(repo, 'api', 'creds.txt'), SECRET_LINE);
    writeFileSync(join(repo, 'web', 'creds.txt'), SECRET_LINE);
    writeFileSync(join(repo, 'web', 'index.js'), 'module.exports = 1;\n');
    await git(repo, 'add', '-A');
    await git(repo, 'commit', '-q', '-m', 'oops');
    await git(repo, 'rm', '-q', 'api/creds.txt', 'web/creds.txt');
    await git(repo, 'commit', '-q', '-m', 'remove');

    const { r, p } = await scan(join(repo, 'web'));
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path)).toEqual(['creds.txt']);
  });

  it('scans a directory that is NOT a git repository, skipping node_modules and .git-less build output', async () => {
    const dir = makeTempDir('secrets-nogit-');
    writeFileSync(join(dir, 'settings.ini'), SECRET_LINE);
    mkdirSync(join(dir, 'node_modules', 'dep'), { recursive: true });
    writeFileSync(join(dir, 'node_modules', 'dep', 'fixture.env'), SECRET_LINE);
    mkdirSync(join(dir, 'vendor', 'lib'), { recursive: true });
    writeFileSync(join(dir, 'vendor', 'lib', 'fixture.env'), SECRET_LINE);

    const { r, p } = await scan(dir);
    expect(r.ok).toBe(true);
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path)).toEqual(['settings.ini']);
    const run = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(run?.status).toBe('ok');
    expect(run?.reason).toMatch(/not a git repository/);
    expect(run?.reason).not.toMatch(/0 commits/);
    expect(res.coverage).toBe('full');
  });

  it('scans the working tree of a repository with no commits yet', async () => {
    const dir = makeTempDir('secrets-nocommits-');
    await git(dir, 'init', '-q');
    writeFileSync(join(dir, 'app.properties'), SECRET_LINE);

    const { r, p } = await scan(dir);
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path)).toEqual(['app.properties']);
    const history = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(history?.status).toBe('skipped');
    expect(history?.reason).toMatch(/no commits/);
    expect(res.missing_tools).toEqual([]);
    expect(res.tools_run.find((t) => t.name === 'gitleaks-working-tree')?.status).toBe('ok');
  });

  it('honours the project .gitleaksignore in the working-tree pass', async () => {
    const dir = await repoWithCleanCommit('secrets-ignore-');
    writeFileSync(join(dir, 'keep.env'), SECRET_LINE);
    writeFileSync(join(dir, 'ignored.env'), SECRET_LINE);
    writeFileSync(join(dir, '.gitleaksignore'), 'ignored.env:aws-access-token:1\n');

    const { r, p } = await scan(dir);
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path)).toEqual(['keep.env']);
    // Round 4, item 3: honoured, and named — never in silence.
    const files = res.tools_run.find((t) => t.name === 'gitleaks-working-tree');
    expect(files?.honoured_config).toEqual(['.gitleaksignore']);
    expect(files?.reason).toMatch(/honoured the project's \.gitleaksignore/);
  });

  /**
   * Round 4, item 3: gitleaks reads `<source>/.gitleaks.toml` on its own — the
   * history pass runs `detect -s <project>` — so a committed config decides
   * what the scan reports (here: an allowlist over the one secret in
   * history, which then reads 0 findings). Honoured, as the project's own
   * rules and allowlists are, and named on every pass that read it.
   */
  it("names the project's .gitleaks.toml, which gitleaks reads on its own", async () => {
    const dir = await repoWithCleanCommit('secrets-config-');
    writeFileSync(join(dir, 'creds.txt'), SECRET_LINE);
    writeFileSync(join(dir, '.gitleaks.toml'), "[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''creds\\.txt''']\n");
    await git(dir, 'add', 'creds.txt', '.gitleaks.toml');
    await git(dir, 'commit', '-q', '-m', 'config');

    const { r, p } = await scan(dir);
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id)).toEqual([]);
    const history = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(history?.status).toBe('ok');
    expect(history?.honoured_config).toEqual(['.gitleaks.toml']);
    expect(history?.reason).toMatch(/honoured the project's \.gitleaks\.toml \(its rules and allowlists decide/);
  });

  it('log_opts restricts history to a range, resolving each ref first', async () => {
    const dir = await repoWithCleanCommit('secrets-logopts-');
    writeFileSync(join(dir, 'late.txt'), SECRET_LINE);
    await git(dir, 'add', 'late.txt');
    await git(dir, 'commit', '-q', '-m', 'late secret');

    const { r, p } = await scan(dir, { log_opts: 'HEAD~1..HEAD' });
    const res = r as unknown as SecretsResult;
    expect(findings(p, res.scan_id).map((f) => f.file_path)).toEqual(['late.txt']);
    expect(res.tools_run.find((t) => t.name === 'gitleaks')?.reason).toMatch(/1 commit/);
  });

  it('a log_opts range that selects no commit is a failed history pass, not a clean one', async () => {
    const dir = await repoWithCleanCommit('secrets-emptyrange-');
    const { r } = await scan(dir, { log_opts: '--since=2099-01-01' });
    const res = r as unknown as SecretsResult;
    const history = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(history?.status).toBe('failed');
    expect(history?.reason).toMatch(/0 commits/);
    expect(res.coverage).not.toBe('full');
  });

  /**
   * Review I4, reproduced with gitleaks 8.30.1: a repository whose secret was
   * committed and then removed gives "history: 2 commit(s) scanned" and one
   * high; `git clone --depth 1` of it gave "1 commit(s) scanned", coverage
   * full, 0 findings — a truncated history read as a complete one.
   */
  async function repoWithRemovedSecret(prefix: string): Promise<string> {
    const dir = await repoWithCleanCommit(prefix);
    writeFileSync(join(dir, 'config.ini'), SECRET_LINE);
    await git(dir, 'add', 'config.ini');
    await git(dir, 'commit', '-q', '-m', 'add config');
    writeFileSync(join(dir, 'config.ini'), 'aws_access_key_id = redacted\n');
    await git(dir, 'commit', '-q', '-am', 'remove the key');
    return dir;
  }

  it('a shallow clone names its truncated history: the pass stays ok, coverage partial, never full', async () => {
    const origin = await repoWithRemovedSecret('secrets-shallow-origin-');
    const full = await scan(origin);
    const fullRes = full.r as unknown as SecretsResult;
    expect(findings(full.p, fullRes.scan_id)).toHaveLength(1);
    expect(fullRes.coverage).toBe('full');

    const clone = makeTempDir('secrets-shallow-clone-');
    // file:// so --depth is honoured for a local clone.
    await execa('git', ['clone', '-q', '--depth', '1', `file://${origin.replace(/\\/g, '/')}`, clone]);
    const shallow = await scan(clone);
    const res = shallow.r as unknown as SecretsResult;
    const history = res.tools_run.find((t) => t.name === 'gitleaks');
    expect(history?.status).toBe('ok');
    const boundary = (await git(clone, 'rev-parse', 'HEAD')).trim().slice(0, 12);
    expect(history?.reason).toMatch(new RegExp(`history truncated at ${boundary}`));
    expect(res.missing_tools).toContain('gitleaks');
    expect(res.coverage).toBe('partial');
  });

  it('a range below the shallow boundary is complete; one that crosses it is truncated', async () => {
    const origin = await repoWithRemovedSecret('secrets-shallow-range-origin-');
    const clone = makeTempDir('secrets-shallow-range-clone-');
    await execa('git', ['clone', '-q', '--depth', '2', `file://${origin.replace(/\\/g, '/')}`, clone]);
    // HEAD~1..HEAD holds one commit, entirely above the boundary (HEAD~1).
    const inside = await scan(clone, { log_opts: 'HEAD~1..HEAD' });
    const insideRes = inside.r as unknown as SecretsResult;
    expect(insideRes.tools_run.find((t) => t.name === 'gitleaks')?.reason ?? '').not.toMatch(/truncated/);
    expect(insideRes.missing_tools).not.toContain('gitleaks');
    // --all reaches the boundary.
    const all = await scan(clone, { log_opts: '--all' });
    const allRes = all.r as unknown as SecretsResult;
    expect(allRes.tools_run.find((t) => t.name === 'gitleaks')?.reason).toMatch(/history truncated at/);
    expect(allRes.missing_tools).toContain('gitleaks');
  });

  /**
   * 3.19.0: the working-tree pass listed the uncommitted files through the
   * index's stat cache, so on the same bytes a file a filter of the
   * repository's own configuration transforms (git-crypt's shape;
   * dev-guardian never runs such a driver) was read after a `touch` and not
   * after a `git status` — skipped / 0, then ok / 1 high, measured on 3.18.0.
   * Such a file is now compared with HEAD by its bytes.
   * Isolated from this machine's git configuration (an empty global file, no
   * system file, HOME in the row's directory, no GIT_* variable of its own).
   */
  it("the working-tree pass reads the same files whatever the index's stat cache says, and names the repository's filter it did not run", async () => {
    const base = makeTempDir('secrets-statcache-');
    const home = join(base, 'home');
    mkdirSync(home);
    writeFileSync(join(base, 'empty.gitconfig'), '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    vi.stubEnv('GIT_CONFIG_GLOBAL', join(base, 'empty.gitconfig'));
    vi.stubEnv('GIT_CONFIG_NOSYSTEM', '1');
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    vi.stubEnv('XDG_CONFIG_HOME', join(home, '.config'));
    try {
      const dir = join(base, 'repo');
      mkdirSync(dir);
      await git(dir, 'init', '-q');
      await git(dir, 'config', 'user.email', 'guardian-test@example.com');
      await git(dir, 'config', 'user.name', 'Guardian Test');
      await git(dir, 'config', 'core.autocrlf', 'false');
      writeFileSync(join(dir, '.gitattributes'), 'secret.env filter=rot\n');
      await git(dir, 'config', 'filter.rot.clean', 'tr a-zA-Z n-za-mN-ZA-M');
      await git(dir, 'config', 'filter.rot.smudge', 'tr a-zA-Z n-za-mN-ZA-M');
      // Another command of the repository's own configuration: not a filter, never named as one.
      await git(dir, 'config', 'diff.tv.textconv', 'cat');
      writeFileSync(join(dir, 'secret.env'), GENERIC_LINE);
      writeFileSync(join(dir, 'app.js'), 'const a = 1;\n');
      await git(dir, 'add', '-A');
      await git(dir, 'commit', '-q', '-m', 'filtered');
      const past = new Date(Date.now() - 600_000);
      for (const f of ['.gitattributes', 'secret.env', 'app.js']) utimesSync(join(dir, f), past, past);
      // The user's git, which runs the filter, calls the tree clean (and refreshes its index: settled).
      expect(await git(dir, 'status', '--porcelain')).toBe('');

      const settled = await scan(dir);
      const now = new Date();
      utimesSync(join(dir, 'secret.env'), now, now); // the same bytes, a new mtime
      const touched = await scan(dir);
      // A scoped scan of every uncommitted change reports the same pass, from the same listing.
      const scoped = await scan(dir, { scope: { diff: {} } });
      const counts: Array<Record<string, number>> = [];
      for (const { r, p } of [settled, touched, scoped]) {
        const res = r as unknown as SecretsResult;
        const pass = res.tools_run.find((t) => t.name === 'gitleaks-working-tree');
        expect(pass?.status).toBe('ok');
        // Exact: the user's own configuration names no `rot`, so nothing hedges it.
        expect(pass?.reason?.endsWith("; the repository's own filter `rot` was not run: the files it transforms are read as on disk")).toBe(true);
        expect(pass?.reason).not.toMatch(/`tv`|unless/);
        const found = findings(p, res.scan_id);
        expect(found.map((f) => f.file_path)).toEqual(['secret.env']);
        expect(found[0]?.message).toMatch(/working_tree/);
        counts.push(res.findings_count_by_severity);
      }
      expect(counts[1]).toEqual(counts[0]);
      expect(counts[2]).toEqual(counts[0]);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  /**
   * 3.20.0, a parity pin (holds on 3.19.0): a local config kept out of the commits with `--skip-worktree` (the
   * documented way to keep a developer's key in a tracked file) is read as git shows it, as an ignored `.env` is — git's
   * everyday commands commit no such edit (`git add` refuses it, `add -A` and `commit -a` leave it out). Only the
   * diff's own passes read past an index flag (`testIntegrityGit.test.ts`, `suppressionsGit.test.ts`). Isolated as above.
   */
  it('a skip-worktree local config holding a key is read as git shows it: no working_tree finding, whole-project or scoped', async () => {
    const base = makeTempDir('secrets-skipworktree-');
    const home = join(base, 'home');
    mkdirSync(home);
    writeFileSync(join(base, 'empty.gitconfig'), '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    vi.stubEnv('GIT_CONFIG_GLOBAL', join(base, 'empty.gitconfig'));
    vi.stubEnv('GIT_CONFIG_NOSYSTEM', '1');
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    vi.stubEnv('XDG_CONFIG_HOME', join(home, '.config'));
    try {
      const dir = join(base, 'repo');
      mkdirSync(join(dir, 'config'), { recursive: true });
      await git(dir, 'init', '-q');
      await git(dir, 'config', 'user.email', 'guardian-test@example.com');
      await git(dir, 'config', 'user.name', 'Guardian Test');
      await git(dir, 'config', 'core.autocrlf', 'false');
      writeFileSync(join(dir, 'config', 'settings.ini'), 'name = fixture\n');
      await git(dir, 'add', '-A');
      await git(dir, 'commit', '-q', '-m', 'settings');
      await git(dir, 'update-index', '--skip-worktree', 'config/settings.ini');
      writeFileSync(join(dir, 'config', 'settings.ini'), `name = fixture\n${GENERIC_LINE}`);
      expect(await git(dir, 'status', '--porcelain')).toBe('');
      const passes: Array<Array<[string, string, string | undefined]>> = [];
      for (const input of [{}, { scope: { diff: {} } }]) {
        const { r, p } = await scan(dir, input);
        const res = r as unknown as SecretsResult;
        expect(findings(p, res.scan_id)).toEqual([]);
        passes.push(res.tools_run.map((t) => [t.name, t.status, t.reason]));
      }
      expect(passes).toEqual([
        [
          ['gitleaks', 'ok', 'history: 1 commit(s) scanned'],
          ['gitleaks-working-tree', 'skipped', 'no uncommitted or untracked files'],
        ],
        [['gitleaks-working-tree', 'skipped', 'the scope holds no file']],
      ]);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('scan_secrets log_opts validation', () => {
  it.each([
    ['--output=/tmp/pwn'],
    ['HEAD; rm -rf /'],
    ['-p'],
    ['--since=2020-01-01 --author=x'],
    ['$(whoami)..HEAD'],
  ])('refuses %j', async (logOpts) => {
    const dir = await repoWithCleanCommit('secrets-badopts-');
    const { r } = await scan(dir, { log_opts: logOpts });
    expect(r.ok).toBe(false);
  });

  it('refuses a range whose ref does not resolve, naming it', async () => {
    const dir = await repoWithCleanCommit('secrets-badref-');
    const { r } = await scan(dir, { log_opts: 'no-such-branch..HEAD' });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.message).toMatch(/no-such-branch/);
  });
});
