/**
 * The CI push gate as `ci-init`'s templates run it — `dev-guardian scan --project . --fail-on high`, with no ref on a
 * push — through the REAL CLI on its bundle (`mcp/dist/engine.js`), real gitleaks and git, on the push shapes of review
 * 3 of 3.20.0 (R3-SEC-01): a key in a file git stores re-encoded (under a `working-tree-encoding` attribute, the
 * history holding another text) beside 2,001 declared files, the commit adding it not the push's last. Fix round 2
 * read, past a 2,000-file bound, only the last commit's files, and printed `PASS (exit code 0)`, coverage full, with no
 * trace of the bound (R3-SEC-05). Fix round 3 took the bound out: every declared file is read, whatever the push. The
 * working-tree pass's notes (a declared file not on disk, over the size bounds) are the verdict's `coverage_notes` and
 * the human report's `notes (not gating):`.
 *
 * `--local-only` with a minimal untracked `.semgrep.yml` (no registry download). git is isolated in every row and in
 * the CLI's environment: an empty `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_NOSYSTEM=1`, HOME / USERPROFILE / XDG in the row's
 * folder, no inherited `GIT_*`. The keys are generated (no provider's prefix).
 */

import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

afterAll(cleanupTempDirs);
// Two real pipeline runs at most a row (C1b), each under its own hang-breaker.
vi.setConfig({ testTimeout: 1_500_000 });

const here = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(here, '..', '..', '..', 'cli', 'dev-guardian.mjs');
const GITLEAKS = await isInstalled('gitleaks');
/** A hang-breaker for one real pipeline run on a loaded machine. */
const SCAN_TIMEOUT_MS = 600_000;

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
/** A generic API token from a seed: 32 of a mixed alphabet (no provider's prefix). */
const token = (seed: string): string => {
  const d = createHash('sha256').update(`ci-encoded-push-${seed}`).digest();
  return Array.from({ length: 32 }, (_, i) => ALNUM[(d[i] ?? 0) % ALNUM.length]).join('');
};
/** A PowerShell script saved as UTF-8 under git's documented UTF-16LE line (git stores it as CJK), even-sized. */
const script = (seed: string): Buffer => {
  const b = Buffer.from(`# deploy script\n$apiToken = "${token(seed)}"\nWrite-Host "deploy"\n`, 'utf8');
  return b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from(' ')]);
};
const ATTRIBUTES = '*.java text working-tree-encoding=ISO-8859-1\n*.ps1 text working-tree-encoding=UTF-16LE eol=CRLF\n';
const SEMGREP_RULES = 'rules:\n  - id: guardian-test-nothing\n    languages: [javascript]\n    severity: INFO\n    message: nothing\n    pattern: guardian_nothing_matches_this($X)\n';

/** A repository on `main` and the environment its git and the CLI run with, isolated from the machine's. */
function isolated(prefix: string): { dir: string; env: NodeJS.ProcessEnv } {
  const base = makeTempDir(prefix);
  const dir = join(base, 'repo');
  const home = join(base, 'home');
  mkdirSync(dir, { recursive: true });
  mkdirSync(home, { recursive: true });
  writeFileSync(join(base, 'empty.gitconfig'), '');
  const env: NodeJS.ProcessEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/i.test(k)));
  for (const k of ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'BITBUCKET_BUILD_NUMBER']) delete env[k];
  Object.assign(env, {
    GIT_CONFIG_GLOBAL: join(base, 'empty.gitconfig'),
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
  });
  git({ dir, env }, 'init', '-q', '-b', 'main');
  git({ dir, env }, 'config', 'core.autocrlf', 'false');
  return { dir, env };
}

function git(r: { dir: string; env: NodeJS.ProcessEnv }, ...args: string[]): string {
  const out = spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], {
    cwd: r.dir,
    env: r.env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (out.status !== 0) throw new Error(`fixture: git ${args.join(' ')}: ${out.stderr}`);
  return out.stdout.trim();
}
const put = (dir: string, rel: string, data: string | Buffer): void => {
  mkdirSync(join(dir, rel, '..'), { recursive: true });
  writeFileSync(join(dir, rel), data);
};
const commit = (r: { dir: string; env: NodeJS.ProcessEnv }, message: string): void => {
  git(r, 'add', '-A');
  git(r, 'commit', '-q', '-m', message);
};

/** The base commit, then the documented lines and 2,001 faithful declared Java files (not yet committed). */
function legacyTree(prefix: string): { dir: string; env: NodeJS.ProcessEnv } {
  const r = isolated(prefix);
  put(r.dir, 'a.js', 'console.log(1)\n');
  commit(r, 'base');
  put(r.dir, '.gitattributes', ATTRIBUTES);
  for (let i = 0; i < 2001; i += 1) put(r.dir, `a/C${String(i).padStart(4, '0')}.java`, `class C${String(i)} {}\n`);
  return r;
}

/** `dev-guardian scan` as the push job runs it, in the project (`--local-only`: no registry download). */
function scan(r: { dir: string; env: NodeJS.ProcessEnv }, format: 'json' | 'human'): SpawnSyncReturns<string> {
  // Untracked, so no commit holds it (gitleaks reads it as an uncommitted file: no key in it).
  put(r.dir, '.semgrep.yml', SEMGREP_RULES);
  return spawnSync(process.execPath, [CLI, 'scan', '--project', '.', '--fail-on', 'high', '--local-only', '--format', format], {
    cwd: r.dir,
    env: r.env,
    encoding: 'utf8',
    timeout: SCAN_TIMEOUT_MS,
    maxBuffer: 64 * 1024 * 1024,
  });
}

interface Verdict {
  exit_code: number;
  blocking_findings: Array<{ file_path?: string; rule_id?: string; line_start?: number }>;
  coverage_notes: string[];
}
function verdict(run: SpawnSyncReturns<string>): Verdict {
  try {
    return JSON.parse(run.stdout) as Verdict;
  } catch {
    throw new Error(`no JSON verdict (exit ${String(run.status)}):\n${run.stdout.slice(0, 2000)}\n${run.stderr.slice(-2000)}`);
  }
}
const blocking = (v: Verdict): unknown[] => v.blocking_findings.map((f) => [f.rule_id, (f.file_path ?? '').replace(/\\/g, '/'), f.line_start]);

const NOT_ON_DISK =
  'gitleaks-working-tree: 1 tracked file(s) under a working-tree-encoding attribute not read from the working tree: not on disk ' +
  '(deleted, outside a sparse checkout, a link), so a key their HEAD copy holds is read by no pass';

describe.skipIf(!GITLEAKS)('the CI push gate through the real CLI: a key in a declared file, whatever the push', () => {
  it('C1 a push of two commits: the key and 2,001 declared files in the first, a trivial last commit — found, exit 1', () => {
    const r = legacyTree('ci-encoded-push-two-');
    put(r.dir, 'zz/deploy.ps1', script('c1'));
    commit(r, 'commit 1: the key and the declared files');
    put(r.dir, 'a.js', 'console.log(2)\n');
    commit(r, 'commit 2: trivial');
    const run = scan(r, 'json');
    const v = verdict(run);
    expect(blocking(v)).toEqual([['generic-api-key', 'zz/deploy.ps1', 2]]);
    expect(run.status).toBe(1);
    expect(v.exit_code).toBe(1);
  });

  it("C1p git pull's merge before the push: the local commit adds the key, the merge a colleague's commit — found, exit 1", () => {
    const r = legacyTree('ci-encoded-push-pull-');
    commit(r, 'legacy tree');
    git(r, 'checkout', '-q', '-b', 'upstream');
    put(r.dir, 'b.js', 'console.log("a colleague")\n');
    commit(r, "a colleague's commit");
    git(r, 'checkout', '-q', 'main');
    put(r.dir, 'zz/deploy.ps1', script('c1p'));
    commit(r, 'local: the key');
    git(r, 'merge', '-q', '-m', "Merge branch 'main' of origin", 'upstream');
    const run = scan(r, 'json');
    expect(blocking(verdict(run))).toEqual([['generic-api-key', 'zz/deploy.ps1', 2]]);
    expect(run.status).toBe(1);
  });

  // The fast-forward shape (GitHub's rebase-and-merge too): a legacy tree, then the key, then a trivial commit. Beside
  // it, a declared file outside the sparse checkout: its note is in the verdict (R3-SEC-05), JSON and human report.
  it('C1b a fast-forward of three commits, the key in the middle one — found, exit 1; a declared file not on disk is in coverage_notes and the human notes', () => {
    const r = legacyTree('ci-encoded-push-ff-');
    put(r.dir, 'old.ps1', Buffer.from('Write-Host "old"\r\n', 'utf16le'));
    commit(r, 'legacy tree');
    put(r.dir, 'zz/deploy.ps1', script('c1b'));
    commit(r, 'commit 1: the key');
    put(r.dir, 'a.js', 'console.log(2)\n');
    commit(r, 'commit 2: trivial');
    git(r, 'sparse-checkout', 'set', '--no-cone', '/*', '!/old.ps1');
    const run = scan(r, 'json');
    const v = verdict(run);
    expect(blocking(v)).toEqual([['generic-api-key', 'zz/deploy.ps1', 2]]);
    expect(run.status).toBe(1);
    expect(v.coverage_notes).toContain(NOT_ON_DISK);
    const human = scan(r, 'human');
    expect(human.status).toBe(1);
    expect(human.stdout).toContain(`notes (not gating):`);
    expect(human.stdout).toContain(`  - ${NOT_ON_DISK}`);
  });
});
