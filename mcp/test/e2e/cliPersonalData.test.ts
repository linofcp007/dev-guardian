/**
 * `node cli/dev-guardian.mjs personal-data [--project <path>]` as a REAL SUBPROCESS (3.22.0, PUB-6a): the diff gate's
 * personal-data pass over every tracked line of HEAD, read as added from the empty tree — a path `.guardianignore`
 * lists included —, printed as file, line and rule, never a value; exit 0 none, 1 a line holds one, 2 none and a note,
 * 3 a usage error, no repository or no commit. Exit codes and stdout flushing cannot be observed in process, hence the
 * subprocess (as in `cliImportSarif.test.ts`); the CLI runs `mcp/dist/`.
 *
 * Every row runs on a temporary repository with an invented home (`<row>/Users/fixture-person`), a private list in its
 * own data directory and git isolated (an empty global file, no system file, no `GIT_*` of the shell, the ceiling at the
 * row's folder) — never on this repository's tree, and never with this machine's values.
 */

import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { spawnSyncCapped, timeoutAbove } from '../helpers/spawnCap.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

const REPO_ROOT = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const CLI = resolve(REPO_ROOT, 'cli', 'dev-guardian.mjs');
const TIMEOUT_MS = 60_000;
vi.setConfig({ testTimeout: timeoutAbove(TIMEOUT_MS) * 4 });

afterAll(cleanupTempDirs);

const CAN_SPAWN = existsSync(process.execPath) && existsSync(CLI);

const NONE =
  "none found in the tracked lines (not read: the history, a file in UTF-16, what a binary format compresses, a submodule's or Git LFS object's files).";

interface Row {
  repo: string;
  env: NodeJS.ProcessEnv;
  git: (...args: string[]) => string;
  put: (rel: string, text: string) => void;
  commit: () => void;
  cli: (...args: string[]) => { status: number | null; stdout: string; stderr: string };
  /** The command run from `cwd` instead of the row's folder. */
  cliIn: (cwd: string, ...args: string[]) => { status: number | null; stdout: string; stderr: string };
}

/** A row's folder: the invented home, the data directory holding `list` (none: null), git isolated, an empty repository. */
function row(list: string | null): Row {
  const root = makeTempDir('dg-322-pd-cli-');
  const home = join(root, 'Users', 'fixture-person');
  const data = join(root, 'data');
  const repo = join(root, 'repo');
  for (const d of [home, data, repo]) mkdirSync(d, { recursive: true });
  if (list !== null) writeFileSync(join(data, 'personal-terms.txt'), list);
  const global = join(root, 'global.gitconfig');
  writeFileSync(global, '');
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^GIT_/i.test(k) && !/^(?:EMAIL|HOME|USERPROFILE|XDG_CONFIG_HOME)$/i.test(k)) env[k] = v;
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    GUARDIAN_DATA_DIR: data,
    GIT_CONFIG_GLOBAL: global,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CEILING_DIRECTORIES: root,
    NO_COLOR: '1',
  });
  const git = (...args: string[]): string => {
    const r = spawnSyncCapped('git', ['-c', 'user.email=row@example.invalid', '-c', 'user.name=row', '-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: TIMEOUT_MS,
    });
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git('init', '-q');
  git('symbolic-ref', 'HEAD', 'refs/heads/main');
  git('config', 'core.autocrlf', 'false');
  const cliIn = (cwd: string, ...args: string[]): { status: number | null; stdout: string; stderr: string } => {
    const r = spawnSyncCapped(process.execPath, [CLI, 'personal-data', ...args], { cwd, env, encoding: 'utf8', timeout: TIMEOUT_MS });
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
  };
  return {
    repo,
    env,
    git,
    put: (rel, text) => {
      const abs = join(repo, ...rel.split('/'));
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, text);
    },
    commit: () => {
      git('add', '-A');
      git('commit', '-qm', 'change', '--allow-empty');
    },
    cli: (...args) => cliIn(root, ...args),
    cliIn,
  };
}

const lines = (out: string): string[] => out.split(/\r?\n/).filter((l) => l !== '');

describe('the personal-data command: every tracked line of HEAD (PUB-6a)', () => {
  it.skipIf(!CAN_SPAWN)('a home path and a listed term committed, a short list line: exit 1, each file, line and rule printed, never a value', () => {
    const r0 = row('acme-intranet\nab\n');
    r0.put('README.md', 'x\nsee /Users/fixture-person/notes\n');
    r0.put('docs/a.md', 'a\nb\nc\nd\nthe acme-intranet host\n');
    r0.put('src/clean.ts', 'export const a = 1;\n');
    r0.commit();
    const sha = r0.git('rev-parse', 'HEAD');
    const r = r0.cli('--project', r0.repo);
    expect(r.status, r.stderr).toBe(1);
    const out = lines(r.stdout);
    expect(out[0]).toMatch(new RegExp(`^dev-guardian personal-data: the tracked lines of HEAD [(]${sha.slice(0, 12)}[)] — read 2 changed file[(]s[)] `));
    expect(out.slice(1)).toEqual([
      '  README.md:2 home-path-added',
      '  docs/a.md:5 private-term-added (line 1 of your private list)',
      '  note: line 2 of your private list is shorter than 4 characters: not looked for',
      expect.stringMatching(/^2 line[(]s[)] in 2 file[(]s[)] hold your personal data[.] Replace each /),
    ]);
    expect(`${r.stdout}${r.stderr}`).not.toMatch(/fixture-person|acme-intranet/i);
  });

  it.skipIf(!CAN_SPAWN)('a path .guardianignore lists is read: a bundle under dist/ holding the home path is reported', () => {
    const r0 = row(null);
    r0.put('.guardianignore', 'dist/\n');
    r0.put('dist/bundle.js', 'a\nb\nconst root = "/Users/fixture-person/build";\n');
    r0.commit();
    const r = r0.cli('--project', r0.repo);
    expect(r.status, r.stderr).toBe(1);
    expect(lines(r.stdout).slice(1, 2)).toEqual(['  dist/bundle.js:3 home-path-added']);
  });

  // Review 1 of 3.22.0 (R1-DGDEF-01): the pass lists the change relative to the folder it runs in, so a project in a
  // sub-folder of its repository had every other tracked file unread — and was told "none found", exit 0. The command
  // reads the whole repository from its top level, wherever it starts, and prints the paths from there. A bare clone
  // (no work tree: git's paths are the repository's) reads as before — a still-pass part, the fallback's (M01d).
  it.skipIf(!CAN_SPAWN)('a project in a sub-folder: the whole repository is read, its paths from the top level; a bare clone as before', () => {
    const r0 = row(null);
    r0.put('tools/build.js', 'a\nconst out = "/Users/fixture-person/out";\n');
    r0.put('web/app.js', 'module.exports = 1;\n');
    r0.commit();
    const bare = join(r0.repo, '..', 'bare.git');
    r0.git('clone', '-q', '--bare', r0.repo, bare);
    for (const [label, r] of [
      ['--project web', r0.cli('--project', join(r0.repo, 'web'))],
      ['run in web/', r0.cliIn(join(r0.repo, 'web'))],
      ['a bare clone', r0.cli('--project', bare)],
    ] as const) {
      expect(r.status, `${label}: ${r.stderr}`).toBe(1);
      expect(lines(r.stdout).slice(1, 2), label).toEqual(['  tools/build.js:2 home-path-added']);
      expect(`${r.stdout}${r.stderr}`, label).not.toMatch(/fixture-person/i);
    }
  });

  it.skipIf(!CAN_SPAWN)('no tracked line holds a value: exit 0, the none line saying what is not read', () => {
    const r0 = row('acme-intranet\n');
    r0.put('README.md', 'x\n');
    r0.commit();
    const r = r0.cli('--project', r0.repo);
    expect(r.status, r.stderr).toBe(0);
    const out = lines(r.stdout);
    expect(out[0]).toMatch(/: none added$/);
    expect(out.slice(1)).toEqual([NONE]);
  });

  it.skipIf(!CAN_SPAWN)('none found and a note (a list line too short to look for): exit 2, the note printed', () => {
    const r0 = row('ab\n');
    r0.put('README.md', 'x\n');
    r0.commit();
    const r = r0.cli('--project', r0.repo);
    expect(r.status, r.stderr).toBe(2);
    expect(lines(r.stdout).slice(1)).toEqual(['  note: line 1 of your private list is shorter than 4 characters: not looked for', NONE]);
  });

  it.skipIf(!CAN_SPAWN)('a repository with no commit, a folder outside any repository, an unknown flag: exit 3 with a usage error', () => {
    const r0 = row(null);
    const empty = r0.cli('--project', r0.repo);
    expect(empty.status).toBe(3);
    expect(empty.stderr).toContain('personal-data: the project has no commit yet');
    const outside = join(r0.repo, '..', 'data');
    const none = r0.cli('--project', outside);
    expect(none.status).toBe(3);
    expect(none.stderr).toContain('personal-data: the project is not in a git repository');
    const flag = r0.cli('--bogus');
    expect(flag.status).toBe(3);
    expect(flag.stderr).toContain('Unknown flag: --bogus');
  });
});
