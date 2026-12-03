/**
 * The repositories of the `scan --diff-base` accept rows (3.21.0, `test/e2e/ciDiffBaseAccepts*.test.ts`): a base
 * branch `main`, feature branches off it, the real CLI run as dev-spec-driven's finish launcher runs it
 * (`scan --project . --fail-on high --format json --local-only --diff-base main`).
 *
 * git is isolated in every repository and in the CLI's environment: an empty `GIT_CONFIG_GLOBAL`,
 * `GIT_CONFIG_NOSYSTEM=1`, HOME / USERPROFILE / XDG_CONFIG_HOME in the repository's temp folder, no inherited `GIT_*`,
 * no CI marker (a developer's shell). The keys are invented (no provider's prefix).
 */

import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeTempDir } from './tempDir.js';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(here, '..', '..', '..', 'cli', 'dev-guardian.mjs');
/** A hang-breaker for one real pipeline run on a loaded machine. */
export const RUN_TIMEOUT_MS = 600_000;

export const EVAL_RULE = 'rules:\n  - id: dg321-eval\n    pattern: eval(...)\n    message: eval of a value\n    languages: [javascript]\n    severity: ERROR\n';
export const EVAL_JS = 'export function run(input) {\n  return eval(input);\n}\n';
export const CLEAN_JS = 'export const x = 1;\n';
const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
/**
 * A line gitleaks' `generic-api-key` matches: a token drawn from a seed at run time (no literal in the repository for
 * its own scan to report, no provider's prefix).
 */
export const secretJs = (seed: string): string => {
  const d = createHash('sha256').update(`diff-base-accepts-${seed}`).digest();
  return `export const auth_token = "${Array.from({ length: 30 }, (_, i) => ALNUM[(d[i] ?? 0) % ALNUM.length]).join('')}";\n`;
};
export const EMPTY_BASELINE = `${JSON.stringify({ version: 1, generated_at: '2026-12-01T00:00:00.000Z', entries: [] }, null, 2)}\n`;

/** What the rows read of the verdict. */
export interface Verdict {
  exit_code: number;
  blocking_findings: Array<{ rule_id?: string; file_path?: string; tool?: string; severity?: string }>;
  new_findings_count: number;
  coverage_notes: string[];
  coverage_gap_details: Array<{ tool: string; kind: string; detail: string; remedy: string; gating: boolean; cause?: string }>;
  baseline_source: { from: string; path: string; merge_base?: { ref: string; commit: string | null; present: boolean; not_applied: number; error?: string } };
}

export interface DiffBaseRepo {
  dir: string;
  env: NodeJS.ProcessEnv;
  /** git in the repository, isolated; throws on a non-zero exit; stdout trimmed. */
  git(...args: string[]): string;
  write(rel: string, text: string): void;
  read(rel: string): string;
  /** Everything committed; the new HEAD. */
  commit(message: string): string;
  /** `baseline update --project . --local-only`; throws unless it exits 0. */
  baselineUpdate(): void;
  /** The finish launcher's scan (`extra` after `--local-only`): its exit, the JSON verdict, its stderr. */
  scan(...extra: string[]): { status: number | null; report: Verdict; stderr: string };
  /** The CLI with `args`, raw. */
  cli(...args: string[]): SpawnSyncReturns<string>;
}

/**
 * A repository on `main` holding `package.json`, the guardian `.gitignore` and the eval rule — nothing committed; with
 * `cloneArgs`, a clone instead (nothing written).
 */
export function diffBaseRepo(prefix: string, cloneArgs?: readonly string[]): DiffBaseRepo {
  const root = makeTempDir(prefix);
  const dir = join(root, 'repo');
  const home = join(root, 'home');
  mkdirSync(home, { recursive: true });
  writeFileSync(join(root, 'empty.gitconfig'), '');
  const env: NodeJS.ProcessEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/i.test(k)));
  for (const k of ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'BITBUCKET_BUILD_NUMBER']) delete env[k];
  Object.assign(env, {
    GIT_CONFIG_GLOBAL: join(root, 'empty.gitconfig'),
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
  });
  const run = (cwd: string, args: string[]): string => {
    const r = spawnSync('git', ['-c', 'user.email=dev@example.com', '-c', 'user.name=dev', '-c', 'commit.gpgsign=false', ...args], {
      cwd,
      env,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
    if (r.status !== 0) throw new Error(`fixture: git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  if (cloneArgs === undefined) {
    mkdirSync(dir, { recursive: true });
    run(dir, ['init', '-q', '-b', 'main']);
  } else {
    // A clone (`cloneArgs`: what follows `git clone`, the source last), into `dir`.
    run(root, ['clone', '-q', ...cloneArgs, dir]);
  }
  run(dir, ['config', 'core.autocrlf', 'false']);
  const write = (rel: string, text: string): void => {
    const p = join(dir, ...rel.split('/'));
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, text);
  };
  const cli = (...args: string[]): SpawnSyncReturns<string> =>
    spawnSync(process.execPath, [CLI, ...args], { cwd: dir, env, encoding: 'utf8', timeout: RUN_TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024 });
  if (cloneArgs === undefined) {
    write('package.json', '{"name":"fx","version":"1.0.0","private":true}\n');
    write('.gitignore', '**/.guardian/*\n!**/.guardian/baseline.json\n!**/.guardian/scan.yml\n');
    write('.semgrep.yml', EVAL_RULE);
  }
  return {
    dir,
    env,
    git: (...args) => run(dir, args),
    write,
    read: (rel) => readFileSync(join(dir, ...rel.split('/')), 'utf8'),
    commit: (message) => {
      run(dir, ['add', '-A']);
      run(dir, ['commit', '-q', '--allow-empty', '-m', message]);
      return run(dir, ['rev-parse', 'HEAD']);
    },
    baselineUpdate: () => {
      const r = cli('baseline', 'update', '--project', '.', '--local-only');
      if (r.status !== 0) throw new Error(`fixture: baseline update exited ${String(r.status)}:\n${r.stdout}\n${r.stderr}`);
    },
    scan: (...extra) => {
      const r = cli('scan', '--project', '.', '--fail-on', 'high', '--format', 'json', '--local-only', ...extra);
      try {
        return { status: r.status, report: JSON.parse(r.stdout) as Verdict, stderr: r.stderr };
      } catch {
        throw new Error(`no JSON verdict (exit ${String(r.status)}):\n${r.stdout}\n${r.stderr}`);
      }
    },
    cli,
  };
}

/**
 * `fn` with this process's environment set to the repository's isolated one for git (every `GIT_*` dropped, the
 * repository's git and home variables set) — for a pass a row calls in-process, whose git runs with `process.env` —
 * and the process's own put back after it.
 */
export async function withRepoEnv<T>(repo: DiffBaseRepo, fn: () => Promise<T>): Promise<T> {
  const keys = ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM'];
  const saved = new Map<string, string | undefined>();
  for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) saved.set(k, process.env[k]);
  for (const k of keys) if (!saved.has(k)) saved.set(k, process.env[k]);
  for (const k of saved.keys()) delete process.env[k];
  for (const k of keys) if (repo.env[k] !== undefined) process.env[k] = repo.env[k];
  try {
    return await fn();
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

/** The verdict's blocking findings as `rule file`. */
export const blockingOf = (v: Verdict): string[] => v.blocking_findings.map((f) => `${f.rule_id ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}`).sort();
