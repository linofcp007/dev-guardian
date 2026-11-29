/**
 * The attribute class's repositories (3.19.0): one git repository per row — a
 * `.gitattributes` line from one of five sources, a content, a target — built
 * as a reviewer's or CI's checkout holds it, for `testIntegrityGit.test.ts` and
 * `suppressionsGit.test.ts`.
 *
 * git is isolated from the machine in every row, the passes' own git calls
 * included (they run git with this process's environment): a global
 * configuration file of the row's own (empty unless the row needs a filter or
 * an attributes file), no system file (`GIT_CONFIG_NOSYSTEM=1` — Git for
 * Windows' sets `core.autocrlf=true`), `HOME` / `USERPROFILE` /
 * `XDG_CONFIG_HOME` in the row's temp folder, every inherited `GIT_*` dropped.
 * {@link inIsolatedRepo} sets that environment for the row and puts the
 * process's own back after it.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeTempDir } from './tempDir.js';

/** Where the attribute line comes from: the change's own `.gitattributes`, the base's, a nested one, `$GIT_DIR/info/attributes`, `core.attributesFile`. */
export type AttrSource = 'change' | 'base' | 'nested' | 'info' | 'userfile';
export const ATTR_SOURCES: readonly AttrSource[] = ['change', 'base', 'nested', 'info', 'userfile'];

export type AttrTarget = 'worktree' | 'index' | 'commit';
export const ATTR_TARGETS: readonly AttrTarget[] = ['worktree', 'index', 'commit'];

/** What the passes take: the base, the head, the target. */
export interface RowOpts {
  base: string;
  head?: string;
  target: { kind: 'worktree'; untracked: boolean } | { kind: 'index' } | { kind: 'commit'; sha: string };
}

export interface GitRow {
  /** The work tree. */
  dir: string;
  /** The row's temp folder (the home, the global configuration, an attributes file). */
  root: string;
  /** git in `dir`, isolated; throws on a non-zero exit. Returns stdout, trimmed. */
  sh(...args: string[]): string;
  /** Writes a file of the work tree (`/`-separated path), its folders made. */
  put(rel: string, data: string | Buffer): void;
  /** The row's global configuration file's text (replaced). */
  setGlobal(text: string): void;
  /** Commits everything on main, then checks `feature` out. */
  branch(): void;
  /** The change as `target` reads it: staged for `index`; committed, main checked out (a reviewer's machine), for `commit`. */
  at(target: AttrTarget, untracked?: boolean): RowOpts;
}

/** Every variable the row sets, beside the inherited `GIT_*` it drops. */
const ROW_KEYS = ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM'] as const;

/** Runs `fn` in a fresh repository on `main`, git isolated for the row (this process's own git calls too). */
export async function inIsolatedRepo<T>(fn: (row: GitRow) => Promise<T>): Promise<T> {
  const root = makeTempDir('attr-row-');
  const home = join(root, 'home');
  const dir = join(root, 'repo');
  mkdirSync(home);
  mkdirSync(dir);
  const global = join(root, 'global.gitconfig');
  writeFileSync(global, '');
  const saved = new Map<string, string | undefined>();
  for (const k of Object.keys(process.env)) {
    if (/^GIT_/i.test(k)) {
      saved.set(k, process.env[k]);
      delete process.env[k];
    }
  }
  for (const k of ROW_KEYS) if (!saved.has(k)) saved.set(k, process.env[k]);
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.XDG_CONFIG_HOME = join(home, '.config');
  process.env.GIT_CONFIG_GLOBAL = global;
  process.env.GIT_CONFIG_NOSYSTEM = '1';
  const sh = (...args: string[]): string => {
    const r = spawnSync('git', ['-c', 'user.email=row@example.invalid', '-c', 'user.name=row', '-c', 'commit.gpgsign=false', ...args], {
      cwd: dir,
      env: process.env,
      encoding: 'utf8',
      maxBuffer: 1 << 28,
    });
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const put = (rel: string, data: string | Buffer): void => {
    const abs = join(dir, ...rel.split('/'));
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, data);
  };
  const row: GitRow = {
    dir,
    root,
    sh,
    put,
    setGlobal: (text) => writeFileSync(global, text),
    branch: () => {
      sh('add', '-A');
      sh('commit', '-qm', 'base', '--allow-empty');
      sh('checkout', '-q', '-b', 'feature');
    },
    at: (target, untracked = true) => {
      if (target === 'worktree') return { base: 'main', target: { kind: 'worktree', untracked } };
      sh('add', '-A');
      if (target === 'index') return { base: 'main', target: { kind: 'index' } };
      sh('commit', '-qm', 'change', '--allow-empty');
      const head = sh('rev-parse', 'HEAD');
      sh('checkout', '-q', 'main');
      return { base: 'main', head, target: { kind: 'commit', sha: head } };
    },
  };
  try {
    sh('init', '-q');
    sh('symbolic-ref', 'HEAD', 'refs/heads/main');
    sh('config', 'core.autocrlf', 'false');
    return await fn(row);
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

/** One file of a row: its text on main (null: absent) and after the change (null: deleted). */
export interface RowFile {
  path: string;
  base: string | Buffer | null;
  next: string | Buffer | null;
}

/**
 * The change of a row: `files` on main and after, with the attribute line `line` (`*.ts binary`, a macro's definition
 * first) where `source` puts it — before the base commit for `base` and `userfile` (the user's own file, named by
 * the row's global configuration), after it for the others. `info` is `$GIT_DIR/info/attributes`.
 */
export function attributedChange(row: GitRow, source: AttrSource, line: string, files: readonly RowFile[]): void {
  if (source === 'userfile') {
    const file = join(row.root, 'user-attributes');
    writeFileSync(file, line);
    row.setGlobal(`[core]\n\tattributesFile = ${file.replace(/\\/g, '/')}\n`);
  }
  if (source === 'base') row.put('.gitattributes', line);
  for (const f of files) if (f.base !== null) row.put(f.path, f.base);
  row.branch();
  if (source === 'change') row.put('.gitattributes', line);
  if (source === 'nested') row.put('src/.gitattributes', line);
  if (source === 'info') row.put('.git/info/attributes', line);
  for (const f of files) {
    if (f.next === null) row.sh('rm', '-q', '--', f.path);
    else row.put(f.path, f.next);
  }
}

/**
 * `read` on each target of one change, in the order a change goes through them on one repository: the working tree
 * (uncommitted), the index (staged), a commit (committed, main checked out — a reviewer's machine). One repository for
 * the three: a row's setup is most of its time on Windows.
 */
export async function onEachTarget<T>(row: GitRow, read: (opts: RowOpts) => Promise<T>): Promise<Record<AttrTarget, T>> {
  const worktree = await read(row.at('worktree'));
  const index = await read(row.at('index'));
  const commit = await read(row.at('commit'));
  return { worktree, index, commit };
}

/** A finding as `rule path:line` — `-` for none. */
export const findingRows = (r: { findings: ReadonlyArray<{ rule_id?: string; file_path?: string; line_start?: number }> } | null): string[] | null =>
  r === null ? null : r.findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start ?? '-')}`).sort();
