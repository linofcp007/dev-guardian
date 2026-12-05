/**
 * The CI gate's `--baseline-ref` and `--rules-ref`: what a pull request
 * cannot change about its own gate.
 *
 * ---- The threat ------------------------------------------------------------
 *
 * A pull request's checkout holds the pull request's own
 * `.guardian/baseline.json` and its own scanner configuration. A gate that
 * reads them from the tree it scans lets the change under review decide how
 * it is judged: a fork adds its new findings to the baseline, deletes the
 * rule that would catch them from `.semgrep.yml`, or lists the file in
 * `.guardianignore` — and passes.
 *
 * ---- `--baseline-ref <ref>` ------------------------------------------------
 *
 * `.guardian/baseline.json` is read with git from the commit `<ref>` names
 * (`git ls-tree` for the entry, `git cat-file` for its bytes, the size checked
 * first), never from the working tree. None at that commit is no baseline —
 * every finding is new; a ref that names no commit is a usage error, never "no
 * baseline" (`resolveCiRef`).
 *
 * ---- `--rules-ref <ref>` ---------------------------------------------------
 *
 * Every file of {@link FROM_REF_FILES}, and each Semgrep rule file the ref's
 * own `.dev-guardian/configs.json` records, is copied from that commit into a
 * temporary directory ({@link copyConfigFromRef}); the scanners are handed
 * that copy explicitly and never read the tree's:
 *
 *   | file                                        | read by                 | the copy reaches it as                              |
 *   | ------------------------------------------- | ----------------------- | --------------------------------------------------- |
 *   | `.semgrep.yml`, `.semgrep.yaml`, manifest's | Semgrep (`scan_sast`)   | `--config=<copy>` (`InvokeContext.rulesProjectPath`: |
 *   | `semgrep/` targets                          |                         | rule ids as from the project root, baselines match) |
 *   | `.guardianignore`                           | every scan              | `loadProjectExclusions(project, <copy dir>)`; the   |
 *   |                                             |                         | submodule and size gaps and the language report     |
 *   |                                             |                         | read it too (`guardianIgnoreFrom`)                  |
 *   | `.trivyignore`                              | Trivy (deps, IaC)       | `--ignorefile <copy>`                               |
 *   | `.bandit`                                   | Bandit (`scan_sast`)    | `--ini <copy>` (the neutral one when the ref has none) |
 *   | `.guardian/scan.yml`                        | every Semgrep scan, and | its timeouts and jobs (`semgrepScanFlags(<copy>)`);  |
 *   |                                             | the gate                | the gate's `accept_timeouts` (`runScans.ts`)         |
 *
 * A file the ref does not have is not read from the tree either: the scan runs
 * as the project would with none. One the ref has but that cannot be copied —
 * over {@link CONFIG_MAX_BYTES}, not a file, a link leaving the repository —
 * stops the run (`CiRefError`): leaving it out would run fewer rules, or
 * exclude less, than the ref says, without a word.
 *
 * ---- What stays the tree's, named ------------------------------------------
 *
 * The rest of what the gate's scanners read from the repository
 * ({@link GATE_CONFIG}'s `tree` runners) is not taken from the ref:
 *
 *   - `.semgrepignore` — Semgrep reads every one in the tree it scans; the
 *     only flags that would change that (`--x-ignore-semgrepignore-files`,
 *     `--x-semgrepignore-filename`) are marked INTERNAL in 1.176.1's help, "may
 *     change or disappear without notice", and the second reads a file placed
 *     IN the scanned tree.
 *   - `.gitleaks.toml`, `.gitleaksignore` — measured on gitleaks 8.30.1:
 *     `--config` does replace the tree's `.gitleaks.toml`, but
 *     `<source>/.gitleaksignore` is read whatever `--gitleaks-ignore-path`
 *     names, and from any working directory. A fingerprint there hides a
 *     secret as surely as an allowlist, so taking the one from the ref and not
 *     the other would protect nothing.
 *   - actionlint's and zizmor's configuration — the workflows they audit are
 *     the pull request's own anyway.
 *   - the .NET build's `.editorconfig`, `.globalconfig`, `Directory.Build.*`
 *     and NuGet configuration — the build reads them from the tree it
 *     compiles.
 *
 * Each of those the pull request adds, changes or deletes against the ref is
 * named in the gate's output ({@link configDifferences}) — neither counted nor
 * a coverage gap: a pull request may legitimately edit its `.editorconfig`,
 * and a reviewer decides. So is each {@link FROM_REF_FILES} file it changes,
 * as not applied.
 *
 * ---- `--reset-exclusions-from <ref>`: the ones no flag can reach ----------
 *
 * Named was not enough for three of them: a pull request adding a
 * `.semgrepignore` (at any depth) or a `.gitleaksignore` passed the gate with
 * exit 0, the only trace a line of the job log. No scanner flag reads them
 * from elsewhere, so in a DISPOSABLE checkout the files themselves are put
 * back ({@link resetExclusionsFromRef}): every `.semgrepignore` the scan of
 * the project reads — at any depth below it, and in each directory above it
 * up to the repository root, which Semgrep also consults — and the project's
 * `.gitleaksignore` and `.gitleaks.toml`, restored to the ref's bytes, and
 * deleted where the ref has none. A CLI option rather than a shell step in
 * each CI template: one implementation, tested here, for all three hosts.
 * It runs only where the environment says CI ({@link ciEnvironment}): on a
 * developer's clean checkout it would revert their own exclusion files. It
 * refuses anything but a clean checkout (it rewrites files), a gitignored or
 * untracked exclusion file (no fresh checkout holds one, and deleting it
 * could not be undone), and a path through a link; an exclusion file that IS
 * a link is unlinked and replaced, never written through.
 */

import { lstatSync, mkdirSync, unlinkSync, writeFileSync, type Stats } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import { MANIFEST_RELATIVE_PATH, readManifest } from '../configdrift/manifest.js';
import { execGitBuffer } from '../platform/gitSafety.js';
import '../runners/gitExec.js';
import { readProjectText } from '../platform/projectFs.js';
import { CONVENTIONAL_TARGETS, SEMGREP_SOURCE_PREFIX } from '../platform/projectSemgrepConfig.js';
import { git, mergeBase, repoState, resolveCommit, showPrefix, splitNul } from '../runners/git.js';
import { REPO_CONFIG, type RepoConfigRunner } from '../runners/repoConfig.js';
import { PROJECT_TRIVYIGNORE } from '../runners/trivyRun.js';
import { GUARDIAN_IGNORE_FILE } from '../platform/guardianIgnore.js';
import { SCAN_SETTINGS_RELATIVE_PATH } from '../platform/scanSettings.js';
import { BASELINE_RELATIVE_PATH, readBaselineText } from './baseline.js';
import type { BaselineParseResult, ConfigDifference, ExclusionReset } from './types.js';

export type { ConfigDifference, ExclusionReset } from './types.js';

/** A ref that cannot be used, said as the CLI prints it (exit 3). */
export class CiRefError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CiRefError';
  }
}

/** A `--baseline-ref` / `--rules-ref` resolved against the scanned project. */
export interface ResolvedRef {
  /** As the caller spelled it. */
  ref: string;
  /** The commit it names. */
  commit: string;
  /** The project's path inside its repository: `''` at the root, else `sub/`. */
  prefix: string;
}

/** The largest baseline read from a ref. */
export const BASELINE_MAX_BYTES = 32 * 1024 * 1024;
/** The largest configuration or rule file copied from a ref. */
export const CONFIG_MAX_BYTES = 8 * 1024 * 1024;

/**
 * The repository files `--rules-ref` takes from the ref (the module comment's
 * table), project-relative. The Semgrep rule files a manifest records are
 * added per ref ({@link copyConfigFromRef}).
 */
export const FROM_REF_FILES: readonly string[] = [
  ...CONVENTIONAL_TARGETS,
  MANIFEST_RELATIVE_PATH,
  GUARDIAN_IGNORE_FILE,
  PROJECT_TRIVYIGNORE,
  '.bandit',
  // Semgrep's timeouts and jobs, and the timeouts the gate accepts: a pull request must
  // not accept the timeout its own change causes (platform/scanSettings.ts).
  SCAN_SETTINGS_RELATIVE_PATH,
];

/**
 * Every runner of `runners/repoConfig.ts#REPO_CONFIG`, by what the gate does
 * with its files — complete by construction (`refConfig.test.ts`):
 *   - `ref`: taken from `--rules-ref` ({@link FROM_REF_FILES});
 *   - `tree`: the gate runs it and it reads the tree's own — named when the
 *     pull request changes one (the module comment says why each);
 *   - `not_in_gate`: no step of the gate's pipeline runs it.
 */
export const GATE_CONFIG: Readonly<Record<RepoConfigRunner, 'ref' | 'tree' | 'not_in_gate'>> = {
  guardian: 'ref',
  trivy: 'ref',
  bandit: 'ref',
  semgrep: 'tree',
  gitleaks: 'tree',
  actionlint: 'tree',
  zizmor: 'tree',
  'dotnet-analyzers': 'tree',
  // scan_sast's cppcheck pass reads the tree's compile_commands.json.
  cppcheck: 'tree',
  // deps_audit, scan_containers and quality_check are not gate steps.
  'pip-audit': 'not_in_gate',
  dotnet: 'not_in_gate',
  hadolint: 'not_in_gate',
  ruff: 'not_in_gate',
  jscpd: 'not_in_gate',
  radon: 'not_in_gate',
  staticcheck: 'not_in_gate',
  eslint: 'not_in_gate',
  shellcheck: 'not_in_gate',
  detekt: 'not_in_gate',
  // review_pr only (runners/squawkRun.ts): the CLI gate runs no squawk.
  squawk: 'not_in_gate',
};

/** What `--rules-ref` copied, for the gate's output. */
export interface RefConfigCopy {
  /** The directory holding the copies at their project-relative paths — what the scanners read. */
  root: string;
  /** Project-relative paths copied from the ref. */
  copied: string[];
  /** Looked for at the ref, and not there (so read from nowhere). */
  absent: string[];
}

/**
 * `ref` resolved against the project: the commit it names, and the project's
 * place in its repository. Throws {@link CiRefError} — never an empty answer
 * — when the project is not in a git work tree or `ref` names no commit
 * there (a shallow clone, a base branch that was never fetched).
 */
export async function resolveCiRef(projectPath: string, ref: string, flag: string): Promise<ResolvedRef> {
  if (ref.length === 0) throw new CiRefError(`${flag} requires a value`);
  if (ref.startsWith('-')) throw new CiRefError(`${flag} takes a git ref, not an option (got '${ref}')`);
  const state = await repoState(projectPath);
  if (state.kind === 'not_git') {
    throw new CiRefError(`${flag} ${ref}: ${projectPath} is not inside a git work tree`);
  }
  if (state.kind === 'error') throw new CiRefError(`${flag} ${ref}: git cannot read the repository (${state.message})`);
  const commit = await resolveCommit(projectPath, ref);
  if (commit === null) {
    throw new CiRefError(
      `${flag} ${ref}: names no commit in this repository — fetch it first (a shallow clone, or a base ` +
        'branch the checkout never fetched, does not have it)',
    );
  }
  let prefix: string;
  try {
    prefix = await showPrefix(projectPath);
  } catch (e) {
    throw new CiRefError(`${flag} ${ref}: ${e instanceof Error ? e.message : String(e)}`);
  }
  return { ref, commit, prefix };
}

/** An entry of the ref's tree: `git ls-tree` of one path. */
interface TreeEntry {
  mode: string;
  type: string;
  object: string;
}

/** The ref's tree entry at `fullPath` (repository-relative), or null when there is none. */
async function treeEntry(cwd: string, commit: string, fullPath: string): Promise<TreeEntry | null> {
  const r = await git(cwd, ['ls-tree', '-z', '--full-tree', commit, '--', fullPath]);
  if (r.exitCode !== 0) throw new CiRefError(`git ls-tree ${commit.slice(0, 12)} -- ${fullPath} failed: ${firstLine(r.stderr)}`);
  for (const line of splitNul(r.stdout)) {
    const tab = line.indexOf('\t');
    if (tab < 0 || line.slice(tab + 1) !== fullPath) continue;
    const [mode, type, object] = line.slice(0, tab).split(' ');
    if (mode === undefined || type === undefined || object === undefined) continue;
    return { mode, type, object };
  }
  return null;
}

/** The bytes of blob `object`, refused over `maxBytes` (checked before reading). */
async function blobBytes(cwd: string, object: string, maxBytes: number, label: string): Promise<Buffer> {
  const size = await git(cwd, ['cat-file', '-s', object]);
  const n = Number(size.stdout.trim());
  if (size.exitCode !== 0 || !Number.isInteger(n)) throw new CiRefError(`${label}: git cat-file -s failed: ${firstLine(size.stderr)}`);
  if (n > maxBytes) throw new CiRefError(`${label} is ${n} bytes, over the ${maxBytes}-byte limit — not read`);
  // The bytes as git stored them — `cat-file blob` runs no filter or
  // textconv driver — hardened like every git (`platform/gitSafety.ts`).
  const r = await execGitBuffer(cwd, ['cat-file', 'blob', object], { timeoutMs: 60_000, maxBuffer: maxBytes + 1 });
  if (r.failure !== null) throw new CiRefError(`${label}: ${r.failure.message}`);
  if (r.status !== 0) throw new CiRefError(`${label}: git cat-file blob failed`);
  return r.stdout;
}

/**
 * The bytes of the regular file at `rel` (project-relative) in the ref's
 * commit, or null when the ref has no entry there. A symbolic link is followed
 * once, inside the repository — what a checkout of the ref would give a
 * scanner; a link to a link, one leaving the repository, a directory or a
 * submodule are refused ({@link CiRefError}).
 */
export async function readAtRef(projectPath: string, at: ResolvedRef, rel: string, maxBytes: number): Promise<Buffer | null> {
  const fullPath = `${at.prefix}${rel}`;
  const label = `${rel} at ${at.ref}`;
  const entry = await treeEntry(projectPath, at.commit, fullPath);
  if (entry === null) return null;
  if (entry.mode === '120000') {
    const target = (await blobBytes(projectPath, entry.object, 4096, label)).toString('utf8');
    const resolved = posix.normalize(posix.join(posix.dirname(fullPath), target));
    if (target.startsWith('/') || resolved === '..' || resolved.startsWith('../')) {
      throw new CiRefError(`${label} is a symbolic link out of the repository (${target}) — not read`);
    }
    const followed = await treeEntry(projectPath, at.commit, resolved);
    if (followed === null) throw new CiRefError(`${label} is a symbolic link to ${target}, which the ref does not have`);
    if (followed.type !== 'blob' || followed.mode === '120000') {
      throw new CiRefError(`${label} is a symbolic link to ${target}, which is not a regular file — not read`);
    }
    return blobBytes(projectPath, followed.object, maxBytes, label);
  }
  if (entry.type !== 'blob') throw new CiRefError(`${label} is not a file (a ${entry.type === 'commit' ? 'submodule' : 'directory'}) — not read`);
  return blobBytes(projectPath, entry.object, maxBytes, label);
}

/** What `--baseline-ref` read. */
export interface BaselineAtRef {
  /** The baseline's text, or null when the ref has none (no baseline: every finding is new). */
  text: string | null;
  /** The scanned tree's `.guardian/baseline.json` differs from the ref's (added, changed or deleted): not read. */
  treeDiffers: boolean;
}

/** `.guardian/baseline.json` at the ref — see the module comment. */
export async function readBaselineAtRef(projectPath: string, at: ResolvedRef): Promise<BaselineAtRef> {
  const bytes = await readAtRef(projectPath, at, BASELINE_RELATIVE_PATH, BASELINE_MAX_BYTES);
  const changed = await changedAgainst(projectPath, at, [literal(BASELINE_RELATIVE_PATH)]);
  return { text: bytes === null ? null : bytes.toString('utf8'), treeDiffers: changed.size > 0 };
}

/**
 * The merge base of a `--diff-base` ref with HEAD: the call the diff passes make (`testintegrity/gitChanges.ts`,
 * `runners/git.ts#mergeBase` over the ref's commit and HEAD), with their inputs — so the baseline, the accepted
 * timeouts and the passes read one commit, never the ref's tip or a second resolution of it (3.21.0). Null: none in
 * this clone.
 */
export function changeMergeBase(projectPath: string, diffBase: ResolvedRef): Promise<string | null> {
  return mergeBase(projectPath, diffBase.commit, 'HEAD');
}

/**
 * What `scan --diff-base <ref>` reads at that ref's merge base with HEAD (3.21.0, `ci/types.ts#MergeBaseBaselineSource`):
 * the baseline there, parsed (null: none there), or why it was not read — no merge base, or a file that is not one
 * the reader takes (over {@link BASELINE_MAX_BYTES}, a link out of the repository, not a document) — and then the tree's
 * reading stands alone: what is read there only ever adds findings, so not reading it is a note, never a gap.
 */
export type BaselineAtMergeBase =
  | { commit: string; parsed: BaselineParseResult | null }
  | { commit: string | null; error: string };

export async function readBaselineAtMergeBase(projectPath: string, diffBase: ResolvedRef): Promise<BaselineAtMergeBase> {
  const commit = await changeMergeBase(projectPath, diffBase);
  if (commit === null) return { commit: null, error: `no merge base of ${diffBase.ref} and HEAD in this clone (a shallow fetch?)` };
  const at: ResolvedRef = { ref: `the merge base with ${diffBase.ref} (${commit.slice(0, 12)})`, commit, prefix: diffBase.prefix };
  let bytes: Buffer | null;
  try {
    bytes = await readAtRef(projectPath, at, BASELINE_RELATIVE_PATH, BASELINE_MAX_BYTES);
  } catch (e) {
    return { commit, error: e instanceof Error ? e.message : String(e) };
  }
  const read = readBaselineText(bytes === null ? null : bytes.toString('utf8'));
  if (read.status === 'invalid') return { commit, error: `${BASELINE_RELATIVE_PATH} at ${at.ref} cannot be read: ${read.error}` };
  return { commit, parsed: read.status === 'ok' ? read.parsed : null };
}

/** A path with nothing a scanner could be pointed out of the copy with: relative, no `..`, no drive. */
function safeRelative(path: string): boolean {
  if (path.length === 0 || path.includes('\0') || path.includes('\\')) return false;
  if (path.startsWith('/') || /^[A-Za-z]:/.test(path)) return false;
  return !path.split('/').some((segment) => segment === '..' || segment === '');
}

/**
 * Copies {@link FROM_REF_FILES} — and the Semgrep rule files the ref's own
 * manifest records — from the ref into `into` at their project-relative
 * paths. A manifest entry whose target is not a plain relative path is
 * dropped from the copy of the manifest (so nothing reads outside `into`),
 * and the run stops (`CiRefError`) — the ref names a rule file the gate
 * cannot read.
 */
export async function copyConfigFromRef(projectPath: string, at: ResolvedRef, into: string): Promise<RefConfigCopy> {
  mkdirSync(into, { recursive: true });
  const copied: string[] = [];
  const absent: string[] = [];
  const put = (rel: string, bytes: Buffer): void => {
    const dest = join(into, ...rel.split('/'));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, bytes);
    copied.push(rel);
  };
  for (const rel of FROM_REF_FILES) {
    const bytes = await readAtRef(projectPath, at, rel, CONFIG_MAX_BYTES);
    if (bytes === null) absent.push(rel);
    else put(rel, bytes);
  }
  const manifest = copied.includes(MANIFEST_RELATIVE_PATH) ? readManifest(into) : null;
  for (const entry of manifest?.entries ?? []) {
    if (!entry.source.startsWith(SEMGREP_SOURCE_PREFIX) || copied.includes(entry.target)) continue;
    if (!safeRelative(entry.target)) {
      throw new CiRefError(
        `${MANIFEST_RELATIVE_PATH} at ${at.ref} records the Semgrep rules '${entry.target}', which is not a path ` +
          'inside the project — not read',
      );
    }
    const bytes = await readAtRef(projectPath, at, entry.target, CONFIG_MAX_BYTES);
    // A recorded target the ref does not have is drift, not breakage — the
    // tree scan skips it the same way (`platform/projectSemgrepConfig.ts`).
    if (bytes === null) absent.push(entry.target);
    else put(entry.target, bytes);
  }
  return { root: into, copied, absent };
}

/** A pathspec for one project-relative file, taken literally. */
function literal(rel: string): string {
  return `:(literal)${rel}`;
}

/**
 * The paths of `commit`'s tree that `pathspecs` match (3.22.0, HD-4): `git diff-tree` from the empty tree — its id from
 * `git hash-object -t tree` over an empty stdin, right for SHA-1 and SHA-256 repositories — so the output grows with the
 * matches, never with the tree. `git ls-tree -r` (3.21.0) listed every path, and past git's output bound (100,000,000
 * bytes, about 1.3 million paths) failed. `relative`: limited to `cwd`'s folder, the paths relative to it, as `ls-tree`
 * without `--full-tree` listed them. A caller still filters by name: a pathspec matches a leading folder too. The
 * pathspecs' magic is read as git's default whatever the environment says: every git dev-guardian runs gets git's four
 * global pathspec switches at `0` (`platform/gitSafety.ts`, 3.22.0 review 1).
 */
async function treePathsMatching(cwd: string, commit: string, pathspecs: readonly string[], relative: boolean, label: string): Promise<string[]> {
  const empty = await git(cwd, ['hash-object', '-t', 'tree', '--stdin']);
  const emptyTree = empty.stdout.trim();
  if (empty.exitCode !== 0 || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(emptyTree)) {
    throw new CiRefError(`git hash-object -t tree failed: ${firstLine(empty.stderr) || emptyTree}`);
  }
  const args = ['diff-tree', '-r', '-z', '--name-only', '--no-renames', ...(relative ? ['--relative'] : []), emptyTree, commit, '--', ...pathspecs];
  const listed = await git(cwd, args);
  if (listed.exitCode !== 0) throw new CiRefError(`git diff-tree ${label} failed: ${firstLine(listed.stderr)}`);
  return splitNul(listed.stdout);
}

/**
 * The pathspec(s) of one configuration file: at any depth when it is `nested` — in any case (3.21.0): a scanner opens
 * its file by one spelling, and a file system that folds case (Windows', macOS') serves it a case variant
 * (`.SemgrepIgnore`, measured with Semgrep 1.182; `.GuardianIgnore`, read by dev-guardian itself). On one that does not,
 * a variant is named too: louder only, never a file the scanner read left out.
 */
function pathspecsOf(file: string, nested: boolean): string[] {
  return nested ? [`:(glob,icase)**/${file}`] : [`:(literal,icase)${file}`];
}

/** Whether `path` (project-relative) is the configuration file `file` — `nested`: at any depth — compared in any case ({@link pathspecsOf}). */
function isConfigPath(path: string, file: string, nested: boolean): boolean {
  const name = nested ? (path.split('/').pop() ?? path) : path;
  return name.toLowerCase() === file.toLowerCase();
}

/** A `.semgrepignore` line including another file's patterns: Semgrep's `:include <file>` (blanks around it allowed, measured on 1.182). */
const SEMGREP_INCLUDE = /^[ \t]*:include[ \t]+(.+?)[ \t]*$/;
const SEMGREP_IGNORE = '.semgrepignore';

/**
 * The project-relative `.semgrepignore` files of `at`'s tree, at any depth and in any case (3.22.0, HD-4: listed by
 * {@link treePathsMatching}, never the whole tree), each one a file of that name — a path the pathspec matched through
 * a folder of that name is not one.
 */
export async function semgrepIgnoresAt(projectPath: string, at: ResolvedRef): Promise<string[]> {
  const listed = await treePathsMatching(projectPath, at.commit, pathspecsOf(SEMGREP_IGNORE, true), true, at.ref);
  return listed.filter((path) => isConfigPath(path, SEMGREP_IGNORE, true));
}

/**
 * The project-relative files the `.semgrepignore` files at `at` include (3.21.0): Semgrep reads their patterns as that
 * `.semgrepignore`'s own, so an edit to one decides what Semgrep scans as an edit to the `.semgrepignore` would —
 * `:include .gitignore` (Semgrep's documented form) makes the change's `.gitignore` drop a TRACKED file from a directory
 * scan (measured on 1.182). Read where the change cannot write them, at the merge base (a `.semgrepignore` the change
 * edits is named itself); each path as Semgrep resolves it — from the including file's own folder, one level (an
 * included file's own `:include` is not followed), never out of the project or from an absolute path. A
 * `.semgrepignore` there that cannot be read (over {@link CONFIG_MAX_BYTES}, a link out) adds nothing: it is the base's.
 */
async function semgrepIncludes(projectPath: string, at: ResolvedRef): Promise<string[]> {
  const out = new Set<string>();
  for (const path of await semgrepIgnoresAt(projectPath, at)) {
    const bytes = await readAtRef(projectPath, at, path, CONFIG_MAX_BYTES).catch(() => null);
    if (bytes === null) continue;
    const dir = posix.dirname(path);
    for (const line of bytes.toString('utf8').split(/\r?\n/)) {
      const target = SEMGREP_INCLUDE.exec(line)?.[1];
      if (target === undefined || target.startsWith('/')) continue;
      const rel = posix.normalize(posix.join(dir, target));
      if (safeRelative(rel)) out.add(rel);
    }
  }
  return [...out].sort();
}

/**
 * Project-relative paths (among `pathspecs`) where the working tree differs
 * from the ref: tracked changes from `git diff <commit>` (the working tree,
 * against the ref), and untracked files git does not ignore — a local run's
 * new `.gitleaksignore` is read by gitleaks whether or not it is committed.
 */
async function changedAgainst(
  projectPath: string,
  at: ResolvedRef,
  pathspecs: readonly string[],
  /** The index instead (`--cached`, a staged scope): no untracked file is one of its changes. */
  staged = false,
): Promise<Map<string, ConfigDifference['change']>> {
  const out = new Map<string, ConfigDifference['change']>();
  if (pathspecs.length === 0) return out;
  const diff = await git(projectPath, [
    'diff',
    ...(staged ? ['--cached'] : []),
    '--name-status',
    '-z',
    '--no-renames',
    '--relative',
    '--ignore-submodules=dirty',
    at.commit,
    '--',
    ...pathspecs,
  ]);
  if (diff.exitCode !== 0) throw new CiRefError(`git diff ${at.ref} failed: ${firstLine(diff.stderr)}`);
  readNameStatus(diff.stdout, out);
  if (staged) return out;
  const untracked = await git(projectPath, ['ls-files', '-z', '--others', '--exclude-standard', '--', ...pathspecs]);
  if (untracked.exitCode !== 0) throw new CiRefError(`git ls-files failed: ${firstLine(untracked.stderr)}`);
  for (const path of splitNul(untracked.stdout)) if (!out.has(path)) out.set(path, 'added');
  return out;
}

/**
 * Every repository configuration file the gate reads that the scanned tree
 * holds differently from the ref: added, modified or deleted — each with the
 * copy the scan read (`ConfigDifference.applied`) and the scanners that
 * read it. `fromRef` is the copy `--rules-ref` made: its files, and the rule
 * files the ref's manifest recorded, were read from the ref. Sorted by path.
 */
export async function configDifferences(
  projectPath: string,
  at: ResolvedRef,
  fromRef: RefConfigCopy,
): Promise<ConfigDifference[]> {
  return (await configChanges(projectPath, at, fromRef, { refApplied: true, against: 'worktree' })).map(({ runners: _runners, ...d }) => d);
}

/**
 * Who reads a configuration file, by the name its run takes in `tools_run` (`trivy` is every `trivy:<kind>` run too) —
 * or a reader with no such run, which every gate has: git (`.gitattributes`), dev-guardian itself (`.guardianignore`,
 * the gate's `accept_timeouts`).
 */
export const ALWAYS_RUNS: ReadonlySet<string> = new Set(['git', 'guardian', 'gate']);

/** A {@link ConfigDifference} with the names of its readers' runs ({@link ALWAYS_RUNS}). */
export interface ConfigChange extends ConfigDifference {
  runners: string[];
}

/**
 * {@link configDifferences}' reading, with what the 3.21.0 diff gates add (HD-4, `testintegrity/configChanged.ts`):
 * each file's readers by their runs' names, and two choices. `refApplied`: false in a gate that takes nothing from a
 * ref (dev-spec-driven's `--diff-base`, `review_pr`, a diff-scoped `scan_sast`): every file is then the tree's
 * (`applied: 'tree'`) — the `--rules-ref` labels say what the gate does under a ref, and only there. `against`: what
 * is compared with `at` — the working tree (untracked files and the ignored files gitleaks reads by path included),
 * the index (a staged scope), or a commit (`review_pr`'s head when it is not checked out).
 */
export async function configChanges(
  projectPath: string,
  at: ResolvedRef,
  fromRef: Pick<RefConfigCopy, 'copied' | 'absent'>,
  opts: { refApplied: boolean; against: 'worktree' | 'index' | { commit: string } },
): Promise<ConfigChange[]> {
  // path spec -> (applied, readers), for the classification afterwards.
  const specs: Array<{ file: string; nested: boolean; applied: 'tree' | 'ref'; reader: string; runners: string[] }> = [];
  for (const [runner, where] of Object.entries(GATE_CONFIG) as Array<[RepoConfigRunner, 'ref' | 'tree' | 'not_in_gate']>) {
    if (where === 'not_in_gate') continue;
    for (const spec of REPO_CONFIG[runner]) {
      specs.push({ file: spec.file, nested: spec.nested === true, applied: where, reader: runner, runners: [runner] });
    }
  }
  // The tree's own manifest is not read, but a rule file it adds is a change
  // the pull request makes to what would run: named, as not applied.
  const treeTargets = (readManifest(projectPath)?.entries ?? [])
    .filter((e) => e.source.startsWith(SEMGREP_SOURCE_PREFIX) && safeRelative(e.target))
    .map((e) => e.target);
  const semgrepRules = [
    ...new Set([...CONVENTIONAL_TARGETS, MANIFEST_RELATIVE_PATH, ...fromRef.copied, ...fromRef.absent, ...treeTargets]),
  ];
  for (const file of semgrepRules) {
    if (specs.some((s) => !s.nested && s.file === file)) continue;
    specs.push({ file, nested: false, applied: 'ref', reader: file === MANIFEST_RELATIVE_PATH ? 'semgrep (rule files it records)' : 'semgrep', runners: ['semgrep'] });
  }
  specs.push({ file: SCAN_SETTINGS_RELATIVE_PATH, nested: false, applied: 'ref', reader: 'semgrep (timeouts), the gate (accept_timeouts)', runners: ['semgrep', 'gate'] });
  // No scanner's, but it decides how git shows a file's changes: `binary` or
  // `-diff` made them "Binary files differ" to the history pass — which reads
  // none of the tree's since (`runners/git.ts#withoutTreeAttributes`) — and
  // still collapses the file's diff in a reviewer's view of the pull request.
  specs.push({ file: '.gitattributes', nested: true, applied: 'tree', reader: "git (how it diffs each file; not the secrets history pass, which reads none of the tree's)", runners: ['git'] });
  // A file a `.semgrepignore` includes is Semgrep's configuration too, read from the tree like the `.semgrepignore`.
  for (const file of await semgrepIncludes(projectPath, at)) {
    specs.push({ file, nested: false, applied: 'tree', reader: 'semgrep (a .semgrepignore includes it)', runners: ['semgrep'] });
  }
  const pathspecs = [...new Set(specs.flatMap((s) => pathspecsOf(s.file, s.nested)))];
  const against = opts.against;
  const changed = typeof against === 'object' ? await changedBetween(projectPath, at, against.commit, pathspecs) : await changedAgainst(projectPath, at, pathspecs, against === 'index');
  // A file the tree's scanners read by its path whether git ignores it or not
  // — gitleaks reads `<source>/.gitleaksignore` — is named when it is there
  // and gitignored too: neither `git diff` nor the untracked listing shows it.
  if (against === 'worktree') {
    const byPath = specs.filter((spec) => spec.applied === 'tree' && !spec.nested).map((spec) => spec.file);
    for (const [path, change] of await ignoredButPresent(projectPath, at, byPath)) changed.set(path, change);
  }
  const out: ConfigChange[] = [];
  for (const [path, change] of changed) {
    const matching = specs.filter((s) => isConfigPath(path, s.file, s.nested));
    if (matching.length === 0) continue;
    // A file read from the ref by one scanner and from the tree by another
    // (none today) would still have been applied: the tree wins the label.
    const applied = !opts.refApplied || matching.some((s) => s.applied === 'tree') ? 'tree' : 'ref';
    out.push({ path, change, applied, read_by: [...new Set(matching.map((s) => s.reader))].sort(), runners: [...new Set(matching.flatMap((s) => s.runners))].sort() });
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Project-relative paths (among `pathspecs`) a commit holds differently from the ref: `git diff <ref> <commit>`. */
async function changedBetween(projectPath: string, at: ResolvedRef, commit: string, pathspecs: readonly string[]): Promise<Map<string, ConfigDifference['change']>> {
  const out = new Map<string, ConfigDifference['change']>();
  if (pathspecs.length === 0) return out;
  const diff = await git(projectPath, ['diff', '--name-status', '-z', '--no-renames', '--relative', '--ignore-submodules=dirty', at.commit, commit, '--', ...pathspecs]);
  if (diff.exitCode !== 0) throw new CiRefError(`git diff ${at.ref} ${commit.slice(0, 12)} failed: ${firstLine(diff.stderr)}`);
  readNameStatus(diff.stdout, out);
  return out;
}

/** A `--name-status -z --no-renames` listing into `out`: added, deleted, or modified. */
function readNameStatus(stdout: string, out: Map<string, ConfigDifference['change']>): void {
  const fields = splitNul(stdout);
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const status = fields[i];
    const path = fields[i + 1];
    if (status === undefined || path === undefined) continue;
    out.set(path, status.startsWith('A') ? 'added' : status.startsWith('D') ? 'deleted' : 'modified');
  }
}

/**
 * Root files among `files` that git ignores but the working tree holds, and
 * how each differs from the ref: `added` when the ref has none, `modified`
 * when its bytes differ. One the same as the ref's is not named.
 */
async function ignoredButPresent(
  projectPath: string,
  at: ResolvedRef,
  files: readonly string[],
): Promise<Map<string, ConfigDifference['change']>> {
  const out = new Map<string, ConfigDifference['change']>();
  if (files.length === 0) return out;
  const r = await git(projectPath, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--', ...files.flatMap((f) => pathspecsOf(f, false))]);
  if (r.exitCode !== 0) throw new CiRefError(`git ls-files --ignored failed: ${firstLine(r.stderr)}`);
  for (const path of splitNul(r.stdout)) {
    // The pull request's own file: bounded, regular files only, never through
    // a link out of the project (`platform/projectFs.ts`). One that is there
    // but refused (a FIFO, a link out, oversized) is named as modified — it
    // is present and nothing vouches for it.
    const tree = readProjectText(projectPath, path, CONFIG_MAX_BYTES);
    if (tree.status === 'absent') continue;
    const atRef = await readAtRef(projectPath, at, path, CONFIG_MAX_BYTES).catch(() => null);
    if (atRef === null) out.set(path, 'added');
    else if (tree.status !== 'ok' || atRef.toString('utf8') !== tree.text) out.set(path, 'modified');
  }
  return out;
}

/** The exclusion files `--reset-exclusions-from` owns, at the project root. */
const RESET_ROOT_FILES: readonly string[] = ['.gitleaksignore', '.gitleaks.toml'];
/** Reset at every depth below the project, and in each directory above it up to the repository root. */
const RESET_NESTED_FILE = '.semgrepignore';

/** The lstat of `path`, or null when nothing is there. */
function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/**
 * The variable that says this process runs in CI, or null: `CI` (`true` or
 * `1` — GitHub Actions, GitLab CI and Bitbucket Pipelines all set
 * `CI=true`), else each host's own marker.
 */
export function ciEnvironment(env: NodeJS.ProcessEnv): string | null {
  const is = (name: string): boolean => (env[name] ?? '').trim().toLowerCase() === 'true';
  const ci = (env['CI'] ?? '').trim().toLowerCase();
  if (ci === 'true' || ci === '1') return 'CI';
  if (is('GITHUB_ACTIONS')) return 'GITHUB_ACTIONS';
  if (is('GITLAB_CI')) return 'GITLAB_CI';
  if ((env['BITBUCKET_BUILD_NUMBER'] ?? '').trim() !== '') return 'BITBUCKET_BUILD_NUMBER';
  return null;
}

/**
 * Puts the scanned tree's exclusion files back to the ref's — see the module
 * comment's `--reset-exclusions-from` section. Throws {@link CiRefError} —
 * before touching a file — outside CI (`env`), on a checkout that is not
 * clean, an exclusion file git does not track, or a directory on the way that
 * is a link.
 */
export async function resetExclusionsFromRef(
  projectPath: string,
  at: ResolvedRef,
  env: NodeJS.ProcessEnv = process.env,
): Promise<ExclusionReset> {
  const flag = '--reset-exclusions-from';
  if (ciEnvironment(env) === null) {
    throw new CiRefError(
      `${flag} rewrites tracked files and runs only in CI (CI=true); outside CI, review the PR's exclusion-file changes instead`,
    );
  }
  const top = await git(projectPath, ['rev-parse', '--show-toplevel']);
  if (top.exitCode !== 0) throw new CiRefError(`${flag}: git rev-parse --show-toplevel failed: ${firstLine(top.stderr)}`);
  const repoRoot = top.stdout.trim();
  const status = await git(repoRoot, ['status', '--porcelain=v1', '-z', '--untracked-files=all']);
  if (status.exitCode !== 0) throw new CiRefError(`${flag}: git status failed: ${firstLine(status.stderr)}`);
  const dirty = splitNul(status.stdout).map((e) => e.slice(3));
  if (dirty.length > 0) {
    throw new CiRefError(
      `${flag} rewrites files in the checkout, so it runs only in a clean checkout — a disposable CI one; ` +
        `this working tree has changes: ${dirty.slice(0, 5).join(', ')}${dirty.length > 5 ? `, and ${dirty.length - 5} more` : ''}`,
    );
  }
  // Repository-relative candidates: the project's own, and the ancestors' .semgrepignore.
  const prefix = at.prefix;
  const inScope = (rel: string): boolean => {
    const dir = posix.dirname(rel);
    const d = dir === '.' ? '' : `${dir}/`;
    return d.startsWith(prefix) || prefix.startsWith(d);
  };
  const candidates = new Set<string>(RESET_ROOT_FILES.map((f) => `${prefix}${f}`));
  const listed = await git(repoRoot, ['ls-files', '-z', '--cached', '--', `:(glob)**/${RESET_NESTED_FILE}`]);
  if (listed.exitCode !== 0) throw new CiRefError(`${flag}: git could not list ${RESET_NESTED_FILE} files: ${firstLine(listed.stderr)}`);
  // The ref's, case-sensitive as the name test below (3.22.0, HD-4: no longer its whole tree).
  const atRef = await treePathsMatching(repoRoot, at.commit, [`:(glob)**/${RESET_NESTED_FILE}`], false, at.ref).catch((e: unknown) => {
    throw new CiRefError(`${flag}: git could not list ${RESET_NESTED_FILE} files: ${e instanceof Error ? e.message : String(e)}`);
  });
  for (const rel of [...splitNul(listed.stdout), ...atRef]) {
    if (posix.basename(rel) === RESET_NESTED_FILE && inScope(rel)) candidates.add(rel);
  }
  // Present but untracked or ignored: not a fresh checkout — refused, whatever it holds.
  const loose = await git(repoRoot, [
    'ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--',
    ...RESET_ROOT_FILES.map((f) => `:(literal)${prefix}${f}`),
    `:(glob)**/${RESET_NESTED_FILE}`,
  ]);
  if (loose.exitCode !== 0) throw new CiRefError(`${flag}: git ls-files failed: ${firstLine(loose.stderr)}`);
  const untracked = splitNul(loose.stdout).filter((rel) => candidates.has(rel) || (posix.basename(rel) === RESET_NESTED_FILE && inScope(rel)));
  if (untracked.length > 0) {
    throw new CiRefError(
      `${flag}: ${untracked.join(', ')} is not tracked by git — no fresh checkout holds such a file, and deleting it ` +
        'could not be undone: run this only in a disposable CI checkout',
    );
  }

  const fromRoot: ResolvedRef = { ...at, prefix: '' };
  const plan: Array<{ rel: string; bytes: Buffer | null }> = [];
  for (const rel of [...candidates].sort()) {
    // Every directory on the way must be a real one: never write through a link.
    const segments = rel.split('/');
    for (let i = 1; i < segments.length; i++) {
      const st = lstatOrNull(join(repoRoot, ...segments.slice(0, i)));
      if (st !== null && !st.isDirectory()) {
        throw new CiRefError(`${flag}: ${segments.slice(0, i).join('/')} is not a directory (a link?) — ${rel} is not reset through it`);
      }
    }
    const here = lstatOrNull(join(repoRoot, ...segments));
    if (here !== null && here.isDirectory()) throw new CiRefError(`${flag}: ${rel} is a directory — not reset`);
    plan.push({ rel, bytes: await readAtRef(repoRoot, fromRoot, rel, CONFIG_MAX_BYTES) });
  }

  const restored: string[] = [];
  const removed: string[] = [];
  const shown = (rel: string): string => posix.relative(prefix === '' ? '.' : prefix.slice(0, -1), rel) || rel;
  const same = (a: Buffer, b: Buffer): boolean =>
    a.toString('utf8').replace(/\r\n/g, '\n') === b.toString('utf8').replace(/\r\n/g, '\n');
  for (const { rel, bytes } of plan) {
    const abs = join(repoRoot, ...rel.split('/'));
    const here = lstatOrNull(abs);
    if (bytes === null) {
      if (here === null) continue;
      unlinkSync(abs);
      removed.push(shown(rel));
      continue;
    }
    if (here !== null && here.isFile()) {
      // Bounded, regular files only (`platform/projectFs.ts`): the checkout's
      // copy is the pull request's, and a huge one is simply replaced.
      const current = readProjectText(repoRoot, rel, CONFIG_MAX_BYTES);
      if (current.status === 'ok' && same(Buffer.from(current.text, 'utf8'), bytes)) continue;
    }
    if (here !== null) unlinkSync(abs);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, bytes, { flag: 'wx' });
    restored.push(shown(rel));
  }
  return { ref: at.ref, commit: at.commit, restored, removed };
}

function firstLine(text: string): string {
  return text.split(/\r?\n/).find((l) => l.trim().length > 0)?.trim() ?? '';
}
