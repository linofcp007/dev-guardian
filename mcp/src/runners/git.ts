/**
 * The handful of git questions the scan pipelines ask, answered without a
 * shell and without git's path quoting.
 *
 * Every listing uses `-z`: NUL-separated, never quoted. Without it git prints
 * a non-ASCII path as `"h\303\251llo.py"` (core.quotePath) and a path with a
 * space is one line that a `tr ' ' '\n'` in a script splits into two — both
 * reproduced against `review-scan.sh`. Every listing that can be scoped also
 * uses `--relative`, so paths are relative to the PROJECT (which may be a
 * subdirectory of the repository), never to the repository root.
 *
 * Refs are resolved with `rev-parse --verify --end-of-options <ref>^{commit}`
 * before anything uses them: a ref that does not resolve is an error the
 * caller reports, never an empty diff — `review_pr` against a repository whose
 * default branch is `master` used to diff against a `main` that did not
 * exist, get nothing back, and report "no files changed", `ok`. And
 * `--end-of-options` means a ref spelt like an option (`--output=x`) is only
 * ever a ref.
 *
 * Runs `git` directly through `platform/gitSafety.ts#execGit`, like
 * `tools/gitState.ts`: these are quick local queries, not scanner runs, and
 * must not share the scan runner's limits (or its test doubles). That helper
 * is also what keeps the scanned repository's own git configuration from
 * running anything (`core.fsmonitor`, hooks, filter and textconv drivers).
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, parse } from 'node:path';
import { readSmallText } from '../hooks/configFile.js';
import { isBlobUpToCrlf, readsAsUtf8, storedAs } from '../platform/gitBlob.js';
import { ROOT_OUTPUT_PATHS } from '../platform/guardianOutput.js';
import { listProjectDir, projectEntryKindIn, readProjectBytes } from '../platform/projectFs.js';
import { textLines } from '../platform/textLines.js';
import { execGit } from '../platform/gitSafety.js';
import { batchArgs } from './argBatches.js';
// Every git here is stopped with its whole tree on a timeout (review 10, finding 12).
import './gitExec.js';

const GIT_TIMEOUT_MS = 60_000;
/** A checkout writes the whole tree: a large repository needs longer than a query. */
const CHECKOUT_TIMEOUT_MS = 10 * 60_000;

export interface GitResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  /**
   * Keys of the repository's own git configuration this run overrode
   * (`platform/gitSafety.ts`) — absent for almost every repository.
   */
  notApplied?: readonly string[];
  /** Of those, the filter keys that ran nothing (`GitSafety.filtersNotRun`) — absent when there is none. */
  filtersNotRun?: readonly string[];
  /** The filter drivers this run did run (`GitSafety.filtersRun`) — absent when there is none. */
  filtersRun?: readonly string[];
}

/**
 * `git -C cwd …args`, never throwing; a missing git reads as exit 127. A
 * repository whose git configuration could not be read safely is not run at
 * all: exit 126, with the reason in stderr. `env`: the environment git runs
 * with (this process's by default).
 */
export async function git(cwd: string, args: readonly string[], timeoutMs = GIT_TIMEOUT_MS, env?: NodeJS.ProcessEnv): Promise<GitResult> {
  const r = await execGit(cwd, args, { timeoutMs, ...(env !== undefined ? { env } : {}) });
  const notApplied = {
    ...(r.notApplied.length > 0 ? { notApplied: r.notApplied } : {}),
    ...(r.filtersNotRun !== undefined ? { filtersNotRun: r.filtersNotRun } : {}),
    ...(r.filtersRun !== undefined ? { filtersRun: r.filtersRun } : {}),
  };
  if (r.failure?.code === 'refused') return { exitCode: 126, stdout: '', stderr: r.stderr, ...notApplied };
  // No exit code. 127 — the shell's "command not found" — only when git is not
  // installed; a git that was killed (a timeout, an oversized output, a failed
  // spawn) is 124 with the reason, never "not installed": under load a
  // `rev-parse` past its timeout used to read as "not a git repository", and
  // gitleaks swapped the history pass for a directory pass (review of 3.0).
  if (r.status === null) {
    const exitCode = r.failure?.code === 'not-found' ? 127 : 124;
    return { exitCode, stdout: '', stderr: r.failure?.message ?? 'git could not be run', ...notApplied };
  }
  return { exitCode: r.status, stdout: r.stdout, stderr: r.stderr, ...notApplied };
}

/** How a caller runs git: {@link git} itself, or a test's counting wrapper. */
export type GitRunner = (cwd: string, args: readonly string[]) => Promise<GitResult>;

/** Split `-z` output into its entries. */
export function splitNul(text: string): string[] {
  return text.split('\0').filter((s) => s.length > 0);
}

export type RepoState =
  | { kind: 'not_git' }
  /** Inside a work tree whose repository has no commit yet. */
  | { kind: 'no_commits'; toplevel: string }
  | { kind: 'has_commits'; toplevel: string }
  /**
   * git answered with an error other than "not a repository" (e.g. dubious
   * ownership), or did not answer — a timeout, a refusal
   * (`platform/gitSafety.ts`) — which is never read as a negative.
   */
  | { kind: 'error'; message: string };

export async function repoState(cwd: string): Promise<RepoState> {
  const top = await git(cwd, ['rev-parse', '--show-toplevel']);
  if (top.exitCode !== 0) {
    if (/not a git repository/i.test(top.stderr) || top.exitCode === 127) return { kind: 'not_git' };
    return { kind: 'error', message: firstLine(top.stderr) || `git exited ${top.exitCode}` };
  }
  const toplevel = top.stdout.trim();
  const head = await git(cwd, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']);
  if (head.exitCode === 0) return { kind: 'has_commits', toplevel };
  // `--verify --quiet` says "no such commit" by exit 1 alone; anything else
  // (a timeout, a refusal) says nothing about the history.
  if (head.exitCode === 1) return { kind: 'no_commits', toplevel };
  return { kind: 'error', message: firstLine(head.stderr) || `git exited ${head.exitCode}` };
}

/**
 * {@link shallowBoundary}'s answer when git could not tell whether the
 * history is complete — never read as "not shallow".
 */
export const SHALLOW_UNDETERMINED = '(undetermined)';

/** The shallowness queries: they read one small file, so a minute is only ever a blocked read. */
const SHALLOW_QUERY_TIMEOUT_MS = 10_000;

/**
 * The shallow boundary of a shallow clone — the commits whose parents were
 * never fetched (`git rev-parse --git-path shallow` lists them) — or null
 * when the repository is not shallow. A shallow repository whose boundary
 * file cannot be read answers `['(unknown)']`: shallow, boundary unnamed.
 *
 * `[SHALLOW_UNDETERMINED]` when it cannot be told at all (review of 3.0,
 * W2E): git's own `--is-shallow-repository` READS the shallow file, and one
 * that is a FIFO blocked it until the 60 s timeout — which used to read as
 * "not shallow", a complete history. Where git keeps the file is asked first
 * (that reads nothing), and what is there judged with `lstat`: absent is not
 * shallow, anything but a regular file is undetermined and git is never
 * pointed at it; a query that fails or runs past 10 s is undetermined too.
 */
export async function shallowBoundary(cwd: string): Promise<string[] | null> {
  const where = await git(cwd, ['rev-parse', '--git-path', 'shallow'], SHALLOW_QUERY_TIMEOUT_MS);
  const rel = where.stdout.trim();
  if (where.exitCode !== 0 || rel === '') return [SHALLOW_UNDETERMINED];
  const path = isAbsolute(rel) ? rel : join(cwd, rel);
  // Every link on the way walked from the filesystem root first: a `.git` link to a
  // network path must not block this process (the lstat below follows directories).
  const kind = projectEntryKindIn(parse(path).root, path);
  if (kind === 'absent') return null;
  if (kind !== 'file') return [SHALLOW_UNDETERMINED];
  const shallow = await git(cwd, ['rev-parse', '--is-shallow-repository'], SHALLOW_QUERY_TIMEOUT_MS);
  if (shallow.exitCode !== 0) return [SHALLOW_UNDETERMINED];
  if (shallow.stdout.trim() !== 'true') return null;
  // The path git names (a linked worktree's lies in the main repository's
  // git directory, outside the project): read bounded, a regular file only,
  // on a non-blocking descriptor — never a FIFO or `/dev/zero` (W2E) — and
  // scanned line by line, never split into an array.
  const read = readSmallText(path, SHALLOW_FILE_MAX_BYTES);
  if (read.status !== 'ok') return ['(unknown)'];
  const shas: string[] = [];
  for (const line of textLines(read.text)) {
    const sha = line.trim();
    if (/^[0-9a-f]{40,64}$/.test(sha)) shas.push(sha);
  }
  return shas.length > 0 ? shas : ['(unknown)'];
}

/** A shallow file lists one commit per line: 16 MiB is some 250 000 boundary commits. */
const SHALLOW_FILE_MAX_BYTES = 16 * 1024 * 1024;

const UNANSWERED_PREFIX = '(git could not answer: ';

/**
 * The answer of a coverage query git could not give (review 3.6.1, finding
 * 6): {@link initialisedSubmodules}, {@link gitlinksAmong} and
 * {@link trackedGuardianOutput} answered `[]` on any failure — a timeout
 * (124) or an index listing past the output cap included — and `[]` reads as
 * "none": no submodule gap, no `.guardian/` gap. They answer this one entry
 * instead, which every reader names as a gap (`describeSubmodules`, the
 * Semgrep and gitleaks coverage gaps) and `.guardianignore` never excludes.
 * Only "not a git repository" and a missing git are none: outside a
 * repository git hides nothing from a scanner.
 */
function unanswered(r: GitResult): string[] | null {
  if (r.exitCode === 0) return null;
  if (r.exitCode === 127 || /not a git repository/i.test(r.stderr)) return [];
  return [gitUnanswered(firstLine(r.stderr) || `exit ${String(r.exitCode)}`)];
}

/** The {@link isGitUnanswered} entry for a query that failed with `why`. */
export function gitUnanswered(why: string): string {
  return `${UNANSWERED_PREFIX}${why})`;
}

/** Whether an entry of those answers is {@link unanswered}'s, not a path. */
export function isGitUnanswered(entry: string): boolean {
  return entry.startsWith(UNANSWERED_PREFIX);
}

/**
 * The submodules under `cwd` that are initialised and hold content — the
 * index's gitlinks (mode 160000, one per `.gitmodules` entry that was
 * added) whose checkout directory is not empty (an uninitialised submodule
 * is an empty directory) — as `/`-separated paths relative to `cwd`,
 * sorted. Their files are in no listing a scanner of the superproject uses
 * (review M2). Empty outside a repository; one {@link isGitUnanswered} entry
 * when git could not list the index.
 *
 * Read from `git ls-files --stage` (~30 ms) rather than `git submodule
 * status`, which spawns a shell and took ~770 ms per call on Windows
 * (git 2.52) — on every secrets and SAST scan.
 */
export async function initialisedSubmodules(cwd: string): Promise<string[]> {
  const r = await git(cwd, ['ls-files', '-z', '--stage', '--', '.']);
  const failed = unanswered(r);
  if (failed !== null) return failed;
  const out = new Set<string>();
  for (const entry of splitNul(r.stdout)) {
    // `<mode> <object> <stage>\t<path>`.
    const tab = entry.indexOf('\t');
    if (tab < 0 || !entry.startsWith('160000 ')) continue;
    const path = entry.slice(tab + 1);
    // Names only, never through a link out of the project; not there on
    // disk (or reached through such a link) is nothing a scan could have read.
    if (listProjectDir(cwd, join(cwd, path)).some(({ name }) => name !== '.git')) out.add(path.split('\\').join('/'));
  }
  return [...out].sort();
}

/**
 * The submodules (gitlinks, mode 160000) among `paths` in the tree of `rev`,
 * relative to `cwd` — what a review's diff bumped: those commits' files are
 * in no range of the superproject, whether or not anything is checked out.
 * One {@link isGitUnanswered} entry when git cannot answer.
 */
export async function gitlinksAmong(cwd: string, rev: string, paths: readonly string[]): Promise<string[]> {
  if (paths.length === 0) return [];
  const r = await git(cwd, ['ls-tree', '-r', '-z', rev, '--', '.']);
  const failed = unanswered(r);
  if (failed !== null) return failed;
  const wanted = new Set(paths.map((p) => p.split('\\').join('/')));
  const out: string[] = [];
  for (const entry of splitNul(r.stdout)) {
    // `<mode> <type> <object>\t<path>`.
    const tab = entry.indexOf('\t');
    if (tab < 0 || !entry.startsWith('160000 ')) continue;
    const path = entry.slice(tab + 1);
    if (wanted.has(path)) out.push(path);
  }
  return out.sort();
}

/**
 * The files git TRACKS among the root `.guardian/`'s generated output
 * (`platform/guardianOutput.ts`) of `cwd` — relative to it, sorted. None is
 * ever written there by dev-guardian alone (that output is git-ignored), and
 * a scan of the project's directory leaves those paths out (review 10,
 * finding 1). Empty outside a repository; one {@link isGitUnanswered} entry
 * when git cannot answer.
 */
export async function trackedGuardianOutput(cwd: string): Promise<string[]> {
  const r = await git(cwd, ['ls-files', '-z', '--cached', '--', ...ROOT_OUTPUT_PATHS.map((p) => `:(literal)${p}`)]);
  const failed = unanswered(r);
  if (failed !== null) return failed;
  return [...new Set(splitNul(r.stdout).map((p) => p.split('\\').join('/')))].sort();
}

/**
 * `submodule contents not scanned: a, b` — the first few, then "and N more";
 * an {@link isGitUnanswered} entry as what it is.
 */
export function describeSubmodules(paths: readonly string[]): string {
  const unknown = paths.find(isGitUnanswered);
  const named = paths.filter((p) => !isGitUnanswered(p));
  const parts: string[] = [];
  if (unknown !== undefined) parts.push(`git could not say which submodules hold content ${unknown} — their files would not have been scanned`);
  if (named.length > 0) {
    const shown = named.slice(0, 5).join(', ');
    parts.push(`submodule contents not scanned: ${shown}${named.length > 5 ? ` and ${named.length - 5} more` : ''}`);
  }
  return parts.join('; ');
}

/** The full commit id `ref` names, or null when it names no commit. */
export async function resolveCommit(cwd: string, ref: string): Promise<string | null> {
  const r = await git(cwd, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]);
  if (r.exitCode !== 0) return null;
  const sha = r.stdout.trim();
  return /^[0-9a-f]{40,64}$/.test(sha) ? sha : null;
}

/** The merge base of `a` and `b`, or null. */
export async function mergeBase(cwd: string, a: string, b: string, run: GitRunner = git): Promise<string | null> {
  const r = await run(cwd, ['merge-base', '--end-of-options', a, b]);
  if (r.exitCode !== 0) return null;
  const sha = r.stdout.trim();
  return /^[0-9a-f]{40,64}$/.test(sha) ? sha : null;
}

/** One entry of a `--name-status -z` listing ({@link parseNameStatus}). */
export interface NameStatusEntry {
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  path: string;
  /** A rename's old path. */
  oldPath?: string;
}

/**
 * `--name-status -z` output: `M\0path\0`, `R100\0old\0new\0`, `C75\0src\0copy\0`.
 * `M` and `T` (a type change) are modified, a copy is an added file, and any
 * other letter (`U`, `X`) is left out.
 */
export function parseNameStatus(stdout: string): NameStatusEntry[] {
  const parts = splitNul(stdout);
  const out: NameStatusEntry[] = [];
  for (let i = 0; i < parts.length; ) {
    const code = parts[i] ?? '';
    const letter = code.charAt(0);
    if (letter === 'R' || letter === 'C') {
      const oldPath = parts[i + 1] ?? '';
      const path = parts[i + 2] ?? '';
      i += 3;
      // A copy leaves its source in place: the copy is an added file.
      out.push(letter === 'R' ? { status: 'renamed', path, oldPath } : { status: 'added', path });
      continue;
    }
    const path = parts[i + 1] ?? '';
    i += 2;
    if (letter === 'A') out.push({ status: 'added', path });
    else if (letter === 'D') out.push({ status: 'deleted', path });
    else if (letter === 'M' || letter === 'T') out.push({ status: 'modified', path });
  }
  return out;
}

/**
 * Files added, copied, modified or renamed between the merge base of `base`
 * and `head`, and `head` (`base...head`), relative to `cwd`. Deleted files are
 * excluded (`--diff-filter=ACMR`): a deleted path handed to Semgrep is an
 * "Invalid scanning root" that aborts the whole run. Throws with git's own
 * message when the diff cannot be computed (unrelated histories, …).
 */
export async function changedFiles(cwd: string, base: string, head: string): Promise<string[]> {
  const r = await git(cwd, [
    'diff',
    '-z',
    '--name-only',
    '--relative',
    '--diff-filter=ACMR',
    '--no-renames',
    `${base}...${head}`,
    '--',
  ]);
  if (r.exitCode !== 0) {
    throw new Error(`git diff ${base}...${head} failed: ${firstLine(r.stderr) || `exit ${r.exitCode}`}`);
  }
  return splitNul(r.stdout);
}

/** How many commits `range` (e.g. `a..b`) selects; throws when git cannot say. */
export async function countCommits(cwd: string, range: string): Promise<number> {
  const r = await git(cwd, ['rev-list', '--count', range, '--']);
  const n = Number(r.stdout.trim());
  if (r.exitCode !== 0 || !Number.isInteger(n)) {
    throw new Error(`git rev-list --count ${range} failed: ${firstLine(r.stderr) || `exit ${r.exitCode}`}`);
  }
  return n;
}

/**
 * Every file under `cwd` that is in the working tree but in no commit:
 * tracked files that differ from HEAD, staged or not
 * ({@link trackedChangedFromHead}), and untracked files that are not ignored.
 * For a repository with no commits, everything in the index plus every
 * untracked, non-ignored file. Deleted files are left out — there is nothing
 * on disk to read. `excludeDirs` drops UNTRACKED files under those directory
 * names (an un-ignored `node_modules/`), never tracked ones.
 * `onFiltersNotRun` hears the filter keys of the repository's own
 * configuration the listing ran nothing for ({@link TrackedChanges.filtersNotRun}).
 */
export async function uncommittedFiles(
  cwd: string,
  hasCommits: boolean,
  excludeDirs: readonly string[],
  onFiltersNotRun?: (keys: readonly string[]) => void,
): Promise<string[]> {
  const excludes = excludeDirs.map((d) => `--exclude=${d}/`);
  const untracked = await git(cwd, ['ls-files', '-z', '--others', '--exclude-standard', ...excludes]);
  if (untracked.exitCode !== 0) {
    throw new Error(`git ls-files failed: ${firstLine(untracked.stderr) || `exit ${untracked.exitCode}`}`);
  }
  if (!hasCommits) {
    const index = await git(cwd, ['ls-files', '-z', '--cached']);
    if (index.exitCode !== 0) {
      throw new Error(`git failed listing changed files: ${firstLine(index.stderr) || `exit ${index.exitCode}`}`);
    }
    return [...new Set([...splitNul(index.stdout), ...splitNul(untracked.stdout)])];
  }
  const tracked = await trackedChangedFromHead(cwd);
  onFiltersNotRun?.(tracked.filtersNotRun);
  return [...new Set([...tracked.files, ...splitNul(untracked.stdout)])];
}

/**
 * 3.18's listing's arguments: NUL-separated names relative to the project,
 * deleted files left out (nothing on disk to read), no rename pairing, and
 * `--ignore-submodules=dirty` — not into a submodule's work tree (a moved
 * submodule commit is still listed, as a directory, which no caller reads).
 */
const AGAINST_HEAD = ['-z', '--name-only', '--relative', '--diff-filter=d', '--no-renames', '--ignore-submodules=dirty', 'HEAD', '--'];

/** What {@link trackedChangedFromHead} answers. */
export interface TrackedChanges {
  /** Paths relative to the project, as git lists them. */
  files: string[];
  /**
   * The `filter.<driver>.clean|smudge|process` keys of the repository's own
   * configuration the listing ran nothing for ({@link GitResult.filtersNotRun}):
   * the files those drivers map were compared with HEAD as their bytes on disk.
   */
  filtersNotRun: readonly string[];
}

/**
 * The tracked files under `cwd` that differ from HEAD: the working-tree
 * pass's listing (`gitleaksScan.ts`, through {@link uncommittedFiles}) and a
 * scope's every-uncommitted-change listing (`platform/scope.ts`, `diff: {}`).
 *
 * 3.18's listing — porcelain `git diff HEAD`, whose answer goes through the
 * index's stat cache: an entry whose stat data matches is taken as the
 * index's blob and never read — plus (3.19.0) the files whose `filter`
 * attribute names a driver dev-guardian does not run, compared with HEAD by
 * their bytes. Such a file's bytes are not what the git that wrote the index
 * stored (git-crypt's plaintext, its blob the ciphertext), so 3.18 read it
 * only while its stat data was dirty: the same bytes were listed after a
 * `touch` and not after a `git status`, and a high finding came and went
 * with them. Now: git's own attribute lookup lists them (one `ls-files`:
 * every attributes file, macros expanded; a `filter` set to a value, minus
 * the drivers this git runs — {@link GitResult.filtersRun} — so a driver
 * defined nowhere counts too, git passes it through); each present as a
 * regular file is hashed as its bytes (`hash-object --no-filters`: no filter
 * of any kind, no conversion, nothing written) and compared with its blob in
 * HEAD (one `ls-tree -r` of the project). Different, absent from HEAD, or not
 * hashed (git could not read it: the pass then names it as a gap) → listed.
 *
 * Only when the repository's own configuration names a driver dev-guardian
 * does not run ({@link GitResult.filtersNotRun}, from 3.18's own call): no
 * git call is added otherwise — a filter of the user's own configuration
 * (Git LFS installed globally, or Git for Windows' system one; a `process` of
 * the user's own whatever the repository's clean / smudge say) runs, as git
 * ran it when the index was written, and its files are left to 3.18's
 * listing. Then the cost is one `ls-files` and one `ls-tree -r`, and one
 * `hash-object` per command line of such files (`runners/argBatches.ts`),
 * which reads each of them whole (a checkout's 10 minutes per call).
 *
 * Limits, none of them quieter than 3.18: a driver defined nowhere is looked
 * for only when the repository's configuration also names one it does not
 * run (to know otherwise takes the attribute listing on every pass of every
 * repository), else its files get 3.18's answer; a driver the user's
 * configuration and the repository's both define with different commands
 * counts as run, though the user's git wrote the index with the repository's
 * (local beats global), so its files keep 3.18's answer and its flip; such a
 * file whose bytes differ from HEAD's only by git's own end-of-line
 * conversion is listed (with `core.autocrlf`, Git for Windows' default, a
 * text file whose line ends are not HEAD's: a secret committed in it is then
 * reported from the working tree too); a
 * driver of the user's own whose name a pathspec cannot hold (anything but
 * letters, digits, `-` and `_`) cannot be left out, and its files are
 * compared by their bytes too.
 *
 * Every other file is 3.18's answer, through the stat cache: an edit that
 * kept size and mtime, an attribute changed since the add — and an
 * `assume-unchanged` or `skip-worktree` flag (every file under
 * `core.ignoreStat`), read as git shows it here as an ignored file is: git's
 * everyday commands commit no such edit (`git add` refuses a `skip-worktree`
 * file and stages nothing of an `assume-unchanged` one, `add -A` and
 * `commit -a` leave both out — measured on git 2.39.5 and 2.56.0), and the
 * user clearing the flag first, an explicit action, makes it a change git
 * shows. The diff's own passes read past a flag (3.20.0,
 * {@link hiddenTracked}: what a focused test or a silenced lint changes is
 * the local evidence, which never ships), and so does `scope.ts`'s
 * `notAsStaged` (a staged copy the disk no longer holds). The other readers
 * keep git's own diff (and may refresh the repository's index):
 * `ci/changedSince.ts#filesChangedFrom`'s `[commit]` side and `scope.ts`'s
 * `deleted` listing. 3.19.0's temporary-index design (a listing of the whole
 * tree by content) stays reverted: its first review's four findings — a
 * submodule's neutralisation under a temporary `GIT_INDEX_FILE`, a HEAD path
 * git refuses to read into an index (a name NTFS cannot hold, `.GIT/`), a
 * per-file clean filter of the user's own run over every file it maps on
 * every pass, and the staged `.gitattributes` state that still refreshed the
 * index — are why {@link hiddenTracked} builds no index, reads no tree, runs
 * no filter and writes nothing.
 *
 * `git diff` or the attribute listing git cannot give throws (a `failed`
 * pass, never a shorter list).
 */
export async function trackedChangedFromHead(cwd: string): Promise<TrackedChanges> {
  const r = await git(cwd, ['diff', ...AGAINST_HEAD]);
  if (r.exitCode !== 0) throw new Error(`git failed listing changed files: ${firstLine(r.stderr) || `exit ${r.exitCode}`}`);
  const files = splitNul(r.stdout);
  const filtersNotRun = r.filtersNotRun ?? [];
  if (filtersNotRun.length === 0) return { files, filtersNotRun };
  return { files: [...new Set([...files, ...(await filteredUnlikeHead(cwd, r.filtersRun ?? []))])], filtersNotRun };
}

/** A driver name a pathspec's `attr:filter=<name>` can hold: git dies on any other character there. */
const ATTR_VALUE = /^[A-Za-z0-9_-]+$/;

/**
 * {@link trackedChangedFromHead}'s second part: the tracked files under `cwd`
 * whose `filter` attribute names a driver not in `run`, present as regular
 * files, whose bytes are not their blob in HEAD.
 */
async function filteredUnlikeHead(cwd: string, run: readonly string[]): Promise<string[]> {
  const listing = await git(cwd, [
    'ls-files',
    '-z',
    '--cached',
    '--',
    '.',
    // `filter` unspecified, unset, or set with no value: no driver.
    ':(exclude,attr:!filter)',
    ':(exclude,attr:-filter)',
    ':(exclude,attr:filter)',
    ...run.filter((d) => ATTR_VALUE.test(d)).map((d) => `:(exclude,attr:filter=${d})`),
  ]);
  if (listing.exitCode !== 0) throw new Error(`git failed listing filtered files: ${firstLine(listing.stderr) || `exit ${listing.exitCode}`}`);
  // An unmerged path is listed once per stage; a link, a directory or an absent entry holds no bytes to compare.
  const candidates = [...new Set(splitNul(listing.stdout))].filter((p) => projectEntryKindIn(cwd, p) === 'file');
  if (candidates.length === 0) return [];
  const tree = await git(cwd, ['ls-tree', '-r', '-z', 'HEAD', '--', '.']);
  // git could not say what HEAD holds: each one is listed, never left out.
  if (tree.exitCode !== 0) return candidates;
  const wanted = new Set(candidates);
  const inHead = new Map<string, string>();
  for (const entry of splitNul(tree.stdout)) {
    // `<mode> SP <type> SP <object> TAB <path>`.
    const tab = entry.indexOf('\t');
    const path = entry.slice(tab + 1);
    if (tab > 0 && wanted.has(path)) inHead.set(path, entry.slice(0, tab).split(' ')[2] ?? '');
  }
  const out: string[] = [];
  const hashArgs = ['hash-object', '--no-filters', '--'];
  for (const batch of batchArgs(candidates, { fixedArgs: ['-C', cwd, ...hashArgs] })) {
    const hashed = await git(cwd, [...hashArgs, ...batch], CHECKOUT_TIMEOUT_MS);
    // One id a line, in order; a file git could not read stops it — the whole batch is listed.
    const ids = hashed.exitCode === 0 ? hashed.stdout.split(/\r?\n/) : [];
    batch.forEach((p, i) => {
      if (hashed.exitCode !== 0 || ids[i] !== inHead.get(p)) out.push(p);
    });
  }
  return out;
}

/**
 * The tracked files under `cwd` that git stores re-encoded from their bytes (3.20.0): the files whose
 * `working-tree-encoding` is set to a value, present as regular files, whose bytes are well-formed UTF-8 with no NUL
 * (`platform/gitBlob.ts#readsAsUtf8`) and are not their staged blob up to CRLF line ends
 * (`platform/gitBlob.ts#isBlobUpToCrlf`). Under a UTF-16 or an EBCDIC declaration git converts such bytes into another
 * text — CJK, symbols — which every reader of what git stores reads (the history pass's `git log -p`, a commit range,
 * gitleaks' own pre-commit hook), while a checkout writes the UTF-8 bytes back: a key in them was read by no pass. The
 * secrets pass reads them from the working tree (`runners/gitleaksScan.ts#reencodedBeyond`).
 *
 * One `ls-files -s` with git's own attribute lookup (every attributes file, `info/attributes` and macros included — no
 * second reader of the format, no list of labels), as {@link filteredUnlikeHead} spells it; the ids it gives are
 * compared in Node, no per-file git call. Not `hash-object --no-filters`: a checkout's CRLF line ends would make every
 * ASCII file of a Latin-1 declaration read twice (its history and its working tree).
 *
 * What it leaves out: a genuine UTF-16 file (NULs, or a mark: git's stored text is its real one), a Latin-1 file with
 * a non-ASCII byte (not UTF-8; git stores its real text too), a file whose bytes are what git stores (an ASCII file
 * under a Latin-1 declaration, a no-op `UTF-8` one), a link, a directory, a deleted file. A file over `maxBytes`, or
 * one it cannot read, is listed unread: the copy names it as a gap. A key such a file held in a commit and no longer
 * holds on disk is read by no pass; it is named while the file is listed. git's failure throws (a `failed` pass,
 * never a shorter list).
 */
export async function encodedUnlikeHead(cwd: string, maxBytes: number): Promise<string[]> {
  const listing = await git(cwd, [
    'ls-files',
    '-s',
    '-z',
    '--',
    '.',
    // `working-tree-encoding` unspecified, unset, or set with no value: no conversion.
    ':(exclude,attr:!working-tree-encoding)',
    ':(exclude,attr:-working-tree-encoding)',
    ':(exclude,attr:working-tree-encoding)',
  ]);
  if (listing.exitCode !== 0) throw new Error(`git failed listing re-encoded files: ${firstLine(listing.stderr) || `exit ${listing.exitCode}`}`);
  const ids = new Map<string, string>();
  for (const entry of splitNul(listing.stdout)) {
    // An unmerged path, once per stage (its last kept).
    const e = parseStageEntry(entry);
    if (e !== null) ids.set(e.path, e.id);
  }
  const out: string[] = [];
  for (const [p, id] of ids) {
    if (projectEntryKindIn(cwd, p) !== 'file') continue;
    const b = readProjectBytes(cwd, p, maxBytes);
    if (b.status === 'absent') continue;
    if (b.status === 'refused') out.push(p);
    else if (readsAsUtf8(b.bytes) && !isBlobUpToCrlf(b.bytes, id)) out.push(p);
  }
  return out;
}

/**
 * One `ls-files -s -z` entry, `<mode> SP <object> SP <stage> TAB <path>`, or null — the one reader of the format
 * ({@link encodedUnlikeHead}, {@link hiddenTracked} after its `-v` tag, `testintegrity/gitChanges.ts`'s `ident` lookup).
 */
export function parseStageEntry(entry: string): { mode: string; id: string; stage: string; path: string } | null {
  const m = /^(\d+) ([0-9a-f]+) (\d)\t(.*)$/s.exec(entry);
  return m === null ? null : { mode: m[1] ?? '', id: m[2] ?? '', stage: m[3] ?? '', path: m[4] ?? '' };
}

/** A flagged file is read whole to be compared with its blob; one over this is `changed`, unread (its reader names it). */
const HIDDEN_MAX_BYTES = 25 * 1024 * 1024;
/** At most this many flagged files read a call (`core.ignoreStat` flags every file): past it a count the caller says. */
const HIDDEN_MAX_READS = 500;

/** What git's diff of the working tree does not show because the index's flags say so ({@link hiddenTracked}). */
export interface HiddenTracked {
  /** Flagged, present as regular files, whose bytes are not the index's blob — or could not be read: changed, though git shows none. */
  changed: string[];
  /**
   * Of `changed`, the ones over the 25 MiB read bound: not read, so not known to differ. The diff passes read them past
   * it (their own 2 MiB bound names them); the staged scope never calls one "changed again since git add" — a note.
   */
  over: string[];
  /** Flagged regular entries the caller reads, under directories on disk, past the bound: counted, never looked at. */
  unread: number;
  /** Files read and compared (a count: the cost rows). */
  read: number;
  /** Directory lookups (a count: a sparse checkout's out-of-cone trees are looked up once each). */
  dirLookups: number;
}

/**
 * The tracked files under `cwd` whose working-tree content git's diff does not show because the index says not to
 * look (3.20.0): an `assume-unchanged` or a `skip-worktree` flag — every file `core.ignoreStat` lets git refresh has
 * the first. One `ls-files -z -v -s`: the index alone, paths relative to `cwd`; git reads no work-tree file, runs no
 * filter and writes nothing (no temporary index, no `read-tree`: none of the four findings that reverted 3.19.0's
 * design can happen here). Flagged means a tag `-v` prints in lower case (assume-unchanged) or `S` / `s`
 * (skip-worktree): git's own flag bits as it prints them. Kept: stage 0 and a regular file's mode (100644, 100755) —
 * never a gitlink, a link or an unmerged stage —, a path `inPass` keeps, under directories on disk (each looked up
 * once: a sparse checkout's out-of-cone trees, absent, cost one lookup each), at most `cap` read (past it counted in
 * `unread`, never looked at), present as a regular file. Each is read (at most 25 MiB) and compared in Node with the
 * blob the index holds, up to what a checkout writes into it ({@link storedAs}: git's `$Id$` smudge, CRLF line ends);
 * not that blob, or not read → `changed` (one over the bound in `over` too). An absent one is skipped: a sparse
 * checkout's file, and a deletion behind the flag (the stated limit).
 *
 * A file git converts on its way in (`filter`, Git LFS, `working-tree-encoding`) is never its blob, so it is `changed`
 * whenever it is flagged: its callers drop it (they ask git's attributes — {@link convertedOnTheWayIn}, or the diff
 * passes' own batches). What no flag hides is not looked for: an
 * edit that kept a file's size and put its modification time back (git's stat cache; a read of every tracked file to
 * find it). git's failure throws (`git could not list the index's flags (…)`).
 */
export async function hiddenTracked(cwd: string, opts: { run?: GitRunner; inPass?: (p: string) => boolean; cap?: number } = {}): Promise<HiddenTracked> {
  const run = opts.run ?? git;
  const inPass = opts.inPass ?? ((): boolean => true);
  const cap = opts.cap ?? HIDDEN_MAX_READS;
  const r = await run(cwd, ['ls-files', '-z', '-v', '-s']);
  if (r.exitCode !== 0) throw new Error(`git could not list the index's flags (${firstLine(r.stderr) || `exit ${r.exitCode}`})`);
  const out: HiddenTracked = { changed: [], over: [], unread: 0, read: 0, dirLookups: 0 };
  const dirs = new Map<string, boolean>();
  const dirsOnDisk = (path: string): boolean => {
    for (let at = path.indexOf('/'); at >= 0; at = path.indexOf('/', at + 1)) {
      const dir = path.slice(0, at);
      let present = dirs.get(dir);
      if (present === undefined) {
        out.dirLookups += 1;
        present = projectEntryKindIn(cwd, dir) === 'directory';
        dirs.set(dir, present);
      }
      if (!present) return false;
    }
    return true;
  };
  for (const entry of splitNul(r.stdout)) {
    // `<tag> SP <mode> SP <object> SP <stage> TAB <path>`.
    const tag = entry[0] ?? '';
    const e = entry[1] === ' ' ? parseStageEntry(entry.slice(2)) : null;
    if (e === null || (tag === tag.toUpperCase() && tag !== 'S')) continue;
    if (e.stage !== '0' || (e.mode !== '100644' && e.mode !== '100755')) continue;
    if (!inPass(e.path) || !dirsOnDisk(e.path)) continue;
    if (out.read >= cap) {
      out.unread += 1;
      continue;
    }
    if (projectEntryKindIn(cwd, e.path) !== 'file') continue;
    out.read += 1;
    const b = readProjectBytes(cwd, e.path, HIDDEN_MAX_BYTES);
    if (b.status === 'refused' && b.reason === 'too-large') out.over.push(e.path);
    if (b.status !== 'ok' || !storedAs(b.bytes, e.id)) out.changed.push(e.path);
  }
  return out;
}

/**
 * Of `paths` (relative to `cwd`), the ones git converts on their way in: `filter` (Git LFS too) or
 * `working-tree-encoding` set to anything but `unset` / `unspecified`, from every attributes file — one
 * `check-attr -z` per 100 paths, nothing asked for none. Such a file is never its blob, so {@link hiddenTracked} calls
 * each flagged one changed: the staged scope reads it as git shows it (git's own index-against-disk answer, which a
 * flag skips — 3.19.0's), as the diff passes do (they ask the same two in their own batches, beside `ident`:
 * `testintegrity/gitChanges.ts#worktreeBytes`). git's failure throws, never a shorter answer.
 */
export async function convertedOnTheWayIn(cwd: string, paths: readonly string[], run: GitRunner = git): Promise<Set<string>> {
  const out = new Set<string>();
  for (let i = 0; i < paths.length; i += 100) {
    const r = await run(cwd, ['check-attr', '-z', 'filter', 'working-tree-encoding', '--', ...paths.slice(i, i + 100)]);
    if (r.exitCode !== 0) throw new Error(`git could not read the attributes of the files the index's flags hide (${firstLine(r.stderr) || `exit ${r.exitCode}`})`);
    // `<path> NUL <attribute> NUL <value> NUL`, one per attribute asked.
    const f = r.stdout.split('\0');
    for (let j = 0; j + 2 < f.length; j += 3) if (f[j + 2] !== 'unspecified' && f[j + 2] !== 'unset') out.add(f[j] ?? '');
  }
  return out;
}

/**
 * What a history scan reads that the working tree does not show: HEAD, and
 * every ref (`gitleaks detect` reads `git log --all`). A fetch or a merge
 * with an empty net diff moves these without changing a single file, so a
 * cache keyed on the tree alone would serve the old history's answer. Empty
 * for a directory without commits.
 */
export async function historyState(cwd: string): Promise<Record<string, string>> {
  const head = await resolveCommit(cwd, 'HEAD');
  if (head === null) return {};
  const refs = await git(cwd, ['for-each-ref', '--format=%(objectname) %(refname)']);
  if (refs.exitCode !== 0) throw new Error(`git for-each-ref failed: ${firstLine(refs.stderr)}`);
  return { head, refs: createHash('sha256').update(refs.stdout).digest('hex') };
}

/**
 * `env`, with `GIT_ATTR_SOURCE` at the empty tree (git 2.40 and later; an
 * older git ignores it): a git started with it reads the history as
 * committed — no `.gitattributes` of the working tree, which git otherwise
 * applies to every commit's diff, only the user's own and
 * `$GIT_DIR/info/attributes` (measured, git 2.56; the object need not be
 * stored). A commit adding `config.js binary` made its own change "Binary
 * files differ" to `git log -p`. The empty tree is SHA-1's when git cannot
 * name the object format: a wrong id is no silent fallback — the git it
 * reaches refuses to run ("bad --attr-source or GIT_ATTR_SOURCE").
 */
export async function withoutTreeAttributes(cwd: string, env: NodeJS.ProcessEnv): Promise<NodeJS.ProcessEnv> {
  const r = await git(cwd, ['rev-parse', '--show-object-format']);
  const emptyTree =
    r.exitCode === 0 && r.stdout.trim() === 'sha256'
      ? '6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321'
      : '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
  return { ...env, GIT_ATTR_SOURCE: emptyTree };
}

/** The project's path inside its repository, `/`-separated with a trailing `/` ('' at the root). */
export async function showPrefix(cwd: string): Promise<string> {
  const r = await git(cwd, ['rev-parse', '--show-prefix']);
  if (r.exitCode !== 0) throw new Error(`git rev-parse --show-prefix failed: ${firstLine(r.stderr)}`);
  return r.stdout.trim();
}

/**
 * The names of the entries directly under `cwd` in commit `sha`'s tree (files, directories, links and
 * submodules alike): what `review_pr` of a head that is not checked out asks "is this path in the project?"
 * (`platform/guardianIgnore.ts#treePathTest`), since the working tree then holds another commit's files.
 * `ls-tree` is cwd-relative: a project in a subdirectory of its repository gets that directory's own entries
 * (none when the commit has no such directory). One git call. Null when git does not answer (a refusal, a
 * timeout); the caller then keeps the working tree's answer.
 */
export async function headTopLevel(cwd: string, sha: string): Promise<Set<string> | null> {
  const r = await git(cwd, ['ls-tree', '-z', '--name-only', '--end-of-options', sha]);
  if (r.exitCode !== 0) return null;
  return new Set(splitNul(r.stdout));
}

export interface MaterialisedTree {
  /** The checkout's root (the repository root at `sha`). */
  root: string;
  /** Removes the checkout and git's record of it. Never throws; says what it could not remove. */
  remove: () => Promise<string | null>;
  /**
   * Keys of the repository's own git configuration the checkout overrode — a
   * filter driver's `smudge` among them means files were written as stored
   * in git, not as that driver would have written them.
   */
  notApplied: readonly string[];
}

/**
 * Check out commit `sha` into a new temporary directory with `git worktree
 * add --detach`, so its files can be scanned without touching the user's
 * working tree. No hook runs (a `post-checkout` hook is the repository's
 * code, and scanning must not run it), nor any filter driver the
 * repository's own configuration names (`platform/gitSafety.ts`).
 *
 * In two steps — `worktree add --no-checkout`, then `reset --hard` INSIDE
 * the new worktree — which is what `worktree add` does itself, in a child
 * git started there. The split is for that child's configuration: an
 * `includeIf "gitdir:…"` can match the new worktree's git directory and not
 * the project's, so the configuration is read, and neutralised, where the
 * checkout actually runs. The caller must call `remove()` — in a `finally`.
 */
export async function materialiseCommit(cwd: string, sha: string): Promise<MaterialisedTree> {
  const holder = mkdtempSync(join(tmpdir(), 'guardian-review-'));
  const root = join(holder, 'head');
  const noHooks = join(holder, 'no-hooks');
  const add = await git(
    cwd,
    ['-c', `core.hooksPath=${noHooks}`, 'worktree', 'add', '--detach', '--no-checkout', '--quiet', root, sha],
    CHECKOUT_TIMEOUT_MS,
  );
  // `--no-recurse-submodules`, as `worktree add`'s own reset passes: with the
  // user's `submodule.recurse=true` (or the repository's), a reset in a
  // `--no-checkout` worktree goes into submodules whose git directories it
  // was never given, and dies (review of W2E-git, measured).
  const r = add.exitCode === 0 ? await git(root, ['reset', '--hard', '--quiet', '--no-recurse-submodules'], CHECKOUT_TIMEOUT_MS) : add;
  const notApplied = [...new Set([...(add.notApplied ?? []), ...(r === add ? [] : (r.notApplied ?? []))])].sort();
  const remove = async (): Promise<string | null> => {
    const problems: string[] = [];
    const rm = await git(cwd, ['worktree', 'remove', '--force', root]);
    if (rm.exitCode !== 0 && existsSync(root)) problems.push(firstLine(rm.stderr) || `git worktree remove exited ${rm.exitCode}`);
    try {
      rmSync(holder, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (e) {
      problems.push(e instanceof Error ? e.message : String(e));
    }
    // Its own registration only, never `git worktree prune`: with no
    // --expire it drops the admin entry of EVERY unlocked worktree whose
    // directory is missing at that moment — the user's own, on a removable
    // drive or a share that dropped (review of 3.6.0, measured). `remove
    // --force` deletes this one's entry even once its directory is gone.
    if (rm.exitCode !== 0) await git(cwd, ['worktree', 'remove', '--force', root]);
    return problems.length > 0 ? `temporary checkout ${root} not fully removed: ${problems.join('; ')}` : null;
  };
  if (r.exitCode !== 0) {
    await remove();
    const step = r === add ? 'git worktree add' : 'git reset --hard (the checkout)';
    throw new Error(`${step} ${sha.slice(0, 12)} failed: ${firstLine(r.stderr) || `exit ${r.exitCode}`}`);
  }
  return { root, remove, notApplied };
}

function firstLine(text: string): string {
  return text.split(/\r?\n/).find((l) => l.trim().length > 0)?.trim() ?? '';
}
