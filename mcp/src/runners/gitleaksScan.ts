/**
 * Secret scanning with gitleaks — the one implementation `scan_secrets`,
 * `scan_wordpress` and `review_pr` share.
 *
 * `gitleaks detect` reads COMMITS and nothing else. Every tool used to run it
 * alone, and each of these was reproduced reporting a clean, `ok` scan:
 *
 *   - a repository with history and an uncommitted `.env` — the file most
 *     likely to hold a live secret is the one no commit has seen yet;
 *   - a directory that is not a git repository — "0 commits scanned";
 *   - a repository with no commits yet — likewise.
 *
 * So what gets scanned depends on what the project is:
 *
 *   | project                   | history pass (`gitleaks`)  | files pass                                    |
 *   | ------------------------- | -------------------------- | --------------------------------------------- |
 *   | git, with commits         | every commit (or log_opts) | uncommitted + untracked-not-ignored + SX      |
 *   | git, no commits yet       | skipped — nothing to read  | index + untracked-not-ignored                 |
 *   | not a git repository      | —                          | the whole directory, in place                 |
 *   | a commit range (review)   | exactly that range         | uncommitted files + SX of the range, when asked |
 *   | a scoped scan             | the scope's range/--since  | exactly the scope's files (+ SX of a range)   |
 *
 * The uncommitted files are git's diff against HEAD, plus (3.19.0) the files
 * a filter driver of the repository's own configuration maps, which
 * dev-guardian never runs, compared with HEAD by their bytes
 * (`runners/git.ts#trackedChangedFromHead`).
 *
 * **SX (3.20.0): the tracked files under a `working-tree-encoding`
 * attribute.** git converts such a file on its way in, and what it stores —
 * the text every reading of the history sees — can be another text than the
 * one a checkout writes back: a key in such a file was read by no pass, the
 * scan `ok`. Every pass that reads the project's working tree also reads
 * them from it (`runners/git.ts#encodedTracked` lists them, whatever their
 * bytes) — through one helper, {@link encodedBeyond}: all of them for the
 * project, those the range changes for a review whose head is checked out,
 * those of the scope's files for a scoped scan (a scope with no history pass
 * already reads each of its files from the working tree) — however many
 * (fix round 3: no count bound). Only the copy's size bounds, the ones every
 * file it copies has, apply: one over either is not read, and a note says how
 * many, never a gap; so does one not on disk (deleted, outside a sparse
 * checkout, a link). The notes are also the run's `notes`, which the CI gate
 * prints in its `coverage_notes` (`ci/runScans.ts`). A working-tree finding in
 * such a file that a history pass of the same scan also reports — same rule,
 * file and secret — is the history's, reported once; one the project
 * accepted in the history (a `.gitleaksignore` history fingerprint; where the
 * history pass read every commit, a line whose hunk held the same match,
 * which that pass judged: a `.gitleaks.toml` commit allowlist) stays accepted
 * ({@link leftToHistory}); any other one says the file is tracked and asks to
 * rotate the key ({@link locate}). The working-tree
 * pass's reason names the files read. What stays out (stated): a key such a
 * file held in a commit and no longer holds on disk, and a review whose head
 * is not the checked-out tree (no working tree to read). A range or a
 * `--since` reads a file it touches whole, so a key the file held before the
 * range is reported too.
 *
 * **A scoped scan** (`platform/scope.ts`) reads only what its scope names:
 * `scope.diff.base` / `scope.since` are commit ranges (or `--since=<date>`)
 * for the history pass, and the scope's files — `paths`, or the staged /
 * uncommitted changes — go through the same copy-and-scan as uncommitted
 * files, whether or not a commit holds them.
 *
 * **Uncommitted files** are copied to a temporary directory, keeping their
 * relative paths, and scanned there with `gitleaks detect --no-git -s .`, so
 * the paths gitleaks reports ARE project-relative and the fingerprints in the
 * project's `.gitleaksignore` (`<file>:<rule>:<line>`) match. The copy has a
 * per-file and a total size limit; a file over either, or one that cannot be
 * read (EACCES, EBUSY), is not scanned and the pass says so — it is a named
 * gap (`ok` in `tools_run`, its name in `missing_tools`: "ran with reduced
 * coverage"), never a crashed scan. The temporary directory is removed; a
 * failure to remove it is noted, never allowed to discard results.
 *
 * **A directory that is not a repository** is scanned IN PLACE —
 * `gitleaks detect --no-git -s .` in the project — with a generated config
 * that extends the project's own `.gitleaks.toml` (or gitleaks' defaults) and
 * allowlists the directories no scan of the project's own files reads
 * (`node_modules`, `vendor`, `.git`, build output) and the root `.guardian/`'s
 * generated output (`platform/guardianOutput.ts` — never a `.guardian`
 * folder below the root, which is the project's code). Copying it
 * first is not an option: the common case is a WordPress site copied off a
 * server, whose `wp-content/uploads` alone can be gigabytes.
 *
 * A history pass that reports "0 commits scanned" on a repository that HAS
 * commits did not scan — gitleaks prints exactly that when git itself failed
 * (a bad ref, "dubious ownership") and still exits 0 — and is `failed`. So is
 * any pass git could not list files for: every git error becomes a `failed`
 * pass, and nothing this helper meets is allowed to throw out of it and take
 * the passes that did finish with it.
 *
 * **The history pass reads what `git log -p` leaves out** (3.7.0,
 * `runners/historyView.ts`): a file git reads as binary by its content (a
 * NUL byte) is diffed as text, unless its path holds a file over 1 MiB, and
 * a two-parent merge's own change — a line neither parent has — is read by a
 * second gitleaks run, `git log --merges --diff-merges=remerge`, whose
 * findings join the first's. On a push no full-content pass stands behind
 * the history pass, and a key in either was read by none, exit 0. What the
 * view cannot show is named on the run.
 *
 * **The project's own gitleaks configuration is honoured, and named.**
 * gitleaks reads `<source>/.gitleaks.toml` on its own (the history pass runs
 * `detect -s <project>`; measured on 8.30.1: a committed allowlist over the
 * one secret in history read 0 findings), the files pass passes it with
 * `--config` and the directory pass extends it; every pass reads the
 * project's `.gitleaksignore`. Both are the project's call — its rules, its
 * accepted fingerprints — but they decide what the scan reports, so every
 * pass that ran names them (`honoured_config`, and a note on its reason),
 * as Trivy's `.trivyignore` is (`runners/trivyRun.ts`). gitleaks does not
 * list what they suppressed.
 *
 * Every finding says where it was found, in its `message`: `history`
 * (with the commit), `working_tree`, or `directory`.
 *
 * **Every run uses `--redact`** — except for `scan_secrets verify_live`
 * (`captureSecrets`), which needs the values themselves. Such a run writes
 * its report into a private temporary directory instead of the report
 * directory (`secrets/verify/rawReport.ts`: 0700/0600 on POSIX), reads it
 * once, keeps the values of the verifiable rules in memory
 * (`GitleaksScanResult.captured`), deletes it, and hands on — and keeps under
 * `.guardian/reports` — only the sanitized report, every value replaced by
 * `REDACTED`. The directory is removed when the passes are done.
 */

import { lstatSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { acceptedByHistoryIgnores } from '../ci/gitleaksIgnore.js';
import { readInHistoryHunks } from '../ci/historyHunks.js';
import { rememberSecretValues, secretValueFormsOf } from '../ci/secretValues.js';
import { submodulesNotIgnored } from '../platform/guardianIgnore.js';
import { DOT_GUARDIAN, ROOT_OUTPUT_PATHS, isGuardianOutput } from '../platform/guardianOutput.js';
import { describeReadRefusal, presentInProject, readProjectBytes } from '../platform/projectFs.js';
import { honouredRootFiles, withProjectConfig } from './repoConfig.js';
import { openPrivateReportDir, sanitizeGitleaksReport, type PrivateReportDir } from '../secrets/verify/rawReport.js';
import type { Finding, ToolRun } from '../types.js';
import { scannerAvailable, readJsonSafe } from '../tools/scanHelpers.js';
import {
  changedFiles,
  countCommits,
  describeSubmodules,
  encodedTracked,
  git,
  gitlinksAmong,
  gitUnanswered,
  initialisedSubmodules,
  repoState,
  resolveCommit,
  shallowBoundary,
  SHALLOW_UNDETERMINED,
  uncommittedFiles,
} from './git.js';
import { openHistoryView, REMERGE_DIFF, type HistoryView } from './historyView.js';
import { describeNotApplied } from '../platform/gitSafety.js';
import { runProcess, type ProcessRunResult } from './processRunner.js';
import { SCANNED_WALK_EXCLUDE } from './projectFiles.js';
import { gitleaksParser } from './scannerParsers/gitleaks.js';
import { withoutSpecStateHashes } from './specStateHashes.js';
import { gitKeysSaid } from '../redaction/urlSaid.js';
import { parseInputAsJson, type ScannerParser } from './scannerParsers/index.js';

export type SecretLocation = 'history' | 'working_tree' | 'directory';

export type SecretScanScope =
  /** The whole project: history (optionally narrowed by `logOpts`) + uncommitted files. */
  | { kind: 'project'; logOpts?: string }
  /**
   * Exactly the commits `base..head` (resolved ids) — `review_pr`; with
   * `workingTree`, the uncommitted files too (head is what is checked out).
   */
  | { kind: 'range'; base: string; head: string; workingTree?: boolean }
  /**
   * A scoped scan: the commits the scope names (a resolved range, or a
   * validated `--since=<date>`), or none; and the files it names, read from
   * the working tree. Both empty is a skipped files pass.
   */
  | {
      kind: 'scoped';
      history: { base: string; head: string } | { logOpts: string } | null;
      files: readonly string[];
      /** `ResolvedScope.filtersNotRun`: the working-tree pass names a filter the listing did not run. */
      filtersNotRun?: readonly string[];
      /**
       * `ResolvedScope.files`: every file of the scope on disk. Those under a `working-tree-encoding` are read from the
       * working tree too (SX, {@link encodedBeyond}) — beyond `files` only for a range or a `--since`, whose history
       * reads them.
       */
      scopeFiles: readonly string[];
    };

export interface GitleaksScanOptions {
  projectPath: string;
  reportDir: string;
  scope: SecretScanScope;
  env: NodeJS.ProcessEnv;
  signal: AbortSignal;
  onLog?: (line: string) => void;
  /** Limits of the uncommitted-files copy (its sizes); defaults below (tests override). */
  limits?: { maxFileBytes?: number; maxTotalBytes?: number };
  /** Where `.guardianignore` is read for the submodule gap: the CI gate's `--rules-ref` copy, not the project. */
  guardianIgnoreFrom?: string;
  /**
   * `scan_secrets verify_live` only: run WITHOUT `--redact`, into a private
   * temporary directory, and keep the raw value of every finding whose rule
   * this accepts in `GitleaksScanResult.captured` — see the module comment.
   */
  captureSecrets?: (ruleId: string) => boolean;
}

export interface GitleaksScanResult {
  tools_run: ToolRun[];
  missing_tools: string[];
  parser_inputs: Array<{ parser: ScannerParser; input: unknown }>;
  /** A pass was stopped by the caller's signal. */
  cancelled: boolean;
  /**
   * With `captureSecrets`: per `parser_inputs` entry (the entry object is the
   * key), the raw values aligned with its report's items — null for an item
   * whose rule `captureSecrets` did not accept. The caller must clear it.
   */
  captured?: Map<object, Array<string | null>>;
  /** With `captureSecrets`: why nothing could be captured (the runs then used `--redact`). */
  capture_error?: string;
}

/** The options plus the private directory of a capturing run (null otherwise). */
interface ScanRun extends GitleaksScanOptions {
  raw: PrivateReportDir | null;
}

/** Name of the history pass in `tools_run` (and of a directory scan). */
export const GITLEAKS_HISTORY = 'gitleaks';
/** Name of the uncommitted-files pass in `tools_run`. */
export const GITLEAKS_WORKING_TREE = 'gitleaks-working-tree';

/** Uncommitted files larger than this are not copied (a named gap). */
const MAX_FILE_BYTES = 25 * 1024 * 1024;
/** The uncommitted-files copy stops at this many bytes in total (a named gap). */
const MAX_TOTAL_BYTES = 512 * 1024 * 1024;

/**
 * Never scanned by a files pass, wherever they sit. Not `.guardian`: only
 * the root one's generated output is left out ({@link isExcluded}) — a
 * `lib/.guardian/handler.js` is the project's code (review 10, finding 1).
 */
const EXCLUDED_DIRS: readonly string[] = [...SCANNED_WALK_EXCLUDE];

export async function runGitleaksScan(opts: GitleaksScanOptions): Promise<GitleaksScanResult> {
  const result: GitleaksScanResult = { tools_run: [], missing_tools: [], parser_inputs: [], cancelled: false };
  let raw: PrivateReportDir | null = null;
  if (opts.captureSecrets !== undefined) {
    try {
      raw = openPrivateReportDir();
      result.captured = new Map();
    } catch (e) {
      // Never a fallback to an unredacted report anywhere else: the runs redact.
      result.capture_error = `no private temporary directory for the unredacted report (${errorCode(e)})`;
    }
  }
  try {
    await scan({ ...opts, raw }, result);
    nameProjectConfig(opts.projectPath, result);
  } catch (e) {
    // Every step below handles its own failures; this is the net under them,
    // so a pass that did finish is never lost to one that did not.
    result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'failed', reason: `secret scan failed: ${message(e)}` });
  } finally {
    const failed = raw === null ? null : raw.remove();
    if (raw !== null && failed !== null) {
      const note =
        `the private temporary directory ${raw.dir} may still hold unredacted gitleaks output and could ` +
        `not be removed (${failed}) — delete it`;
      const entry = result.tools_run[0];
      if (entry) entry.reason = entry.reason ? `${entry.reason}; ${note}` : note;
      else result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'failed', reason: note });
    }
  }
  return result;
}

/**
 * Each pass that ran, naming the project's gitleaks files it honoured — see
 * the module comment; which files is `runners/repoConfig.ts#REPO_CONFIG`.
 */
function nameProjectConfig(projectPath: string, result: GitleaksScanResult): void {
  const files = honouredRootFiles(projectPath, 'gitleaks');
  if (files.length === 0) return;
  result.tools_run = result.tools_run.map((run) => (run.status === 'skipped' ? run : withProjectConfig(run, files)));
}

async function scan(opts: ScanRun, result: GitleaksScanResult): Promise<void> {
  if (!(await scannerAvailable('gitleaks'))) {
    result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'skipped', reason: 'not_installed' });
    result.missing_tools.push('gitleaks');
    return;
  }

  if (opts.scope.kind === 'scoped') {
    await scopedScan(opts, result, opts.scope);
    return;
  }

  if (opts.scope.kind === 'range') {
    const range = `${opts.scope.base}..${opts.scope.head}`;
    let commits: number;
    try {
      commits = await countCommits(opts.projectPath, range);
    } catch (e) {
      result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'failed', reason: message(e) });
      return;
    }
    if (commits === 0) {
      result.tools_run.push({
        name: GITLEAKS_HISTORY,
        status: 'skipped',
        reason: `no commits in ${short(opts.scope.base)}..${short(opts.scope.head)}`,
      });
    } else {
      await historyPass(opts, result, range, commits, await repoPrefix(opts.projectPath));
    }
    if (opts.scope.workingTree === true && !result.cancelled) {
      await workingTreePass(opts, result, true, { range: { base: opts.scope.base, head: opts.scope.head } });
    }
    await noteSubmodules(opts.projectPath, result, { base: opts.scope.base, head: opts.scope.head }, opts.guardianIgnoreFrom);
    return;
  }

  const state = await repoState(opts.projectPath);
  switch (state.kind) {
    case 'has_commits':
      await historyPass(opts, result, opts.scope.logOpts, null, posixRelative(state.toplevel, opts.projectPath));
      if (!result.cancelled) await workingTreePass(opts, result, true, { all: true });
      await noteSubmodules(opts.projectPath, result, undefined, opts.guardianIgnoreFrom);
      return;
    case 'no_commits':
      result.tools_run.push({
        name: GITLEAKS_HISTORY,
        status: 'skipped',
        reason: 'the repository has no commits yet — no history to scan',
      });
      // No history to read a stored text: the index's every file is read from the working tree already.
      await workingTreePass(opts, result, false, null);
      await noteSubmodules(opts.projectPath, result, undefined, opts.guardianIgnoreFrom);
      return;
    case 'error':
      result.tools_run.push({
        name: GITLEAKS_HISTORY,
        status: 'failed',
        reason: `git could not read the repository (${state.message}) — history not scanned`,
      });
      await directoryPass(opts, result, GITLEAKS_WORKING_TREE);
      return;
    case 'not_git':
      await directoryPass(opts, result, GITLEAKS_HISTORY);
      return;
  }
}

/**
 * Initialised submodules with content (review M2): neither pass reads them —
 * the history holds only their gitlinks, and git lists no file inside them
 * as uncommitted — so they are a named gap on the pass that ran (the history
 * pass, else the working-tree pass): `ok`, its name missing. Not scanned:
 * a submodule is its own repository, scanned as its own project.
 */
async function noteSubmodules(
  projectPath: string,
  result: GitleaksScanResult,
  /** A range: only the submodules it bumped — their new commits are in no range of this repository. */
  range?: { base: string; head: string },
  guardianIgnoreFrom?: string,
): Promise<void> {
  let submodules: string[];
  if (range === undefined) {
    submodules = await initialisedSubmodules(projectPath);
  } else {
    // A diff git could not give says nothing about the submodules it bumped: named, never none.
    submodules = await changedFiles(projectPath, range.base, range.head).then(
      (changed) => gitlinksAmong(projectPath, range.head, changed),
      (e: unknown) => [gitUnanswered(e instanceof Error ? e.message : String(e))],
    );
  }
  // One the project's .guardianignore excludes is not its to scan (round 4, item 6).
  submodules = submodulesNotIgnored(projectPath, submodules, guardianIgnoreFrom);
  if (submodules.length === 0) return;
  const note = describeSubmodules(submodules);
  const entry =
    result.tools_run.find((t) => t.name === GITLEAKS_HISTORY && t.status === 'ok') ??
    result.tools_run.find((t) => t.status === 'ok') ??
    result.tools_run[0];
  if (entry === undefined) return;
  entry.reason = entry.reason !== undefined && entry.reason.length > 0 ? `${entry.reason}; ${note}` : note;
  if (entry.status === 'ok' && !result.missing_tools.includes(entry.name)) result.missing_tools.push(entry.name);
}

/**
 * A scoped scan — see the module comment. A history the scope names that
 * holds no commit is `skipped` (nothing changed there), never a failed
 * "0 commits scanned".
 */
async function scopedScan(
  opts: ScanRun,
  result: GitleaksScanResult,
  scope: Extract<SecretScanScope, { kind: 'scoped' }>,
): Promise<void> {
  const { history, files } = scope;
  if (history !== null) {
    const logOpts = 'base' in history ? `${history.base}..${history.head}` : history.logOpts;
    const label = 'base' in history ? `${short(history.base)}..${short(history.head)}` : history.logOpts;
    let commits: number | null = null;
    try {
      commits =
        'base' in history
          ? await countCommits(opts.projectPath, logOpts)
          : await countCommitsSince(opts.projectPath, logOpts);
    } catch (e) {
      result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'failed', reason: message(e) });
    }
    if (commits === 0) {
      result.tools_run.push({ name: GITLEAKS_HISTORY, status: 'skipped', reason: `no commits in ${label}` });
    } else if (commits !== null) {
      await historyPass(opts, result, logOpts, commits, await repoPrefix(opts.projectPath));
      // A diff scope's range bumps a submodule: its new commits are read by nothing here.
      if ('base' in history) await noteSubmodules(opts.projectPath, result, history, opts.guardianIgnoreFrom);
    }
  }
  if (result.cancelled) return;
  // The scope's files under a working-tree-encoding, which its history pass may have read as another text (SX).
  let encoded: Encoded;
  try {
    encoded = await encodedBeyond(opts, files, { files: scope.scopeFiles });
  } catch (e) {
    result.tools_run.push({ name: GITLEAKS_WORKING_TREE, status: 'failed', reason: `working tree: ${message(e)}` });
    return;
  }
  // A commit-range scope with no untracked additions and no such file has nothing more to read.
  if (history !== null && files.length === 0 && encoded.beyond.length === 0) return;
  const read = await filesPass(
    opts,
    result,
    files,
    {
      none: 'the scope holds no file',
      scanned: (n, k) => `scope: ${countedApart(n, k, 'file(s)')} scanned, read from the working tree`,
    },
    encoded,
  );
  noteFiltersNotRun(result, scope.filtersNotRun ?? []);
  noteEncoded(result, read);
  await leftToHistory(opts, result, encoded.declared, false);
}

/**
 * Which of the tracked files under a `working-tree-encoding` a pass reads ({@link encodedBeyond}): every one (the
 * project), those of a scope's files, or those a range changes (`base...head`, listed only when there is any).
 */
type EncodedWithin = { all: true } | { files: readonly string[] } | { range: { base: string; head: string } };

/** What {@link encodedBeyond} answers a pass. */
interface Encoded {
  /**
   * Every tracked file under a `working-tree-encoding` (the listing, read or not): a working-tree finding in one is in a
   * tracked file ({@link locate}), and one a history pass also reports or accepted is the history's ({@link leftToHistory}).
   */
  declared: ReadonlySet<string>;
  /** Those the pass reads beyond what it copies already: every one of `within` (no count bound). */
  beyond: string[];
}

/** No listing made: nothing declared, nothing read. */
const NO_ENCODED: Encoded = { declared: new Set(), beyond: [] };

/**
 * SX (3.20.0) — see the module comment: the one helper by which every pass that reads the project's working tree reads
 * the tracked files under a `working-tree-encoding` (`runners/git.ts#encodedTracked`), as a checkout writes them, beyond
 * `listed` (what the pass copies already) and the directories no files pass reads — every one of `within`, however many
 * (fix round 3 took the count bound out: a key past it was read by no pass on a push of several commits or a pull-merge,
 * coverage full). The copy's own size bounds are the only ones (`copyForScan`). One listing a pass — a scope whose every
 * file is listed already (`paths`, `staged`, every uncommitted change) reads none beyond them, and asks it for
 * {@link Encoded.declared} alone; none when the pass can read no file at all —, and a range one diff more only when
 * something is beyond. Throws on a git failure (the caller's pass is `failed`, never a shorter list).
 */
async function encodedBeyond(opts: ScanRun, listed: readonly string[], within: EncodedWithin): Promise<Encoded> {
  if ('files' in within && within.files.length === 0 && listed.length === 0) return NO_ENCODED;
  const all = await encodedTracked(opts.projectPath);
  const declared = new Set(all);
  const copied = new Set(listed);
  const beyond = all.filter((p) => !copied.has(p) && !isExcluded(p));
  if ('files' in within) {
    const inside = new Set(within.files);
    return { declared, beyond: beyond.filter((p) => inside.has(p)) };
  }
  if ('range' in within) {
    if (beyond.length === 0) return { declared, beyond };
    const inside = new Set(await changedFiles(opts.projectPath, within.range.base, within.range.head));
    return { declared, beyond: beyond.filter((p) => inside.has(p)) };
  }
  return { declared, beyond };
}

/** `N uncommitted … file(s)` and the files under a `working-tree-encoding`, counted apart (none: the first alone). */
function countedApart(n: number, encoded: number, what: string): string {
  if (encoded === 0) return `${n} ${what}`;
  const apart = `${encoded} file(s) under a working-tree-encoding`;
  return n === 0 ? apart : `${n} ${what} and ${apart}`;
}

/** `files`' first three, and how many more. */
function firstNamed(files: readonly string[]): string {
  return files.slice(0, 3).join(', ') + (files.length > 3 ? ` and ${files.length - 3} more` : '');
}

/**
 * The working-tree pass's clause (3.20.0) naming the tracked files under a `working-tree-encoding` the copy read
 * (`read`, of {@link encodedBeyond}'s) and what stays out — a secret such a file held in a commit and no longer holds.
 */
function noteEncoded(result: GitleaksScanResult, read: readonly string[]): void {
  if (read.length === 0) return;
  const entry = result.tools_run.find((t) => t.name === GITLEAKS_WORKING_TREE);
  if (entry === undefined) return;
  const note =
    `${read.length} tracked file(s) under a working-tree-encoding attribute (${firstNamed(read)}): also read from the ` +
    'working tree, as a checkout writes them; a secret one held in a commit and no longer holds may be read by no pass';
  entry.reason = entry.reason !== undefined && entry.reason.length > 0 ? `${entry.reason}; ${note}` : note;
}

/**
 * SX's findings the history pass of the same scan judged (3.20.0): a working-tree finding in a tracked file under a
 * `working-tree-encoding` (`declared`) leaves the working-tree report (and its captured value with it, `verify_live`)
 * when
 *
 *   - the history pass also reports it — the same rule, file and secret: the history's finding, committed, rotate it,
 *     stays. The values are read back where each report locates them (`ci/secretValues.ts`, the CI gate's own reader:
 *     the line at the commit, the file on disk), in every form it gives; one that cannot be read on either side is kept
 *     (never a silent drop);
 *   - or the project accepted it in the history, as the CI gate's full-content step reads that (fix round 3): a
 *     `.gitleaksignore` history fingerprint (`ci/gitleaksIgnore.ts#acceptedByHistoryIgnores`), and — only where the
 *     history pass read every commit (`readAll`: the project, no `log_opts`, the pass `ok`) — a one-line secret whose
 *     hunk held the same secret, which that pass judged (`ci/historyHunks.ts#readInHistoryHunks`: a `.gitleaks.toml`
 *     commit allowlist, whatever else applies only to history).
 *
 * Nothing is read when no working-tree finding is in such a file; the values only when a history finding shares a
 * finding's rule and file.
 */
async function leftToHistory(opts: ScanRun, result: GitleaksScanResult, declared: ReadonlySet<string>, readAll: boolean): Promise<void> {
  if (declared.size === 0) return;
  const ctx = { project_path: opts.projectPath };
  const pair = (f: Finding): string => JSON.stringify([f.rule_id ?? '', (f.file_path ?? '').replace(/\\/g, '/')]);
  const working: Array<{ entry: { parser: ScannerParser; input: unknown }; items: unknown[]; found: Array<{ at: number; f: Finding }> }> = [];
  for (const entry of result.parser_inputs) {
    if (LOCATED.get(entry.parser) !== 'working_tree') continue;
    const items = parseInputAsJson(entry.input);
    if (!Array.isArray(items)) continue;
    // Each item read alone by the pass's own parser: the finding it makes, and so the item to drop.
    const found = items.flatMap((item: unknown, at) => {
      const f = entry.parser.parse([item], ctx).findings[0];
      return f !== undefined && declared.has((f.file_path ?? '').replace(/\\/g, '/')) ? [{ at, f }] : [];
    });
    if (found.length > 0) working.push({ entry, items, found });
  }
  if (working.length === 0) return;
  const findings = working.flatMap((w) => w.found.map(({ f }) => f));
  const repeats = await historyRepeats(opts, result, findings, pair);
  const rest = findings.filter((f) => !repeats.has(f));
  const accepted = await acceptedByHistoryIgnores(opts.projectPath, rest);
  const oneLine = rest.filter((f) => !accepted.has(f) && (f.line_end ?? 0) <= (f.line_start ?? 0));
  const judged = readAll && oneLine.length > 0 ? await readInHistoryHunks(opts.projectPath, oneLine, { reportDirs: [opts.reportDir] }) : new Set<Finding>();
  const gone = (f: Finding): boolean => repeats.has(f) || accepted.has(f) || judged.has(f);
  for (const w of working) {
    const drop = new Set(w.found.filter(({ f }) => gone(f)).map(({ at }) => at));
    if (drop.size === 0) continue;
    w.entry.input = JSON.stringify(w.items.filter((_, at) => !drop.has(at)));
    const captured = result.captured?.get(w.entry);
    if (captured !== undefined) result.captured?.set(w.entry, captured.filter((_, at) => !drop.has(at)));
  }
}

/**
 * Of `findings` (working-tree findings in declared files), those a history pass of the same scan also reports — the
 * same rule, file and secret ({@link leftToHistory}).
 */
async function historyRepeats(opts: ScanRun, result: GitleaksScanResult, findings: readonly Finding[], pair: (f: Finding) => string): Promise<Set<Finding>> {
  const ctx = { project_path: opts.projectPath };
  const pairs = new Set(findings.map(pair));
  const history = result.parser_inputs
    .filter((entry) => LOCATED.get(entry.parser) === 'history')
    .flatMap((entry) => entry.parser.parse(entry.input, ctx).findings)
    .filter((f) => pairs.has(pair(f)));
  if (history.length === 0) return new Set();
  await rememberSecretValues(opts.projectPath, [...findings, ...history], { reportDirs: [opts.reportDir] });
  // Every form the reader gives (the gate's, and the one gitleaks counted: a CRLF line end, a Latin-1 line), keyed on
  // rule and file: one shared is one secret.
  const keys = (f: Finding): string[] => secretValueFormsOf(f).map((value) => `${pair(f)}\n${value}`);
  const held = new Set(history.flatMap(keys));
  return new Set(findings.filter((f) => keys(f).some((k) => held.has(k))));
}
/**
 * The working-tree pass's clause (3.19.0) when a filter driver of the
 * repository's own configuration ran nothing for the listing
 * (`runners/git.ts#TrackedChanges.filtersNotRun`: under dev-guardian's
 * overrides the driver has no command of the user's own on the way in —
 * `platform/gitSafety.ts#GitSafety.filtersNotRun`): the files it maps were compared
 * with HEAD, and read, as they are on disk — a git-crypt checkout's plaintext
 * is then a finding on every scan, which only the user accepts. Only the
 * `filter.<driver>.*` keys; a submodule's are not this listing's.
 */
export function noteFiltersNotRun(result: GitleaksScanResult, keys: readonly string[]): void {
  const drivers = [...new Set(gitKeysSaid(keys).flatMap((k) => /^filter\.(.+)\.(?:clean|smudge|process)$/.exec(k)?.[1] ?? []))];
  if (drivers.length === 0) return;
  const entry = result.tools_run.find((t) => t.name === GITLEAKS_WORKING_TREE);
  if (entry === undefined) return;
  const shown = drivers.slice(0, 6).map((d) => `\`${d}\``).join(', ') + (drivers.length > 6 ? ` and ${drivers.length - 6} more` : '');
  const note =
    drivers.length === 1
      ? `the repository's own filter ${shown} was not run: the files it transforms are read as on disk`
      : `the repository's own filters ${shown} were not run: the files they transform are read as on disk`;
  entry.reason = entry.reason !== undefined && entry.reason.length > 0 ? `${entry.reason}; ${note}` : note;
}

/** `git rev-list --count <--since=…> HEAD` — `logOpts` is one validated `--since=` option. */
async function countCommitsSince(cwd: string, logOpts: string): Promise<number> {
  const r = await git(cwd, ['rev-list', '--count', logOpts, 'HEAD', '--']);
  const n = Number(r.stdout.trim());
  if (r.exitCode !== 0 || !Number.isInteger(n)) {
    throw new Error(`git rev-list --count ${logOpts} failed: ${r.stderr.trim() || `exit ${r.exitCode}`}`);
  }
  return n;
}

/**
 * `gitleaks detect` over commits. `logOpts` is passed to `git log` as-is, so
 * it must already be validated ({@link resolveLogOpts}). `expectedCommits` is
 * known for a range; otherwise any repository with commits must scan some.
 * Either way the pass counts only on gitleaks' own word: its logged count,
 * or findings in its report.
 */
async function historyPass(
  opts: ScanRun,
  result: GitleaksScanResult,
  logOpts: string | undefined,
  expectedCommits: number | null,
  /** The project's path inside its repository ('' at the root): history paths are repo-relative. */
  projectPrefix: string,
): Promise<void> {
  const own = logOpts !== undefined && logOpts.length > 0 ? logOpts.split(' ').filter((t) => t.length > 0) : null;
  // `git log -p` shows every commit's change as the WORKING TREE's
  // `.gitattributes` says (a pull request adding `config.js binary` beside a
  // key had it read in no commit), a file with a NUL byte as binary, and no
  // merge's own change: the view lifts all three (`runners/historyView.ts`).
  const view = await openHistoryView(opts.projectPath, opts.env, own ?? ['--all']);
  let removal: string | null;
  try {
    await commitsPass(opts, result, logOpts, own, expectedCommits, projectPrefix, view);
  } finally {
    removal = view.remove();
  }
  // Nothing of the repository's: a stray temporary directory is said, never a failed pass.
  const entry = result.tools_run.find((t) => t.name === GITLEAKS_HISTORY);
  if (removal !== null && entry !== undefined) entry.reason = entry.reason ? `${entry.reason}; ${removal}` : removal;
}

/**
 * The commits' pass — `git log -p` of every commit, a merge's own change
 * aside ({@link mergesPass}) — and the history pass's `tools_run` entry.
 */
async function commitsPass(
  opts: ScanRun,
  result: GitleaksScanResult,
  logOpts: string | undefined,
  own: readonly string[] | null,
  expectedCommits: number | null,
  projectPrefix: string,
  view: HistoryView,
): Promise<void> {
  const outFile = join(opts.reportDir, HISTORY_REPORT);
  // The project scope walks GITLEAKS_WALK (type changes kept), never gitleaks' own default; a range keeps its own.
  const { run, report } = await gitleaksLog(opts, outFile, own ?? GITLEAKS_WALK, view.env, view.source);
  if (run.outcome === 'cancelled') result.cancelled = true;
  const raw = report.text;
  const commits = commitsScanned(run.stderr);
  const problems = runProblems(run, raw);
  if (commits === 0) {
    problems.push(
      logOpts
        ? `0 commits scanned for log_opts "${logOpts}" — nothing in that range was checked`
        : '0 commits scanned in a repository that has commits — git history was not read',
    );
  }
  const gitError = gitErrorLine(run.stderr);
  if (gitError) problems.push(`git: ${gitError}`);
  // Every history pass runs on a repository — or a range — that holds
  // commits. gitleaks logging no count at all (a release that changed its
  // `N commits scanned.` line, or one that never walked the history) leaves
  // nothing saying history was read; git's own count of the range says what
  // there was to read, not what was. Only a report with findings proves it.
  if (commits === null && problems.length === 0 && reportFindings(raw) === 0) {
    problems.push(
      'gitleaks logged no commit count and reported nothing — cannot tell that git history was read ' +
        `(its "N commits scanned" log line is missing${
          expectedCommits !== null ? `; git counts ${describeCount(expectedCommits, 'commit')} to read` : ''
        })`,
    );
  }

  if (raw !== null && problems.length === 0) {
    pushParserInput(result, { parser: locatedParser('history', projectPrefix), input: raw }, report.secrets);
  }
  // A shallow clone's history ends at its boundary: what gitleaks read is
  // all there was HERE, not all there is (review I4). Ran, with a named gap.
  const truncated = await truncatedAt(opts.projectPath, logOpts);
  const truncation =
    truncated.length === 0
      ? null
      : truncated.includes(SHALLOW_UNDETERMINED)
        ? // Git could not say whether the clone is shallow (its shallow file is a
          // FIFO, a link or a directory, or the query failed): never "complete".
          'whether the history is complete could not be determined (the repository\'s shallow file is not a regular ' +
          'file, or git could not answer) — commits before a shallow boundary may not have been scanned'
        : `history truncated at ${truncated.slice(0, 3).map((s) => s.slice(0, 12)).join(', ')}${
            truncated.length > 3 ? ` and ${truncated.length - 3} more` : ''
          } — a shallow clone: the commits before it were not scanned (git fetch --unshallow, then re-run)`;
  // A missing count reaches here only with findings: say so, never git's count as gitleaks'.
  const scanned = commits;
  const reasons = problems.length === 0 ? [`history: ${describeCount(scanned, 'commit')} scanned`] : problems;
  if (truncation !== null) {
    reasons.push(truncation);
    result.missing_tools.push(GITLEAKS_HISTORY);
  }
  // `git log -p` ran without the repository's own textconv driver (or gpg
  // program, …): gitleaks read the history as stored, which is named.
  const notApplied = describeNotApplied(gitKeysSaid(run.gitNotApplied ?? []));
  if (notApplied !== null) reasons.push(notApplied);
  if (problems.length === 0 && !result.cancelled && view.merges !== null) {
    const merges = await mergesPass(opts, result, view.merges, view.source, own, projectPrefix);
    reasons.push(merges);
  }
  // What the view could not show is named, never a gap of its own: the pass
  // read every commit's own change as before (`runners/historyView.ts`).
  if (problems.length === 0) reasons.push(...view.limits);
  result.tools_run.push({
    name: GITLEAKS_HISTORY,
    status: problems.length === 0 ? 'ok' : 'failed',
    reason: reasons.join('; '),
  });
}

/** The commits' pass's report, and the merges' (kept beside it, read by `ci/secretValues.ts`). */
const HISTORY_REPORT = 'secrets-history.json';
const MERGES_REPORT = 'secrets-history-merges.json';

/**
 * One `gitleaks detect` over git history into `outFile` (or the private
 * directory's file of that name), with `logOptions` as `--log-opts` — always
 * given ({@link GITLEAKS_WALK} or a range's own) — and `env` for its git, started where the view says
 * (`source`): the project, or — on a git that cannot set the tree's
 * `.gitattributes` aside — an empty directory, with the repository named by
 * the environment. Started away from the project, gitleaks no longer finds
 * what it read there on its own, so it is handed the project's
 * `.gitleaksignore` and `.gitleaks.toml` as the files pass already is
 * ({@link scanCopy}); measured on 8.30.1: without them an accepted
 * fingerprint and an allowlisted path came back as findings.
 */
async function gitleaksLog(
  opts: ScanRun,
  outFile: string,
  logOptions: readonly string[],
  env: NodeJS.ProcessEnv,
  source: HistoryView['source'],
): Promise<{ run: ProcessRunResult; report: TakenReport }> {
  rmSync(outFile, { force: true });
  const target = reportTarget(opts, outFile);
  const args = [
    'detect',
    '--no-banner',
    '--log-level=info',
    '--report-format=json',
    `--report-path=${target.path}`,
    ...target.redact,
    '-s',
    source.dir,
  ];
  if (source.detached) {
    args.push(`--gitleaks-ignore-path=${opts.projectPath}`);
    if (presentInProject(opts.projectPath, '.gitleaks.toml')) args.push(`--config=${join(opts.projectPath, '.gitleaks.toml')}`);
  }
  args.push(`--log-opts=${logOptions.join(' ')}`);
  const run = await runProcess({ command: 'gitleaks', args, cwd: source.dir, env, signal: opts.signal, onLog: opts.onLog });
  return { run, report: takeReport(opts, target.path, outFile) };
}

/**
 * The merges' pass (3.7.0, `runners/historyView.ts`): `git log --merges
 * --diff-merges=remerge` over the same walk — each two-parent merge's own
 * change, never what a parent brought — as a second gitleaks run, apart from
 * the commits' so that one which does not finish within a scanner's timeout
 * costs the merges alone. Its findings join the history pass's; one it could
 * not make is a named gap (`missing_tools`), the commits' pass standing.
 * Returns the sentence for the history pass's reason.
 */
async function mergesPass(
  opts: ScanRun,
  result: GitleaksScanResult,
  merges: { env: NodeJS.ProcessEnv; count: number | null },
  source: HistoryView['source'],
  own: readonly string[] | null,
  projectPrefix: string,
): Promise<string> {
  const outFile = join(opts.reportDir, MERGES_REPORT);
  const { run, report } = await gitleaksLog(opts, outFile, [...(own ?? GITLEAKS_WALK), '--merges', REMERGE_DIFF], merges.env, source);
  if (run.outcome === 'cancelled') result.cancelled = true;
  const raw = report.text === null ? null : await withRemergePaths(opts.projectPath, report.text, outFile);
  const problems = runProblems(run, raw);
  const gitError = gitErrorLine(run.stderr);
  if (gitError) problems.push(`git: ${gitError}`);
  const some = merges.count === null ? 'merge commits' : `${merges.count} merge commit(s)`;
  if (raw === null || problems.length > 0) {
    if (!result.missing_tools.includes(GITLEAKS_HISTORY)) result.missing_tools.push(GITLEAKS_HISTORY);
    const timedOut = run.outcome === 'timed_out' ? ' — raise GUARDIAN_SCAN_TIMEOUT_MS' : '';
    return `${some}' own changes were not read: ${problems.join('; ')}${timedOut}`;
  }
  pushParserInput(result, { parser: locatedParser('history', projectPrefix), input: raw }, report.secrets);
  // gitleaks counts the commits it read a file of: here, the merges with a change of their own.
  return `merges: ${describeCount(commitsScanned(run.stderr), 'merge')} with a change of its own scanned (of ${some})`;
}

/**
 * The shallow-boundary commits the history pass's own walk reaches, or none
 * — review I4: `git clone --depth 1` of a repository whose secret was
 * removed in a later commit read "1 commit(s) scanned", coverage full, 0
 * findings. With no `log_opts` gitleaks walks every ref (`git log
 * --full-history --all`), so every boundary is reached; a range or
 * `--since=` reaches the boundaries `git rev-list` lists for it. A shallow
 * repository whose walk cannot be listed is reported truncated: the gap is
 * never assumed away.
 */
async function truncatedAt(cwd: string, logOpts: string | undefined): Promise<string[]> {
  const boundary = await shallowBoundary(cwd);
  if (boundary === null) return [];
  if (logOpts === undefined || logOpts.length === 0 || boundary.includes('(unknown)') || boundary.includes(SHALLOW_UNDETERMINED)) return boundary;
  // `logOpts` is validated (`resolveLogOpts`): --all, --since=<date>, resolved ranges.
  const tokens = logOpts.split(' ').filter((t) => t.length > 0);
  const hasRev = tokens.some((t) => t === '--all' || t.includes('..'));
  const r = await git(cwd, ['rev-list', ...tokens, ...(hasRev ? [] : ['HEAD']), '--']);
  if (r.exitCode !== 0) return boundary;
  const reached = new Set(r.stdout.split(/\r?\n/).map((l) => l.trim()));
  return boundary.filter((b) => reached.has(b));
}

/**
 * The history pass's walk (3.21.0): gitleaks 8.30.1's own `git log` options
 * when it is given none (`sources/git.go`: `--full-history --all
 * --diff-filter=tuxdb`) with type changes kept. A key a commit adds by turning
 * a link (or a submodule) into a file is in no hunk of gitleaks' own walk: the
 * commit's only change is the type-change pair, which `tuxdb` leaves out, so
 * it was read by no pass. The letters it still leaves out add no line: D
 * removes lines only (gitleaks reads added lines), U and X never occur in a
 * log, B only with `-B`. `--log-opts` replaces gitleaks' own options, so the
 * project scope passes this and every installed gitleaks walks it, not its own
 * default: re-read `sources/git.go` on a gitleaks pin bump.
 */
export const GITLEAKS_WALK: readonly string[] = ['--full-history', '--all', '--diff-filter=uxdb'];

/** At most this many `b/` paths are checked per report; the rest keep gitleaks' name. */
const MAX_REMERGE_PATHS = 200;

/**
 * `text` (the history pass's report) with each conflicted merge's file named
 * as git names it, written back to `outFile` when one changed. A
 * remerge-diff's header holds a `remerge CONFLICT (content): …` line for a
 * file whose merge had a conflict, which gitleaks' diff parser (go-gitdiff
 * 0.9.1) takes for the end of the header; it then reads the `--- a/` / `+++
 * b/` lines as a plain patch's, unstripped, and names the file `b/f.txt` —
 * measured, a key resolved into a conflicted `f.txt` at the merge. A name is
 * changed only where it cannot be the file's own: the finding's commit is a
 * merge, it has no `b/f.txt` and has `f.txt`. The `Fingerprint` follows;
 * gitleaks itself matched `.gitleaksignore` against its own, `b/` and all.
 */
async function withRemergePaths(projectPath: string, text: string, outFile: string): Promise<string> {
  const items = parseInputAsJson(text);
  if (!Array.isArray(items)) return text;
  const merges = new Map<string, Promise<boolean>>();
  let checked = 0;
  let changed = false;
  for (const item of items as unknown[]) {
    if (item === null || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    const { File: file, Commit: commit } = e;
    if (typeof file !== 'string' || typeof commit !== 'string' || !file.startsWith('b/') || !/^[0-9a-f]{40,64}$/.test(commit)) continue;
    if (checked >= MAX_REMERGE_PATHS) break;
    checked += 1;
    let merge = merges.get(commit);
    if (merge === undefined) {
      merge = git(projectPath, ['rev-list', '--parents', '-n', '1', commit, '--']).then(
        (r) => r.exitCode === 0 && r.stdout.trim().split(/\s+/).length > 2,
      );
      merges.set(commit, merge);
    }
    if (!(await merge)) continue;
    const own = file.slice(2);
    const [asNamed, asOwn] = await Promise.all([
      git(projectPath, ['cat-file', '-e', `${commit}:${file}`]),
      git(projectPath, ['cat-file', '-e', `${commit}:${own}`]),
    ]);
    if (asNamed.exitCode === 0 || asOwn.exitCode !== 0) continue;
    e['File'] = own;
    if (typeof e['Fingerprint'] === 'string') e['Fingerprint'] = e['Fingerprint'].replace(`${commit}:${file}:`, `${commit}:${own}:`);
    changed = true;
  }
  if (!changed) return text;
  const fixed = JSON.stringify(items, null, 1);
  try {
    writeFileSync(outFile, fixed);
  } catch {
    // The kept copy is for `report_paths` and the CI gate's value reading; the scan reads `fixed`.
  }
  return fixed;
}

/**
 * The files of a repository that no commit holds: listed by git (a git error
 * is a `failed` pass), copied, scanned — see {@link filesPass} — and those of
 * `within` under a `working-tree-encoding` (SX, {@link encodedBeyond}; null:
 * none), a finding in one the history pass also reports left to it.
 */
async function workingTreePass(opts: ScanRun, result: GitleaksScanResult, hasCommits: boolean, within: EncodedWithin | null): Promise<void> {
  let files: string[];
  let filtersNotRun: readonly string[] = [];
  let encoded = NO_ENCODED;
  try {
    files = await uncommittedFiles(opts.projectPath, hasCommits, EXCLUDED_DIRS, (keys) => {
      filtersNotRun = keys;
    });
    if (within !== null) encoded = await encodedBeyond(opts, files, within);
  } catch (e) {
    result.tools_run.push({ name: GITLEAKS_WORKING_TREE, status: 'failed', reason: `working tree: ${message(e)}` });
    return;
  }
  const read = await filesPass(opts, result, files, undefined, encoded);
  noteFiltersNotRun(result, filtersNotRun);
  noteEncoded(result, read);
  await leftToHistory(opts, result, encoded.declared, readEveryCommit(opts, result));
}

/**
 * Whether the history pass of this scan read every commit — the project's scope with no `log_opts` (gitleaks' own
 * walk, `--all`), its run `ok`: only then is a line whose hunk held a secret one that pass judged ({@link leftToHistory}).
 */
function readEveryCommit(opts: ScanRun, result: GitleaksScanResult): boolean {
  const { scope } = opts;
  if (scope.kind !== 'project' || (scope.logOpts !== undefined && scope.logOpts.length > 0)) return false;
  return result.tools_run.some((t) => t.name === GITLEAKS_HISTORY && t.status === 'ok');
}

/**
 * {@link filesPass}'s copy: each candidate that is still a regular file, read
 * through `platform/projectFs.ts` and written below `tmp` — or counted in the
 * gaps (unreadable, over the per-file size, over the total). `apart`: the
 * candidates counted apart in `copiedApart` and named in `apartCopied` (the
 * tracked files under a `working-tree-encoding`, SX) — one of them over a
 * size bound is a note, never a gap (a genuine UTF-16 seed script over it
 * failed every scan). One of `declared` (any such tracked file) not on disk
 * as a regular file — deleted, outside a sparse checkout, a link — is
 * counted in a note (fix round 2: it was skipped unsaid, and the text its
 * commits hold re-encoded is read by no pass).
 */
function copyForScan(
  opts: ScanRun,
  candidates: readonly string[],
  tmp: string,
  limits: { maxFile: number; maxTotal: number },
  apart: ReadonlySet<string>,
  declared: ReadonlySet<string>,
): { copied: number; copiedApart: number; apartCopied: string[]; gaps: string[]; notes: string[] } {
  const { maxFile, maxTotal } = limits;
  const unreadable: string[] = [];
  let copied = 0;
  const apartCopied: string[] = [];
  let oversized = 0;
  let overTotal = 0;
  let apartOversized = 0;
  let apartOverTotal = 0;
  let notOnDisk = 0;
  let total = 0;
  // Each folder of the copy is made once (3.22.0), not once per file: −1.1 to −1.7 s per 10,000 copied files on
  // Windows. A folder spelled with another case misses the memo and is made again — harmless (`recursive`).
  const madeDirs = new Set<string>();
  for (const rel of candidates) {
    const from = join(opts.projectPath, rel);
    const isApart = apart.has(rel);
    let size: number;
    try {
      const st = lstatSync(from);
      if (!st.isFile()) {
        if (declared.has(rel)) notOnDisk += 1;
        continue;
      }
      size = st.size;
    } catch {
      if (declared.has(rel)) notOnDisk += 1;
      continue; // deleted since git listed it: nothing to read
    }
    if (size > maxFile) {
      if (isApart) apartOversized += 1;
      else oversized += 1;
      continue;
    }
    if (total + size > maxTotal) {
      if (isApart) apartOverTotal += 1;
      else overTotal += 1;
      continue;
    }
    // `platform/projectFs.ts`: judged on the descriptor it reads, so a
    // file swapped for a FIFO or a link since the lstat above is refused,
    // never waited on or followed out of the project (review of 3.0, W2E).
    const read = readProjectBytes(opts.projectPath, rel, maxFile);
    if (read.status === 'absent') {
      if (declared.has(rel)) notOnDisk += 1;
      continue; // deleted since git listed it
    }
    if (read.status === 'refused') {
      if (read.reason === 'too-large') {
        if (isApart) apartOversized += 1;
        else oversized += 1;
      } else unreadable.push(`${rel} (${describeReadRefusal(read.reason)})`);
      continue;
    }
    try {
      const to = join(tmp, rel);
      const dir = dirname(to);
      if (!madeDirs.has(dir)) {
        mkdirSync(dir, { recursive: true });
        madeDirs.add(dir);
      }
      writeFileSync(to, read.bytes);
      copied += 1;
      if (isApart) apartCopied.push(rel);
      total += read.bytes.length;
    } catch (e) {
      unreadable.push(`${rel} (${errorCode(e)})`);
    }
  }
  const gaps: string[] = [];
  if (unreadable.length > 0) {
    gaps.push(`${unreadable.length} file(s) could not be read: ${unreadable.slice(0, 5).join(', ')}${unreadable.length > 5 ? ', …' : ''}`);
  }
  if (oversized > 0) gaps.push(`${oversized} file(s) not scanned: over ${megabytes(maxFile)} each`);
  if (overTotal > 0) gaps.push(`${overTotal} file(s) not scanned: over the ${bytesLabel(maxTotal)} total`);
  const notes: string[] = [];
  const unreadApart = `tracked file(s) under a working-tree-encoding attribute not read from the working tree`;
  if (apartOversized > 0) notes.push(`${apartOversized} ${unreadApart}: over ${megabytes(maxFile)} each`);
  if (apartOverTotal > 0) notes.push(`${apartOverTotal} ${unreadApart}: over the ${bytesLabel(maxTotal)} total`);
  if (notOnDisk > 0) {
    notes.push(`${notOnDisk} ${unreadApart}: not on disk (deleted, outside a sparse checkout, a link), so a key their HEAD copy holds is read by no pass`);
  }
  return { copied, copiedApart: apartCopied.length, apartCopied, gaps, notes };
}

/**
 * gitleaks over {@link copyForScan}'s copy at `tmp`, recorded as the working-tree pass; a finding in one of
 * `declared` (SX: a tracked file under a `working-tree-encoding`) says where it is ({@link locate}).
 */
async function scanCopy(
  opts: ScanRun,
  result: GitleaksScanResult,
  tmp: string,
  okReason: string,
  gaps: readonly string[],
  notes: readonly string[],
  declared: ReadonlySet<string>,
): Promise<void> {
  const outFile = join(opts.reportDir, 'secrets-working-tree.json');
  rmSync(outFile, { force: true });
  const target = reportTarget(opts, outFile);
  const args = [
    'detect',
    '--no-git',
    '--no-banner',
    '--report-format=json',
    `--report-path=${target.path}`,
    ...target.redact,
    '-s',
    '.',
    `--gitleaks-ignore-path=${opts.projectPath}`,
  ];
  const projectConfig = join(opts.projectPath, '.gitleaks.toml');
  if (presentInProject(opts.projectPath, '.gitleaks.toml')) args.push(`--config=${projectConfig}`);
  const run = await runProcess({ command: 'gitleaks', args, cwd: tmp, env: opts.env, signal: opts.signal, onLog: opts.onLog });
  if (run.outcome === 'cancelled') result.cancelled = true;
  const report = takeReport(opts, target.path, outFile);
  recordFilesRun(result, GITLEAKS_WORKING_TREE, run, report, 'working_tree', okReason, gaps, notes, declared);
}

/**
 * gitleaks over a list of uncommitted project files, copied to a temporary
 * directory (see the module comment for the size limits and what a file that
 * cannot be read costs), and `encoded`'s files beyond them (SX), counted
 * apart. Returns those of `encoded` the copy read.
 */
async function filesPass(
  opts: ScanRun,
  result: GitleaksScanResult,
  files: readonly string[],
  labels: { none: string; scanned: (n: number, encoded: number) => string } = {
    none: 'no uncommitted or untracked files',
    scanned: (n, k) => `working tree: ${countedApart(n, k, 'uncommitted or untracked file(s)')} scanned`,
  },
  encoded: Encoded = NO_ENCODED,
): Promise<string[]> {
  const name = GITLEAKS_WORKING_TREE;
  const apart = new Set(encoded.beyond);
  const candidates = [...files, ...encoded.beyond].filter((f) => !isExcluded(f));
  if (candidates.length === 0) {
    result.tools_run.push({ name, status: 'skipped', reason: labels.none });
    return [];
  }
  const maxFile = opts.limits?.maxFileBytes ?? MAX_FILE_BYTES;
  const maxTotal = opts.limits?.maxTotalBytes ?? MAX_TOTAL_BYTES;

  let tmp: string;
  try {
    tmp = mkdtempSync(join(tmpdir(), 'guardian-gitleaks-'));
  } catch (e) {
    result.tools_run.push({ name, status: 'failed', reason: `working tree: no temporary directory: ${message(e)}` });
    return [];
  }
  try {
    const { copied, copiedApart, apartCopied, gaps, notes } = copyForScan(opts, candidates, tmp, { maxFile, maxTotal }, apart, encoded.declared);
    if (copied === 0) {
      const failed = gaps.length > 0;
      result.tools_run.push({
        name,
        status: failed ? 'failed' : 'skipped',
        reason: ['working tree: no file to scan', ...gaps, ...notes].join('; '),
        // A failed run's reason is its gap's line already (`ci/gate.ts`).
        ...(!failed && notes.length > 0 ? { notes: [...notes] } : {}),
      });
      return [];
    }
    await scanCopy(opts, result, tmp, labels.scanned(copied - copiedApart, copiedApart), gaps, notes, encoded.declared);
    return apartCopied;
  } finally {
    try {
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (e) {
      // Leaves a directory behind; must never take the results with it.
      const entry = result.tools_run.find((t) => t.name === name);
      const note = `temporary copy ${tmp} could not be removed (${errorCode(e)})`;
      if (entry) entry.reason = entry.reason ? `${entry.reason}; ${note}` : note;
    }
  }
}

/** gitleaks' own off switch for its allow directive. */
const ALLOW_OFF = '--ignore-gitleaks-allow';

/**
 * gitleaks over a copy of `files` with {@link ALLOW_OFF} (3.21.0, HD-3 —
 * `testintegrity/hiddenByDirective.ts`): the files holding an allow directive the change adds, read from the working
 * tree with the working-tree pass's own configuration — the project's `.gitleaks.toml` and `.gitleaksignore`, the size
 * bounds and the excluded directories — so a path the project allowlists stays allowlisted. Its findings are located
 * in the working tree. A run that does not finish, writes no report, or leaves a file unread is a gap (`gap`): a
 * change must not decide whether the restoration happens. No count bound.
 */
export async function gitleaksWithoutAllow(
  opts: Pick<GitleaksScanOptions, 'projectPath' | 'reportDir' | 'env' | 'signal' | 'onLog' | 'limits'> & {
    /** Where the files are read (review_pr's head checkout); the configuration stays the project's. Default: the project. */
    readFrom?: string;
  },
  files: readonly string[],
): Promise<{ toolRun: ToolRun; findings: Finding[]; gap: boolean; cancelled: boolean }> {
  const run: ScanRun = { ...opts, projectPath: opts.readFrom ?? opts.projectPath, scope: { kind: 'project' }, raw: null };
  const result: GitleaksScanResult = { tools_run: [], missing_tools: [], parser_inputs: [], cancelled: false };
  const name = GITLEAKS_WORKING_TREE;
  const candidates = files.filter((f) => !isExcluded(f));
  const done = (): { toolRun: ToolRun; findings: Finding[]; gap: boolean; cancelled: boolean } => {
    const entry = result.tools_run[0] ?? { name, status: 'skipped' as const, reason: 'no file to read' };
    const findings = result.parser_inputs.flatMap((t) => t.parser.parse(t.input, { project_path: opts.projectPath }).findings);
    const toolRun: ToolRun = { ...entry, reason: `again with ${ALLOW_OFF}, over the file(s) holding a directive this change adds: ${entry.reason ?? entry.status}` };
    return { toolRun, findings, gap: entry.status !== 'ok' || result.missing_tools.length > 0 || result.cancelled, cancelled: result.cancelled };
  };
  if (!(await scannerAvailable('gitleaks'))) {
    result.tools_run.push({ name, status: 'skipped', reason: 'not_installed' });
    return done();
  }
  let tmp: string;
  try {
    tmp = mkdtempSync(join(tmpdir(), 'guardian-gitleaks-'));
  } catch (e) {
    result.tools_run.push({ name, status: 'failed', reason: `no temporary directory: ${message(e)}` });
    return done();
  }
  try {
    const limits = { maxFile: opts.limits?.maxFileBytes ?? MAX_FILE_BYTES, maxTotal: opts.limits?.maxTotalBytes ?? MAX_TOTAL_BYTES };
    const { copied, gaps, notes } = copyForScan(run, candidates, tmp, limits, new Set(), new Set());
    if (copied === 0) {
      result.tools_run.push({ name, status: gaps.length > 0 ? 'failed' : 'skipped', reason: ['no file to scan', ...gaps, ...notes].join('; ') });
      return done();
    }
    const outFile = join(opts.reportDir, 'secrets-restore.json');
    rmSync(outFile, { force: true });
    const args = ['detect', '--no-git', '--no-banner', '--report-format=json', `--report-path=${outFile}`, '--redact', '-s', '.', `--gitleaks-ignore-path=${opts.projectPath}`, ALLOW_OFF];
    if (presentInProject(opts.projectPath, '.gitleaks.toml')) args.push(`--config=${join(opts.projectPath, '.gitleaks.toml')}`);
    const p = await runProcess({ command: 'gitleaks', args, cwd: tmp, env: opts.env, signal: opts.signal, onLog: opts.onLog });
    if (p.outcome === 'cancelled') result.cancelled = true;
    recordFilesRun(result, name, p, takeReport(run, outFile, outFile), 'working_tree', `${copied} file(s) scanned`, gaps, notes);
    return done();
  } finally {
    try {
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // A directory left behind; never the results.
    }
  }
}

/**
 * gitleaks over a directory that is not (readable as) a repository, in place:
 * `--no-git -s .` in the project, with a generated config that extends the
 * project's `.gitleaks.toml` (or gitleaks' defaults) and allowlists the
 * excluded directories. The config is written next to the report.
 */
async function directoryPass(opts: ScanRun, result: GitleaksScanResult, name: string): Promise<void> {
  const prefix = 'not a git repository — scanned the directory in place';
  let config: string;
  try {
    config = join(opts.reportDir, 'gitleaks-directory.toml');
    writeFileSync(config, directoryConfig(opts.projectPath));
  } catch (e) {
    result.tools_run.push({ name, status: 'failed', reason: `${prefix}: could not write its config: ${message(e)}` });
    return;
  }
  const outFile = join(opts.reportDir, 'secrets.json');
  rmSync(outFile, { force: true });
  const target = reportTarget(opts, outFile);
  const run = await runProcess({
    command: 'gitleaks',
    args: [
      'detect',
      '--no-git',
      '--no-banner',
      '--log-level=info',
      '--report-format=json',
      `--report-path=${target.path}`,
      ...target.redact,
      '-s',
      '.',
      `--config=${config}`,
    ],
    cwd: opts.projectPath,
    env: opts.env,
    signal: opts.signal,
    onLog: opts.onLog,
  });
  if (run.outcome === 'cancelled') result.cancelled = true;
  const report = takeReport(opts, target.path, outFile);
  const bytes = bytesScanned(run.stderr);
  if (bytes === 0 && runProblems(run, report.text).length === 0) {
    result.tools_run.push({ name, status: 'skipped', reason: `${prefix}: it holds nothing gitleaks reads (0 bytes)` });
    return;
  }
  const excluded = [...EXCLUDED_DIRS, `the root ${DOT_GUARDIAN}/'s generated output`].join(', ');
  const scanned = bytes === null ? '' : ` (~${bytes} bytes)`;
  recordFilesRun(result, name, run, report, 'directory', `${prefix}${scanned}, excluding ${excluded}`, [], []);
}

/**
 * The config for {@link directoryPass}: the project's (or the default) plus
 * the excluded directories, at any depth, and the root `.guardian/`'s
 * generated output, anchored (gitleaks matches the path relative to `-s .`,
 * `/`-separated on Windows too — measured on 8.30.1).
 */
export function directoryConfig(projectPath: string): string {
  const own = join(projectPath, '.gitleaks.toml');
  const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const names = EXCLUDED_DIRS.map(escape).join('|');
  const output = ROOT_OUTPUT_PATHS.map((p) => `${escape(p)}(?:/|$)`).join('|');
  return [
    '# Generated by dev-guardian for one scan: the project\'s gitleaks config (or',
    '# gitleaks\' defaults) plus the directories no scan of the project\'s own files reads.',
    '[extend]',
    presentInProject(projectPath, '.gitleaks.toml') ? `path = '''${own}'''` : 'useDefault = true',
    '',
    '[allowlist]',
    'description = "dev-guardian: vendored, generated and tool directories"',
    `paths = ['''(^|/)(${names})/''', '''^(?:\\./)?(?:${output})''']`,
    '',
  ].join('\n');
}

/**
 * A files-pass run into `tools_run` / `parser_inputs`; `gaps` make an ok run "reduced coverage". `notes` (what a bound
 * that is no gap left unread: SX's size bounds, a declared file not on disk) are in the reason and, on an ok run, the
 * run's `notes` too — the CI gate's `coverage_notes` (`ci/runScans.ts`), since no CLI output prints a reason; a failed
 * run's reason is its gap's line already.
 */
function recordFilesRun(
  result: GitleaksScanResult,
  name: string,
  run: ProcessRunResult,
  report: TakenReport,
  location: 'working_tree' | 'directory',
  okReason: string,
  gaps: readonly string[],
  notes: readonly string[],
  declared: ReadonlySet<string> = new Set(),
): void {
  const raw = report.text;
  const problems = runProblems(run, raw);
  if (raw !== null && problems.length === 0) {
    pushParserInput(result, { parser: locatedParser(location, '', declared), input: raw }, report.secrets);
    result.tools_run.push({ name, status: 'ok', reason: [okReason, ...gaps, ...notes].join('; '), ...(notes.length > 0 ? { notes: [...notes] } : {}) });
    if (gaps.length > 0) result.missing_tools.push(name);
  } else {
    result.tools_run.push({ name, status: 'failed', reason: [...problems, ...gaps, ...notes].join('; ') });
  }
}

// ---- verify_live: the unredacted report ----------------------------------

/** What a pass's report became: the text the parser may see, and the values captured from it. */
interface TakenReport {
  text: string | null;
  secrets: Array<string | null> | null;
}

/** An unredacted report that is not a JSON array is withheld, unread: it may hold raw values. */
const WITHHELD_REPORT = JSON.stringify('gitleaks report withheld: not a JSON array, and it may hold unredacted values');

/** Where gitleaks writes this pass's report, and whether it redacts — see the module comment. */
function reportTarget(opts: ScanRun, outFile: string): { path: string; redact: string[] } {
  if (opts.raw === null) return { path: outFile, redact: ['--redact'] };
  return { path: opts.raw.pathFor(basename(outFile)), redact: [] };
}

/**
 * The pass's report: as gitleaks wrote it (a redacting run), or — from the
 * private directory — sanitized, with the raw report deleted at once and the
 * sanitized copy kept at `outFile`.
 */
function takeReport(opts: ScanRun, written: string, outFile: string): TakenReport {
  if (opts.raw === null) return { text: readJsonSafe(written), secrets: null };
  const rawText = readJsonSafe(written);
  try {
    rmSync(written, { force: true });
  } catch {
    // Removed with its directory at the end of the scan (or reported there).
  }
  // The report file was pre-created empty (0600): still empty means gitleaks
  // wrote nothing — the same "wrote no report" a redacting run gets.
  if (rawText === null || rawText.trim() === '') return { text: null, secrets: null };
  const clean = sanitizeGitleaksReport(rawText, opts.captureSecrets ?? (() => false));
  if (clean === null) return { text: WITHHELD_REPORT, secrets: null };
  try {
    writeFileSync(outFile, clean.text);
  } catch {
    // The kept copy is for `report_paths`; the scan does not depend on it.
  }
  return { text: clean.text, secrets: clean.secrets };
}

function pushParserInput(
  result: GitleaksScanResult,
  task: { parser: ScannerParser; input: unknown },
  secrets: Array<string | null> | null,
): void {
  result.parser_inputs.push(task);
  if (secrets !== null) result.captured?.set(task, secrets);
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function errorCode(e: unknown): string {
  const code = typeof e === 'object' && e !== null && 'code' in e ? (e as { code: unknown }).code : undefined;
  return typeof code === 'string' ? code : message(e);
}

function megabytes(n: number): string {
  return `${Math.round(n / (1024 * 1024))} MB`;
}

function bytesLabel(n: number): string {
  return n >= 1024 * 1024 ? megabytes(n) : `${n}-byte`;
}

/** The `scanned ~N bytes` gitleaks logs, or null. */
function bytesScanned(stderr: string): number | null {
  const m = /scanned ~(\d+) bytes/i.exec(stderr.replace(ANSI, ''));
  return m?.[1] !== undefined ? Number(m[1]) : null;
}

/** Why a gitleaks run does not count: it did not finish, or wrote no JSON array. */
function runProblems(run: ProcessRunResult, raw: string | null): string[] {
  if (run.outcome === 'cancelled' || run.outcome === 'timed_out' || run.outcome === 'output_too_large') {
    return [`gitleaks did not finish (${run.outcome})`];
  }
  // 0 = no leaks, 1 = leaks found; anything else is an error.
  if (run.exitCode !== 0 && run.exitCode !== 1) {
    return [`gitleaks exited ${String(run.exitCode)}: ${fatalLine(run.stderr) ?? 'no report'}`];
  }
  if (raw === null) return [`gitleaks wrote no report (exit ${String(run.exitCode)}): ${fatalLine(run.stderr) ?? ''}`.trim()];
  if (!Array.isArray(parseInputAsJson(raw))) return ['gitleaks report is not a JSON array'];
  return [];
}

/** Entries in a gitleaks JSON report; 0 for no report or one that is not an array. */
function reportFindings(raw: string | null): number {
  if (raw === null) return 0;
  const parsed = parseInputAsJson(raw);
  return Array.isArray(parsed) ? parsed.length : 0;
}

/** gitleaks colours its log even when stderr is not a terminal. */
const ANSI = /\u001b\[[0-9;]*m/g;

/** The `N commits scanned.` count gitleaks logs, or null when it logged none. */
export function commitsScanned(stderr: string): number | null {
  const m = /(\d+)\s+commits?\s+scanned/i.exec(stderr.replace(ANSI, ''));
  return m?.[1] !== undefined ? Number(m[1]) : null;
}

/** First `[git] …` error gitleaks relayed (it exits 0 regardless). */
function gitErrorLine(stderr: string): string | null {
  for (const line of stderr.replace(ANSI, '').split(/\r?\n/)) {
    const m = /\bERR\b.*\[git\]\s*(.+)$/.exec(line);
    if (m?.[1] !== undefined) return m[1].trim();
  }
  return null;
}

function fatalLine(stderr: string): string | null {
  const lines = stderr.replace(ANSI, '').split(/\r?\n/).map((l) => l.trim());
  return lines.find((l) => /\b(FTL|ERR)\b/.test(l)) ?? lines.find((l) => l.length > 0) ?? null;
}

/** A `.git` at any depth, or the root `.guardian/`'s generated output (`platform/guardianOutput.ts`). */
function isExcluded(rel: string): boolean {
  return rel.split('/').includes('.git') || isGuardianOutput(rel);
}

function describeCount(n: number | null, noun: string): string {
  return n === null ? `an unreported number of ${noun}s` : `${n} ${noun}(s)`;
}

function short(sha: string): string {
  return sha.slice(0, 12);
}

/**
 * gitleaks' parser, with where the secret was found written into each
 * finding, and history paths (relative to the REPOSITORY root) re-expressed
 * relative to the project when the project is a subdirectory of it.
 *
 * A history finding outside that subdirectory is left out: the history pass
 * reads the whole repository (`git log --all`, no pathspec), and a secret a
 * commit put in a sibling directory — `api/creds.txt` for project `web/` —
 * was stored, prefix and all, as this project's own `api/creds.txt`. The
 * working-tree pass is the project's alone already (`git.ts`, `--relative`).
 * `declared`: the tracked files under a `working-tree-encoding` (SX), whose
 * working-tree finding says so ({@link locate}). Each parser it makes is
 * {@link LOCATED} by its `location`.
 */
function locatedParser(location: SecretLocation, projectPrefix: string, declared: ReadonlySet<string> = new Set()): ScannerParser {
  const inProject = (f: Finding): boolean =>
    location !== 'history' ||
    projectPrefix === '' ||
    f.file_path === undefined ||
    f.file_path === '' ||
    f.file_path.replace(/\\/g, '/').startsWith(`${projectPrefix}/`);
  const parser: ScannerParser = {
    name: gitleaksParser.name,
    parse(input, ctx) {
      const out = gitleaksParser.parse(input, ctx);
      return { findings: withoutSpecStateHashes(out.findings.filter(inProject), ctx?.project_path).map((f) => locate(f, location, projectPrefix, declared)), cves: out.cves };
    },
  };
  LOCATED.set(parser, location);
  return parser;
}

/** Where each parser {@link locatedParser} made reads its findings: how {@link leftToHistory} tells the passes apart. */
const LOCATED = new WeakMap<ScannerParser, SecretLocation>();

/** `projectPath` relative to the repository root, `/`-separated ('' when they are the same). */
async function repoPrefix(projectPath: string): Promise<string> {
  const state = await repoState(projectPath);
  return state.kind === 'has_commits' || state.kind === 'no_commits'
    ? posixRelative(state.toplevel, projectPath)
    : '';
}

function posixRelative(toplevel: string, projectPath: string): string {
  const rel = relative(resolve(toplevel), resolve(projectPath)).replace(/\\/g, '/');
  return rel.startsWith('..') ? '' : rel;
}

function locate(f: Finding, location: SecretLocation, projectPrefix: string, declared: ReadonlySet<string>): Finding {
  const located: Finding = { ...f };
  if (projectPrefix !== '' && f.file_path?.startsWith(`${projectPrefix}/`)) {
    located.file_path = f.file_path.slice(projectPrefix.length + 1);
  }
  const commit = /;commit=([0-9a-f]+)/.exec(f.snippet ?? '')?.[1];
  // A tracked file under a working-tree-encoding (SX): its commits may hold the secret, re-encoded.
  const tracked = location === 'working_tree' && declared.has((located.file_path ?? '').replace(/\\/g, '/'));
  const where =
    location === 'history'
      ? `location: history${commit ? ` (commit ${commit.slice(0, 12)})` : ''} — the secret is in a commit; ` +
        'removing it from the file does not remove it from the repository, rotate it'
      : tracked
        ? 'location: working_tree — in a tracked file under a working-tree-encoding attribute, read as a checkout ' +
          'writes it; its commits may hold the secret in a re-encoded form, rotate it'
        : location === 'working_tree'
          ? 'location: working_tree — in an uncommitted or untracked file, not (yet) in any commit'
          : 'location: directory — the project is not a git repository';
  return { ...located, message: where };
}

// ---- log_opts ---------------------------------------------------------

/** One ref in a range: starts with an alphanumeric, no whitespace or shell syntax. */
const REF = /^[A-Za-z0-9][A-Za-z0-9._/@{}~^-]*$/;
const SINCE = /^--since=[A-Za-z0-9][A-Za-z0-9:._+-]*$/;

export class LogOptsError extends Error {
  constructor(
    message: string,
    /** `unresolved_ref` when a ref names no commit; `invalid` otherwise. */
    readonly kind: 'invalid' | 'unresolved_ref',
  ) {
    super(message);
    this.name = 'LogOptsError';
  }
}

/**
 * Validate `log_opts` against the safe subset — `--all`, `<ref>..<ref>` (or
 * `...`), `--since=<date>` — and rewrite every ref to the commit id it names.
 * gitleaks splits the string on spaces and hands the pieces to `git log`, so
 * anything outside that subset (`--output=…`, `-p`, a path) is refused rather
 * than passed through. Throws {@link LogOptsError}.
 */
export async function resolveLogOpts(cwd: string, raw: string): Promise<string | undefined> {
  const tokens = raw.trim().split(/\s+/).filter((t) => t.length > 0);
  if (tokens.length === 0) return undefined;
  if (tokens.length > 4) throw new LogOptsError(`log_opts takes at most 4 options (got ${tokens.length})`, 'invalid');
  const out: string[] = [];
  for (const token of tokens) {
    if (token === '--all' || SINCE.test(token)) {
      out.push(token);
      continue;
    }
    const m = /^(.+?)(\.\.\.?)(.+)$/.exec(token);
    const left = m?.[1];
    const dots = m?.[2];
    const right = m?.[3];
    if (left === undefined || dots === undefined || right === undefined || !REF.test(left) || !REF.test(right)) {
      throw new LogOptsError(
        `log_opts option "${token}" is not allowed — use --all, <ref>..<ref> or --since=<date>`,
        'invalid',
      );
    }
    const from = await resolveCommit(cwd, left);
    if (from === null) throw new LogOptsError(`log_opts ref "${left}" does not name a commit`, 'unresolved_ref');
    const to = await resolveCommit(cwd, right);
    if (to === null) throw new LogOptsError(`log_opts ref "${right}" does not name a commit`, 'unresolved_ref');
    out.push(`${from}${dots}${to}`);
  }
  return out.join(' ');
}
