/**
 * Scoped scans — a scan of part of a project: named files, a diff, or the
 * changes since a commit or a date.
 *
 * Seven commands (`guardian-diff`, `-prepush`, `-branch`, `-since`,
 * `-incoming`, `-file`, plus `-postinstall` / `-leak`) ask for a file-, diff-
 * or commit-scoped scan, and the scan tools used to accept only a directory:
 * a file path was `not_a_directory`, and a diff was not expressible at all, so
 * every one of those commands ran a whole-project scan and called it scoped.
 *
 * `resolveScope` turns the `scope` input into:
 *
 *   - `files` — the regular files, on disk, that the scanners are handed as
 *     explicit targets (sorted, project-relative, POSIX). Deleted files are
 *     never in it: a deleted target makes Semgrep abort the whole run.
 *   - `member(path)` — which result paths belong to the scope. Wider than
 *     `files` for a commit range: a file one commit of the range touched and
 *     a later one deleted is in no target list, but a secret gitleaks finds
 *     in that commit is exactly what `scope.diff.base` asked about.
 *   - `history` — the commits a history scanner (gitleaks) reads: a resolved
 *     `base..head` range, or `--since=<date>`; null for a working-tree scope.
 *   - `contentFiles` — the files a content pass reads from the working tree:
 *     every file for `paths` and uncommitted/staged diffs; only the untracked
 *     additions for a commit range, whose committed content `history` covers.
 *
 * Refs go through `rev-parse --verify --end-of-options` (`runners/git.ts`):
 * one that names no commit is `target_not_found`, never an empty diff, and a
 * ref spelt like an option is only ever a ref. Every listing is `-z` (no path
 * quoting) and `--relative` (paths relative to the PROJECT, which may be a
 * subdirectory of its repository). `diff` without `base` or `staged` lists
 * the tracked files as the working-tree pass does (3.19.0,
 * `runners/git.ts#trackedChangedFromHead`: git's diff, plus the files a
 * filter of the repository's own configuration maps, by their bytes); its
 * `deleted` listing and a staged scope's keep git's own diff.
 *
 * A scoped scan is persisted with `meta.scope` (see `history/scanRoles.ts`
 * `isScopedScan`): it never answers for the project's open findings, never
 * becomes a baseline, and never supersedes an unscoped scan in a comparison —
 * its silence about the files outside its scope is not evidence about them.
 */

import { createHash } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { entryKindAnywhere, hashProjectFile, projectEntryKind } from './projectFs.js';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { z } from 'zod';
import { changedFiles, convertedOnTheWayIn, git, hiddenTracked, repoState, resolveCommit, splitNul, trackedChangedFromHead, type HiddenTracked, type TrackedChanges } from '../runners/git.js';
import { listProjectFiles, SCANNED_WALK_EXCLUDE } from '../runners/projectFiles.js';
import { isGuardianOutput } from './guardianOutput.js';
import { compileGlob, hasGlobMagic, type GlobMatcher } from './glob.js';
import type { ProjectExclusions } from './guardianIgnore.js';

export const ScanScopeInput = z
  .object({
    paths: z
      .array(z.string().min(1).max(4096))
      .min(1)
      .max(1000)
      .optional()
      .describe(
        'Files, directories or globs in project_path; with diff or since, narrows that set.',
      ),
    diff: z
      .object({
        base: z
          .string()
          .min(1)
          .max(256)
          .optional()
          .describe('The files changed since the merge base of this ref and head.'),
        head: z.string().min(1).max(256).optional().describe('Must be the checked-out commit. Default HEAD.'),
        staged: z
          .boolean()
          .optional()
          .describe('Only the staged files.'),
        include_untracked: z
          .boolean()
          .optional()
          .describe('Also untracked files. Default: true without base or staged.'),
      })
      .strict()
      .optional()
      .describe('A git change set. {} = every uncommitted change (staged, unstaged, untracked).'),
    since: z
      .string()
      .min(1)
      .max(256)
      .optional()
      .describe('What changed since a commit, tag or date ("2 weeks ago").'),
  })
  .strict()
  .optional()
  .describe(
    'Scan part of the project: paths, a git change set, or changes since a ref or date. Never a baseline.',
  );

export type ScanScope = NonNullable<z.infer<typeof ScanScopeInput>>;

type ScopeErrorCode = 'target_not_found' | 'unsupported_target' | 'not_a_git_repo';

export class ScopeError extends Error {
  constructor(
    message: string,
    readonly code: ScopeErrorCode,
  ) {
    super(message);
    this.name = 'ScopeError';
  }
}

type ScopeHistory = { base: string; head: string } | { logOpts: string };

export interface ResolvedScope {
  kind: 'paths' | 'diff' | 'since';
  /** Scan targets: regular files on disk, sorted, `.guardianignore` applied. */
  files: string[];
  /** Does a result at this project-relative path belong to the scope? */
  member(relPath: string): boolean;
  /** Commits a history scanner reads, or null for a working-tree scope. */
  history: ScopeHistory | null;
  /** Files a content pass reads from the working tree (secrets). */
  contentFiles: string[];
  /** What `meta.scope` records — the request, resolved, and the counts. */
  meta: Record<string, unknown>;
  /** Joined to the cache key: the resolved refs and file sets, and the content of the files. */
  cacheState: Record<string, string>;
  /** Files the scope named that `.guardianignore` excludes. */
  excludedByIgnore: number;
  /**
   * `diff.staged`: the staged files whose working-tree content is not the
   * staged one (changed or deleted again since `git add`, behind an index
   * flag too — `assume-unchanged`, `skip-worktree`, 3.20.0) — every scanner
   * reads the working tree, so they were not scanned as the commit carries
   * them: a named gap ({@link STAGED_CONTENT_GAP}). Empty otherwise.
   */
  notAsStaged: string[];
  /**
   * `diff` without `base` or `staged`: the filter keys of the repository's
   * own configuration the listing ran nothing for
   * (`runners/git.ts#TrackedChanges.filtersNotRun` — the files those drivers
   * map were compared with HEAD as they are on disk). Empty otherwise.
   */
  filtersNotRun: readonly string[];
  /**
   * The change a diff-reading check compares (`testintegrity/`): from a
   * base commit to the working tree or the index. Null for `paths`, for a
   * `since` date (no single base commit), and before the first commit.
   */
  changes: ScopeChanges | null;
}

/** See {@link ResolvedScope.changes}. `base` is a commit id; a check compares from its merge base with HEAD. */
interface ScopeChanges {
  base: string;
  target: 'worktree' | 'index';
  /** Untracked files are part of the change (`include_untracked`). */
  untracked: boolean;
}

/** The `tools_run` / `missing_tools` name of the gap `ResolvedScope.notAsStaged` makes. */
export const STAGED_CONTENT_GAP = 'staged-content';

/**
 * What to call instead, when `project_path` names a FILE: its repository's
 * root (the nearest ancestor holding `.git`) or, outside git, its directory —
 * with the file as `scope.paths`.
 */
export function suggestScopeForFile(filePath: string): { project_path: string; scope: { paths: string[] } } {
  const file = resolve(filePath);
  let root = dirname(file);
  for (let dir = root; ; dir = dirname(dir)) {
    // lstat only: a `.git` link is never followed to find out.
    if (projectEntryKind(join(dir, '.git')) !== 'absent') {
      root = dir;
      break;
    }
    if (dirname(dir) === dir) break;
  }
  return { project_path: root, scope: { paths: [normaliseRelPath(relative(root, file))] } };
}

/** A result path in the form the scope's sets use. */
function normaliseRelPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/\/{2,}/g, '/').replace(/\/+$/, '');
}

export async function resolveScope(
  projectPath: string,
  scope: ScanScope,
  opts: { exclusions: ProjectExclusions | null },
): Promise<ResolvedScope> {
  const { paths, diff, since } = scope;
  if (paths === undefined && diff === undefined && since === undefined) {
    throw new ScopeError('scope must name paths, diff or since (omit scope to scan the whole project)', 'unsupported_target');
  }
  if (diff !== undefined && since !== undefined) {
    throw new ScopeError('scope.diff and scope.since each name a change set — pass one of them', 'unsupported_target');
  }

  const pathPart = paths !== undefined ? resolvePaths(projectPath, paths) : null;
  let kind: ResolvedScope['kind'] = 'paths';
  let files: string[];
  let touched: Set<string> | null = null;
  let history: ScopeHistory | null = null;
  let contentFiles: string[];
  let notAsStaged: string[] = [];
  let notCompared: string[] = [];
  let filtersNotRun: readonly string[] = [];
  let changes: ScopeChanges | null = null;
  const meta: Record<string, unknown> = {};

  if (diff !== undefined || since !== undefined) {
    const change = diff !== undefined ? await resolveDiff(projectPath, diff) : await resolveSince(projectPath, since ?? '');
    kind = diff !== undefined ? 'diff' : 'since';
    const inPaths = (p: string): boolean => pathPart === null || pathPart.member(p);
    files = change.files.filter(inPaths);
    contentFiles = change.contentFiles.filter(inPaths);
    notAsStaged = (change.notAsStaged ?? []).filter(inPaths);
    notCompared = (change.notCompared ?? []).filter(inPaths);
    filtersNotRun = change.filtersNotRun ?? [];
    touched = new Set([...change.touched, ...change.files].filter(inPaths));
    history = change.history;
    changes = change.changes;
    Object.assign(meta, change.meta);
  } else if (pathPart !== null) {
    files = pathPart.files;
    contentFiles = files;
  } else {
    // Unreachable: the guard at the top requires one of the three.
    throw new ScopeError('scope must name paths, diff or since', 'unsupported_target');
  }

  const ignored = (p: string): boolean => opts.exclusions?.ignores(p) === true;
  const before = files.length;
  files = files.filter((p) => !ignored(p));
  contentFiles = contentFiles.filter((p) => !ignored(p));
  notAsStaged = notAsStaged.filter((p) => !ignored(p));
  notCompared = notCompared.filter((p) => !ignored(p));
  const excludedByIgnore = before - files.length;

  const fileSet = new Set(files);
  const touchedSet = touched;
  const member = (relPath: string): boolean => {
    const p = normaliseRelPath(relPath);
    if (fileSet.has(p)) return true;
    if (touchedSet !== null) return touchedSet.has(p);
    return pathPart !== null && pathPart.member(p);
  };

  const describedMeta: Record<string, unknown> = {
    kind,
    ...(paths !== undefined ? { paths: [...paths] } : {}),
    ...meta,
    files: files.length,
    ...(excludedByIgnore > 0 ? { files_excluded_by_guardianignore: excludedByIgnore } : {}),
    ...(notCompared.length > 0 ? { staged_not_compared: notCompared.length } : {}),
  };
  // Each file the scanners read, by content: the tree hash lists what git
  // lists, and `paths` takes a git-ignored `.env` (or a file under a `build/`
  // the hash skips) as named — keyed by name only, a token pasted into it was
  // answered from the clean scan of the file before.
  const content = createHash('sha256');
  for (const rel of [...new Set([...files, ...contentFiles])].sort()) {
    content.update(`${rel}:${await hashProjectFile(projectPath, rel)}\n`);
  }
  const cacheState = {
    scope: createHash('sha256')
      .update(
        JSON.stringify({
          files,
          touched: touched === null ? null : [...touched].sort(),
          history,
          content: content.digest('hex'),
        }),
      )
      .digest('hex'),
  };
  return { kind, files, member, history, contentFiles, meta: describedMeta, cacheState, excludedByIgnore, notAsStaged, filtersNotRun, changes };
}

// ---- paths ------------------------------------------------------------

interface PathPart {
  files: string[];
  member(p: string): boolean;
}

/**
 * `paths` entries → files. A literal file or directory is taken as named (a
 * directory expanded with the project walk, which skips `SCANNED_WALK_EXCLUDE`
 * below it, and the root `.guardian/`'s generated output — never a `.guardian`
 * folder below the root, review 10 finding 1); an entry that names nothing on disk but holds glob syntax is
 * matched against every project file and each of its directories. Anything
 * not found is refused, all of them in one error.
 */
function resolvePaths(projectPath: string, entries: readonly string[]): PathPart {
  const root = realOrSelf(projectPath);
  const assertInside = insideChecker(projectPath, root);
  const files = new Set<string>();
  const dirs: string[] = [];
  const globs: GlobMatcher[] = [];
  const missing: string[] = [];
  let allFiles: string[] | null = null;

  for (const entry of entries) {
    const rel = toProjectRelative(projectPath, entry);
    if (rel === null) {
      throw new ScopeError(`scope.paths entry "${entry}" is outside the project ${projectPath}`, 'unsupported_target');
    }
    const abs = rel === '' ? projectPath : join(projectPath, ...rel.split('/'));
    const kind = entryKind(abs, root);
    if (kind === 'escapes') {
      throw new ScopeError(`scope.paths entry "${entry}" resolves outside the project`, 'unsupported_target');
    }
    if (kind === 'file') {
      files.add(rel);
    } else if (kind === 'dir') {
      dirs.push(rel);
      // The walk never descends through a link; each file is still checked.
      for (const f of listProjectFiles(abs, SCANNED_WALK_EXCLUDE)) {
        const fileRel = rel === '' ? f : `${rel}/${f}`;
        if (isGuardianOutput(fileRel)) continue;
        assertInside(fileRel);
        files.add(fileRel);
      }
    } else if (kind === 'other') {
      throw new ScopeError(
        `scope.paths entry "${entry}" is not a regular file or directory (a symbolic link is not followed)`,
        'unsupported_target',
      );
    } else if (hasGlobMagic(rel)) {
      // Not `expandGlob`: it stops after 50 000 entries without saying so,
      // and a truncated scope would read as a complete one.
      allFiles ??= listProjectFiles(projectPath, SCANNED_WALK_EXCLUDE).filter((f) => !isGuardianOutput(f));
      const glob = compileGlob(rel);
      globs.push(glob);
      let matched = 0;
      for (const f of allFiles) {
        if (matchesSelfOrAncestor(glob, f)) {
          assertInside(f);
          files.add(f);
          matched += 1;
        }
      }
      if (matched === 0) missing.push(entry);
    } else {
      missing.push(entry);
    }
  }
  if (missing.length > 0) {
    throw new ScopeError(
      `scope.paths: ${missing.map((m) => `"${m}"`).join(', ')} matched nothing in ${projectPath}`,
      'target_not_found',
    );
  }
  return {
    files: [...files].sort(),
    member: (p) =>
      files.has(p) ||
      dirs.some((d) => d === '' || p.startsWith(`${d}/`)) ||
      globs.some((glob) => matchesSelfOrAncestor(glob, p)),
  };
}

/** Does `glob` match `path` or one of its parent directories? */
function matchesSelfOrAncestor(glob: GlobMatcher, path: string): boolean {
  if (glob.test(path)) return true;
  const segments = path.split('/');
  for (let i = 1; i < segments.length; i++) {
    if (glob.test(segments.slice(0, i).join('/'))) return true;
  }
  return false;
}

/** `rel` climbs out of its base (`..` or `../…`), or is absolute (another drive). */
function escapes(rel: string): boolean {
  return isAbsolute(rel) || rel.split(/[\\/]/)[0] === '..';
}

/** `entry` relative to the project (POSIX), or null when it is outside it. */
function toProjectRelative(projectPath: string, entry: string): string | null {
  const abs = isAbsolute(entry) ? resolve(entry) : resolve(projectPath, entry.replace(/\\/g, '/'));
  const rel = relative(resolve(projectPath), abs);
  if (escapes(rel)) return null;
  return normaliseRelPath(rel);
}

function realOrSelf(p: string): string {
  try {
    return realpathSync.native(p);
  } catch {
    return resolve(p);
  }
}

/**
 * Does `abs`, every link on its way resolved, still lie inside `root` (a
 * real path)? `lstat` alone looks at the LAST component only: through a
 * junction or directory symlink in the middle, `link/secret.py` is an
 * ordinary file — outside the project. Semgrep would read it, `--autofix`
 * would rewrite it and gitleaks would copy it.
 */
function staysInside(abs: string, root: string): boolean {
  // A link to a network path is never resolved to find out where it leads: it leaves (entryKindAnywhere).
  if (entryKindAnywhere(abs) === 'remote') return false;
  return !escapes(relative(root, realOrSelf(abs)));
}

/** What is at `abs`: `escapes` whenever its real location is outside the project. */
function entryKind(abs: string, root: string): 'file' | 'dir' | 'other' | 'missing' | 'escapes' {
  let st;
  try {
    st = lstatSync(abs);
  } catch {
    return 'missing';
  }
  if (!staysInside(abs, root)) return 'escapes';
  if (st.isSymbolicLink()) return 'other';
  if (st.isFile()) return 'file';
  if (st.isDirectory()) return 'dir';
  return 'other';
}

/**
 * A check that refuses a file whose real location is outside the project
 * (see `staysInside`), with one `realpath` per DIRECTORY, not per file.
 *
 * Only for a path whose last component is a regular file, never a link —
 * which every caller has established (the project walk yields regular files
 * only; `onDisk` lstat's each one). Such a file's real location is its
 * directory's real location plus its name, so resolving the directory sees a
 * link anywhere on the way, the last directory or mid-path, exactly as
 * resolving the file did. `realpath` opens a handle on Windows: per file, a
 * 50 000-file directory scope took 11 s where its walk took 0.25 s.
 *
 * `hint` is appended to the refusal (see `onDisk`).
 */
function insideChecker(projectPath: string, root: string, hint = ''): (rel: string) => void {
  const dirs = new Map<string, boolean>();
  return (rel) => {
    const slash = rel.lastIndexOf('/');
    const dir = slash < 0 ? '' : rel.slice(0, slash);
    let inside = dirs.get(dir);
    if (inside === undefined) {
      inside = staysInside(dir === '' ? projectPath : join(projectPath, ...dir.split('/')), root);
      dirs.set(dir, inside);
    }
    if (!inside) {
      throw new ScopeError(`scope: "${rel}" resolves outside the project through a link${hint}`, 'unsupported_target');
    }
  };
}

// ---- diff / since -----------------------------------------------------

interface ChangeSet {
  files: string[];
  touched: string[];
  contentFiles: string[];
  history: ScopeHistory | null;
  /** `staged` only: see `ResolvedScope.notAsStaged`. */
  notAsStaged?: string[];
  /**
   * `staged` only: staged files an index flag hides, over `hiddenTracked`'s read bound — not compared with their
   * staged copy, so not known to differ (3.20.0). Counted in `meta.scope.staged_not_compared`: a warning, never a gap.
   */
  notCompared?: string[];
  /** See `ResolvedScope.filtersNotRun`. */
  filtersNotRun?: readonly string[];
  /** See `ResolvedScope.changes`. */
  changes: ScopeChanges | null;
  meta: Record<string, unknown>;
}

async function requireRepo(projectPath: string, what: string): Promise<boolean> {
  const state = await repoState(projectPath);
  if (state.kind === 'not_git') throw new ScopeError(`${what} needs a git repository, and ${projectPath} is not in one`, 'not_a_git_repo');
  if (state.kind === 'error') throw new ScopeError(`git could not read ${projectPath}: ${state.message}`, 'not_a_git_repo');
  return state.kind === 'has_commits';
}

async function listZ(cwd: string, args: readonly string[]): Promise<string[]> {
  const r = await git(cwd, args);
  if (r.exitCode !== 0) {
    const line = r.stderr.split(/\r?\n/).find((l) => l.trim().length > 0)?.trim() ?? `exit ${r.exitCode}`;
    throw new ScopeError(`git ${args[0] ?? ''} failed: ${line}`, 'not_a_git_repo');
  }
  return splitNul(r.stdout).map(normaliseRelPath);
}

/** Untracked files git does not ignore — but `SCANNED_WALK_EXCLUDE` and the root `.guardian/`'s generated output. */
async function untracked(cwd: string): Promise<string[]> {
  const listed = await listZ(cwd, [
    'ls-files',
    '-z',
    '--others',
    '--exclude-standard',
    ...[...SCANNED_WALK_EXCLUDE].map((d) => `--exclude=${d}/`),
  ]);
  return listed.filter((f) => !isGuardianOutput(f));
}

/**
 * The refusal's way out for an UNTRACKED file: git for Windows lists the files
 * inside an untracked junction as untracked files of the project, so a
 * junction out of it blocks every `scope.diff: {}` until it is ignored.
 */
const UNTRACKED_LINK_HINT =
  ' (an untracked path: add it to .gitignore, or pass scope.diff.include_untracked: false)';

/**
 * The regular files among `rels` that exist — each refused if a link takes it
 * outside the project; `fromUntracked` says they came from `git ls-files --others`.
 */
function onDisk(projectPath: string, rels: readonly string[], fromUntracked = false): string[] {
  const assertInside = insideChecker(projectPath, realOrSelf(projectPath), fromUntracked ? UNTRACKED_LINK_HINT : '');
  const out = new Set<string>();
  for (const rel of rels) {
    let isFile = false;
    try {
      isFile = lstatSync(join(projectPath, ...rel.split('/'))).isFile();
    } catch {
      /* deleted, or never there: nothing to read */
    }
    if (!isFile) continue;
    assertInside(rel);
    out.add(rel);
  }
  return [...out].sort();
}

async function resolveDiff(projectPath: string, diff: NonNullable<ScanScope['diff']>): Promise<ChangeSet> {
  if (diff.staged === true && diff.base !== undefined) {
    throw new ScopeError(
      'scope.diff.staged reads the index and scope.diff.base reads commits — pass one of them',
      'unsupported_target',
    );
  }
  if (diff.head !== undefined && diff.base === undefined) {
    throw new ScopeError('scope.diff.head needs scope.diff.base', 'unsupported_target');
  }
  const hasCommits = await requireRepo(projectPath, 'scope.diff');

  if (diff.base !== undefined) {
    if (!hasCommits) throw new ScopeError('scope.diff.base: the repository has no commits yet', 'target_not_found');
    const baseSha = await resolveCommit(projectPath, diff.base);
    if (baseSha === null) throw new ScopeError(`scope.diff.base "${diff.base}" does not name a commit`, 'target_not_found');
    const headLabel = diff.head ?? 'HEAD';
    const headSha = await resolveCommit(projectPath, headLabel);
    if (headSha === null) throw new ScopeError(`scope.diff.head "${headLabel}" does not name a commit`, 'target_not_found');
    const checkedOut = await resolveCommit(projectPath, 'HEAD');
    if (headSha !== checkedOut) {
      throw new ScopeError(
        `scope.diff.head "${headLabel}" is not the checked-out commit — a scoped scan reads files from ` +
          'the working tree. Check it out first, or use review_pr, which checks out another head.',
        'unsupported_target',
      );
    }
    const committed = onDisk(projectPath, await changedFilesOrThrow(projectPath, baseSha, headSha));
    const touched = await listZ(projectPath, [
      'log',
      '-z',
      '--name-only',
      '--format=',
      '--relative',
      '--no-renames',
      `${baseSha}..${headSha}`,
      '--',
    ]);
    const extra = diff.include_untracked === true ? onDisk(projectPath, await untracked(projectPath), true) : [];
    return {
      files: [...new Set([...committed, ...extra])].sort(),
      touched,
      contentFiles: extra,
      history: { base: baseSha, head: headSha },
      changes: { base: baseSha, target: 'worktree', untracked: diff.include_untracked === true },
      meta: {
        diff: {
          base: diff.base,
          head: headLabel,
          base_sha: baseSha,
          head_sha: headSha,
          include_untracked: diff.include_untracked === true,
        },
      },
    };
  }

  const includeUntracked = diff.include_untracked ?? diff.staged !== true;
  const headSha = hasCommits ? await resolveCommit(projectPath, 'HEAD') : null;
  let tracked: string[];
  let notAsStaged: string[] = [];
  const notCompared: string[] = [];
  let filtersNotRun: readonly string[] = [];
  if (diff.staged === true) {
    // T too (3.22.0): a link or a submodule turned into a regular file is a file the commit adds; one turned into a
    // link or a folder stays out (`onDisk` reads regular files only), and one whose disk copy differs from the index is
    // the `staged-content` gap below. The range lists (`changedFiles`) keep ACMR: their key is read by the history pass.
    tracked = hasCommits
      ? await listZ(projectPath, ['diff', '-z', '--name-only', '--relative', '--cached', '--diff-filter=ACMRT', '--no-renames', 'HEAD', '--'])
      : await listZ(projectPath, ['ls-files', '-z', '--cached']);
    // The scanners read the working tree, and the index holds what the commit
    // carries: a staged file changed (or deleted) again since `git add` is
    // not scanned as staged. `git diff` without a commit compares the index
    // with the working tree.
    const unstaged = new Set(
      await listZ(projectPath, ['diff', '-z', '--name-only', '--relative', '--no-renames', '--ignore-submodules=dirty', '--']),
    );
    // And the staged files whose disk copy an index flag hides from that diff (3.20.0, `runners/git.ts#hiddenTracked`:
    // a key staged, the file flagged, its disk copy put back — the scan would read the clean one). Only the staged
    // files are read, every one of them: the scanners read each whole anyway, so no bound is needed to say. One git
    // converts on its way in (`filter`, Git LFS, `working-tree-encoding`) is never its blob: read as git shows it,
    // 3.19.0's answer (core.ignoreStat flags every staged file, and each such one recurred as a gap no re-stage
    // clears). One over the read bound is not known to differ: a note (`staged_not_compared`), never this gap.
    const staged = new Set(tracked);
    let hidden: HiddenTracked;
    let converted: Set<string>;
    try {
      hidden = await hiddenTracked(projectPath, { inPass: (p) => staged.has(normaliseRelPath(p)), cap: Number.POSITIVE_INFINITY });
      converted = await convertedOnTheWayIn(projectPath, hidden.changed);
    } catch (e) {
      throw new ScopeError(e instanceof Error ? e.message : String(e), 'not_a_git_repo');
    }
    const over = new Set(hidden.over);
    for (const p of hidden.changed) {
      if (converted.has(p)) continue;
      if (over.has(p)) notCompared.push(normaliseRelPath(p));
      else unstaged.add(normaliseRelPath(p));
    }
    notAsStaged = tracked.filter((f) => unstaged.has(f)).sort();
  } else if (hasCommits) {
    // The working-tree pass's own listing (3.19.0,
    // `runners/git.ts#trackedChangedFromHead`): `git diff HEAD`, plus the
    // files a filter of the repository's own configuration maps, compared
    // with HEAD by their bytes. `--ignore-submodules=dirty` there: git does
    // not go into a submodule's work tree (where the submodule's own drivers
    // would run — they are also neutralised, platform/gitSafety.ts); a moved
    // submodule commit is still listed. Either way only regular files become
    // targets (`onDisk`).
    let changed: TrackedChanges;
    try {
      changed = await trackedChangedFromHead(projectPath);
    } catch (e) {
      throw new ScopeError(e instanceof Error ? e.message : String(e), 'not_a_git_repo');
    }
    tracked = changed.files.map(normaliseRelPath);
    filtersNotRun = changed.filtersNotRun;
  } else {
    tracked = await listZ(projectPath, ['ls-files', '-z', '--cached']);
  }
  const extra = includeUntracked ? onDisk(projectPath, await untracked(projectPath), true) : [];
  const files = [...new Set([...onDisk(projectPath, tracked), ...extra])].sort();
  // The files the change deletes: nothing to scan, but part of the change set —
  // a deleted test file is what the test-integrity check reports (`member`).
  const deleted = hasCommits
    ? await listZ(projectPath, [
        'diff',
        '-z',
        '--name-only',
        '--relative',
        '--diff-filter=D',
        '--no-renames',
        '--ignore-submodules=dirty',
        ...(diff.staged === true ? ['--cached'] : []),
        'HEAD',
        '--',
      ])
    : [];
  return {
    files,
    touched: deleted,
    contentFiles: files,
    history: null,
    notAsStaged,
    notCompared,
    filtersNotRun,
    changes:
      hasCommits && headSha !== null
        ? { base: headSha, target: diff.staged === true ? 'index' : 'worktree', untracked: includeUntracked }
        : null,
    meta: { diff: { staged: diff.staged === true, include_untracked: includeUntracked } },
  };
}

async function changedFilesOrThrow(projectPath: string, base: string, head: string): Promise<string[]> {
  try {
    return (await changedFiles(projectPath, base, head)).map(normaliseRelPath);
  } catch (e) {
    throw new ScopeError(e instanceof Error ? e.message : String(e), 'target_not_found');
  }
}

/** `YYYY-MM-DD`, optionally with `THH:MM[:SS]`. */
const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})(?:T\d{2}:\d{2}(?::\d{2})?)?$/;
/** `2 weeks ago`, `3.days.ago`, `1 month ago`. */
const RELATIVE_DATE = /^(\d{1,4})[ .](second|minute|hour|day|week|month|year)s?[ .]ago$/i;

/**
 * The `--since=` value for `since` when it is a date, or null. Only forms git
 * parses exactly: git's approxidate accepts anything and answers garbage with
 * garbage — `--since=banana` selected no commit and `--since=2999-01-01`
 * selected EVERY commit (measured, git 2.x), either of which would read as a
 * scoped result.
 */
function sinceDate(since: string): string | null {
  const s = since.trim();
  if (s.toLowerCase() === 'yesterday') return 'yesterday';
  const rel = RELATIVE_DATE.exec(s);
  if (rel !== null) return `${rel[1] ?? ''}.${(rel[2] ?? '').toLowerCase()}s.ago`;
  if (ISO_DATE.test(s) && Number.isFinite(Date.parse(s))) return s;
  return null;
}

async function resolveSince(projectPath: string, since: string): Promise<ChangeSet> {
  const hasCommits = await requireRepo(projectPath, 'scope.since');
  if (!hasCommits) throw new ScopeError('scope.since: the repository has no commits yet', 'target_not_found');
  const headSha = await resolveCommit(projectPath, 'HEAD');
  if (headSha === null) throw new ScopeError('scope.since: HEAD names no commit', 'target_not_found');

  const sinceSha = await resolveCommit(projectPath, since);
  if (sinceSha !== null) {
    const touched = await listZ(projectPath, ['log', '-z', '--name-only', '--format=', '--relative', '--no-renames', `${sinceSha}..${headSha}`, '--']);
    return {
      files: onDisk(projectPath, await changedFilesOrThrow(projectPath, sinceSha, headSha)),
      touched,
      contentFiles: [],
      history: { base: sinceSha, head: headSha },
      changes: { base: sinceSha, target: 'worktree', untracked: false },
      meta: { since, since_sha: sinceSha, head_sha: headSha },
    };
  }
  const date = sinceDate(since);
  if (date === null) {
    throw new ScopeError(
      `scope.since "${since}" is neither a commit nor a date (YYYY-MM-DD, "2 weeks ago", "yesterday")`,
      'target_not_found',
    );
  }
  if (ISO_DATE.test(date) && Date.parse(date) > Date.now()) {
    throw new ScopeError(`scope.since "${since}" is in the future`, 'unsupported_target');
  }
  const touched = await listZ(projectPath, ['log', '-z', '--name-only', '--format=', '--relative', '--no-renames', `--since=${date}`, headSha, '--']);
  return {
    files: onDisk(projectPath, touched),
    touched,
    contentFiles: [],
    history: { logOpts: `--since=${date}` },
    changes: null,
    meta: { since, since_date: date, head_sha: headSha },
  };
}
