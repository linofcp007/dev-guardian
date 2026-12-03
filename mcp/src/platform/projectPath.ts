/**
 * Resolve and validate a project_path argument.
 *
 * Rules (in order):
 *  1. Missing or empty → resolve to `process.cwd()`.
 *  2. On Windows, a network (UNC) path — `\\host\share`, `//host/share` — is
 *     refused before any file-system call (see {@link isNetworkPath}).
 *  3. Resolved path must exist and be a directory.
 *  4. The path is returned in CANONICAL form — see {@link canonicalPath}.
 *  5. It must not be a filesystem root or the user-home root — mass scans
 *     starting there are almost always a mistake and can take hours.
 *  6. Nor the operating system's own folder (3.21.1, {@link isSystemFolder}).
 *     When the path was not given, 5 and 6 say so and what to do: Claude
 *     Desktop starts a plugin's server in its own folder (C:\Windows\System32,
 *     / on macOS) and names no project, so every tool defaulted to that.
 *
 * Callers receive `ResolvedProjectPath`, which always carries the resolved
 * absolute path and an optional warning the caller surfaces in tool output
 * (currently unused; reserved for the `.guardian/` writability fallback
 * which lives in `storage/db.ts`). A refusal is an
 * {@link InvalidProjectPathError}; {@link projectPathErrorCode} is the domain
 * error code every tool answers it with.
 */

import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { isAbsolute, parse, resolve } from 'node:path';
import { walkLinksUnder } from '../hooks/configFile.js';
import { isWithinDir } from './projectFs.js';

type InvalidProjectPathReason = 'not_found' | 'not_a_directory' | 'root_or_home' | 'network_path' | 'system_folder';

const REASON_HINT: Record<InvalidProjectPathReason, string> = {
  not_found: '',
  not_a_directory: '',
  root_or_home: '',
  network_path:
    ' — a network (UNC) path: dev-guardian scans local directories only, because every file call on a ' +
    'share that does not answer blocks the whole server; scan a local copy of the project',
  system_folder: " — the operating system's own folder: dev-guardian does not scan it",
};

/** What a refusal adds when `name` was not given and the path is the server's working directory. */
const defaultedHint = (name: string): string =>
  ` — ${name} was not given, so this is the server's working directory: the host started dev-guardian outside ` +
  `any project (Claude Desktop does). Ask the user which folder the project is in and pass it as ${name} on every call`;

export class InvalidProjectPathError extends Error {
  constructor(
    public readonly reason: InvalidProjectPathReason,
    public readonly path: string,
    /** The link on the way that leads to the network, when the path itself is spelled locally. */
    via?: string,
    /** The argument that was not given, when `path` is the working directory it defaulted to. */
    defaultedAs?: string,
  ) {
    super(
      `Invalid project_path (${reason}): ${path}${via !== undefined ? ` (through the link ${via})` : ''}${REASON_HINT[reason]}` +
        (defaultedAs !== undefined ? defaultedHint(defaultedAs) : ''),
    );
    this.name = 'InvalidProjectPathError';
  }
}

/**
 * The domain error code for a `project_path` that {@link resolveProjectPath}
 * refused: `target_not_found` when nothing is there, `unsupported_target`
 * when something is but it cannot be a project (a file, a root or home
 * directory, the system folder, a network path) — and for any other error resolving it. Every
 * tool used to answer all of these with `not_a_git_repo`, which named a
 * cause none of them has (review 8, finding 16).
 */
export function projectPathErrorCode(e: unknown): 'target_not_found' | 'unsupported_target' {
  return e instanceof InvalidProjectPathError && e.reason === 'not_found' ? 'target_not_found' : 'unsupported_target';
}

/**
 * Whether `p` is a Windows network path: two leading separators of either
 * kind (`\\host\share`, `//host/share`, and the `\\?\` / `\\.\` device
 * forms). Judged on the string alone — `existsSync`, `statSync` and
 * `realpathSync` on an unreachable host block the event loop for about 21 s
 * each, and every tool takes a `project_path` (review 8, finding 8: a ping
 * sent 300 ms after `detect_stack` was given such a path was answered after
 * 20.7 s). Never true on POSIX, where `//x` is a local path.
 */
export function isNetworkPath(p: string, platform: NodeJS.Platform = process.platform): boolean {
  return platform === 'win32' && /^[\\/]{2}/.test(p);
}

interface ResolvedProjectPath {
  path: string;
  warning?: string;
}

/**
 * Where `raw` reaches the network, or null when it stays local: its own
 * spelling (`\\host\share`, `//host/share`, `\\?\UNC\…`), its resolved
 * spelling (a relative path under a UNC working directory), or a link on the
 * way (a directory symlink, a junction) to a share. Judged on strings and on
 * the links' own text (lstat and readlink only): any other file call on such
 * a path authenticates to its host over SMB, and on a host that does not
 * answer blocks about 21 s. Every tool argument that names a local path is
 * held to it, not only `project_path` (review 11, finding 8: `vet_packages`
 * read `.npmrc` from a share the caller chose). Never on POSIX.
 */
export function networkPathOf(raw: string): { path: string; via?: string } | null {
  if (isNetworkPath(raw)) return { path: raw };
  const candidate = resolve(raw);
  if (isNetworkPath(candidate)) return { path: candidate };
  if (process.platform === 'win32') {
    const walk = walkLinksUnder(parse(candidate).root, candidate);
    if (!walk.ok && walk.reason === 'remote-link') return { path: candidate, via: walk.at };
  }
  return null;
}

/**
 * The refusal for an argument other than `project_path` that names a network
 * path ({@link networkPathOf}), or null when it is local.
 */
export function networkPathProblem(name: string, raw: string): string | null {
  const net = networkPathOf(raw);
  if (net === null) return null;
  const via = net.via !== undefined ? ` (through the link ${net.via})` : '';
  return (
    `${name} ${JSON.stringify(net.path)}${via} is a network (UNC) path: dev-guardian reads local paths only — ` +
    'a file call on a share authenticates to its host, and blocks while the host does not answer'
  );
}

/**
 * `input` resolved, held to the rules above. `name` is the argument it came
 * from, which a refusal names when it was not given (the working directory).
 */
export function resolveProjectPath(input?: string, name = 'project_path'): ResolvedProjectPath {
  const given = input !== undefined && input.length > 0;
  const raw = given ? input : process.cwd();
  const defaultedAs = given ? undefined : name;
  // The input names the host; `resolve()` is pure, and its result is checked
  // too (a relative path under a UNC working directory). A local spelling
  // can still lead there: a link (a directory symlink, a junction) on the way
  // to a share. `existsSync` and `statSync` follow it, and on a share that
  // does not answer each blocked ~21 s — 42 s, then "does not exist" (review
  // 10). Decided on the links' own text, read with lstat and readlink only.
  const net = networkPathOf(raw);
  if (net !== null) throw new InvalidProjectPathError('network_path', net.path, net.via);
  const candidate = resolve(raw);

  if (!existsSync(candidate)) {
    throw new InvalidProjectPathError('not_found', candidate);
  }
  if (!statSync(candidate).isDirectory()) {
    throw new InvalidProjectPathError('not_a_directory', candidate);
  }
  const canonical = canonicalPath(candidate);
  if (isRootOrHome(canonical)) {
    throw new InvalidProjectPathError('root_or_home', canonical, undefined, defaultedAs);
  }
  if (isSystemFolder(canonical)) {
    throw new InvalidProjectPathError('system_folder', canonical, undefined, defaultedAs);
  }

  return { path: canonical };
}

/**
 * Whether `dir` is the operating system's own folder: `%SystemRoot%` or
 * `%windir%` (both `C:\Windows`; either one, when they differ) or a folder
 * below it, on Windows. Claude Desktop starts a plugin's MCP server in its own working
 * directory, `C:\Windows\System32` for the Store app, and names no project:
 * 3.21.0 opened `C:\Windows\System32\.guardian\guardian.db` there, and a scan
 * or `init_project` with no `project_path` ran on System32 (an elevated
 * account can write it).
 *
 * What lies below the running account's own home or temp folder is not, when
 * that folder lies strictly inside the system folder: a service account's
 * profile and temp do (`…\System32\config\systemprofile`, `C:\Windows\Temp`
 * for LocalSystem) — Jenkins run as LocalSystem keeps its workspaces in the
 * first, and dev-guardian its own worktrees and copies in the second
 * (`create_fix_pr` resolves its worktree again to plan and to rescan). A home
 * or temp folder at or above the system folder (the drive root, `C:\Windows`,
 * a junction to it) exempts nothing. Every path is compared by its real
 * spelling ({@link canonicalPath}: links resolved, long names),
 * case-insensitively. Never on POSIX; a variable that is not set, or names no
 * absolute path, names nothing.
 */
export function isSystemFolder(dir: string): boolean {
  if (process.platform !== 'win32') return false;
  const p = canonicalPath(dir);
  const own = ownFolders();
  return [process.env['SystemRoot'], process.env['windir']].some((v) => {
    const named = (v ?? '').trim();
    if (named === '' || !isAbsolute(named)) return false;
    const sys = canonicalPath(named);
    return isWithinDir(sys, p) && !own.some((o) => strictlyBelow(sys, o) && strictlyBelow(o, p));
  });
}

/**
 * The running account's own temp and home folders, by their real path. A
 * relative one (`TEMP=.`) names none — never the working directory it would
 * resolve against — and so does a home Node cannot read (`os.homedir()`
 * throws on a relative USERPROFILE).
 */
function ownFolders(): string[] {
  const named = [tmpdir()];
  try {
    named.push(homedir());
  } catch {
    /* no usable home: it exempts nothing */
  }
  return named.filter((o) => o !== '' && isAbsolute(o)).map(canonicalPath);
}

/** `child` lies below `parent`, and is not `parent` itself. */
const strictlyBelow = (parent: string, child: string): boolean => isWithinDir(parent, child) && !isWithinDir(child, parent);

/**
 * Whether the server's working directory `dir` holds no project for
 * dev-guardian to keep its history in or write to: a filesystem root or the
 * system folder ({@link isSystemFolder}). The server then opens the per-user
 * database and leaves the folder alone (`server.ts`). Home is not: the
 * history of a server started there has always been its `.guardian`.
 */
export function holdsNoProject(dir: string): boolean {
  const p = canonicalPath(dir);
  return parse(p).root === p || isSystemFolder(p);
}

/**
 * One spelling per directory, because every scan, finding and snapshot is
 * keyed by the `project_path` string. The live database held the same
 * project as both `C:\Users\FIXTUR~1\…` (an 8.3 short name — what
 * `os.tmpdir()` returns on many Windows machines) and
 * `C:\Users\fixture-user\…`, which split its history in two and made every
 * project-scoped lookup through one spelling miss the other.
 *
 *   - `realpathSync.native`: long names, links resolved, true on-disk case.
 *   - win32: upper-case drive letter and backslashes, whatever the input
 *     used. A drive-letter path that realpath would turn into its UNC target
 *     (a mapped network drive) keeps the drive letter: `cmd.exe` cannot use a
 *     UNC working directory and Git Bash handles one poorly, and every
 *     scanner runs in this directory.
 *   - A path realpath cannot resolve keeps its lexical `resolve()` form.
 *
 * Only NEW paths are affected: rows already stored under another spelling
 * are left as they are (the path may not even exist on this machine).
 */
export function canonicalPath(p: string): string {
  const resolved = resolve(p);
  let canonical = resolved;
  try {
    canonical = realpathSync.native(resolved);
  } catch {
    /* unresolvable (permissions, vanished): keep the lexical form */
  }
  if (process.platform === 'win32') {
    if (canonical.startsWith('\\\\') && !resolved.startsWith('\\\\')) canonical = resolved;
    canonical = canonical
      .replace(/\//g, '\\')
      .replace(/^([a-z]):/, (_m, drive: string) => `${drive.toUpperCase()}:`);
  }
  return canonical;
}

function isRootOrHome(p: string): boolean {
  // Filesystem root (e.g. "C:\\" or "/")
  if (parse(p).root === p) return true;
  // User home root (e.g. "/home/foo" or "C:\\Users\\foo"), in either spelling.
  const home = resolve(homedir());
  return p === home || p === canonicalPath(home);
}
