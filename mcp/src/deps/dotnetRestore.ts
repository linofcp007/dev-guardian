/**
 * Shared .NET restore planning for `deps_audit` (vulnerable-package listing)
 * and `deps_update_plan` (outdated-package listing). Both have to run
 * `dotnet restore` before `dotnet list ... --no-restore` can report anything
 * current, and both must do it WITHOUT creating or rewriting a tracked file.
 * The rules below were measured against SDK 10.0.401, not assumed:
 *
 *   - `--locked-mode` is passed on EVERY restore. On a project with a
 *     `packages.lock.json` it makes an out-of-sync lock fail the restore
 *     (`NU1004`) instead of rewriting it; on a project with no lock and no
 *     opt-in it is a no-op — restore succeeds, floating (`12.*`) and range
 *     (`[12.0.1,13.0)`) versions included.
 *   - `--locked-mode` does NOT stop a project that sets
 *     `RestorePackagesWithLockFile=true` but has no committed lock from
 *     CREATING `packages.lock.json`. `-p:RestorePackagesWithLockFile=false`
 *     does — but the same global property FAILS the restore (`NU1005`) on any
 *     project that does have a lock file. So it is passed only when no
 *     project the restore touches has a lock file; when some do and another
 *     opts in without one, the restore is not run at all and the target is
 *     reported as a gap (`lock_file_would_be_created`).
 *   - Lock files are found from the project LIST — the `.sln`/`.slnx`
 *     entries, or the `.csproj` itself, plus every `ProjectReference` they
 *     pull in (restore follows those too) — never from a depth-limited walk
 *     of the tree, which missed a solution's project five directories down
 *     and let a plain restore rewrite its lock. Both `packages.lock.json` and
 *     NuGet's project-specific `packages.<project>.lock.json` count.
 *   - After every restore, any lock-file path that did not exist before and
 *     does now is deleted again and the target reported as a gap — defence
 *     in depth for an opt-in this module's textual check could not see (an
 *     imported `.props` outside the project tree, a custom
 *     `NuGetLockFilePath`).
 *   - No restore runs where it would send a NuGet credential of the user's
 *     to a feed the repository named (`./nugetCredentials.ts`, which has the
 *     measurements): NuGet binds a credential to a feed's name. MSBuild picks
 *     the configuration too — measured on SDK 10.0.403, a project's own
 *     `RestoreRootConfigDirectory`, `RestoreSolutionDirectory` or
 *     `RestoreConfigFile` sent the user's `corp` credential to a `corp` in a
 *     directory no walk from the project reaches (the last one the
 *     `NuGetPackageSourceCredentials_corp` variable's). So every restore
 *     passes all three EMPTY on the command line: a global property outranks
 *     the project's (measured: the redirect was ignored, and a plain
 *     project's own `NuGet.config` still read) — unless the project names it
 *     in `TreatAsLocalProperty` (measured: the redirect won again), so a
 *     project or `Directory.Build.*` that does is not restored
 *     (`nuget_config_redirected`). `dotnet list package` after the restore
 *     asked the restore's feeds, not the redirected ones (measured).
 *
 * `dotnet restore` evaluates and runs the project's own MSBuild — the same
 * trust boundary both tools' descriptions name.
 */

import { unlinkSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { readSmallTextFile } from '../hooks/configFile.js';
import { entryKindAnywhere, listProjectDir } from '../platform/projectFs.js';
import { urlsSaidIn, urlSaid } from '../redaction/urlSaid.js';
import { gitRootAbove } from './npmPlanningCopy.js';
import { nugetRestoreRefusal, type NugetEnvironment, type NugetRestoreRefusal } from './nugetCredentials.js';
import { nameTable } from '../platform/nameTable.js';

/** The largest `.sln` / project / `.props` file read; a real one is well under this. */
const MAX_DOTNET_FILE_BYTES = 4 * 1024 * 1024;

const SKIP_DIRS = new Set(['bin', 'obj', 'node_modules', '.git', '.guardian', 'packages', '.vs']);
/** How deep the no-solution `.csproj` walk goes. Only decides which projects
 *  are scanned when there is no solution at the root; lock files are never
 *  found this way (see the module comment). */
const PROJECT_WALK_MAX_DEPTH = 8;
const PROJECT_EXTENSIONS = new Set(['.csproj', '.fsproj', '.vbproj']);

/**
 * What `dotnet restore` / `dotnet list` run against: the solution at the
 * project root when there is one (`.sln` preferred over `.slnx`; one call
 * covers every project it lists), otherwise every project file a bounded walk
 * finds.
 */
export function findDotnetTargets(projectPath: string): string[] {
  const rootEntries = listProjectDir(projectPath, projectPath)
    .filter((e) => e.kind === 'file')
    .map((e) => e.name)
    .sort();
  const sln =
    rootEntries.find((n) => n.toLowerCase().endsWith('.sln')) ??
    rootEntries.find((n) => n.toLowerCase().endsWith('.slnx'));
  if (sln) return [join(projectPath, sln)];
  return findProjectFiles(projectPath);
}

function findProjectFiles(projectPath: string): string[] {
  const out: string[] = [];
  // `listProjectDir` (entry types, not `statSync`): a symlinked directory is
  // not followed (no cycles, nothing outside the project), and the walk costs
  // one syscall per directory, not per entry — it runs for every
  // `deps_update_plan` call, .NET project or not.
  const walk = (dir: string, depth: number): void => {
    if (depth > PROJECT_WALK_MAX_DEPTH) return;
    const entries = listProjectDir(projectPath, dir).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = join(dir, entry.name);
      if (entry.kind === 'directory') walk(abs, depth + 1);
      else if (entry.kind === 'file' && PROJECT_EXTENSIONS.has(extname(entry.name).toLowerCase())) out.push(abs);
    }
  };
  walk(projectPath, 0);
  return out;
}

/** A path as written inside a `.sln`/`.slnx`/`.csproj` (usually with
 *  backslashes, relative to that file) as an absolute path on this OS. */
function resolveFromFile(file: string, written: string): string {
  const normalised = written.trim().replace(/\\/g, '/');
  return isAbsolute(normalised) ? resolve(normalised) : resolve(dirname(file), normalised);
}

/**
 * A solution, project or `.props` file's text — `''` for anything that is
 * absent, not a regular file, or over {@link MAX_DOTNET_FILE_BYTES}. Bounded
 * and regular-files-only (`hooks/configFile.ts`), because every path here
 * comes from a repository file: a `.sln` entry or a `ProjectReference` naming
 * `/dev/zero` or a FIFO was read without end. NOT contained in the scanned
 * directory: a solution legitimately references projects beside it, and
 * `dotnet restore` follows them whatever this reads — only a regex runs over
 * the text, and none of it is echoed. A network path — named so, or reached
 * through a link — is never opened: Windows would authenticate to its host
 * (`entryKindAnywhere`, review of 3.0, W2E).
 */
function readText(path: string): string {
  if (entryKindAnywhere(path) === 'remote') return '';
  return readSmallTextFile(path, MAX_DOTNET_FILE_BYTES) ?? '';
}

/** Whether something is at a path a repository file named — never following a link to a network path to find out. */
function present(path: string): boolean {
  const kind = entryKindAnywhere(path);
  return kind !== 'absent' && kind !== 'remote';
}

/** Project files a solution lists — `.sln` `Project(...) = "Name", "path", …`
 *  lines (solution folders, whose "path" is not a project file, are skipped)
 *  or `.slnx` `<Project Path="…" />` elements. */
function solutionProjects(solution: string): string[] {
  const text = readText(solution);
  const out: string[] = [];
  const add = (written: string): void => {
    if (PROJECT_EXTENSIONS.has(extname(written.trim()).toLowerCase())) out.push(resolveFromFile(solution, written));
  };
  if (solution.toLowerCase().endsWith('.slnx')) {
    for (const m of text.matchAll(/<Project\b[^>]*\bPath\s*=\s*"([^"]+)"/gi)) if (m[1]) add(m[1]);
  } else {
    for (const m of text.matchAll(/^\s*Project\("[^"]*"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+)"/gim)) if (m[1]) add(m[1]);
  }
  return out;
}

function projectReferences(project: string): string[] {
  const text = readText(project);
  const out: string[] = [];
  for (const m of text.matchAll(/<ProjectReference\b[^>]*\bInclude\s*=\s*"([^"]+)"/gi)) {
    if (m[1]) out.push(resolveFromFile(project, m[1]));
  }
  return out;
}

/**
 * Every project file a restore of `target` touches: the solution's own
 * entries (or the project itself), closed over `ProjectReference` — `dotnet
 * restore` follows project-to-project references, so a referenced project's
 * lock file is just as much at stake as the target's own.
 */
export function projectsForTarget(target: string): string[] {
  const lower = target.toLowerCase();
  const start = lower.endsWith('.sln') || lower.endsWith('.slnx') ? solutionProjects(target) : [resolve(target)];
  const out: string[] = [];
  const seen = new Set<string>();
  const queue = [...start];
  for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
    // Windows paths are case-insensitive; a solution and a ProjectReference
    // can spell the same file differently.
    const key = process.platform === 'win32' ? next.toLowerCase() : next;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(next);
    if (present(next)) queue.push(...projectReferences(next));
  }
  return out;
}

/** Where NuGet looks for a project's lock file: `packages.lock.json`, or the
 *  project-specific `packages.<project>.lock.json` (measured: NuGet reads it,
 *  and fails `NU1005`/`NU1004` on it exactly as on the default name). A space
 *  in the project name is also tried as `_`. */
export function lockFileCandidates(project: string): string[] {
  const dir = dirname(project);
  const name = basename(project, extname(project));
  const names = new Set(['packages.lock.json', `packages.${name}.lock.json`, `packages.${name.replace(/ /g, '_')}.lock.json`]);
  return [...names].map((n) => join(dir, n));
}

/** True when the project, or any `Directory.Build.props` between it and the
 *  scanned root, opts into lock files — a restore would then CREATE one. A
 *  textual check: an opt-in it cannot see is caught after the fact by
 *  `removeCreatedLockFiles`. */
function optsIntoLockFile(project: string, root: string): boolean {
  const optIn = /<RestorePackagesWithLockFile>\s*true\s*<\/RestorePackagesWithLockFile>/i;
  return [project, ...directoryBuildFiles(project, root, 'Directory.Build.props')].some((f) => optIn.test(readText(f)));
}

/** The `Directory.Build.props` (or `.targets`) MSBuild may import for `project`: one per directory from its own up to the scanned root. */
function directoryBuildFiles(project: string, root: string, name: string): string[] {
  const out: string[] = [];
  const stop = resolve(root);
  for (let dir = dirname(resolve(project)); ; dir = dirname(dir)) {
    out.push(join(dir, name));
    if (dir === stop || dirname(dir) === dir || relative(stop, dir).startsWith('..')) return out;
  }
}

/** The properties that choose a restore's NuGet configuration, passed empty on every restore (see the module comment). */
const CONFIG_CHOOSERS = ['RestoreConfigFile', 'RestoreRootConfigDirectory', 'RestoreSolutionDirectory'] as const;

/**
 * A project file or `Directory.Build.*` that keeps one of
 * {@link CONFIG_CHOOSERS} from the command line (`TreatAsLocalProperty`) —
 * or, with `orSets`, that sets one at all: for a command that cannot be
 * given the empty properties (`dotnet add package`).
 */
function configChooser(projects: readonly string[], root: string, orSets: boolean): { file: string; property: string; kept: boolean } | null {
  const choosers = new Map<string, string>(CONFIG_CHOOSERS.map((p) => [p.toLowerCase(), p]));
  const seen = new Set<string>();
  for (const project of projects) {
    const files = [
      project,
      ...directoryBuildFiles(project, root, 'Directory.Build.props'),
      ...directoryBuildFiles(project, root, 'Directory.Build.targets'),
    ];
    for (const file of files.filter((f) => !seen.has(f))) {
      seen.add(file);
      const text = readText(file);
      for (const m of text.matchAll(/\bTreatAsLocalProperty\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
        for (const name of (m[1] ?? m[2] ?? '').split(';')) {
          const property = choosers.get(name.trim().toLowerCase());
          if (property !== undefined) return { file, property, kept: true };
        }
      }
      if (!orSets) continue;
      for (const m of text.matchAll(/<([A-Za-z]+)\b/g)) {
        const property = choosers.get((m[1] ?? '').toLowerCase());
        if (property !== undefined) return { file, property, kept: false };
      }
    }
  }
  return null;
}

/** Why a NuGet operation on `projects` must not run (see the module comment), or null. */
function nugetConfigRefusal(
  root: string,
  starts: readonly string[],
  projects: readonly string[],
  orSets: boolean,
  nuget: NugetEnvironment,
): { code: 'nuget_config_redirected' | NugetRestoreRefusal['code']; reason: string } | null {
  const chooser = configChooser(projects, root, orSets);
  if (chooser !== null) {
    const how = chooser.kept ? 'keeps' : 'sets';
    return {
      code: 'nuget_config_redirected',
      reason:
        `not restored: ${relative(root, chooser.file) || chooser.file} ${how} ${chooser.property}` +
        `${chooser.kept ? ' from the command line (TreatAsLocalProperty)' : ', which this command cannot override'}, so the ` +
        'project chooses its own NuGet configuration — and where a credential you hold for a feed it names is sent',
    };
  }
  // Each project's directory (NuGet's chain starts there), the solution's, and the one the command runs in.
  return nugetRestoreRefusal(gitRootAbove(root) ?? root, [root, ...starts, ...projects.map((p) => dirname(p))], nuget);
}

/**
 * Why create_fix_pr's `dotnet add package` must not run in `root` — it
 * restores, and takes no `-p:` to empty the configuration choosers, so a
 * project that sets one is refused outright — or null. The same chain check
 * as a restore's (`./nugetCredentials.ts`).
 */
export function dotnetAddPackageRefusal(root: string, nuget: NugetEnvironment = {}): { code: string; reason: string } | null {
  for (const target of findDotnetTargets(root)) {
    const projects = projectsForTarget(target).filter(present);
    const refusal = nugetConfigRefusal(root, [dirname(resolve(target))], projects, true, nuget);
    if (refusal !== null) return refusal;
  }
  return null;
}

interface DotnetRestorePlan {
  target: string;
  /** Every project file the restore touches (see `projectsForTarget`). */
  projects: string[];
  /** Lock files that exist now, for the projects above. */
  lockFiles: string[];
  /** `dotnet` argv, `restore` first. Always carries `--locked-mode`. */
  args: string[];
  /** Set when the restore must NOT run: it would create a lock file that
   *  cannot be prevented with a global property, open a network path, or
   *  could send a NuGet credential where the repository chose (see the
   *  module comment). */
  blocked?: {
    code: 'lock_file_would_be_created' | 'network_path_reference' | 'nuget_config_redirected' | NugetRestoreRefusal['code'];
    reason: string;
  };
  /** Lock-file paths that do not exist yet — checked again after restore. */
  absentLockCandidates: string[];
}

/**
 * The restore of `target` (a solution or project under the scanned `root`):
 * its argv, the lock files at stake, or why it must not run. `nuget` says
 * where the user's NuGet configuration is — this process's environment and
 * home unless a test says otherwise.
 */
export function planDotnetRestore(root: string, target: string, nuget: NugetEnvironment = {}): DotnetRestorePlan {
  const projects = projectsForTarget(target);
  const lockFiles: string[] = [];
  const absentLockCandidates: string[] = [];
  const withoutLock: string[] = [];
  for (const project of projects) {
    const candidates = lockFileCandidates(project);
    const locks = candidates.filter((c) => present(c));
    lockFiles.push(...locks);
    absentLockCandidates.push(...candidates.filter((c) => !present(c)));
    if (locks.length === 0) withoutLock.push(project);
  }
  const args = ['restore', target, '--locked-mode', '--nologo', '--verbosity', 'quiet', ...CONFIG_CHOOSERS.map((p) => `-p:${p}=`)];
  const plan: DotnetRestorePlan = { target, projects, lockFiles, args, absentLockCandidates };
  // A solution entry or a ProjectReference on a network path: `dotnet restore` would open it, and Windows
  // would authenticate to its host with the user's credentials.
  const remote = projects.filter((p) => entryKindAnywhere(p) === 'remote');
  if (remote.length > 0) {
    plan.blocked = {
      code: 'network_path_reference',
      // The rule decides on the absolute path: with an `@` in it the host is not said; without, as before.
      reason: `not restored: ${remote.map((p) => (p.includes('@') ? urlSaid(p, { form: 'whole' }) : relative(root, p) || p)).join(', ')} is on a network path, which dotnet restore would open`,
    };
    return plan;
  }
  const refusal = nugetConfigRefusal(root, [dirname(resolve(target))], projects.filter(present), false, nuget);
  if (refusal !== null) {
    plan.blocked = refusal;
    return plan;
  }
  if (lockFiles.length === 0) {
    // Nothing to protect, so nothing can fail NU1005 — and this is the one
    // switch that stops an opted-in project from creating a lock file.
    args.push('-p:RestorePackagesWithLockFile=false');
    return plan;
  }
  const wouldCreate = withoutLock.filter((p) => optsIntoLockFile(p, root));
  if (wouldCreate.length > 0) {
    const names = wouldCreate.map((p) => relative(root, p) || p).join(', ');
    plan.blocked = {
      code: 'lock_file_would_be_created',
      reason:
        `not restored: ${names} set RestorePackagesWithLockFile=true but has no committed ` +
        'packages.lock.json, and another project in the same restore does — restoring would create a ' +
        'new lock file in the working tree',
    };
  }
  return plan;
}

/** After a restore: deletes every lock file that did not exist before it ran
 *  and returns their paths — a scan must leave the tree as it found it. */
export function removeCreatedLockFiles(plan: DotnetRestorePlan): string[] {
  const created: string[] = [];
  for (const candidate of plan.absentLockCandidates) {
    const kind = entryKindAnywhere(candidate);
    if (kind === 'absent' || kind === 'remote') continue;
    try {
      unlinkSync(candidate);
    } catch {
      /* reported either way — the caller turns it into a gap */
    }
    created.push(candidate);
  }
  return created;
}

type DotnetFailureKind = 'lock_out_of_sync' | 'package_not_found' | 'feed_unreachable' | 'other';

interface DotnetRestoreFailure {
  /** The first NuGet/MSBuild error code in the output (`NU1004`, `NU1101`,
   *  `NU1301`, `MSB1011`, …), or `restore_failed` when there is none. */
  code: string;
  kind: DotnetFailureKind;
  reason: string;
}

const KIND_BY_CODE: Record<string, DotnetFailureKind> = nameTable({
  NU1004: 'lock_out_of_sync',
  NU1005: 'lock_out_of_sync',
  NU1403: 'lock_out_of_sync',
  NU1101: 'package_not_found',
  NU1102: 'package_not_found',
  NU1103: 'package_not_found',
  NU1301: 'feed_unreachable',
  NU1302: 'feed_unreachable',
});

/**
 * Why a restore failed. Error lines are preferred over the first line of
 * output: restore prints `warning NU1903` (a known-vulnerable package) ahead
 * of the real error on exactly the projects this tool exists to scan.
 */
export function classifyRestoreFailure(stdout: string, stderr: string): DotnetRestoreFailure {
  const lines = `${stderr}\n${stdout}`.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
  const errorLine = lines.find((l) => /\berror\s+[A-Z]+\d+\b/.test(l)) ?? lines.find((l) => /\berror\b/i.test(l));
  const firstLine = errorLine ?? lines[0] ?? '(no output)';
  const code = /\berror\s+([A-Z]+\d+)\b/.exec(firstLine)?.[1] ?? 'restore_failed';
  const kind = KIND_BY_CODE[code] ?? 'other';
  const lead =
    kind === 'lock_out_of_sync'
      ? 'packages.lock.json is out of sync with the project (restore runs in --locked-mode and never rewrites it)'
      : kind === 'package_not_found'
        ? 'a package or version could not be found on the configured feeds'
        : kind === 'feed_unreachable'
          ? 'a package feed could not be reached'
          : 'restore failed';
  // The MSBuild line carries the absolute project path twice (a leading
  // `C:\…\App.csproj :` and a trailing `[C:\…\App.csproj]`); the code and the
  // message are what a reader needs. Only the LAST bracket group is dropped —
  // NuGet's own version ranges (`[12.0.1, )`) sit inside the message.
  const stripped = firstLine.replace(/^.*?\berror\s+[A-Z]+\d+:\s*/, '').replace(/\s*\[[^[\]]*\]\s*$/, '');
  // The URLs in the line are said by the rule BEFORE the cut: an `@` after the cut must not leave the start of a credential.
  const said = urlsSaidIn(stripped);
  const message = said.length > 240 ? `${said.slice(0, 237)}...` : said;
  return { code, kind, reason: `${lead} (${code}: ${message})` };
}

/** `Include` names of every `PackageReference` in `projects`, lowercased,
 *  mapped to the project file that declares it. */
export function readPackageReferences(projects: string[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const project of projects) {
    for (const m of readText(project).matchAll(/<PackageReference\b[^>]*\b(?:Include|Update)\s*=\s*"([^"]+)"/gi)) {
      const name = m[1]?.trim().toLowerCase();
      if (name && !out.has(name)) out.set(name, project);
    }
  }
  return out;
}
