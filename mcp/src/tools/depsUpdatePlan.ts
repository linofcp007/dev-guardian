/**
 * `deps_update_plan` — proposes an ordered dependency-upgrade plan.
 *
 * Unlike scan tools, this does NOT produce Findings — its output is an
 * ordered list of `UpgradeStep` entries. Wiring it through the
 * scan-tool factory would force-fit it into a ScanResult shape; we use
 * `registerToolModule` directly instead.
 *
 * Strategy:
 *   1. Detect the stack via `latest stack_snapshots` (or `package.json` /
 *      `pyproject.toml` / etc. as a fallback).
 *   2. Per ecosystem:
 *        npm      → `npm outdated --json` for direct-dependency current/
 *                    latest, PLUS a sweep of the whole CVE map for anything
 *                    that listing never surfaces — `npm outdated --json`
 *                    has listed only DIRECT dependencies since npm 7, so a
 *                    transitive package never appears in it at all. Every
 *                    CVE-driven target is the smallest version STRICTLY
 *                    ABOVE what is currently installed
 *                    (`../deps/versionCompare.js#minCleanVersionAbove`, or
 *                    its `...Loose` counterpart for a PRE-RELEASE install —
 *                    fix round 3, item N2: `2.0.0-beta.1` is genuinely
 *                    below a clean `2.0.1` fix, which the strict clean-
 *                    version check alone cannot see) — never a scanner's
 *                    raw "fixed_version" taken on faith, which can be an
 *                    older release branch's own backport, simply stale
 *                    (`already_fixed` — never relabels a resolved CVE
 *                    `security` on the strength of an ordinary npm-latest
 *                    bump; only ever claimed for a CLEAN installed version,
 *                    never a pre-release), or belonging to some OTHER
 *                    ecosystem the CVE table's own lack of an ecosystem
 *                    column cannot rule out (the CVE-map sweep only claims
 *                    a package `package-lock.json` / `node_modules` —
 *                    including pnpm's own flat `.pnpm` store, fix round 3 —
 *                    actually resolves, case-insensitively, keyed by the
 *                    LOCKFILE's own spelling of the name). Every
 *                    `npm install` carries `--ignore-scripts`; a transitive
 *                    CVE'd package gets an `npm pkg set
 *                    overrides[<pkg>]=<version>` step (bracket notation — a
 *                    dotted package name would otherwise become a nested
 *                    key; deliberately UNQUOTED — `create_fix_pr` runs this
 *                    without a shell, and fix round 2's own quoting
 *                    corrupted `package.json` there; a shell-quoted,
 *                    paste-safe copy is in `shell_command` instead) with a
 *                    `follow_up_command` of `npm install --ignore-scripts`
 *                    to re-resolve the lockfile. A direct dependency `npm
 *                    outdated` never lists (already at latest, or npm could
 *                    not reach the registry) is judged against the version
 *                    `package-lock.json` / `node_modules` actually holds:
 *                    `already_fixed`, a real minimum-fix install step, or
 *                    `unplanned` — never silently skipped. A project managed
 *                    by pnpm or yarn gets NO npm command at all: every CVE'd
 *                    package is `unplanned` with that manager's own manual
 *                    fix (`pnpm.overrides` / `resolutions`), and the manager
 *                    is named in `unsupported_ecosystems_present`;
 *        pip      → NEVER runs pip/pip-audit against the host interpreter.
 *                    Reads this project's own `requirements*.txt` pins
 *                    (including pip-compile hash-continuation lines,
 *                    extras and environment markers) and PEP 621
 *                    `[project] dependencies` — scoped to that ONE TOML
 *                    table (fix round 3: a `[tool.uv] dev-dependencies`
 *                    array earlier in the same file used to win an
 *                    unscoped substring search outright), extras and range
 *                    specs included (a depth-counting array parser, not a
 *                    `[^\]]*` regex that stopped at an extras marker's own
 *                    `]`), environment markers stripped before matching on
 *                    either path — and proposes a step only for an exact
 *                    pin with an active CVE and a fix version above the pin
 *                    — see `runPipPlan`'s own doc comment for why
 *                    `upgrade_command` is not a real, executable command
 *                    here, and why the target file is also exposed as a
 *                    structured `file` field. Pip has NO CVE-map sweep of
 *                    its own (fix round 3: the earlier one mislabelled
 *                    non-pip packages, e.g. a composer or Go one, `'pip'`
 *                    purely because npm did not resolve them) — a
 *                    genuinely transitive pip dependency with no manifest
 *                    mention now surfaces through the catch-all below;
 *        composer / cargo / go / dotnet → each stack's own "outdated"
 *                    command — Composer with `--no-plugins`, cargo not
 *                    where the repository has its own Cargo configuration
 *                    or toolchain path (`cargoConfigRefusal`); rubygems is
 *                    never run (`bundlerNotRun`: Bundler evaluates the
 *                    Gemfile, Ruby code). Every package manager runs in
 *                    `pmEnv()`, never this server's environment, and npm on
 *                    a copy of the manifests (`npmOutdated`). dotnet runs one explicit
 *                    `dotnet restore <target> --locked-mode` per root
 *                    solution/project FIRST (a stale-but-present `obj/`
 *                    otherwise makes `dotnet list --no-restore` report the
 *                    OLD resolution), planned by `../deps/dotnetRestore.ts`
 *                    so it never creates or rewrites a lock file — see
 *                    `runDotnetOutdated`.
 *      (Other stacks return an empty plan with `unsupported_ecosystems_present`.)
 *      **A runner that could not do its job** — its command missing or
 *      failing, a .NET restore refused (`NU1004`) or unable to reach its
 *      feed (`NU1301`) — is reported in `runner_failures` (ecosystem, code,
 *      reason, target), so an empty plan for that ecosystem never reads as
 *      "nothing to upgrade".
 *      **Every package with an active CVE that did NOT become a step is
 *      reported in `unplanned`** (package, ecosystem, cve_ids, reason) —
 *      never silently dropped: a non-exact pip specifier, a CVE whose only
 *      reported fix is a downgrade or already resolved, a transitive
 *      package with no recorded installed version to compare against, a
 *      pnpm/yarn project. As a final catch-all (`appendCatchAllUnplanned`),
 *      any CVE key still unclaimed after every runner has had a turn is
 *      reported with the reason that actually applies: declared in a
 *      manifest whose runner failed, declared in a manifest whose runner
 *      does not plan it, or declared nowhere in the project.
 *   3. Classify each entry as patch / minor / major (by semver diff).
 *   4. Mark entries as `security` when an active CVE exists for the package —
 *      sourced from the latest `deps` / `deps_audit` / `security_full` scan
 *      of THIS SAME PROJECT (`CVE_SOURCE_SCAN_TYPES`, `../types.js`), never
 *      an unscoped "whatever scan is latest in the whole database" lookup.
 *      Only the npm and pip branches target the MINIMUM fixed version; the
 *      composer/cargo/go/rubygems/dotnet steps keep their "outdated"
 *      command's latest version, and the tool description says so.
 *   5. Order the result by `prefer` (default: security, then patch, then
 *      minor, then major).
 */

import { dirname, join, relative, sep } from 'node:path';
import { parseYamlBounded } from '../platform/boundedParse.js';
import { z } from 'zod';
import type { PluginContext } from '../context.js';
import { packageManagerEnvOptions } from '../fixpr/childEnv.js';
import { checkNpmSources, npmSourcesRefusal } from '../fixpr/repoPackageConfig.js';
import { packageManagerEnv } from '../fixpr/testCommandEnv.js';
import { gitRootAbove, npmConfigNotRead, npmPlanningCopy } from '../deps/npmPlanningCopy.js';
import { runProcess } from '../runners/processRunner.js';
import { exactPin, findRequirementFiles, parseRequirementSpec, requirementMentions, type RequirementSpec } from '../deps/pipRequirements.js';
import { matchesAny } from '../platform/glob.js';
import { urlSaid } from '../redaction/urlSaid.js';
import {
  listProjectDir,
  presentInProject,
  PROJECT_LOCKFILE_MAX_BYTES,
  projectPathKind,
  readProjectJson,
  readProjectText,
  readProjectTextOrUndefined,
} from '../platform/projectFs.js';
import { compareSemver } from '../platform/semverCompare.js';
import {
  classifyRestoreFailure,
  findDotnetTargets,
  lockFileCandidates,
  planDotnetRestore,
  projectsForTarget,
  readPackageReferences,
  removeCreatedLockFiles,
} from '../deps/dotnetRestore.js';
import {
  compareVersions,
  isCleanVersion,
  isLooseVersion,
  minCleanVersionAbove,
  minCleanVersionAboveLoose,
} from '../deps/versionCompare.js';
import { findLatestUsable } from '../history/openSet.js';
import { ProjectPath } from '../schemas.js';
import { CVE_SOURCE_SCAN_TYPES, type ToolResult } from '../types.js';
import { defineTool, registerToolModule, type ToolCallMeta, type ToolInput } from './index.js';
import { toolProjectPath } from './projectArg.js';
import { nameTable } from '../platform/nameTable.js';

type Classification = 'security' | 'patch' | 'minor' | 'major';

interface UpgradeStep {
  /** Also the field Task 11's structured matching calls `package`. */
  package_name: string;
  /** Also `from`. */
  installed_version: string;
  /** Also `to`. */
  latest_version: string;
  classification: Classification;
  ecosystem: 'npm' | 'pip' | 'composer' | 'cargo' | 'go' | 'rubygems' | 'dotnet' | 'unknown';
  reason?: string;
  /** Active CVE ids on `installed_version`, when `classification === 'security'`. */
  cve_ids?: string[];
  /**
   * The manifest/lock file this step's edit applies to — structured, not
   * parsed out of `upgrade_command` (fix round 1, item 9): a path can
   * contain spaces, which a whitespace-tokenised command string cannot
   * represent unambiguously. Set on `pip` steps; other ecosystems' targets
   * are named by `package_name` and `upgrade_command` alone.
   */
  file?: string;
  /**
   * MUST stay argv-safe — no quoting of any kind. `create_fix_pr`'s own
   * `fixpr/apply.ts` splits this on whitespace and runs it WITHOUT a shell
   * (`toArgv`, its own module comment), so a quoted token is not unwrapped:
   * a fix round 2 attempt to single-quote `overrides[...]=...` (to make it
   * paste-safe in a shell that globs by default) made `npm pkg set` receive
   * the literal quote characters as part of the key/value, writing
   * `"'overrides":{"minimist":"1.2.6'"}` to `package.json` while `apply.ts`
   * still reported `applied: true` (fix round 3, item N1 — the coordinator's
   * own probe against `applyGroup`). A human-facing, shell-quoted copy of
   * the SAME command belongs in `shell_command` instead.
   */
  upgrade_command: string;
  /** The SAME command as `upgrade_command`, shell-quoted for a human to
   *  paste into a terminal (a shell that globs by default, e.g. zsh, reads
   *  an unquoted `overrides[...]` as a filename pattern) — never used by
   *  `create_fix_pr`'s own unquoted, non-shell invocation (runProcess). Set only
   *  where quoting would otherwise matter (an npm `overrides` step); absent
   *  when `upgrade_command` is already shell-safe as written. */
  shell_command?: string;
  /**
   * A second command that MUST run after `upgrade_command` for the fix to
   * actually take effect — set on an npm `overrides` step
   * (`npm pkg set overrides[...]=...` only rewrites `package.json`; the
   * lockfile/`node_modules` do not reflect it until a plain
   * `npm install --ignore-scripts` re-resolves). `undefined` when
   * `upgrade_command` alone is the whole fix.
   */
  follow_up_command?: string;
}

/** A package with an active CVE that could NOT be turned into an
 *  `UpgradeStep` — reported instead of silently dropped (fix round 1, item
 *  7): a range specifier with no determinable installed version, a CVE
 *  whose only reported fix is a downgrade, a transitive dependency with no
 *  recorded installed version to compare against, and so on. */
interface UnplannedEntry {
  package_name: string;
  ecosystem: UpgradeStep['ecosystem'];
  cve_ids: string[];
  reason: string;
}

/**
 * An ecosystem runner that could not do its job — its command was missing,
 * exited with an error, or printed nothing usable; a .NET restore that failed
 * or was refused. Reported in the response's `runner_failures` so an empty
 * plan for that ecosystem never reads as "nothing to upgrade", and so the
 * catch-all below can say WHY a CVE'd package declared there got no step.
 */
interface RunnerFailure {
  ecosystem: UpgradeStep['ecosystem'];
  /** NuGet/MSBuild code for a .NET restore (`NU1004` lock out of sync,
   *  `NU1101` package not found, `NU1301` feed unreachable, …);
   *  `not_runnable`, `exit_<n>`, `no_output`, `unparseable_output`,
   *  `list_failed` or `lock_file_would_be_created` otherwise. */
  code: string;
  reason: string;
  /** The solution/project a .NET failure belongs to, relative to the project. */
  target?: string;
}

/** What one ecosystem runner returns: the steps it could plan, every CVE'd
 *  package it looked at but could not turn into a step, how it failed (if it
 *  did), and any package manager it recognised but will not emit commands
 *  for (pnpm, yarn — see `planForNonNpmManager`). */
interface EcosystemPlan {
  steps: UpgradeStep[];
  unplanned: UnplannedEntry[];
  failures?: RunnerFailure[];
  unsupported?: string[];
}

/** What `listActiveCves` resolves per package: enough to compute the
 *  MINIMUM fixed version (never "latest") and to populate `cve_ids`. */
interface CveInfo {
  cveIds: string[];
  /** `cves.fixed_version`, when every active CVE on the package reported
   *  one AND it is a clean version genuinely above `installedVersion`.
   *  `undefined` when none did, or the only candidates were stale/messy
   *  (see `listActiveCves`'s own comment). */
  fixedVersion?: string;
  /**
   * The `installed_version` this CVE was recorded against, from whichever
   * scan produced it. Used as the "current version" for a package no
   * ecosystem-native tool reports at all — a transitive npm dependency,
   * which `npm outdated --json` never lists (fix round 1, item 2).
   */
  installedVersion?: string;
  /** The package name as the CVE scan recorded it (real case) — `cves` is
   *  keyed by LOWERCASED name, so this is needed wherever the original
   *  casing matters (reporting an unplanned transitive package by name). */
  displayName: string;
}

interface Summary {
  total: number;
  by_classification: Record<Classification, number>;
  has_security_updates: boolean;
}

const inputSchema = {
  project_path: ProjectPath,
  prefer: z
    .enum(['security', 'patch', 'minor', 'major'])
    .optional()
    .describe('Sort entries so this classification appears first. Default: security.'),
};

const tool = defineTool({
  name: 'deps_update_plan',
  title: 'Dependency upgrade plan',
  description:
    "Ordered upgrades from each stack's own outdated command (npm on a copy of the manifests, never the " +
    "repo's .npmrc; composer without plugins; cargo, go; dotnet after a locked restore, which runs " +
    "MSBuild) and pip's own pins, with no token in their environment. Bundler is not run: the Gemfile is " +
    'Ruby code. Each entry: security (an active CVE in the latest deps scan; npm/pip target the minimum ' +
    'fixed version, other stacks the latest available), patch, minor or major, with its upgrade_command; ' +
    'pnpm and yarn get overrides to apply by hand. `unplanned`: CVEs with no step; `runner_failures`: why.',
  inputSchema,
  handler: async (input, ctx, callMeta) => handler(input, ctx, callMeta),
});

registerToolModule(tool);

async function handler(
  inp: ToolInput<typeof inputSchema>,
  ctx: PluginContext,
  callMeta?: ToolCallMeta,
): Promise<ToolResult<Record<string, unknown>>> {
  const projectPath = toolProjectPath(inp.project_path);
  if (typeof projectPath !== 'string') return projectPath;

  // create_fix_pr plans on a disposable checkout of HEAD (Task 11): the
  // files are the checkout's, the CVE history is the origin project's.
  const cves = listActiveCves(ctx, callMeta?.originProjectPath ?? projectPath, callMeta?.extraFixedVersions);
  const ecosystems = detectEcosystems(projectPath);
  const plansByEcosystem = await Promise.all(
    ecosystems.map(async (eco): Promise<EcosystemPlan> => {
      switch (eco) {
        case 'npm':
          return runNpmOutdated(projectPath, cves);
        case 'pip':
          return runPipPlan(projectPath, cves);
        case 'composer':
          return runComposerOutdated(projectPath, cves);
        case 'cargo':
          return runCargoOutdated(projectPath, cves);
        case 'go':
          return runGoOutdated(projectPath, cves);
        case 'rubygems':
          return bundlerNotRun();
        case 'dotnet':
          return runDotnetOutdated(projectPath, cves);
        default:
          return { steps: [], unplanned: [] };
      }
    }),
  );

  const flat: UpgradeStep[] = plansByEcosystem.flatMap((p) => p.steps);
  const unplanned: UnplannedEntry[] = plansByEcosystem.flatMap((p) => p.unplanned);
  const runnerFailures: RunnerFailure[] = plansByEcosystem.flatMap((p) => p.failures ?? []);
  appendCatchAllUnplanned({ projectPath, cves, steps: flat, unplanned, runnerFailures });
  const ordered = orderPlan(flat, inp.prefer ?? 'security');
  const summary = summarize(ordered);
  const configNotRead = ecosystems.includes('npm') ? npmConfigNotRead(projectPath) : [];

  return {
    ok: true,
    plan: ordered,
    summary,
    unplanned,
    runner_failures: runnerFailures,
    // npm planned against the user's own configuration, not these (`npmOutdated`).
    ...(configNotRead.length > 0 ? { package_config_not_read: configNotRead } : {}),
    stack_detected: ecosystems,
    unsupported_ecosystems_present: [
      ...detectUnsupportedEcosystems(projectPath),
      ...plansByEcosystem.flatMap((p) => p.unsupported ?? []),
    ],
  };
}

// ---------------------------------------------------------------------- detection

function detectEcosystems(projectPath: string): Array<UpgradeStep['ecosystem']> {
  const out: Array<UpgradeStep['ecosystem']> = [];
  if (presentInProject(projectPath, 'package.json')) out.push('npm');
  if (
    presentInProject(projectPath, 'pyproject.toml') ||
    presentInProject(projectPath, 'requirements.txt') ||
    presentInProject(projectPath, 'setup.py')
  )
    out.push('pip');
  if (presentInProject(projectPath, 'composer.json')) out.push('composer');
  if (presentInProject(projectPath, 'Cargo.toml')) out.push('cargo');
  if (presentInProject(projectPath, 'go.mod')) out.push('go');
  if (presentInProject(projectPath, 'Gemfile')) out.push('rubygems');
  // The same target discovery `deps_audit` uses (a root solution, else every
  // project file) — a repo whose only .csproj lives under src/ has a .NET
  // stack too.
  if (findDotnetTargets(projectPath).length > 0) out.push('dotnet');
  return out;
}

function detectUnsupportedEcosystems(projectPath: string): string[] {
  // Maven / Gradle: parsing `mvn versions:display-dependency-updates` or
  // `gradle dependencyUpdates` output is non-trivial — listed as unsupported
  // pending demand.
  const out: string[] = [];
  if (presentInProject(projectPath, 'pom.xml')) out.push('maven');
  if (
    presentInProject(projectPath, 'build.gradle') ||
    presentInProject(projectPath, 'build.gradle.kts')
  )
    out.push('gradle');
  return out;
}

/**
 * The final safety net: every CVE key that, after every ecosystem runner has
 * had a turn, produced NEITHER a step NOR an `unplanned` entry is pushed to
 * `unplanned` here. The `cves` table has no ecosystem column, and each runner
 * only claims a package it has real evidence for (a manifest mention, an
 * "outdated" listing, a resolved lockfile entry), so without this a package
 * outside every runner's evidence would vanish from both lists.
 *
 * The evidence read here is every manifest AND every non-JS lockfile
 * (`readDependencyEvidence`): a package a lockfile resolves is attributed to
 * that lockfile's ecosystem even when no manifest names it — the transitive
 * `psr/log` in a `composer.lock` is composer's, not `unknown`. The reason
 * says which situation applies, because they call for different actions:
 *
 *   0. every version the evidence records is at or above the fix —
 *      `already_fixed`, exactly as the npm branch reports it;
 *   1. the runner for its ecosystem FAILED (a .NET restore refused with
 *      `NU1004`, a feed that could not be reached, a missing `composer`) —
 *      the reason names the failure;
 *   2. it is declared in a manifest whose runner ran fine but only plans what
 *      its own "outdated" command lists (composer, cargo, go, bundler, and
 *      .NET's top-level listing);
 *   3. only a lockfile resolves it (a transitive dependency of that stack),
 *      below the fix, and the runner did not list it;
 *   4. no manifest declares it, no lockfile read here resolves it, and no
 *      runner listed it — ecosystem `unknown`, naming any runner that failed.
 */
function appendCatchAllUnplanned(opts: {
  projectPath: string;
  cves: Map<string, CveInfo>;
  steps: UpgradeStep[];
  unplanned: UnplannedEntry[];
  runnerFailures: RunnerFailure[];
}): void {
  const { projectPath, cves, steps, unplanned, runnerFailures } = opts;
  const named = new Set<string>([
    ...steps.map((s) => s.package_name.toLowerCase()),
    ...unplanned.map((u) => u.package_name.toLowerCase()),
  ]);
  let evidenceMap: Map<string, DependencyEvidence> | undefined;
  for (const [pkgLower, cve] of cves) {
    if (named.has(pkgLower)) continue;
    evidenceMap ??= readDependencyEvidence(projectPath);
    const evidence = evidenceMap.get(pkgLower);
    const fix = cve.fixedVersion ? ` (fixed in ${cve.fixedVersion})` : '';
    if (evidence) {
      const { ecosystem } = evidence;
      const versions = [...evidence.versions];
      const where = [evidence.declaredIn, evidence.lockFile].filter((f): f is string => f !== undefined).join(' / ');
      if (versions.length > 0 && versions.every((v) => isAlreadyFixed(v, cve))) {
        unplanned.push(alreadyFixedEntry(cve.displayName, cve, `${versions.join(', ')} (${where})`, ecosystem));
        continue;
      }
      const at = versions.length > 0 ? ` at ${versions.join(', ')}` : '';
      const failed = runnerFailures.filter((f) => f.ecosystem === ecosystem);
      let reason: string;
      if (failed.length > 0) {
        reason =
          `${evidence.declaredIn ? 'declared in' : 'resolved in'} ${where}${at}, but the ${ecosystem} runner ` +
          `failed — ${failed.map(describeFailure).join('; ')} — so no upgrade could be planned${fix}`;
      } else if (evidence.declaredIn) {
        reason =
          `declared in ${where}${at}, but the ${ecosystem} runner only plans what ` +
          `${OUTDATED_COMMAND[ecosystem]} lists, and it did not list this package — no CVE-driven ` +
          `step; upgrade it manually${fix}`;
      } else {
        reason =
          `resolved in ${where}${at} as a transitive dependency (no manifest declares it), and ` +
          `${OUTDATED_COMMAND[ecosystem]} did not list it — upgrade the package that requires it, or ` +
          `constrain it directly${fix}`;
      }
      unplanned.push({ package_name: cve.displayName, ecosystem, cve_ids: cve.cveIds, reason });
      continue;
    }
    unplanned.push({
      package_name: cve.displayName,
      ecosystem: 'unknown',
      cve_ids: cve.cveIds,
      reason:
        `no manifest declares it and no runner listed it, and none of the lockfiles read here ` +
        `(${LOCKFILES_READ}) resolves it` +
        (runnerFailures.length > 0
          ? ` — a runner that might have resolved it failed: ${runnerFailures.map(describeFailure).join('; ')}${fix}`
          : ` — a dependency of a stack deps_update_plan cannot resolve, or a CVE row for a package no ` +
            `longer present${fix}`),
    });
  }
}

/** Named in the `unknown` reason, so it never claims more than was read.
 *  The npm/pnpm/yarn locks are read by the npm runner itself, which claims
 *  every package they resolve. */
const LOCKFILES_READ =
  'package-lock.json / pnpm-lock.yaml / yarn.lock, composer.lock, Cargo.lock, go.sum, Gemfile.lock, packages.lock.json';

function describeFailure(f: RunnerFailure): string {
  return `${f.ecosystem}${f.target ? ` (${f.target})` : ''}: ${f.code} — ${f.reason}`;
}

const OUTDATED_COMMAND: Record<UpgradeStep['ecosystem'], string> = {
  npm: '`npm outdated`',
  pip: 'an exact pin',
  composer: '`composer outdated`',
  cargo: '`cargo outdated`',
  go: '`go list -m -u`',
  rubygems: '`bundle outdated`',
  dotnet: '`dotnet list package --outdated` (top-level references only)',
  unknown: 'its own listing',
};

interface DependencyEvidence {
  ecosystem: UpgradeStep['ecosystem'];
  /** Project-relative manifest that DECLARES the package, if any. */
  declaredIn?: string;
  /** Project-relative lockfile that RESOLVES it, if any. */
  lockFile?: string;
  /** Every version recorded for it — a lockfile's resolved versions, or
   *  go.mod's selected version. Empty when nothing records one. */
  versions: Set<string>;
}

/**
 * Every package this project's manifests DECLARE or its non-JS lockfiles
 * RESOLVE, lowercased, with the ecosystem that owns it and every version
 * recorded — the evidence the catch-all needs for a package no runner
 * claimed. Read directly from the files, never from a runner's output (a
 * runner that failed has no output). The first ecosystem to claim a name
 * keeps it; a lockfile of the SAME ecosystem adds its versions.
 */
function readDependencyEvidence(projectPath: string): Map<string, DependencyEvidence> {
  const out = new Map<string, DependencyEvidence>();
  const entry = (name: string, ecosystem: UpgradeStep['ecosystem']): DependencyEvidence | undefined => {
    const key = name.trim().toLowerCase();
    if (!key) return undefined;
    const existing = out.get(key);
    if (existing) return existing.ecosystem === ecosystem ? existing : undefined;
    const created: DependencyEvidence = { ecosystem, versions: new Set<string>() };
    out.set(key, created);
    return created;
  };
  const declare = (name: string, ecosystem: UpgradeStep['ecosystem'], file: string, version?: string): void => {
    const e = entry(name, ecosystem);
    if (!e) return;
    e.declaredIn ??= file;
    if (version) e.versions.add(version);
  };
  const resolve = (name: string, ecosystem: UpgradeStep['ecosystem'], file: string, version?: string): void => {
    const e = entry(name, ecosystem);
    if (!e) return;
    e.lockFile ??= file;
    if (version) e.versions.add(version);
  };
  // Every manifest and lockfile is the repository's: read bounded, never
  // through a link out of the project (`platform/projectFs.ts`).
  const readJson = (file: string): Record<string, unknown> | undefined => {
    const parsed = readProjectJson(projectPath, file, PROJECT_LOCKFILE_MAX_BYTES);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : undefined;
  };
  const readText = (file: string): string => readProjectTextOrUndefined(projectPath, file, PROJECT_LOCKFILE_MAX_BYTES) ?? '';
  const declareKeys = (obj: unknown, ecosystem: UpgradeStep['ecosystem'], file: string): void => {
    if (obj && typeof obj === 'object') for (const k of Object.keys(obj)) declare(k, ecosystem, file);
  };

  // ---- manifests
  const pkg = readJson('package.json');
  for (const f of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    declareKeys(pkg?.[f], 'npm', 'package.json');
  }
  const composer = readJson('composer.json');
  declareKeys(composer?.['require'], 'composer', 'composer.json');
  declareKeys(composer?.['require-dev'], 'composer', 'composer.json');

  // Cargo.toml: keys of every *dependencies table, plus `[dependencies.<name>]` headers.
  let inDeps = false;
  for (const line of readText('Cargo.toml').split(/\r?\n/)) {
    const header = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (header?.[1]) {
      const table = header[1].trim();
      const dotted = /(?:^|\.)(?:dev-|build-)?dependencies\.([A-Za-z0-9_-]+)$/.exec(table);
      if (dotted?.[1]) declare(dotted[1], 'cargo', 'Cargo.toml');
      inDeps = /(?:^|\.)(?:dev-|build-)?dependencies$/.test(table);
      continue;
    }
    const key = inDeps ? /^\s*([A-Za-z0-9_-]+)\s*=/.exec(line) : null;
    if (key?.[1]) declare(key[1], 'cargo', 'Cargo.toml');
  }

  // go.mod: `require path v1.2.3` and every line of a `require ( … )` block —
  // direct and `// indirect` alike. The version there IS the selected one.
  let inRequire = false;
  for (const line of readText('go.mod').split(/\r?\n/)) {
    const t = line.replace(/\/\/.*$/, '').trim();
    if (/^require\s*\($/.test(t)) inRequire = true;
    else if (inRequire && t === ')') inRequire = false;
    else {
      const m = inRequire ? /^(\S+)\s+(v\S+)/.exec(t) : /^require\s+(\S+)\s+(v\S+)/.exec(t);
      if (m?.[1]) declare(m[1], 'go', 'go.mod', m[2]);
    }
  }

  for (const m of readText('Gemfile').matchAll(/^\s*gem\s+['"]([^'"]+)['"]/gm)) {
    if (m[1]) declare(m[1], 'rubygems', 'Gemfile');
  }

  const projects = findDotnetTargets(projectPath).flatMap((t) => projectsForTarget(t));
  for (const [name, file] of readPackageReferences(projects)) declare(name, 'dotnet', relative(projectPath, file) || file);

  // ---- lockfiles
  const composerLock = readJson('composer.lock');
  for (const section of ['packages', 'packages-dev']) {
    const list = composerLock?.[section];
    if (!Array.isArray(list)) continue;
    for (const p of list) {
      const rec = p && typeof p === 'object' ? (p as Record<string, unknown>) : undefined;
      const name = rec?.['name'];
      const version = rec?.['version'];
      if (typeof name === 'string') resolve(name, 'composer', 'composer.lock', typeof version === 'string' ? version : undefined);
    }
  }

  // Cargo.lock: `[[package]]` blocks of `name = "…"` / `version = "…"`.
  let cargoName: string | undefined;
  for (const line of readText('Cargo.lock').split(/\r?\n/)) {
    if (/^\s*\[\[package\]\]\s*$/.test(line)) cargoName = undefined;
    const n = /^\s*name\s*=\s*"([^"]+)"/.exec(line);
    if (n?.[1]) cargoName = n[1];
    const v = /^\s*version\s*=\s*"([^"]+)"/.exec(line);
    if (v?.[1] && cargoName !== undefined) {
      resolve(cargoName, 'cargo', 'Cargo.lock', v[1]);
      cargoName = undefined;
    }
  }

  // go.sum lists every version the module graph ever needed, not only the
  // selected one: it attributes a module go.mod does not name, and adds a
  // version only for such a module (go.mod's own version is the selected one).
  for (const line of readText('go.sum').split(/\r?\n/)) {
    const m = /^(\S+)\s+(v[^\s/]+)(\/go\.mod)?\s/.exec(line);
    if (!m?.[1]) continue;
    const inGoMod = out.get(m[1].toLowerCase())?.declaredIn === 'go.mod';
    resolve(m[1], 'go', 'go.sum', inGoMod || m[3] ? undefined : m[2]);
  }

  // Gemfile.lock: `    name (version)` at four spaces under a `specs:` block
  // (six spaces are that gem's own dependency constraints).
  for (const m of readText('Gemfile.lock').matchAll(/^ {4}([^\s(]+) \(([^)]+)\)\s*$/gm)) {
    if (m[1]) resolve(m[1], 'rubygems', 'Gemfile.lock', m[2]);
  }

  // NuGet packages.lock.json next to every project the solution lists:
  // `dependencies.<framework>.<package>.resolved`, direct and transitive.
  for (const project of projects) {
    for (const lock of lockFileCandidates(project)) {
      const parsed = readProjectJson(projectPath, lock, PROJECT_LOCKFILE_MAX_BYTES);
      if (parsed === undefined) continue;
      const frameworks = (parsed as { dependencies?: unknown } | null)?.dependencies;
      if (!frameworks || typeof frameworks !== 'object') continue;
      for (const deps of Object.values(frameworks)) {
        if (!deps || typeof deps !== 'object') continue;
        for (const [name, info] of Object.entries(deps as Record<string, unknown>)) {
          const resolved = info && typeof info === 'object' ? (info as Record<string, unknown>)['resolved'] : undefined;
          resolve(name, 'dotnet', relative(projectPath, lock) || lock, typeof resolved === 'string' ? resolved : undefined);
        }
      }
    }
  }
  return out;
}

/**
 * Active CVEs, keyed by lowercased package name, sourced from the latest
 * `deps` / `deps_audit` / `security_full` scan of THIS project —
 * `CVE_SOURCE_SCAN_TYPES` (`../types.js`), the same set Task 6 established
 * as "the same project's deps history". Previously this read
 * `ctx.storage.scans.getLatest()`, the UNSCOPED "any project, any scan
 * type" row — a `sast`-only scan of a different project could win here and
 * silently zero out every CVE, the same class of bug documented in
 * `scansRepo.ts`'s own module comment for `getLatest`/`listHistory`.
 *
 * "Latest" is the newest USABLE one, found exactly as `risk_score`, the
 * dashboard and `guardian://cves/active` find it: unscoped, not coverage
 * `none`, a security_full row judged on its Trivy half. The first completed
 * row in a 50-row window let a scoped `deps` run, or a security_full whose
 * Trivy failed, answer "nothing to update" while risk_score still counted
 * the CVE.
 *
 * `extra` (3.11.0) is `ToolCallMeta.extraFixedVersions`: fixed versions
 * `create_fix_pr`'s verification found on the version a first plan applied
 * (`fixpr/raise.ts`). Each is read exactly as a stored advisory's is — one
 * clean version above what is installed, or nothing — and only for a package
 * that already has an active advisory: it raises a target, it never makes one.
 */
function listActiveCves(
  ctx: PluginContext,
  projectPath: string,
  extra?: ReadonlyMap<string, readonly string[]>,
): Map<string, CveInfo> {
  const latest = findLatestUsable(ctx.storage, projectPath, CVE_SOURCE_SCAN_TYPES, { slot: 'deps' }).scan;
  const out = new Map<string, CveInfo>();
  if (!latest) return out;
  for (const cve of ctx.storage.cves.listActive(latest.scan_id)) {
    const key = cve.package_name.toLowerCase();
    // Trivy's own `FixedVersion` is free text and routinely NOT a single
    // installable version: multi-branch lists ("4.17.12, 5.0.0") and open
    // ranges (">=4.17.11") both appear on real scans (lodash's own CVE
    // history has both), and a CVE row can simply be STALE (recorded
    // against an older installed version than what a fresh ecosystem query
    // reports now). `minCleanVersionAbove` — never a raw `fixed_version`
    // read verbatim — is what keeps a package with several active CVEs,
    // some clean and one messy or stale, from silently ending up with a
    // downgrade as its computed minimum (fix round 1, CRITICAL item 1).
    const existing = out.get(key);
    const installedForThisCve = cve.installed_version;
    const candidate = minCleanVersionAbove(installedForThisCve, [cve.fixed_version]);
    if (existing) {
      existing.cveIds.push(cve.cve_id);
      if (existing.installedVersion === undefined) existing.installedVersion = installedForThisCve;
      // The MINIMUM version that clears every active CVE is the MAXIMUM of
      // each individual CVE's own minimum fix — installing anything less
      // than the highest one leaves that CVE's own fix unmet.
      if (
        candidate !== undefined &&
        (existing.fixedVersion === undefined || compareVersions(candidate, existing.fixedVersion) > 0)
      ) {
        existing.fixedVersion = candidate;
      }
    } else {
      out.set(key, {
        cveIds: [cve.cve_id],
        fixedVersion: candidate,
        installedVersion: installedForThisCve,
        displayName: cve.package_name,
      });
    }
  }
  for (const [name, versions] of extra ?? []) {
    const info = out.get(name.toLowerCase());
    if (info === undefined) continue;
    for (const version of versions) {
      const candidate = minCleanVersionAbove(info.installedVersion, [version]);
      if (candidate !== undefined && (info.fixedVersion === undefined || compareVersions(candidate, info.fixedVersion) > 0)) {
        info.fixedVersion = candidate;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------- runners

/**
 * `npm outdated --json`, run on a copy of the project's manifest and lock
 * files (`deps/npmPlanningCopy.ts`), never in the project: a repository
 * `.npmrc` would choose npm's registry, the credentials it sends there and
 * the program it starts for a git dependency. Not run at all when a
 * dependency points at a network path, or a file npm reads could not be
 * checked for one (`fixpr/repoPackageConfig.ts#checkNpmSources`): opening it
 * on Windows authenticates to the host — create_fix_pr's rule, for its
 * planning tree and the direct call alike.
 */
async function npmOutdated(projectPath: string): Promise<PmResult> {
  const refused = npmSourcesRefusal(checkNpmSources(projectPath, gitRootAbove(projectPath) ?? projectPath));
  if (refused !== null) return { code: 'network_path_chosen_by_project', shortMessage: refused, stdout: '' };
  const copy = npmPlanningCopy(projectPath);
  if (!copy.ok) return { code: 'not_copied', shortMessage: copy.reason, stdout: '' };
  try {
    return await execPackageManager('npm', ['outdated', '--json'], { cwd: copy.dir, timeout: 60_000 });
  } finally {
    copy.dispose();
  }
}

/**
 * npm branch (item 4, fix round 1 items 1 and 2):
 *   - a package with an active CVE upgrades to the MINIMUM fixed version
 *     (`cves.fixed_version`) rather than `npm outdated`'s own `latest` —
 *     the smallest change that actually resolves the CVE, not whatever is
 *     newest today — and NEVER a downgrade: `minCleanVersionAbove` compares
 *     against THIS run's own `npm outdated` "current" value, the freshest
 *     installed-version signal available, not just the (possibly stale)
 *     value the CVE row was recorded against;
 *   - every `npm install` this plan emits carries `--ignore-scripts` — a
 *     dependency's install/postinstall script must never run just because
 *     this tool proposed a version bump;
 *   - a TRANSITIVE package (not named in this project's own `package.json`
 *     `dependencies`/`devDependencies`/`optionalDependencies`/
 *     `peerDependencies` — see `readNpmDirectDependencies`'s own comment for
 *     why NOT `npm outdated --json`'s `dependent` field) with an active CVE
 *     gets an `overrides` step instead of an `npm install` —
 *     `npm install <transitive>@<version>` does not reliably pin a nested
 *     dependency's resolved version the way `package.json`'s own
 *     `overrides` field does. `npm pkg set` edits the manifest only, so
 *     every override step also carries a `follow_up_command`
 *     (`npm install --ignore-scripts`, no explicit package) to re-resolve
 *     the lockfile;
 *   - a CVE whose recorded fix is already at or below what is INSTALLED —
 *     read from `npm outdated`'s "current", or, for a package `npm outdated`
 *     does not list (it is already at latest, or npm could not reach the
 *     registry), from `package-lock.json` / `node_modules` — is reported
 *     `already_fixed`, never planned and never dropped;
 *   - a project managed by **pnpm or yarn** gets no npm command at all
 *     (`planForNonNpmManager`).
 *
 * **Driven from the CVE map, not from `npm outdated`'s own listing, for the
 * transitive case.** `npm outdated --json` has listed ONLY direct
 * dependencies since npm 7 — a transitive package never appears in it at
 * all, so a check that only classifies entries FROM that listing (`pkg in
 * parsed`) can never actually reach the transitive branch against a real
 * npm install; it only fired in a hand-built mock. Pass 1 below still reads
 * `npm outdated` for direct-dependency current/latest info; pass 2 sweeps
 * the WHOLE `cves` map for anything pass 1 did not already handle.
 */
async function runNpmOutdated(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  const manager = detectNpmPackageManager(projectPath);
  if (manager.name !== 'npm') return planForNonNpmManager(projectPath, cves, manager);

  const result = await npmOutdated(projectPath);
  const steps: UpgradeStep[] = [];
  const unplanned: UnplannedEntry[] = [];
  const failures: RunnerFailure[] = [];
  let outdatedObj: Record<string, unknown> = nameTable();
  const stdout = typeof result.stdout === 'string' ? result.stdout : '';
  if (stdout.trim().length > 0) {
    try {
      const parsed: unknown = JSON.parse(stdout);
      if (parsed && typeof parsed === 'object') {
        const error = (parsed as Record<string, unknown>)['error'];
        // npm reports its own failures (registry unreachable, a broken
        // install) as `{ "error": { "code", "summary" } }` on stdout, with
        // the SAME exit code 1 it uses for "something is outdated".
        if (error && typeof error === 'object') {
          const e = error as Record<string, unknown>;
          failures.push({
            ecosystem: 'npm',
            code: typeof e['code'] === 'string' ? e['code'] : 'npm_error',
            reason: `\`npm outdated\` failed: ${typeof e['summary'] === 'string' ? e['summary'] : 'see npm output'}`,
          });
        } else {
          outdatedObj = parsed as Record<string, unknown>;
        }
      }
    } catch {
      failures.push({ ecosystem: 'npm', code: 'unparseable_output', reason: '`npm outdated --json` printed something that is not JSON' });
    }
  }
  const exitFailure = describeExecFailure('npm outdated', result, [0, 1]);
  if (exitFailure && failures.length === 0) failures.push({ ecosystem: 'npm', ...exitFailure });

  const directDeps = readNpmDirectDependencies(projectPath);
  const handled = new Set<string>(); // lowercased names pass 1 already decided
  const resolved = readNpmResolvedPackages(projectPath, 'npm');

  // Pass 1: npm outdated's own entries — direct dependencies only, on a
  // real npm 7+ install (see this function's own doc comment).
  for (const [pkg, raw] of Object.entries(outdatedObj)) {
    if (!raw || typeof raw !== 'object') continue;
    const row = raw as Record<string, unknown>;
    // With no node_modules — a fresh checkout, which is where create_fix_pr
    // plans (Task 11) — npm reports no `current` at all (measured, npm 11,
    // with or without --package-lock-only); the lockfile's top-level version
    // is the installed one then.
    const installed =
      typeof row['current'] === 'string' ? (row['current'] as string) : (resolved.get(pkg.toLowerCase())?.topLevel ?? '');
    const npmLatest = typeof row['latest'] === 'string' ? (row['latest'] as string) : '';
    if (!installed) continue;
    const pkgLower = pkg.toLowerCase();
    handled.add(pkgLower);

    const cve = cves.get(pkgLower);
    // The CVE's own minimum fix, checked against THIS run's actual current
    // version — never the (possibly stale) version the CVE row itself was
    // recorded against. `minCleanVersionAboveLoose`, not the strict
    // `minCleanVersionAbove` (fix round 3, item N2): `installed` can be a
    // PRE-RELEASE (`2.0.0-beta.1`), which the strict clean-version regex
    // rejects outright. The candidate fix itself is still required to be a
    // clean, installable version either way.
    const safeCveVersion = cve ? minCleanVersionAboveLoose(installed, [cve.fixedVersion]) : undefined;
    // Only ever claimed when `installed` is a plain, unambiguous CLEAN
    // version (fix round 3, item N2) — see `isAlreadyFixed`.
    const staleCve = cve !== undefined && isAlreadyFixed(installed, cve);
    if (staleCve && cve) unplanned.push(alreadyFixedEntry(pkg, cve, installed));
    const safeNpmLatest =
      isCleanVersion(npmLatest) && compareVersions(npmLatest, installed) > 0 ? npmLatest : undefined;
    const latest = staleCve ? safeNpmLatest : (safeCveVersion ?? safeNpmLatest);

    if (cve && !staleCve && !latest) {
      unplanned.push({
        package_name: pkg,
        ecosystem: 'npm',
        cve_ids: cve.cveIds,
        reason:
          'active CVE, but no safe upgrade target: the reported fix version is not above the ' +
          'installed version, and npm reports no newer release either',
      });
      continue;
    }
    if (!latest || installed === latest) continue;

    if (!staleCve && cve !== undefined && directDeps.size > 0 && !directDeps.has(pkgLower)) {
      steps.push(buildOverrideStep({ package_name: pkg, installed_version: installed, latest_version: latest, cve }));
    } else {
      steps.push(
        buildStep({
          package_name: pkg,
          installed_version: installed,
          latest_version: latest,
          ecosystem: 'npm',
          // A stale CVE must not re-attach its (already resolved) ids via
          // buildStep's own lookup — an empty map forces the ordinary
          // semver classification instead of `security`.
          cves: staleCve ? new Map() : cves,
          upgrade_command: `npm install ${pkg}@${latest} --ignore-scripts`,
        }),
      );
    }
  }

  // Pass 2: CVE'd packages `npm outdated` never lists at all — a TRANSITIVE
  // dependency (npm 7+ never lists one), or a DIRECT dependency npm's own
  // "outdated" check did not flag (already at latest, or npm itself failed).
  // Transitive packages are claimed ONLY when this install's own resolved
  // graph contains them (fix round 2, item 10: the `cves` table has no
  // ecosystem column — a pip `django` or composer `laravel/framework` must
  // never become an npm override step).
  for (const [pkgLower, cve] of cves) {
    if (handled.has(pkgLower)) continue;
    const info = resolved.get(pkgLower);
    if (directDeps.has(pkgLower)) {
      planDirectNotListed({ name: info?.name ?? cve.displayName, installed: info?.topLevel, cve, cves, steps, unplanned });
      continue;
    }
    if (info === undefined) continue; // not a package this npm install resolves at all — leave it to its own ecosystem
    const versions = [...info.versions];
    if (versions.length > 0 && versions.every((v) => isAlreadyFixed(v, cve))) {
      unplanned.push(alreadyFixedEntry(info.name, cve, versions.join(', ')));
      continue;
    }
    // The lowest resolved copy still below the fix is what the override has
    // to lift; the CVE row's own recorded version is the fallback when the
    // tree gives no version at all.
    const belowFix = versions
      .filter((v) => isLooseVersion(v) && cve.fixedVersion !== undefined && compareVersions(v, cve.fixedVersion) < 0)
      .sort(compareVersions);
    const installed = belowFix[0] ?? cve.installedVersion;
    const target = minCleanVersionAboveLoose(installed, [cve.fixedVersion]);
    if (!installed || !target) {
      // A package this npm graph DOES resolve, but with no recorded
      // installed_version on the CVE row at all — cannot even compute a
      // target, only report the gap when there IS an installed_version.
      if (installed) {
        unplanned.push({
          package_name: info.name,
          ecosystem: 'npm',
          cve_ids: cve.cveIds,
          reason: `active CVE on a transitive dependency, but no fix version above the installed version ${urlSaid(installed, { form: 'whole', ownName: info.name })}`,
        });
      }
      continue;
    }
    // `info.name`, NOT `cve.displayName` (fix round 3): `overrides[<name>]`
    // must be keyed by the LOCKFILE's own spelling — a scanner's own casing
    // (`MiniMist`) creates an override for a name that does not exist.
    steps.push(buildOverrideStep({ package_name: info.name, installed_version: installed, latest_version: target, cve }));
  }

  return { steps, unplanned, failures };
}

/** The CVE row's own minimum fix is at or below `installed` — the package
 *  was already upgraded past it and the CVE record is stale. Claimed only
 *  for a CLEAN installed version (fix round 3, item N2): a pre-release, or
 *  anything that is not a version at all, never reads as "already fixed". */
function isAlreadyFixed(installed: string, cve: CveInfo): boolean {
  return cve.fixedVersion !== undefined && isCleanVersion(installed) && compareVersions(cve.fixedVersion, installed) <= 0;
}

function alreadyFixedEntry(
  name: string,
  cve: CveInfo,
  installed: string,
  ecosystem: UpgradeStep['ecosystem'] = 'npm',
): UnplannedEntry {
  return {
    package_name: name,
    ecosystem,
    cve_ids: cve.cveIds,
    reason:
      `already_fixed: installed version ${installed} is already at or above the recorded fix ` +
      `${cve.fixedVersion ?? '(unknown)'} — the CVE record is stale.`,
  };
}

/**
 * A DIRECT dependency with an active CVE that `npm outdated` did not list —
 * usually because it is already at its latest release (then the CVE is
 * almost always stale), or because npm could not reach the registry. The
 * installed version comes from the tree itself (`package-lock.json`, else
 * `node_modules/<name>/package.json`): at or above the fix is
 * `already_fixed`; below it, the minimum fix becomes a real
 * `npm install <name>@<fix> --ignore-scripts` step; no installed version at
 * all is reported, never dropped.
 */
function planDirectNotListed(opts: {
  name: string;
  installed: string | undefined;
  cve: CveInfo;
  cves: Map<string, CveInfo>;
  steps: UpgradeStep[];
  unplanned: UnplannedEntry[];
}): void {
  const { name, installed, cve, cves, steps, unplanned } = opts;
  if (installed === undefined) {
    unplanned.push({
      package_name: name,
      ecosystem: 'npm',
      cve_ids: cve.cveIds,
      reason:
        'active CVE on a direct dependency that `npm outdated` did not report, and no installed ' +
        'version was found in package-lock.json or node_modules — install dependencies and re-run',
    });
    return;
  }
  if (isAlreadyFixed(installed, cve)) {
    unplanned.push(alreadyFixedEntry(name, cve, installed));
    return;
  }
  const target = minCleanVersionAboveLoose(installed, [cve.fixedVersion]);
  if (!target) {
    unplanned.push({
      package_name: name,
      ecosystem: 'npm',
      cve_ids: cve.cveIds,
      reason: `active CVE on a direct dependency, but no fix version above the installed ${urlSaid(installed, { form: 'whole', ownName: name })} is known`,
    });
    return;
  }
  steps.push(
    buildStep({
      package_name: name,
      installed_version: installed,
      latest_version: target,
      ecosystem: 'npm',
      cves,
      upgrade_command: `npm install ${name}@${target} --ignore-scripts`,
    }),
  );
}

interface NpmPackageManager {
  name: 'npm' | 'pnpm' | 'yarn';
  /** What decided it — named in the reason a pnpm/yarn CVE is left unplanned. */
  evidence: string;
  /** Where the lockfile (and, for a workspace, the root package.json that
   *  must carry `pnpm.overrides` / `resolutions`) lives: the project itself,
   *  or the workspace root above it. */
  root: string;
}

/**
 * Which package manager owns this `package.json`. A lockfile in the project
 * decides first (`pnpm-lock.yaml`, `yarn.lock`, then `package-lock.json` /
 * `npm-shrinkwrap.json`). Without one, the project may be a WORKSPACE MEMBER
 * whose lock lives at the workspace root: each ancestor up to the repository
 * root (the nearest directory holding `.git`) is checked for
 * `pnpm-workspace.yaml` / `pnpm-lock.yaml` / `yarn.lock` — the nearest one
 * decides, and an ancestor `package-lock.json` / `npm-shrinkwrap.json` stops
 * the walk as npm. With no repository above the project at all, an ancestor
 * is consulted only when its `pnpm-workspace.yaml` / `package.json`
 * `workspaces` globs include the project (Task 11 item 9 — a stray lock in an
 * unrelated ancestor decided otherwise). Only then the project's own
 * `packageManager` field, then a pnpm store in `node_modules/.pnpm`; npm
 * otherwise. (Fix round 5: a member of a pnpm or yarn workspace used to fall
 * through to npm and get `npm install … --ignore-scripts` steps.)
 */
/** A relative path as a reader types it, on every OS (`../../package.json`). */
function toPosix(p: string): string {
  return p.split(sep).join('/');
}

function detectNpmPackageManager(projectPath: string): NpmPackageManager {
  // Each directory is the project or a workspace root above it, up to the git root: the repository's.
  const has = (dir: string, file: string): boolean => presentInProject(dir, file);
  const at = (dir: string, file: string): string => {
    const rel = toPosix(relative(projectPath, join(dir, file)));
    return dir === projectPath ? file : `${rel}, the workspace root`;
  };
  // Task 11 item 9: with a repository above (or at) the project, the walk
  // stops at its root, as before. With NO `.git` anywhere above, there is no
  // root to stop at and the walk used to reach the filesystem root — a stray
  // `pnpm-lock.yaml` in some unrelated ancestor (a home directory, a
  // downloads folder) turned an npm project into a "pnpm workspace member"
  // with an empty plan. There, an ancestor counts only when its own
  // workspace declaration actually includes this directory.
  const inRepository = gitRootAbove(projectPath) !== null;
  for (let dir = projectPath; ; ) {
    const trusted = dir === projectPath || inRepository || workspaceIncludes(dir, projectPath);
    if (trusted) {
      if (has(dir, 'pnpm-lock.yaml')) return { name: 'pnpm', evidence: at(dir, 'pnpm-lock.yaml'), root: dir };
      if (has(dir, 'pnpm-workspace.yaml')) return { name: 'pnpm', evidence: at(dir, 'pnpm-workspace.yaml'), root: dir };
      if (has(dir, 'yarn.lock')) return { name: 'yarn', evidence: at(dir, 'yarn.lock'), root: dir };
      if (has(dir, 'package-lock.json') || has(dir, 'npm-shrinkwrap.json')) {
        return { name: 'npm', evidence: 'package-lock.json', root: projectPath };
      }
      // A workspace root that declares this project but has no lock yet is
      // still the workspace: nothing above it can be.
      if (dir !== projectPath && !inRepository) break;
    }
    if (has(dir, '.git')) break;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  const pkg = readProjectJson(projectPath, 'package.json');
  if (typeof pkg === 'object' && pkg !== null) {
    const declared = (pkg as Record<string, unknown>)['packageManager'];
    const pm = typeof declared === 'string' ? declared : '';
    const m = /^(pnpm|yarn)@/.exec(pm);
    if (m?.[1] === 'pnpm' || m?.[1] === 'yarn') {
      return { name: m[1], evidence: 'package.json "packageManager"', root: projectPath };
    }
  }
  if (presentInProject(projectPath, join('node_modules', '.pnpm'))) {
    return { name: 'pnpm', evidence: 'node_modules/.pnpm', root: projectPath };
  }
  return { name: 'npm', evidence: 'default', root: projectPath };
}

/**
 * Whether `root` declares `projectPath` as one of its workspace packages:
 * `pnpm-workspace.yaml` `packages:`, or the root `package.json` `workspaces`
 * (an array, or yarn's `{ packages: [...] }`). Globs are matched against the
 * project's path relative to `root`, `!` negations honoured.
 */
function workspaceIncludes(root: string, projectPath: string): boolean {
  const rel = toPosix(relative(root, projectPath));
  if (rel === '' || rel.startsWith('..')) return false;
  const patterns: string[] = [];
  // `root` is the enclosing workspace — the repository's too, so its files
  // are read contained in it (`platform/projectFs.ts`).
  try {
    const text = readProjectTextOrUndefined(root, 'pnpm-workspace.yaml');
    // Bounded by structure too (platform/boundedParse.ts); too dense reads as no declaration.
    const parsed = text === undefined ? undefined : parseYamlBounded(text);
    const doc: unknown = parsed?.ok === true ? parsed.value : undefined;
    const packages = typeof doc === 'object' && doc !== null ? (doc as Record<string, unknown>)['packages'] : undefined;
    if (Array.isArray(packages)) patterns.push(...packages.filter((p): p is string => typeof p === 'string'));
  } catch {
    /* unparseable — no pnpm declaration */
  }
  const rootPkg = readProjectJson(root, 'package.json');
  if (typeof rootPkg === 'object' && rootPkg !== null) {
    const pkg = rootPkg as Record<string, unknown>;
    const ws = pkg['workspaces'];
    const list = Array.isArray(ws)
      ? ws
      : typeof ws === 'object' && ws !== null
        ? (ws as Record<string, unknown>)['packages']
        : undefined;
    if (Array.isArray(list)) patterns.push(...list.filter((p): p is string => typeof p === 'string'));
  }
  return patterns.length > 0 && matchesAny(rel, patterns);
}

/**
 * A pnpm or yarn project gets NO npm command. Measured with pnpm 10.33.2:
 * pnpm ignores npm's top-level `overrides` (the lock still resolved
 * `minimist@0.0.8` with `"overrides": {"minimist": "1.2.6"}` in place; with
 * `"pnpm": {"overrides": …}` it resolved `1.2.6`), and an `npm install` in
 * such a tree writes a `package-lock.json` and rebuilds `node_modules` while
 * `pnpm-lock.yaml` / `yarn.lock` — what CI installs from — stays vulnerable.
 * Every CVE'd package the tree declares or resolves is reported `unplanned`
 * with the manual fix spelled out for THAT package manager (`pnpm.overrides`
 * / yarn `resolutions`), or `already_fixed` when every resolved copy is past
 * the fix. Ordinary (non-CVE) upgrades are not listed at all; the manager is
 * named in `unsupported_ecosystems_present` so the omission is visible.
 */
async function planForNonNpmManager(
  projectPath: string,
  cves: Map<string, CveInfo>,
  manager: NpmPackageManager,
): Promise<EcosystemPlan> {
  const pnpm = manager.name === 'pnpm' ? await pnpmVersionOf(manager.root) : null;
  const directDeps = readNpmDirectDependencies(projectPath);
  const resolved = readNpmResolvedPackages(projectPath, manager.name, manager.root);
  // `pnpm.overrides` and `resolutions` are only honoured in the ROOT
  // package.json of a workspace, and the install runs there.
  const rootManifest =
    manager.root === projectPath
      ? 'package.json'
      : `the workspace root package.json (${toPosix(relative(projectPath, join(manager.root, 'package.json')))})`;
  const runAt = manager.root === projectPath ? '' : ' at the workspace root';
  const unplanned: UnplannedEntry[] = [];
  for (const [pkgLower, cve] of cves) {
    const info = resolved.get(pkgLower);
    const direct = directDeps.has(pkgLower);
    if (info === undefined && !direct) continue; // not this tree's — the catch-all attributes it
    const name = info?.name ?? cve.displayName;
    const versions = info ? [...info.versions] : [];
    if (versions.length > 0 && versions.every((v) => isAlreadyFixed(v, cve))) {
      unplanned.push(alreadyFixedEntry(name, cve, versions.join(', ')));
      continue;
    }
    const target = cve.fixedVersion ?? '<a version that fixes ' + cve.cveIds.join(', ') + '>';
    const bump = direct ? `raise the "${name}" range in package.json to ${target}, or ` : '';
    const reason =
      manager.name === 'pnpm'
        ? `pnpm project (${manager.evidence}): no npm command is emitted — npm would write a ` +
          'package-lock.json and rebuild node_modules while pnpm-lock.yaml stays vulnerable, and pnpm ' +
          `ignores npm's top-level "overrides". Fix manually: ${bump}${pnpmOverrideAdvice(pnpm, name, target, {
            manifest: rootManifest,
            workspaceYaml: rootWorkspaceYaml(projectPath, manager.root),
          })}, then run pnpm install --ignore-scripts${runAt}.`
        : `yarn project (${manager.evidence}): no npm command is emitted — npm would write a ` +
          'package-lock.json while yarn.lock stays vulnerable, and yarn reads "resolutions", not ' +
          `npm's "overrides". Fix manually: ${bump}add "resolutions": { "${name}": "${target}" } to ` +
          `${rootManifest}, then run yarn install${runAt} (--ignore-scripts on Yarn 1, --mode=skip-build on Yarn 2+).`;
    unplanned.push({ package_name: name, ecosystem: 'npm', cve_ids: cve.cveIds, reason });
  }
  return { steps: [], unplanned, unsupported: [manager.name] };
}

// ---------------------------------------------------------------- pnpm's overrides, by version
//
// Review R7-I5: the advice used to be `"pnpm": { "overrides" }` in
// package.json whatever the pnpm — and pnpm 11 and later do not read that
// field. Measured with pnpm 12.8.1 on mkdirp@0.5.1: `[WARN] The "pnpm" field
// in package.json is no longer read by pnpm. The following keys were
// ignored: "pnpm.overrides"`, and the lock kept minimist@0.0.8; the same
// override as `overrides:` in pnpm-workspace.yaml resolved 1.2.6. The pnpm
// changelog:
//   - 10.5.0 (#9121): "The `pnpm.*` settings from `package.json` can now be
//     specified in the `pnpm-workspace.yaml` file instead", and "The
//     `packages` field in `pnpm-workspace.yaml` became optional". Before it,
//     a pnpm-workspace.yaml holding only `overrides` fails the install
//     ("packages field missing or empty", measured on 9.15.9 and 10.4.1);
//   - 11.0.0 (#10086): "pnpm no longer reads settings from the `pnpm` field
//     of `package.json`. Settings should be defined in `pnpm-workspace.yaml`".
// So: before 10.5, package.json; from 10.5, pnpm-workspace.yaml (it keeps
// working across the 11 upgrade); unknown, both named with where each
// applies — no single place works on every version for a project that is
// not already a workspace.

/** The first pnpm that reads settings from pnpm-workspace.yaml (and does not need `packages` there). */
const PNPM_WORKSPACE_SETTINGS_SINCE = '10.5.0';

interface PnpmVersion {
  /** The version, or null when nothing here says. */
  version: string | null;
  /** How it was known, as the reason names it. */
  evidence: string;
}

/**
 * The pnpm that installs this project, from the most specific evidence:
 * the root package.json's `packageManager` (an exact version), its
 * `devEngines.packageManager` when the range's floor alone decides, then
 * the lock file's `lockfileVersion` (only below 9.0 — every pnpm since 9
 * writes 9.0), then `pnpm --version` in that directory, with corepack kept
 * off the network (a pin it has not cached is no answer, not a download).
 */
async function pnpmVersionOf(root: string): Promise<PnpmVersion> {
  let manifest: Record<string, unknown> = {};
  const parsed = readProjectJson(root, 'package.json');
  if (typeof parsed === 'object' && parsed !== null) manifest = parsed as Record<string, unknown>;
  const pm = typeof manifest['packageManager'] === 'string' ? manifest['packageManager'] : '';
  const pinned = /^pnpm@(\d+\.\d+\.\d+)/.exec(pm)?.[1];
  if (pinned !== undefined) return { version: pinned, evidence: `pnpm ${pinned} (package.json "packageManager")` };

  const devEngines = manifest['devEngines'];
  const declared = typeof devEngines === 'object' && devEngines !== null ? (devEngines as Record<string, unknown>)['packageManager'] : undefined;
  for (const entry of Array.isArray(declared) ? declared : [declared]) {
    if (typeof entry !== 'object' || entry === null) continue;
    const e = entry as Record<string, unknown>;
    if (e['name'] !== 'pnpm' || typeof e['version'] !== 'string') continue;
    const floor = /^\s*(?:\^|~|>=|=)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(e['version']);
    if (floor?.[1] === undefined) continue;
    const version = `${floor[1]}.${floor[2] ?? '0'}.${floor[3] ?? '0'}`;
    // Every version the range admits is at least its floor: decisive only on the new side.
    if ((compareSemver(version, PNPM_WORKSPACE_SETTINGS_SINCE) ?? -1) >= 0) {
      return { version, evidence: `pnpm ${e['version']} (package.json "devEngines.packageManager")` };
    }
  }

  const lock = readProjectTextOrUndefined(root, 'pnpm-lock.yaml', PROJECT_LOCKFILE_MAX_BYTES);
  if (lock !== undefined) {
    const lv = /^lockfileVersion:\s*['"]?(\d+)(?:\.(\d+))?/m.exec(lock);
    const major = lv?.[1] === undefined ? NaN : Number(lv[1]);
    if (Number.isInteger(major) && major < 9) {
      return { version: '8.0.0', evidence: `pnpm 8 or older (pnpm-lock.yaml lockfileVersion ${lv?.[1] ?? '?'}.${lv?.[2] ?? '0'})` };
    }
  }

  try {
    const r = await execPackageManager('pnpm', ['--version'], {
      cwd: root,
      timeout: 15_000,
      env: { ...pmEnv(), COREPACK_ENABLE_NETWORK: '0', COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' },
    });
    const out = typeof r?.stdout === 'string' ? r.stdout.trim() : '';
    const v = r?.exitCode === 0 ? /^(\d+\.\d+\.\d+)/.exec(out)?.[1] : undefined;
    if (v !== undefined) return { version: v, evidence: `pnpm ${v} (\`pnpm --version\`)` };
  } catch {
    /* no pnpm to ask */
  }
  return { version: null, evidence: 'unknown' };
}

/** Where a workspace root's pnpm-workspace.yaml is, as the reason names it. */
function rootWorkspaceYaml(projectPath: string, root: string): string {
  return root === projectPath
    ? 'pnpm-workspace.yaml'
    : `the workspace root pnpm-workspace.yaml (${toPosix(relative(projectPath, join(root, 'pnpm-workspace.yaml')))})`;
}

/** The override to add, and where, for this project's pnpm — see the section comment. */
function pnpmOverrideAdvice(
  pnpm: PnpmVersion | null,
  name: string,
  target: string,
  where: { manifest: string; workspaceYaml: string },
): string {
  const yaml = `add \`overrides: { "${name}": "${target}" }\` to ${where.workspaceYaml}`;
  const json = `add "pnpm": { "overrides": { "${name}": "${target}" } } to ${where.manifest}`;
  if (pnpm === null || pnpm.version === null) {
    return (
      'pnpm version unknown (no "packageManager" pin, a lock file every pnpm since 9 writes, and no pnpm answered ' +
      `--version) — with pnpm 10.5 or later, ${yaml} (the only place pnpm 11 and later read); before 10.5, ${json} ` +
      '(a pnpm-workspace.yaml without "packages" fails there)'
    );
  }
  if ((compareSemver(pnpm.version, PNPM_WORKSPACE_SETTINGS_SINCE) ?? -1) >= 0) {
    return `for ${pnpm.evidence}, ${yaml} (pnpm 11 and later no longer read package.json's "pnpm" field)`;
  }
  return `for ${pnpm.evidence}, ${json} (pnpm before 10.5 reads no settings from pnpm-workspace.yaml)`;
}

/**
 * The package NAMES this project's own `package.json` declares directly
 * (`dependencies` + `devDependencies` + `optionalDependencies` +
 * `peerDependencies`) — used to tell a direct dependency apart from a
 * transitive one.
 *
 * **Not** `npm outdated --json`'s own `dependent` field: measured directly
 * against a real npm install, `dependent` for a TOP-LEVEL package is not
 * this project's `package.json` `name` at all — it read the enclosing
 * DIRECTORY's basename instead (`"npmoutdated"` for a project whose
 * `package.json` declared `"name": "x"`). Comparing that against
 * `package.json`'s own `name` field made every direct dependency look
 * transitive: the vulnerable package then got an `overrides` step
 * (`npm pkg set`, which only edits `package.json`) instead of a real
 * `npm install`, so `node_modules`/`package-lock.json` never actually
 * changed and the re-scan still found the same CVE — reproduced against a
 * genuine Trivy scan of a genuine `npm install`, not simulated.
 */
function readNpmDirectDependencies(projectPath: string): Set<string> {
  // Lowercased (fix round 2, item 10): a legacy package can have declared an
  // uppercase name in `package.json` before npm enforced lowercase package
  // names, and every comparison against this set must agree on case.
  const out = new Set<string>();
  try {
    const raw = readProjectTextOrUndefined(projectPath, 'package.json');
    if (raw === undefined) return out;
    const pkg = JSON.parse(raw) as Record<string, unknown>;
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      const deps = pkg[field];
      if (deps && typeof deps === 'object') {
        for (const name of Object.keys(deps as Record<string, unknown>)) out.add(name.toLowerCase());
      }
    }
  } catch {
    /* unreadable/unparseable — returns empty, and the call site treats an
     * empty set as "cannot tell", defaulting to a real npm install rather
     * than guessing transitive (see runNpmOutdated's own comment on why). */
  }
  return out;
}

/** One package the JS dependency tree resolves: its real-cased name (the
 *  LOCKFILE's spelling — fix round 3: `overrides[MiniMist]` for a package
 *  the lockfile spells `minimist` overrides nothing), every version resolved
 *  anywhere in the tree, and the top-level (`node_modules/<name>`) one. */
interface ResolvedPackage {
  name: string;
  versions: Set<string>;
  topLevel?: string;
}

/**
 * Every package the JS dependency tree ACTUALLY resolves — direct or
 * transitive — keyed by lowercased name, read from the manager's own
 * lockfile (`package-lock.json` / `npm-shrinkwrap.json` v1-v3,
 * `pnpm-lock.yaml`, `yarn.lock`) and, when that yields nothing, from
 * `node_modules/` itself (including pnpm's flat `.pnpm` store).
 *
 * **Why this exists**: `cves` (`Map<string, CveInfo>`) has NO ecosystem
 * column — a `django` (pip) or `laravel/framework` (composer) CVE sits in
 * the same table as an npm one, and only a package this function resolves is
 * ever claimed for npm (fix round 2, item 10).
 */
function readNpmResolvedPackages(
  projectPath: string,
  manager: NpmPackageManager['name'],
  lockDir: string = projectPath,
): Map<string, ResolvedPackage> {
  const out = new Map<string, ResolvedPackage>();
  const add = (name: string, version: string | undefined, topLevel = false): void => {
    const key = name.toLowerCase();
    let entry = out.get(key);
    if (!entry) {
      entry = { name, versions: new Set<string>() };
      out.set(key, entry);
    }
    if (version) {
      entry.versions.add(version);
      if (topLevel && entry.topLevel === undefined) entry.topLevel = version;
    }
  };
  // The lockfile lives at `lockDir` — the workspace root for a member.
  const readText = (file: string): string | undefined =>
    readProjectTextOrUndefined(lockDir, file, PROJECT_LOCKFILE_MAX_BYTES);

  if (manager === 'npm') {
    const raw = readText('package-lock.json') ?? readText('npm-shrinkwrap.json');
    if (raw !== undefined) {
      try {
        const lock = JSON.parse(raw) as Record<string, unknown>;
        const packages = lock['packages'];
        if (packages && typeof packages === 'object') {
          for (const [key, val] of Object.entries(packages as Record<string, unknown>)) {
            const m = /node_modules\/(@[^/]+\/[^/]+|[^/]+)$/.exec(key);
            if (!m?.[1]) continue;
            const version = val && typeof val === 'object' ? (val as Record<string, unknown>)['version'] : undefined;
            add(m[1], typeof version === 'string' ? version : undefined, key === `node_modules/${m[1]}`);
          }
        }
        const deps = lock['dependencies'];
        if (deps && typeof deps === 'object') collectLockV1Deps(deps as Record<string, unknown>, add, true);
      } catch {
        /* unparseable lockfile — node_modules below */
      }
    }
  } else if (manager === 'pnpm') {
    // v9 `  name@1.2.3:` / `  '@scope/name@1.2.3':`, v6 `  /name@1.2.3:`,
    // v5 `  /name/1.2.3:` — package keys at two-space indent; the version
    // stops before any `(peer@x)` suffix.
    for (const line of (readText('pnpm-lock.yaml') ?? '').split(/\r?\n/)) {
      const m = /^ {2}['"]?\/?((?:@[^/\s'"]+\/)?[^@/\s'"]+)[@/](\d[^:'"(\s]*)/.exec(line);
      if (m?.[1] && m[2]) add(m[1], m[2]);
    }
  } else {
    // yarn.lock (v1 and Berry): a column-0 header listing one or more
    // `name@range` descriptors, then an indented `version "x"` / `version: x`.
    let pending: string[] = [];
    for (const line of (readText('yarn.lock') ?? '').split(/\r?\n/)) {
      if (/^[^\s#].*:$/.test(line)) {
        pending = line
          .slice(0, -1)
          .split(',')
          .map((d) => d.trim().replace(/^"|"$/g, ''))
          .map((d) => {
            const at = d.indexOf('@', 1);
            return at > 0 ? d.slice(0, at) : '';
          })
          .filter((n) => n.length > 0 && !n.startsWith('__'));
        continue;
      }
      const v = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
      if (v?.[1]) {
        for (const name of pending) add(name, v[1]);
        pending = [];
      }
    }
  }

  if (out.size === 0) {
    for (const pkg of listNodeModulesPackages(projectPath)) add(pkg.name, pkg.version, pkg.topLevel);
  }
  return out;
}

function collectLockV1Deps(
  deps: Record<string, unknown>,
  add: (name: string, version: string | undefined, topLevel?: boolean) => void,
  topLevel: boolean,
): void {
  for (const [name, val] of Object.entries(deps)) {
    const rec = val && typeof val === 'object' ? (val as Record<string, unknown>) : undefined;
    const version = rec?.['version'];
    add(name, typeof version === 'string' ? version : undefined, topLevel);
    const nested = rec?.['dependencies'];
    if (nested && typeof nested === 'object') collectLockV1Deps(nested as Record<string, unknown>, add, false);
  }
}

/**
 * Every package `node_modules/` itself holds, with the version its own
 * `package.json` declares — the fallback when no lockfile says. Walks pnpm's
 * flat `.pnpm/<encoded>/node_modules/<realName>` store too (fix round 3):
 * pnpm's TOP-LEVEL `node_modules/<name>` entries are symlinks into `.pnpm/`,
 * and are followed — through links that stay inside the project only
 * (`projectPathKind`), so a `node_modules/<name>` linking out of it is
 * neither listed nor read. The store holds every installed package — direct
 * AND transitive — as a real directory.
 */
function listNodeModulesPackages(projectPath: string): Array<{ name: string; version?: string; topLevel: boolean }> {
  const out: Array<{ name: string; version?: string; topLevel: boolean }> = [];
  const nodeModulesDir = join(projectPath, 'node_modules');
  const isDir = (p: string): boolean => projectPathKind(projectPath, p) === 'directory';
  const push = (dir: string, name: string, topLevel: boolean): void => {
    let version: string | undefined;
    const pj = readProjectJson(projectPath, join(dir, name, 'package.json'));
    if (typeof pj === 'object' && pj !== null) {
      const v = (pj as Record<string, unknown>)['version'];
      if (typeof v === 'string') version = v;
    }
    out.push({ name, version, topLevel });
  };
  const collect = (dir: string, topLevel: boolean): void => {
    for (const { name } of listProjectDir(projectPath, dir)) {
      if (name.startsWith('.')) continue;
      if (!isDir(join(dir, name))) continue; // follows a pnpm top-level symlink that stays inside
      if (name.startsWith('@')) {
        for (const inner of listProjectDir(projectPath, join(dir, name))) {
          if (isDir(join(dir, name, inner.name))) push(dir, `${name}/${inner.name}`, topLevel);
        }
        continue;
      }
      push(dir, name, topLevel);
    }
  };
  collect(nodeModulesDir, true);
  for (const storeEntry of listProjectDir(projectPath, join(nodeModulesDir, '.pnpm'))) {
    collect(join(nodeModulesDir, '.pnpm', storeEntry.name, 'node_modules'), false);
  }
  return out;
}

function buildOverrideStep(input: {
  package_name: string;
  installed_version: string;
  latest_version: string;
  cve: CveInfo;
}): UpgradeStep {
  return {
    package_name: input.package_name,
    // A lock's version can be a URL (with credentials): said by the rule; the decisions above read the value as it was.
    installed_version: urlSaid(input.installed_version, { form: 'whole', ownName: input.package_name }),
    latest_version: input.latest_version,
    ecosystem: 'npm',
    classification: 'security',
    reason: `Active CVE (${input.cve.cveIds.join(', ')}) on a transitive dependency — pinned via npm overrides`,
    cve_ids: input.cve.cveIds,
    // Bracket notation (`overrides[name]`), never `overrides.name`: `npm pkg
    // set` interprets a DOT in a dotted key path as a nested-object
    // separator, so a package name that itself contains a dot (a real one:
    // `socket.io-parser`) would silently become `{overrides: {socket:
    // {"io-parser": ...}}}` instead of the flat key the real package name
    // is. Used unconditionally, not only when a dot is detected.
    //
    // UNQUOTED (fix round 3, item N1): `create_fix_pr`'s `fixpr/apply.ts`
    // splits `upgrade_command` on whitespace and runs it WITHOUT a shell, so
    // a quoted token is literal characters `npm pkg set` receives as part of
    // the argument — quoting it wrote `"'overrides": {"minimist": "1.2.6'"}`
    // while still reporting `applied: true`. `shell_command` carries the
    // shell-quoted form instead, for a human pasting this into a terminal.
    upgrade_command: `npm pkg set overrides[${input.package_name}]=${input.latest_version}`,
    shell_command: `npm pkg set 'overrides[${input.package_name}]=${input.latest_version}'`,
    // `npm pkg set` only rewrites package.json — the lockfile/node_modules
    // do not reflect the override until a plain reinstall re-resolves them.
    follow_up_command: 'npm install --ignore-scripts',
  };
}

/** What a package-manager run answers: its exit code and output, or why it did not run (`code`, `shortMessage`). */
interface PmResult {
  exitCode?: number;
  stdout?: unknown;
  stderr?: unknown;
  code?: unknown;
  shortMessage?: unknown;
}

/**
 * The environment of every package manager this tool starts: create_fix_pr's
 * when it is the caller (`fixpr/childEnv.ts`), else the same allowlist built
 * here (`fixpr/testCommandEnv.ts#packageManagerEnv`) — never this server's
 * whole environment. A repository's own configuration can make a package
 * manager expand a variable into a request (an `.npmrc`'s `${GITHUB_TOKEN}`)
 * and a .NET restore runs the project's MSBuild code, so no token or cloud
 * credential the server was started with reaches either; the variables the
 * user's own `~/.npmrc` names, and the package managers' own, still do.
 */
function pmEnv(): NodeJS.ProcessEnv {
  const pm = packageManagerEnvOptions();
  return 'env' in pm ? pm.env : packageManagerEnv();
}

/** The most a package manager may print: `go list -m -u -json all` on a large module graph is megabytes. */
const PM_OUTPUT_CAP_BYTES = 64 * 1024 * 1024;

/**
 * A package manager run in `cwd` — `npm outdated`, `go list -m`, `bundle
 * outdated`, `dotnet restore` … — through the runner (`runners/processRunner.ts`):
 * by its absolute path on the child's PATH, never the project directory it
 * runs in (`platform/binaryPath.ts`); hardened for git (`platform/gitSafety.ts`)
 * — each of them may run git itself (a git dependency, a VCS module, a
 * Bundler git source), and none of those gits may run a command the
 * project's own git configuration or hooks name; and with a timeout that
 * kills the whole tree and returns at the deadline (review 8, finding 4:
 * execa's own `timeout`, used here before, signalled `npm.cmd`'s `cmd.exe`
 * and then waited on the `node` it had started). In {@link pmEnv}, or `env`
 * when the caller names one. A repository whose configuration cannot be
 * read safely is not run: `code: 'git_config_refused'`, which
 * `describeExecFailure` reports.
 */
async function execPackageManager(
  command: string,
  args: string[],
  opts: { cwd: string; timeout: number; env?: NodeJS.ProcessEnv },
): Promise<PmResult> {
  const env: NodeJS.ProcessEnv = opts.env ?? pmEnv();
  const r = await runProcess({ command, args, cwd: opts.cwd, env, extendEnv: false, timeoutMs: opts.timeout, stdoutCapBytes: PM_OUTPUT_CAP_BYTES });
  if (r.notRun !== undefined) {
    return { code: r.notRun.code === 'not_found' ? 'ENOENT' : r.notRun.code, shortMessage: r.notRun.message, stdout: '', stderr: r.stderr };
  }
  if (r.outcome === 'timed_out') return { shortMessage: `timed out after ${opts.timeout} ms`, stdout: r.stdout, stderr: r.stderr };
  if (r.outcome === 'output_too_large') return { shortMessage: `printed more than ${PM_OUTPUT_CAP_BYTES} bytes`, stdout: '', stderr: r.stderr };
  return { ...(r.exitCode !== null ? { exitCode: r.exitCode } : {}), stdout: r.stdout, stderr: r.stderr };
}

/** What a run says about a runner that could not do its job: the command
 *  could not start at all (no exit code — not installed, not on PATH,
 *  refused, timed out), or it exited with a code outside `okCodes`. `null`
 *  when the exit code is one the caller treats as success. */
function describeExecFailure(
  label: string,
  result: { exitCode?: number; stderr?: unknown; code?: unknown; shortMessage?: unknown },
  okCodes: number[],
): { code: string; reason: string } | null {
  if (typeof result.exitCode === 'number') {
    if (okCodes.includes(result.exitCode)) return null;
    const stderr = typeof result.stderr === 'string' ? result.stderr : '';
    const first = stderr.split(/\r?\n/).map((l) => l.trim()).find((l) => l.length > 0);
    return { code: `exit_${result.exitCode}`, reason: `${label} exited ${result.exitCode}${first ? `: ${first}` : ''}` };
  }
  const code = typeof result.code === 'string' ? result.code : 'not_runnable';
  const why = typeof result.shortMessage === 'string' ? result.shortMessage : code;
  return { code: code === 'ENOENT' ? 'not_installed' : code, reason: `${label} could not be run (${why})` };
}

/**
 * pip branch (item 4). Previously this ran `pip list --outdated` /
 * (nominally) `pip install -U` — both against whatever Python interpreter
 * happens to be on the MCP host's own PATH, which is never this project's
 * environment and, for `pip install -U`, would upgrade the HOST's global
 * site-packages. Neither the host's installed-package list nor a live
 * registry query is used any more: this reads the project's OWN
 * `requirements*.txt` pins (`pkg==version`, the only specifier exact enough
 * to know an "installed" version without inspecting an environment) and
 * proposes a step only for a pin with an active CVE and a known SAFE fixed
 * version (never a downgrade — `minCleanVersionAbove`, same guard as the
 * npm branch, fix round 1 item 1).
 *
 * `upgrade_command` is deliberately NOT a real `pip`/`sed` invocation: there
 * is no cross-platform, shell-free, whitespace-only-tokenised command that
 * edits one line of a text file (`fixpr/apply.ts`'s own `toArgv` requires
 * exactly that — see its module comment). It names the file and the pin
 * change in a fixed, human-readable shape instead; a literal attempt to
 * execute it fails closed (unknown binary) rather than touching anything.
 * The AUTHORITATIVE target file is the structured `file` field on the step
 * (fix round 1, item 9) — a path can contain spaces, which the
 * whitespace-tokenised `upgrade_command` string cannot represent. Task 11
 * matches on the structured fields (`package_name`, `ecosystem`, `file`,
 * `installed_version`, `latest_version`, `cve_ids`) to perform the actual
 * edit, not on this string.
 *
 * **Every requirement mention with an active CVE that could not become a
 * step is reported in `unplanned`** (fix round 1, item 7) — a non-exact
 * specifier (`>=`, `~=`, …: no single installed version to compare
 * against), an unpinned bare name, or an exact pin whose CVE has no safe
 * fix version above it — never silently dropped.
 */
async function runPipPlan(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  const steps: UpgradeStep[] = [];
  const unplanned: UnplannedEntry[] = [];
  const handled = new Set<string>(); // lowercased names an actual manifest mentioned

  const considerMention = (file: string, mention: RequirementMention): void => {
    handled.add(mention.name.toLowerCase());
    const cve = cves.get(mention.name.toLowerCase());
    if (!cve) return; // no active CVE — nothing to plan or report
    if (mention.version === undefined) {
      unplanned.push({
        package_name: mention.name,
        ecosystem: 'pip',
        cve_ids: cve.cveIds,
        reason: mention.unplannableReason ?? 'could not determine a pinned version',
      });
      return;
    }
    const step = buildPipSecurityStep({ file, pin: { name: mention.name, version: mention.version }, cves });
    if (step) {
      steps.push(step);
    } else {
      unplanned.push({
        package_name: mention.name,
        ecosystem: 'pip',
        cve_ids: cve.cveIds,
        reason: `active CVE (${cve.cveIds.join(', ')}), but no fix version above the pinned ${mention.version} is known`,
      });
    }
  };

  for (const file of findPipRequirementsFiles(projectPath)) {
    for (const mention of parsePinnedRequirements(file.content)) considerMention(file.relPath, mention);
  }
  for (const mention of parsePyprojectPins(projectPath)) considerMention('pyproject.toml', mention);

  // Fix round 3, item #7: there is deliberately NO pass 2 here any more. The
  // fix round 2 shape swept the WHOLE `cves` map for anything npm's own
  // lockfile did not resolve and labelled every one of them `pip` ("likely
  // transitive") — but "not npm" does not mean "pip": the coordinator's own
  // probe showed a composer `laravel/framework` and a Go
  // `golang.org/x/net` both mislabelled `pip` by this exact sweep in a repo
  // that has pip present alongside them. `ecosystem: 'pip'` is now used ONLY
  // for a package this function's own parsing actually found a manifest
  // line for (`handled`, above) — every other CVE'd package, including a
  // genuinely transitive pip dependency this file never mentions by name,
  // falls through to `appendCatchAllUnplanned`'s generic `'unknown'` entry
  // in the top-level handler, which is the honest attribution: this
  // function has no evidence it is pip at all, only that it is not
  // something ELSE this project's runners could place either.
  return { steps, unplanned };
}

interface PinnedRequirement {
  name: string;
  version: string;
}

/** One package name found in a requirements file or pyproject.toml, whether
 *  or not it was an exact pin. `version` is set only for an exact `==` pin;
 *  otherwise `unplannableReason` says why no version could be determined —
 *  see `parsePinnedRequirements`'s own comment. */
interface RequirementMention {
  name: string;
  version?: string;
  unplannableReason?: string;
}

function buildPipSecurityStep(opts: {
  file: string;
  pin: PinnedRequirement;
  cves: Map<string, CveInfo>;
}): UpgradeStep | null {
  const cve = opts.cves.get(opts.pin.name.toLowerCase());
  if (!cve) return null;
  const target = minCleanVersionAbove(opts.pin.version, [cve.fixedVersion]);
  if (!target) return null;
  return {
    package_name: opts.pin.name,
    installed_version: opts.pin.version,
    latest_version: target,
    ecosystem: 'pip',
    classification: 'security',
    reason: `Active CVE (${cve.cveIds.join(', ')}) on the pinned version`,
    cve_ids: cve.cveIds,
    file: opts.file,
    upgrade_command: `pip-pin ${opts.file} ${opts.pin.name}==${target}`,
  };
}

/** The project's requirements files, by the one finder `deps_audit` uses (`deps/pipRequirements.ts`), read. */
function findPipRequirementsFiles(projectPath: string): Array<{ relPath: string; content: string }> {
  const out: Array<{ relPath: string; content: string }> = [];
  for (const relPath of findRequirementFiles(projectPath).files) {
    const content = readProjectTextOrUndefined(projectPath, relPath);
    if (content !== undefined) out.push({ relPath, content });
  }
  return out;
}

/**
 * Every package MENTION in a requirements file, read as pip reads it
 * (`deps/pipRequirements.ts#requirementMentions` — continuations, comments,
 * `--hash` options, extras and markers as pip-compile writes them) — exact
 * `==` pins with `version` set (the only specifier precise enough to name a
 * single "installed" version without inspecting an environment), and
 * range / unpinned mentions with `unplannableReason` set instead, so an
 * active CVE on one is reported in `unplanned` rather than silently dropped
 * (fix round 1, item 7).
 */
function parsePinnedRequirements(content: string): RequirementMention[] {
  return requirementMentions(content).map(planMention);
}

/**
 * One requirement as this planner sees it: an exact `==` pin, or why it
 * cannot be planned — a non-exact specifier (`>=`, `~=`, `===`, a wildcard),
 * or no specifier at all. Shared by the requirements files and pyproject's
 * `dependencies` array, so both get the same handling (fix round 2, item 7).
 */
function planMention(spec: RequirementSpec): RequirementMention {
  const version = spec.specifier.startsWith('===') ? undefined : exactPin(spec.specifier);
  if (version !== undefined) return { name: spec.name, version };
  if (spec.specifier === '') return { name: spec.name, unplannableReason: 'no version specifier — cannot determine an installed version' };
  const op = /^(~=|===|==|!=|<=|>=|<|>)/.exec(spec.specifier)?.[1] ?? spec.specifier;
  return {
    name: spec.name,
    unplannableReason: `non-exact specifier (${op}) — cannot determine a safe target without inspecting the installed environment`,
  };
}

/**
 * PEP 621 `[project] dependencies = ["pkg==1.2.3", "pkg[extra]>=1.0", …]` —
 * a regex scan, the same simplicity `licenseCompatibility.ts#detectProjectLicense`
 * already uses for this same file rather than adding a TOML parser
 * dependency for one array. Poetry's own `[tool.poetry.dependencies]` table
 * (`pkg = "1.2.3"`) is a different, non-PEP-621 shape and is out of scope
 * here.
 *
 * Scoped to the `[project]` TABLE specifically, not the whole file (fix
 * round 3, "cheap" item): `dependencies\s*=\s*\[` as a bare substring search
 * also matches INSIDE `dev-dependencies = [...]` — "dev-dependencies" ends
 * in "dependencies" — so a `[tool.uv] dev-dependencies = [...]` array
 * placed earlier in the file than `[project] dependencies = [...]` won the
 * old unscoped search outright, and the REAL PEP 621 dependency list was
 * never read at all. `extractProjectTableText` isolates the `[project]`
 * table's own text (from its header to the next `[section]` header or EOF)
 * first; `extractDependenciesArray` then searches only within that slice.
 *
 * Every element goes through `parseRequirementSpec` and `planMention` (fix round 2, item
 * 7): a range specifier (`django>=4.2`) and an extras pin
 * (`celery[redis]==5.3.0`) are now returned as proper `RequirementMention`s
 * — an exact pin with `version` set, or an unplannable one with a reason —
 * instead of the old exact-`==`-only regex silently dropping everything
 * else.
 */
function parsePyprojectPins(projectPath: string): RequirementMention[] {
  const out: RequirementMention[] = [];
  const raw = readProjectTextOrUndefined(projectPath, 'pyproject.toml');
  if (raw === undefined) return out;
  const projectTable = extractProjectTableText(raw);
  if (projectTable === null) return out; // no [project] table at all — nothing PEP 621 defines to read
  const block = extractDependenciesArray(projectTable);
  if (block === null) return out;
  const entryPattern = /["']([^"']*)["']/g;
  let m: RegExpExecArray | null;
  while ((m = entryPattern.exec(block)) !== null) {
    const spec = parseRequirementSpec(m[1] ?? '');
    if (spec !== null) out.push(planMention(spec));
  }
  return out;
}

/** The raw text of the `[project]` TOML table only — from its own header
 *  line to the next top-level `[...]` header (any table, including
 *  `[project.urls]` — TOML does not nest a table's OWN content under a
 *  dotted child header) or EOF. `null` when no bare `[project]` header
 *  exists at all. Matches only a header that is EXACTLY `[project]` on its
 *  own line, optionally followed by a TOML comment (`[project] # main`) —
 *  `[tool.project]` or `[project.optional-dependencies]` do not count as the
 *  table itself. */
function extractProjectTableText(raw: string): string | null {
  const header = /^[ \t]*\[project\][ \t]*(?:#[^\r\n]*)?$/m.exec(raw);
  if (!header) return null;
  const start = header.index + header[0].length;
  const rest = raw.slice(start);
  const nextHeader = /^[ \t]*\[/m.exec(rest);
  return nextHeader ? rest.slice(0, nextHeader.index) : rest;
}

/**
 * The raw text INSIDE `dependencies = [ ... ]`, depth-counting brackets
 * rather than matching up to the first `]` (fix round 2, item 7): the fix
 * round 1 regex `dependencies\s*=\s*\[([^\]]*)\]` stopped at the FIRST `]`
 * it saw, which an extras marker introduces well before the array's own
 * closing bracket — `["django>=4.2", "celery[redis]==5.3.0", "urllib3"]`
 * was truncated to `"django>=4.2", "celery[redis` (matching the
 * coordinator's own probe: `celery[redis]==5.3.0` and anything after it
 * silently vanished). Returns `null` when no `dependencies = [` is found,
 * or the array never closes (malformed TOML — nothing to parse either way).
 */
function extractDependenciesArray(raw: string): string | null {
  const startMatch = /dependencies\s*=\s*\[/i.exec(raw);
  if (!startMatch) return null;
  const start = startMatch.index + startMatch[0].length;
  let depth = 1;
  let i = start;
  for (; i < raw.length && depth > 0; i += 1) {
    const ch = raw[i];
    if (ch === '[') depth += 1;
    else if (ch === ']') depth -= 1;
  }
  if (depth !== 0) return null; // never closed — malformed, bail out rather than guess
  return raw.slice(start, i - 1);
}

/** Parses a runner's stdout as JSON, or records why it could not — an empty
 *  or unparseable listing is a runner failure, never "nothing is outdated". */
function parseRunnerJson(
  ecosystem: UpgradeStep['ecosystem'],
  label: string,
  stdout: unknown,
  failures: RunnerFailure[],
): unknown {
  const text = typeof stdout === 'string' ? stdout : '';
  if (text.trim().length === 0) {
    failures.push({ ecosystem, code: 'no_output', reason: `${label} printed nothing` });
    return undefined;
  }
  try {
    return JSON.parse(text);
  } catch {
    failures.push({ ecosystem, code: 'unparseable_output', reason: `${label} printed something that is not JSON` });
    return undefined;
  }
}

async function runComposerOutdated(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  // `--locked`: planned from composer.lock, not from vendor/ (Task 11 fix
  // round 2). create_fix_pr plans on a fresh checkout of HEAD, which has no
  // vendor/ — measured on Composer 2.10.2 there, plain `composer outdated`
  // prints `[]` with exit 0 ("No dependencies installed") and every Composer
  // step vanished; `--locked` lists the lock's packages with their latest.
  // It is also the right source: the lock is what the fix edits and what CI
  // installs from. `--no-plugins`: Composer activates the plugins a committed
  // vendor/ holds, which the repository's own `allow-plugins` lets run, on
  // every command — `outdated` included (measured: a plugin's `activate`
  // wrote its marker, test/e2e/depsUpdatePlanHostile.test.ts).
  const result = await execPackageManager('composer', ['outdated', '--locked', '--format=json', '--no-plugins'], {
    cwd: projectPath,
    timeout: 90_000,
  });
  const failures: RunnerFailure[] = [];
  const exitFailure = describeExecFailure('composer outdated --locked', result, [0]);
  if (exitFailure) return { steps: [], unplanned: [], failures: [{ ecosystem: 'composer', ...exitFailure }] };
  const stderr = typeof result.stderr === 'string' ? result.stderr : '';
  if (/No dependencies installed/i.test(stderr)) {
    return {
      steps: [],
      unplanned: [],
      failures: [{ ecosystem: 'composer', code: 'no_output', reason: `composer outdated listed nothing: ${stderr.trim().split(/\r?\n/)[0] ?? ''}` }],
    };
  }
  const parsed = parseRunnerJson('composer', 'composer outdated --locked --format=json', result.stdout, failures);
  const record = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  const installed = record?.['locked'] ?? record?.['installed'];
  if (!Array.isArray(installed)) {
    if (failures.length === 0) {
      failures.push({ ecosystem: 'composer', code: 'unparseable_output', reason: 'composer outdated --locked printed no "locked" list' });
    }
    return { steps: [], unplanned: [], failures };
  }
  const out: UpgradeStep[] = [];
  for (const row of installed) {
    const name =
      row && typeof row === 'object' && 'name' in row && typeof row['name'] === 'string'
        ? (row['name'] as string)
        : '';
    const version =
      row && typeof row === 'object' && 'version' in row && typeof row['version'] === 'string'
        ? (row['version'] as string)
        : '';
    const latest =
      row && typeof row === 'object' && 'latest' in row && typeof row['latest'] === 'string'
        ? (row['latest'] as string)
        : '';
    if (!name || !version || !latest || version === latest) continue;
    out.push(
      buildStep({
        package_name: name,
        installed_version: version,
        latest_version: latest,
        ecosystem: 'composer',
        cves,
        upgrade_command: `composer require ${name}:^${latest}`,
      }),
    );
  }
  return { steps: out, unplanned: [], failures };
}

/** The most of a `rust-toolchain` file read to look for a `path`. */
const RUST_TOOLCHAIN_MAX_BYTES = 64 * 1024;

/**
 * Why `cargo outdated` must not run on this project, or null.
 *
 * Cargo reads `.cargo/config.toml` (and the legacy `.cargo/config`) in the
 * directory it starts in and every one above, and cargo-outdated copies the
 * workspace root's into the temporary workspace it resolves in — so moving
 * the working directory does not escape it. A repository's own names
 * programs Cargo runs: `build.rustc` / `build.rustc-wrapper`, and an
 * `[alias]` that shadows the `outdated` subcommand itself (`outdated =
 * "run"` builds and runs the project). rustup reads `rust-toolchain.toml` (or
 * `rust-toolchain`) the same way, and a `path` there makes the `cargo` it
 * starts a binary at a path the repository chose; a channel name is a
 * toolchain rustup installs, and passes. create_fix_pr moves the Cargo
 * configuration out of its disposable checkouts; a user's project is never
 * moved, so with one present the runner does not run — the project's
 * directory and each above it up to the repository root (the project's
 * alone outside a repository: what lies above is the user's).
 */
function cargoConfigRefusal(projectPath: string): string | null {
  const top = gitRootAbove(projectPath) ?? projectPath;
  const named = (dir: string, name: string): string => toPosix(relative(projectPath, join(dir, name))) || name;
  for (let dir = projectPath; ; dir = dirname(dir)) {
    for (const name of ['.cargo/config.toml', '.cargo/config']) {
      if (presentInProject(dir, join(dir, ...name.split('/')))) {
        return (
          `not run: ${named(dir, name)} is the repository's own Cargo configuration, which can name a program ` +
          'cargo runs (build.rustc-wrapper, build.rustc, an alias for `outdated`) — run `cargo outdated` ' +
          'yourself where you trust it, or use create_fix_pr, which plans in a checkout with it set aside'
        );
      }
    }
    for (const name of ['rust-toolchain.toml', 'rust-toolchain']) {
      const read = readProjectText(dir, join(dir, name), RUST_TOOLCHAIN_MAX_BYTES);
      if (read.status === 'absent') continue;
      if (read.status === 'refused' || /^\s*path\s*=/m.test(read.text)) {
        return (
          `not run: ${named(dir, name)} ${read.status === 'refused' ? 'could not be read to check for' : 'names'} ` +
          'a toolchain `path`, which makes rustup run a cargo the repository chose — run `cargo outdated` ' +
          'yourself where you trust it'
        );
      }
    }
    if (dir === top || dirname(dir) === dir) return null;
  }
}

async function runCargoOutdated(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  const refused = cargoConfigRefusal(projectPath);
  if (refused !== null) {
    return { steps: [], unplanned: [], failures: [{ ecosystem: 'cargo', code: 'repository_cargo_config', reason: refused }] };
  }
  // Requires `cargo install cargo-outdated`.
  const result = await execPackageManager('cargo', ['outdated', '--format', 'json'], { cwd: projectPath, timeout: 90_000 });
  const failures: RunnerFailure[] = [];
  const exitFailure = describeExecFailure('cargo outdated (needs cargo-outdated)', result, [0]);
  if (exitFailure) return { steps: [], unplanned: [], failures: [{ ecosystem: 'cargo', ...exitFailure }] };
  const parsed = parseRunnerJson('cargo', 'cargo outdated --format json', result.stdout, failures);
  const dependencies = (parsed as { dependencies?: unknown[] } | undefined)?.dependencies;
  if (!Array.isArray(dependencies)) {
    if (failures.length === 0) {
      failures.push({ ecosystem: 'cargo', code: 'unparseable_output', reason: 'cargo outdated printed no "dependencies" list' });
    }
    return { steps: [], unplanned: [], failures };
  }
  const out: UpgradeStep[] = [];
  for (const row of dependencies) {
    if (!row || typeof row !== 'object') continue;
    const r = row as Record<string, unknown>;
    const name = typeof r['name'] === 'string' ? (r['name'] as string) : '';
    const project = typeof r['project'] === 'string' ? (r['project'] as string) : '';
    const latest = typeof r['latest'] === 'string' ? (r['latest'] as string) : '';
    if (!name || !project || !latest || project === latest) continue;
    out.push(
      buildStep({
        package_name: name,
        installed_version: project,
        latest_version: latest,
        ecosystem: 'cargo',
        cves,
        upgrade_command: `cargo update -p ${name} --precise ${latest}`,
      }),
    );
  }
  return { steps: out, unplanned: [], failures };
}

async function runGoOutdated(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  // `go list -m -u -json all` emits one JSON object per line.
  const result = await execPackageManager('go', ['list', '-m', '-u', '-json', 'all'], { cwd: projectPath, timeout: 90_000 });
  const exitFailure = describeExecFailure('go list -m -u -json all', result, [0]);
  if (exitFailure) return { steps: [], unplanned: [], failures: [{ ecosystem: 'go', ...exitFailure }] };
  const out: UpgradeStep[] = [];
  // Go emits a stream of JSON objects, not a JSON array. Concatenate and
  // split by `}\n{` boundaries.
  const lines = (typeof result.stdout === 'string' ? result.stdout : '').split(/(?<=\})\s*(?=\{)/);
  for (const chunk of lines) {
    let mod: { Path?: string; Version?: string; Update?: { Version?: string } } | null;
    try {
      mod = JSON.parse(chunk) as typeof mod;
    } catch {
      continue;
    }
    if (!mod) continue;
    if (!mod.Update || !mod.Path || !mod.Version) continue;
    const name = mod.Path;
    const installed = mod.Version;
    const latest = mod.Update.Version ?? '';
    if (!latest || installed === latest) continue;
    out.push(
      buildStep({
        package_name: name,
        installed_version: installed,
        latest_version: latest,
        ecosystem: 'go',
        cves,
        upgrade_command: `go get ${name}@${latest}`,
      }),
    );
  }
  return { steps: out, unplanned: [] };
}

/**
 * Ruby: never run. Every Bundler command — `bundle outdated` and `bundle
 * lock` alike — loads the Gemfile, which is Ruby code the repository wrote
 * (`runners/rubocopRun.ts` keeps RuboCop away from it for the same reason),
 * and nothing in this tool reads RubyGems' versions any other way. So the
 * plan has no Ruby step; a gem with an active CVE that Gemfile.lock resolves
 * is still reported, by the catch-all, beside this failure.
 */
function bundlerNotRun(): EcosystemPlan {
  return {
    steps: [],
    unplanned: [],
    failures: [{
      ecosystem: 'rubygems',
      code: 'gemfile_is_code',
      reason:
        'not run: `bundle outdated` evaluates the Gemfile, which is Ruby code the repository wrote — run ' +
        '`bundle outdated --parseable` yourself where you trust the Gemfile; the gems Gemfile.lock pins with ' +
        'an active CVE are listed in unplanned',
    }],
  };
}

/**
 * .NET: one `dotnet restore` + `dotnet list <target> package --outdated
 * --format json --no-restore` per target `findDotnetTargets` finds (a root
 * solution, else every project file) — the same targets and the same restore
 * plan `deps_audit` uses (`../deps/dotnetRestore.ts`, whose module comment
 * has the measured rules): `--locked-mode` on every restore, lock files found
 * from the solution/project list rather than a depth-limited walk, and a
 * restore that would create a lock file prevented or not run at all. A scan
 * must never modify the working tree.
 *
 * Restore ALWAYS runs first (fix round 3 — a stale-but-present `obj/` makes
 * `dotnet list --no-restore` report the OLD resolution with exit 0), and no
 * `requestedVersion` vs `resolvedVersion` comparison is made on the result:
 * after a fresh restore those legitimately differ for every floating (`2.*`),
 * range, two-part or not-on-the-feed reference, and one `Serilog 2.*` used to
 * empty the whole .NET plan.
 *
 * Every failed or refused target is a `runner_failures` entry carrying
 * NuGet's own code — `NU1004` (lock out of sync) reads differently from
 * `NU1101` (package not found) or `NU1301` (feed unreachable) — and the
 * catch-all names it for every CVE'd package declared in a `PackageReference`.
 */
async function runDotnetOutdated(
  projectPath: string,
  cves: Map<string, CveInfo>,
): Promise<EcosystemPlan> {
  const steps: UpgradeStep[] = [];
  const failures: RunnerFailure[] = [];
  for (const target of findDotnetTargets(projectPath)) {
    const rel = relative(projectPath, target) || target;
    const plan = planDotnetRestore(projectPath, target);
    if (plan.blocked) {
      failures.push({ ecosystem: 'dotnet', target: rel, code: plan.blocked.code, reason: plan.blocked.reason });
      continue;
    }
    const restore = await execPackageManager('dotnet', plan.args, { cwd: projectPath, timeout: 5 * 60_000 });
    const created = removeCreatedLockFiles(plan);
    if (created.length > 0) {
      failures.push({
        ecosystem: 'dotnet',
        target: rel,
        code: 'lock_file_would_be_created',
        reason:
          `restore created ${created.map((c) => relative(projectPath, c) || c).join(', ')} (a ` +
          'RestorePackagesWithLockFile opt-in this plan could not see) — deleted again; target not planned',
      });
      continue;
    }
    if (restore.exitCode !== 0) {
      const execFailure = describeExecFailure('dotnet restore', restore, [0]);
      const failure =
        restore.exitCode === undefined && execFailure
          ? execFailure
          : classifyRestoreFailure(
              typeof restore.stdout === 'string' ? restore.stdout : '',
              typeof restore.stderr === 'string' ? restore.stderr : '',
            );
      failures.push({ ecosystem: 'dotnet', target: rel, code: failure.code, reason: failure.reason });
      continue;
    }

    const r = await execPackageManager('dotnet', ['list', target, 'package', '--outdated', '--format', 'json', '--no-restore'], {
      cwd: projectPath,
      timeout: 90_000,
    });
    const listed = typeof r.stdout === 'string' ? r.stdout : '';
    // `--format json` is available on .NET 8+; on older SDKs we fall back to
    // parsing the human-readable text output (less precise but functional).
    if (r.exitCode === 0 && listed.trim().startsWith('{')) {
      steps.push(...parseDotnetJson(listed, cves));
      continue;
    }
    const fallback = await execPackageManager('dotnet', ['list', target, 'package', '--outdated', '--no-restore'], {
      cwd: projectPath,
      timeout: 90_000,
    });
    const text = typeof fallback.stdout === 'string' ? fallback.stdout : '';
    if (fallback.exitCode !== 0 || text.trim().length === 0) {
      failures.push({
        ecosystem: 'dotnet',
        target: rel,
        code: 'list_failed',
        reason: 'restored, but `dotnet list package --outdated` failed',
      });
      continue;
    }
    steps.push(...parseDotnetText(text, cves));
  }
  // A package referenced by several projects of one solution is listed once
  // per project; one step is enough.
  const seen = new Set<string>();
  const unique = steps.filter((s) => {
    const key = `${s.package_name.toLowerCase()}@${s.installed_version}->${s.latest_version}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { steps: unique, unplanned: [], failures };
}

function parseDotnetJson(raw: string, cves: Map<string, CveInfo>): UpgradeStep[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  const projects =
    (parsed as { projects?: Array<{ frameworks?: Array<{ topLevelPackages?: unknown[] }> }> })
      ?.projects;
  if (!Array.isArray(projects)) return [];
  const out: UpgradeStep[] = [];
  for (const proj of projects) {
    for (const fw of proj.frameworks ?? []) {
      for (const pkg of fw.topLevelPackages ?? []) {
        if (!pkg || typeof pkg !== 'object') continue;
        const p = pkg as Record<string, unknown>;
        const name = typeof p['id'] === 'string' ? (p['id'] as string) : '';
        const installed =
          typeof p['resolvedVersion'] === 'string' ? (p['resolvedVersion'] as string) : '';
        const latest =
          typeof p['latestVersion'] === 'string' ? (p['latestVersion'] as string) : '';
        if (!name || !installed || !latest || installed === latest) continue;
        out.push(
          buildStep({
            package_name: name,
            installed_version: installed,
            latest_version: latest,
            ecosystem: 'dotnet',
            cves,
            upgrade_command: `dotnet add package ${name} --version ${latest}`,
          }),
        );
      }
    }
  }
  return out;
}

function parseDotnetText(text: string, cves: Map<string, CveInfo>): UpgradeStep[] {
  // Lines look like:
  //   > Microsoft.AspNetCore.App   2.1.0    2.1.0    3.1.0
  // (package, requested, resolved, latest). We skip header lines.
  const out: UpgradeStep[] = [];
  for (const lineRaw of text.split(/\r?\n/)) {
    const line = lineRaw.trim();
    if (!line.startsWith('>')) continue;
    const parts = line.replace(/^>\s*/, '').split(/\s+/);
    if (parts.length < 4) continue;
    const [name, _requested, resolved, latest] = parts;
    if (!name || !resolved || !latest || resolved === latest) continue;
    out.push(
      buildStep({
        package_name: name,
        installed_version: resolved,
        latest_version: latest,
        ecosystem: 'dotnet',
        cves,
        upgrade_command: `dotnet add package ${name} --version ${latest}`,
      }),
    );
  }
  return out;
}

// ---------------------------------------------------------------------- classification

interface BuildStepInput {
  package_name: string;
  installed_version: string;
  latest_version: string;
  ecosystem: UpgradeStep['ecosystem'];
  cves: Map<string, CveInfo>;
  upgrade_command: string;
}

function buildStep(input: BuildStepInput): UpgradeStep {
  const semverKind = semverDiffKind(input.installed_version, input.latest_version);
  const cve = input.cves.get(input.package_name.toLowerCase());
  const classification: Classification = cve ? 'security' : (semverKind ?? 'major');
  const step: UpgradeStep = {
    package_name: input.package_name,
    installed_version: urlSaid(input.installed_version, { form: 'whole', ownName: input.package_name }),
    latest_version: input.latest_version,
    ecosystem: input.ecosystem,
    classification,
    upgrade_command: input.upgrade_command,
  };
  if (cve) {
    step.reason = `Active CVE (${cve.cveIds.join(', ')}) on installed version`;
    step.cve_ids = cve.cveIds;
  }
  return step;
}

function semverDiffKind(installed: string, latest: string): 'patch' | 'minor' | 'major' | null {
  const a = /^v?(\d+)\.(\d+)\.(\d+)/.exec(installed);
  const b = /^v?(\d+)\.(\d+)\.(\d+)/.exec(latest);
  if (!a || !b) return null;
  if (a[1] !== b[1]) return 'major';
  if (a[2] !== b[2]) return 'minor';
  if (a[3] !== b[3]) return 'patch';
  return null;
}

// ---------------------------------------------------------------------- ordering

function orderPlan(plan: UpgradeStep[], prefer: Classification): UpgradeStep[] {
  const order: Record<Classification, number> = {
    security: 0,
    patch: 1,
    minor: 2,
    major: 3,
  };
  // Move `prefer` to rank 0 if it isn't security already.
  if (prefer !== 'security') order[prefer] = -1;
  return [...plan].sort(
    (a, b) =>
      order[a.classification] - order[b.classification] ||
      a.package_name.localeCompare(b.package_name),
  );
}

function summarize(plan: UpgradeStep[]): Summary {
  const by_classification: Record<Classification, number> = {
    security: 0,
    patch: 0,
    minor: 0,
    major: 0,
  };
  for (const s of plan) by_classification[s.classification] += 1;
  return {
    total: plan.length,
    by_classification,
    has_security_updates: by_classification.security > 0,
  };
}
