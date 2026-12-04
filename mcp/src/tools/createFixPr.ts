/**
 * `create_fix_pr` — orchestrates Tasks 1–6 into the tool that applies fixes
 * the scanners themselves already produced, proves them, and opens a pull
 * request (the design of record).
 *
 * Flow: resolve the project path → refuse if not a git repository → read the
 * project's open findings → ask `deps_update_plan` for upgrade steps (when
 * `sources` includes `'deps'`) → `buildGroups` → `selectGroups` → for every
 * SELECTED group: create an isolated worktree, apply the group's fix,
 * re-scan inside the worktree, judge the scan and test differentials, and —
 * only when the fix verifies AND `apply` is true — open a pull request.
 *
 * **A group may take more than one round (3.11.0, `fixpr/raise.ts`).** The
 * plan installs the minimum version that clears the active advisories; when
 * that version has an advisory of its own, the scan differential fails on
 * the new finding — which names the version that clears it. The plan is then
 * made again with that version (`ToolCallMeta.extraFixedVersions`, never a
 * tool parameter) and the group runs again in a fresh worktree of the base
 * commit: at most two raises, never across a major, the same group hash and
 * branch. The answer is the last round's, `commands` every round's, and
 * `raised` what was lifted and why. The project's tests run only on the tree
 * that passed the scan differential (`verify.ts#testsAfterScan`).
 *
 * **`apply` defaults to `false`, and that is the whole safety story** (design
 * §6). Everything expensive and everything verifiable still runs — the
 * worktree is created, the fix is applied, both differentials execute. What
 * sits behind the flag is only what leaves the machine: commit, push, and
 * `gh pr create`. That gate is enforced in exactly one place below (the
 * `if (!apply)` short-circuit before `openPr` is ever called) and nowhere
 * else, so it cannot be bypassed by a path that forgets to check it.
 *
 * **`local_branch: true` is the delivery that stays on the machine.** Its own
 * argument, never with `apply` (both is refused before anything runs): the
 * worktree is made ON the group's branch, and a verified fix is committed
 * there (`pr.ts#commitFix` — the same scope and real-change checks as the
 * pull request's commit) and the branch kept; nothing is pushed and `gh` is
 * never started — not even to ask about a branch that already exists, which
 * stops the group (`local_branch_exists`) before any worktree. The merge is
 * the user's. `GUARDIAN_PULL_REQUESTS=off` (`fixpr/policy.ts`) refuses
 * `apply: true` before anything runs and leaves this delivery as it is.
 *
 * **The worktree is removed on every path, including every failure path.**
 * Each selected group gets its own worktree (branched fresh from committed
 * HEAD) and its own `try { … } finally { await worktree.remove(); }` — a
 * failure in one group's worktree creation, fix application, re-scan, or PR
 * step never leaves that group's worktree registered, and never prevents the
 * remaining selected groups from being attempted.
 *
 * **A failed verification is `ok: true` with a verdict, not a `DomainError`.**
 * The only precondition that fails the WHOLE call is not being inside a git
 * repository at all — nothing downstream is meaningful without one, and nothing
 * has been created yet at that point. Every other failure this design
 * enumerates (the design of record's items 2–8: no `gh`, worktree creation failed, the fix
 * command failed, the scan differential failed, the fix broke the tests, push
 * failed, `gh pr create` failed) happens PER GROUP, inside a per-group
 * worktree that is always cleaned up, and is reported as that group's own
 * result rather than aborting sibling groups that may have already succeeded
 * or may yet succeed. `gh` missing is not special-cased here at all: `openPr`
 * (Task 6) already refuses cleanly when it cannot determine PR existence —
 * exactly what happens when `gh` is not on PATH — and that refusal surfaces
 * as this group's own `pr.status === 'refused'`.
 *
 * **`GroupResult.outcome` is structural, not prose (task-7-review.md I6).**
 * `note` is still always populated, for a human, but nothing that decides
 * "did this group's infrastructure break, or did we choose not to publish"
 * should have to string-match it — `outcome` names exactly which of those
 * happened. `'worktree_failed'` was reserved as a top-level `DomainErrorCode`
 * by Task 1 for this feature and was never emitted there; deleted from
 * `DOMAIN_ERROR_CODES` (`../types.js`) rather than left dead, since the
 * per-group shape this whole file settled on (confirmed correct on review)
 * has no top-level use for it, and the string now names a `GroupOutcome`
 * instead — the same failure, reported where it actually happens.
 *
 * **The local branch is deleted whenever nothing keeps it meaningful
 * (task-7-review.md C2).** `git worktree remove` never deletes the branch a
 * worktree was checked out on (confirmed by `pr.ts`'s own `push_failed`/
 * `create_failed` messages, which rely on exactly that). Left alone, EVERY
 * run that does not end in a created PR — not just a dry run — leaves a
 * stray branch behind: the design of record's "not a branch" violated literally, and a
 * later call for the SAME group collides on that branch name in
 * `createWorktree`, before `prExists`'s own idempotency check is ever
 * reached. `deleteLocalBranch` (`../fixpr/pr.js`) runs in the same `finally`
 * as the worktree teardown, for every outcome except the three where
 * `pr.ts`'s own module comment already documents the branch surviving on
 * purpose: `created` (now the PR's branch), `push_failed` and `create_failed`
 * (a human may need to find it by hand).
 *
 * **That collision is unavoidable, by design, for those same three outcomes
 * (final review, 2026-08-16-create-fix-pr, finding I1).** C2 only deletes the
 * branch when nothing keeps it meaningful — `created`, `push_failed` and
 * `create_failed` keep it ON PURPOSE, so a repeat run for the SAME group
 * always hits exactly the collision the paragraph above describes: for the
 * entire life of an open pull request, every re-run's `createWorktree` fails
 * before `prExists` is ever reached, and — unfixed — reported that as
 * `worktree_failed`, structurally indistinguishable from a genuine
 * infrastructure break. `processGroup` below now calls `prExists` itself the
 * moment `createWorktree` fails, and reports a genuine hit as `pr_exists`
 * (`pr.ts#existsOutcome`) — the outcome `openPr`'s own check would have
 * produced had the collision not kept it from running at all. This runs
 * whether or not `apply` is true: the branch collision, and hence whether a
 * PR already exists for it, does not depend on this run's own `apply` value,
 * and `prExists` performs only the same read `openPr` would eventually have
 * made anyway on an `apply: true` repeat — never a write, so it does not
 * compromise the design of record's actual boundary, which is stated in terms of what
 * "leaves the machine" (commit, push, `gh pr create`), not in terms of `gh`
 * being touched at all.
 *
 * **Nothing is filtered silently (`filtered` / `filtered_reason`).** The
 * default `severity_min` is `high`, and the 1.9.0 audit took the `ERROR`
 * tier — the only Semgrep tier the parser maps to `high` — from 20 rules of
 * 34 to 4 of 58. A default run against a project whose findings all come
 * from the local packs therefore selects nothing, and used to say so only by
 * returning `groups: []`, indistinguishable from a project with nothing to
 * fix. The floor is not the bug and has NOT been lowered: `floating-mutation`
 * matches on a method name alone and cannot tell `repo.save()` from Canvas
 * 2D's `ctx.save()`, so a lower default would open pull requests rewriting
 * code that was never wrong. What was missing was the account of what the
 * floor (and the other two gates) removed, which `fixpr/exclusions.ts` now
 * produces — reported whenever ANYTHING was excluded, not only when
 * everything was: a run that fixes 2 of 42 is nearly as opaque as one that
 * fixes 0.
 *
 * **Task 11 (2026-09-25 review) — what a run touches, and what proves it.**
 *
 *   - A DRY RUN CHANGES NOTHING OUTSIDE ITS WORKTREE. Its worktree is
 *     detached (no branch written to the user's refs); the failing-test
 *     comparison runs in a second, disposable tree of the base commit, never
 *     in the user's own working tree (`judgeTests`' `baseTree`); a pip fix
 *     edits the pin inside the worktree, never `pip install` on the host;
 *     every npm install runs with `--ignore-scripts`; and the verification
 *     scans' rows are deleted once read.
 *   - "Before" and "after" come from the SAME tool and rule packs: each
 *     target is re-scanned by the tool that produced it (`fixpr/rescan.ts`:
 *     `scan_sast` with its `local_only`, `bug_hunt` with its language packs,
 *     `deps_audit` / `scan_deps`), with the original project's rule
 *     configuration (`ToolCallMeta.originProjectPath`), against the findings
 *     of the scans that produced the targets — the project-scoped open set
 *     (Task 8), not "the latest scan of any type". A finding nothing can
 *     re-scan that way is no candidate.
 *   - The Semgrep fix applies ONLY the target rules (`fixpr/semgrepFix.ts`),
 *     with metrics off; a dependency finding is paired with its upgrade step
 *     by its structured package, never by words in its advisory.
 */

import { readProjectTextOrUndefined } from '../platform/projectFs.js';
import { rmSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { z } from 'zod';
import type { PluginContext } from '../context.js';
import { applyGroup, type ApplyResult } from '../fixpr/apply.js';
import {
  buildGroups,
  DEP_SCANNER_TOOLS,
  findingEcosystem,
  rankCandidates,
  selectGroups,
  type Exploitability,
} from '../fixpr/candidates.js';
import { describeExclusions, summariseExclusions } from '../fixpr/exclusions.js';
import {
  branchName,
  commitFix,
  deleteLocalBranch,
  existsOutcome,
  localOutcomeOf,
  openPr,
  prExists,
  type LocalOutcome,
  type PrOutcome,
} from '../fixpr/pr.js';
import { PULL_REQUESTS_ENV, pullRequestsOff } from '../fixpr/policy.js';
import { disposeSemgrepFixPlan, planSemgrepFix, type SemgrepFixPlan, type SemgrepFixSource } from '../fixpr/semgrepFix.js';
import { deriveTestCommand, TEST_MANIFESTS, type DerivedTestCommand } from '../fixpr/testCommand.js';
import { prepareTestEnvironment } from '../fixpr/testEnv.js';
import { commitScopeFor } from '../fixpr/commitScope.js';
import { withPackageManagerEnv } from '../fixpr/childEnv.js';
import {
  composerChoosesRepository,
  installRefusal,
  checkNpmSources,
  npmSourcesRefusal,
  setAsidePackageConfig,
  type SetAside,
} from '../fixpr/repoPackageConfig.js';
import { packageManagerEnv } from '../fixpr/testCommandEnv.js';
import { projectTreeState } from '../fixpr/treeState.js';
import { describeRaised, describeStop, verifyWithRaises } from '../fixpr/raise.js';
import { rescanOriginOf, scannerNotVerified, type RescanOrigin } from '../fixpr/rescan.js';
import type { FixGroup, FixSource, Raised, ScanVerdict, TestVerdict, UpgradeStep } from '../fixpr/types.js';
import { judgeScan, judgeTests, mayOpenPr, testsAfterScan, type BaseTreeProvider } from '../fixpr/verify.js';
import { createWorktree } from '../fixpr/worktree.js';
import { openSetForProject, type OpenFinding } from '../history/openSet.js';
import { enrichCveIntel } from '../intel/enrich.js';
import { findingCveIds } from '../intel/rank.js';
import { runProcess } from '../runners/processRunner.js';
import { GIT_COMMAND } from '../platform/gitSafety.js';
import { planSemgrepConfigs } from '../runners/semgrepConfigs.js';
import { ProjectPath, SeverityMin } from '../schemas.js';
import { passes } from '../severity/filter.js';
import { deleteScans } from '../storage/maintenance.js';
import type { DomainError, Finding, Severity, ToolResult } from '../types.js';
import { bugHuntLocalConfigs } from './bugHunt.js';
import { isGitRepo } from './gitState.js';
import { defineTool, registerToolModule, type ToolCallMeta, type ToolInput, TOOLS } from './index.js';
import { toolProjectPath } from './projectArg.js';
import { gitKeysSaid } from '../redaction/urlSaid.js';

const DEFAULT_SOURCES: readonly FixSource[] = ['deps', 'semgrep'];
const DEFAULT_SEVERITY_MIN: Severity = 'high';
const DEFAULT_MAX_PRS = 3;

/**
 * Structural counterpart to `note` (task-7-review.md I6) — every return
 * path in `processGroup` sets exactly one of these, and each one maps
 * 1:1 to a specific stage/result rather than being inferred from which of
 * `scan`/`tests`/`pr` happen to be null.
 */
type GroupOutcome =
  | 'worktree_failed'
  | 'apply_failed'
  | 'verification_failed'
  | 'not_verified'
  | 'verified_dry_run'
  | 'pr_created'
  | 'pr_exists'
  | 'pr_refused'
  | 'pr_no_changes'
  | 'pr_push_failed'
  | 'pr_create_failed'
  /** `local_branch: true`: the fix is committed on its branch in the user's repository, nothing pushed. */
  | 'committed_locally'
  /**
   * A branch of the group's name already exists locally — a fix an earlier
   * run committed or kept. Nothing was applied, no worktree was made, and the
   * branch is left as it is: it is not this run's.
   */
  | 'local_branch_exists'
  | 'local_no_changes'
  | 'local_refused'
  | 'local_commit_failed'
  | 'internal_error'
  /**
   * Not attempted: the project's own configuration chooses a package source
   * dev-guardian does not install from — a Python requirement that is not a
   * plain one it has read (`deps/pipRequirements.ts`), an npm dependency on a
   * network path, a Composer repository.
   */
  | 'refused'
  /** The host cancelled the call before this group started. */
  | 'cancelled';

/** `PrOutcome.status` → `GroupOutcome`, once `openPr` has actually been
 *  called. A plain `Record`, not a switch: exhaustiveness is enforced by
 *  `PrOutcome['status']` being a closed union, so a status this map does not
 *  cover is a compile error here, not a silent `undefined` at runtime. */
const PR_STATUS_OUTCOME: Record<PrOutcome['status'], GroupOutcome> = {
  created: 'pr_created',
  exists: 'pr_exists',
  refused: 'pr_refused',
  no_changes: 'pr_no_changes',
  push_failed: 'pr_push_failed',
  create_failed: 'pr_create_failed',
};

/** `LocalOutcome.status` → `GroupOutcome`, as `PR_STATUS_OUTCOME` for the local delivery. */
const LOCAL_STATUS_OUTCOME: Record<LocalOutcome['status'], GroupOutcome> = {
  committed: 'committed_locally',
  no_changes: 'local_no_changes',
  refused: 'local_refused',
  commit_failed: 'local_commit_failed',
};

/** The three `PrOutcome.status` values `pr.ts` documents the local branch
 *  surviving for on purpose — see this module's own comment (C2). Every
 *  other outcome (including never reaching `openPr` at all) deletes it. The
 *  local delivery keeps its branch only when the commit landed. */
const KEEPS_BRANCH: ReadonlySet<PrOutcome['status']> = new Set([
  'created', 'push_failed', 'create_failed',
]);

/** The per-group outcome. `scan`/`tests`/`pr` are null exactly when that
 *  stage never ran — a failure upstream, or (for `pr`) a verification that
 *  did not pass, or `apply: false`. `note` is always populated: a one-line,
 *  human-readable account of what happened. `outcome` is its structural
 *  counterpart — see the module comment (I6) — never left to be inferred
 *  from which fields are null or by string-matching `note`. */
interface GroupResult {
  key: string;
  source: FixSource;
  severity: Severity;
  /** Deterministic — see `pr.ts#branchName`. Computable even when nothing
   *  downstream ran, so a repeat call with `apply: true` can be told in
   *  advance what branch it would use. */
  branch: string;
  findings: Finding[];
  commands: string[];
  outcome: GroupOutcome;
  scan: ScanVerdict | null;
  tests: TestVerdict | null;
  pr: PrOutcome | null;
  /** The local delivery's commit (`local_branch: true`), once a verified fix reached it; `pr` is then null. */
  local?: LocalOutcome;
  note: string;
  /**
   * Packages whose target was raised above the first plan's, and verified
   * there: the minimum version had an advisory of its own (`fixpr/raise.ts`).
   * Present only on a verified group that was raised; `commands` then holds
   * every round's, in the order they ran.
   */
  raised?: Raised[];
  /**
   * The repository's own package-manager configuration moved out of the
   * worktree while the fix was applied, verified and tested — put back
   * before anything was committed. Absent when there was none.
   */
  package_config_set_aside?: string[];
  /**
   * Keys of the repository's own git configuration that were NOT applied to
   * the worktree's checkout, commit or push (`platform/gitSafety.ts`): a
   * filter driver, a hook path, an ssh command, a credential helper … — no
   * command a scanned repository's git configuration names is ever run. A
   * filter driver's `smudge` here means the fix was applied to, and
   * committed as, the content stored in git. Absent when there was none.
   */
  git_config_not_applied?: string[];
}

const inputSchema = {
  project_path: ProjectPath,
  // .describe() override, not the shared SeverityMin as-is (M8): that
  // schema's own description says "Default: include all", correct for
  // every OTHER tool that uses it (no zod .default(), so the description
  // is the only place the default is stated) but wrong for this tool,
  // whose actual default is 'high' (DEFAULT_SEVERITY_MIN below). Reusing
  // the shared schema is still right — .describe() returns a new instance
  // rather than mutating the shared one, so every other caller keeps
  // seeing "include all".
  severity_min: SeverityMin.describe(
    'Lowest severity to fix. Default high.',
  ),
  sources: z
    .array(z.enum(['deps', 'semgrep']))
    .optional()
    .describe("Which fix sources to consider. Default: both ('deps' and 'semgrep')."),
  max_prs: z
    .number()
    .int()
    .min(1)
    .max(10)
    .optional()
    .describe(
      'Fixes per run, highest severity first; the rest in `deferred`. Default 3.',
    ),
  // Its own argument, never a value of `apply`: a host's rule that denies
  // `apply: true` (a user's PreToolUse hook) lets this through unchanged.
  local_branch: z
    .boolean()
    .optional()
    .describe(
      'true: commit each verified fix to a local branch dev-guardian/fix-…; never pushes. Not with apply.',
    ),
  apply: z
    .boolean()
    .optional()
    .describe(
      'true: commit, push, open the PRs; a dry run still runs the test command. Not with local_branch.',
    ),
};

const tool = defineTool({
  name: 'create_fix_pr',
  title: 'Apply verified scanner fixes',
  description:
    "Apply scanner-made fixes — deps_update_plan upgrades, the rules' own Semgrep autofixes — in a " +
    'disposable worktree, verify them by re-running the scan and a test differential, then commit each ' +
    'to a local branch (local_branch) or open a pull request (apply). Default: a dry run, which still ' +
    "runs the project's own test command — the project's code, run as you. The repo's .npmrc/.yarnrc and like " +
    'configs are set aside; a non-plain pip requirement, an npm network path or a Composer repository ' +
    'refuses the fix. `raised`: a version above a fix with its own advisory. `filtered` explains the rest.',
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

  const apply = inp.apply === true;
  const local = inp.local_branch === true;
  // Both refusals come before the git check, the open set, the plan or any
  // worktree: nothing has run when they answer.
  if (apply && local) {
    return failDomain(
      'invalid_input',
      'apply opens a pull request and local_branch commits locally without pushing — pass one of them.',
    );
  }
  // Read on every call (`fixpr/policy.ts`).
  const pullRequestsOffBy = pullRequestsOff();
  if (apply && pullRequestsOffBy !== null) {
    const { apply: _refused, ...rest } = inp;
    return {
      ok: false,
      error: {
        code: 'policy_refused',
        message:
          `Pull requests are off for this user (${PULL_REQUESTS_ENV}=${pullRequestsOffBy}): nothing was applied. ` +
          'Commit the verified fixes to local branches instead (local_branch: true), then merge them yourself.',
        // The whole call to make instead, so it reads the same merged over the refused call or on its own.
        retry_with: { ...rest, apply: false, local_branch: true },
      },
    };
  }

  if (!(await isGitRepo(projectPath))) {
    return failDomain('not_a_git_repo', `'${projectPath}' is not inside a git working tree.`);
  }

  const severityMin = inp.severity_min ?? DEFAULT_SEVERITY_MIN;
  // `??`, not `||`: an explicit empty array is a deliberate "consider
  // nothing" and must not be silently reinterpreted as "use the default".
  const sources = inp.sources ?? DEFAULT_SOURCES;
  const maxPrs = inp.max_prs ?? DEFAULT_MAX_PRS;

  // The project's open set (Task 8): every state scan type's newest usable
  // scan of THIS project, suppressions applied — each finding carrying the
  // scan it was read from, which is what decides how it is re-verified.
  const openSet = openSetForProject(ctx.storage, projectPath);
  const allFindings: OpenFinding[] = openSet.findings;
  const scansById = new Map(openSet.scans.map((s) => [s.scan_id, s]));
  const origins = new Map<string, RescanOrigin>();
  for (const f of allFindings) {
    const scan = scansById.get(f.scan_id) ?? ctx.storage.scans.getById(f.scan_id);
    const origin = scan === null || scan === undefined ? null : rescanOriginOf(f, scan);
    if (origin !== null) origins.set(f.fingerprint, origin);
  }
  // Where the project sits in its repository (a worktree is a checkout of the
  // whole repository), and which of its files differ from HEAD: a finding in
  // such a file came from the working tree while the fix and its re-scan run
  // on HEAD — no verdict about it would mean anything (Task 11 fix round 1).
  const tree = await projectTreeState(projectPath);
  if (!tree.ok) return failDomain('not_a_git_repo', tree.reason);
  const uncommitted = (f: Finding): boolean =>
    f.file_path !== undefined && f.file_path.length > 0 && tree.dirty.has(tree.prefix + projectRelative(projectPath, f.file_path));
  // A finding no tool can re-scan with the packs that produced it, or one in
  // an uncommitted file, is not a candidate: its fix could never be verified.
  const verifiable = (f: Finding): boolean => origins.has(f.fingerprint) && !uncommitted(f);

  // The plan is only worth its disposable worktree when some finding could
  // take a step from it.
  const needsPlan =
    sources.includes('deps') &&
    allFindings.some(
      (f) => DEP_SCANNER_TOOLS.includes(f.tool) && f.fix_available && passes(f.severity, severityMin) && verifiable(f),
    );
  const plan = needsPlan
    ? await fetchUpgradeSteps(projectPath, tree.prefix, ctx, callMeta)
    : { steps: [], error: null, runnerFailures: [] };
  // A dependency finding whose ecosystem the plan could not cover is not
  // "no fix source" — nobody knows (Task 11 fix round 2).
  const failedEcosystems = new Set(plan.runnerFailures.map((f) => f.ecosystem));
  const planFailed = (f: Finding): boolean => {
    if (!needsPlan || !DEP_SCANNER_TOOLS.includes(f.tool)) return false;
    if (plan.error !== null) return true;
    const ecosystem = findingEcosystem(f);
    return ecosystem !== null && failedEcosystems.has(ecosystem);
  };

  const groups = buildGroups({
    findings: allFindings,
    upgradeSteps: plan.steps,
    sources,
    severityMin,
    rescannable: verifiable,
  });
  // Every open finding this run did NOT turn into a candidate, and why —
  // computed from `groups`, i.e. BEFORE `max_prs` defers any of them, so the
  // two "not acted on" reports stay disjoint: `filtered` is about findings
  // that never became candidates, `deferred` about candidate groups the cap
  // held back. See `fixpr/exclusions.ts` for why silence here was a defect.
  const filtered = summariseExclusions({ findings: allFindings, groups, severityMin, uncommitted, planFailed });
  const filtered_reason = describeExclusions(filtered, severityMin, sources);
  // Which fixes are attempted first (Task 24, item 5): within a severity
  // band, a CISA KEV-listed CVE, then a higher FIRST EPSS score — which
  // groups the `max_prs` cap keeps, and the order a group's fixes are applied
  // in (`applyGroup` stops at the first that fails). Intel is cached 24h and
  // offline-safe (`GUARDIAN_OFFLINE=1`); an unmeasured CVE changes nothing.
  const exploitability = await exploitabilityOf(groups, allFindings, ctx, callMeta);
  const { selected, deferred, deferred_reason } = selectGroups(
    groups.map((group) => rankCandidates(group, exploitability)),
    maxPrs,
    exploitability,
  );

  const results: GroupResult[] = [];
  let cancelled = false;
  for (const group of selected) {
    // Checked before each group: once the host cancels, no further worktree
    // is created and no further fix is applied. The group in flight when the
    // cancel arrived has already stopped (its re-scan shares the signal) and
    // cleaned up in processGroup's own `finally`; the rest are reported, not
    // dropped — groups before the cancel may already have opened a PR.
    if (callMeta?.signal?.aborted === true) {
      cancelled = true;
      results.push({
        key: group.key,
        source: group.source,
        severity: group.severity,
        branch: branchName(group.source, group.key, group.hash),
        findings: findingsForGroup(allFindings, group),
        commands: [],
        outcome: 'cancelled',
        scan: null,
        tests: null,
        pr: null,
        note: 'cancelled: the host cancelled this call before this group started — no worktree was created and nothing was applied',
      });
      continue;
    }
    try {
      // A round is one `processGroup` — a fresh worktree of the base commit,
      // the group's steps, the re-scan, the verdicts. Usually there is one.
      // When the version a round applied brings an advisory of its own, with
      // a fixed version, the plan is made again knowing it and the group is
      // run again from the base (`fixpr/raise.ts`): the answer is the last
      // round's, and its commands are every round's.
      let commands: string[] = [];
      const cycle = await verifyWithRaises({
        group,
        runRound: async (current, trying) => {
          let after: readonly Finding[] = [];
          const result = await processGroup({
            group: current, allFindings, origins, projectPath, prefix: tree.prefix, apply, local,
            pullRequestsOff: pullRequestsOffBy !== null, ctx, callMeta,
            earlierCommands: commands,
            trying,
            onRescan: (found) => { after = found; },
          });
          commands = result.commands;
          return { result, verdict: result.scan, after };
        },
        replan: async (extra) => {
          const again = await fetchUpgradeSteps(projectPath, tree.prefix, ctx, callMeta, extra);
          if (again.error !== null) return { failed: again.error };
          const failure = again.runnerFailures.find((f) => f.ecosystem === group.key);
          if (failure !== undefined) return { failed: `${failure.ecosystem}: ${failure.reason}` };
          const same = buildGroups({ findings: allFindings, upgradeSteps: again.steps, sources, severityMin, rescannable: verifiable })
            .find((g) => g.source === group.source && g.key === group.key);
          return same === undefined ? { failed: `the new plan has no ${group.key} steps for these findings` } : rankCandidates(same, exploitability);
        },
      });
      results.push({ ...cycle.result, note: `${cycle.result.note}${describeStop(cycle, cycle.result.scan !== null)}` });
    } catch (e) {
      // Every ANTICIPATED failure mode (worktree creation, apply, re-scan,
      // push, gh pr create) is reported by processGroup as a normal return,
      // not a throw — see its own `finally`. This catch exists only for a
      // genuinely unexpected exception, and its purpose is narrow: that
      // group's own worktree is already gone (processGroup's `finally` ran
      // before this exception reached here, whatever raised it), and a bug
      // isolated to one group must not also cost the report on every OTHER
      // selected group, some of which may already have succeeded or may
      // yet succeed.
      results.push({
        key: group.key,
        source: group.source,
        severity: group.severity,
        branch: branchName(group.source, group.key, group.hash),
        findings: findingsForGroup(allFindings, group),
        commands: [],
        outcome: 'internal_error',
        scan: null,
        tests: null,
        pr: null,
        note: `internal_error: unexpected failure while processing this group — ${errorMessage(e)}`,
      });
    }
  }

  return {
    ok: true,
    applied: apply,
    ...(local ? { local_branch: true } : {}),
    project_path: projectPath,
    severity_min: severityMin,
    sources,
    ...(cancelled ? { cancelled: true } : {}),
    // The deps side found nothing to pair because the plan itself could not
    // be computed — said, never left to read as "no upgrade available".
    ...(plan.error !== null ? { deps_plan_error: plan.error } : {}),
    ...(plan.runnerFailures.length > 0 ? { deps_plan_runner_failures: plan.runnerFailures } : {}),
    filtered,
    filtered_reason,
    groups: results,
    deferred,
    deferred_reason,
  };
}

/**
 * The KEV/EPSS signal of every candidate's findings — `intel/rank.ts
 * #findingCveIds` per finding, enriched once for the whole run over only the
 * CVEs a candidate targets (never every open finding's).
 */
async function exploitabilityOf(
  groups: readonly FixGroup[],
  allFindings: readonly Finding[],
  ctx: PluginContext,
  callMeta: ToolCallMeta | undefined,
): Promise<Exploitability> {
  const targets = new Set(groups.flatMap((g) => g.candidates.flatMap((c) => c.fingerprints)));
  const cveIds = new Map<string, string[]>();
  for (const f of allFindings) {
    if (targets.has(f.fingerprint) && !cveIds.has(f.fingerprint)) cveIds.set(f.fingerprint, findingCveIds(f));
  }
  const intel = await enrichCveIntel(
    ctx.storage,
    [...cveIds.values()].flat(),
    callMeta?.signal !== undefined ? { signal: callMeta.signal } : {},
  );
  return { cveIdsOf: (fingerprint) => cveIds.get(fingerprint) ?? [], intel };
}

/**
 * `deps_update_plan`'s handler, called the way `audit_executive` calls its
 * own sub-tools (`TOOLS.find` + `.handler(input, ctx)`). Its result shape is
 * read defensively — `plan` may be absent or malformed only if that tool's
 * own contract ever changes — rather than assumed, matching how
 * `auditExecutive.ts` treats every sub-tool's JSON result as untyped input.
 * A missing tool or a failed plan degrades to "no deps candidates" rather
 * than failing this whole call: the deps side of the run simply finds
 * nothing to group, which `buildGroups` already reports honestly (no group
 * silently invents a fix) — and the response names the failure
 * (`deps_plan_error`).
 *
 * **It runs on a detached worktree of HEAD, never on the user's project**
 * (Task 11 fix round 1). Its .NET branch runs `dotnet restore` where it is
 * pointed (writing `obj/`, executing the project's MSBuild), and a dry run
 * changes nothing outside a worktree. It is also the more correct input: the
 * plan's installed versions and pip `file`s are HEAD's, which is exactly
 * what the fix edits. The CVE history it plans against is the project's own
 * (`ToolCallMeta.originProjectPath`).
 *
 * `extraFixedVersions`: what a verification of this run found on a version
 * the first plan applied (`fixpr/raise.ts`) — handed to the plan through the
 * call's internal meta, the one way a target is raised.
 */
async function fetchUpgradeSteps(
  projectPath: string,
  prefix: string,
  ctx: PluginContext,
  callMeta: ToolCallMeta | undefined,
  extraFixedVersions?: ReadonlyMap<string, readonly string[]>,
): Promise<PlanResult> {
  const depsPlanTool = TOOLS.find((t) => t.name === 'deps_update_plan');
  if (depsPlanTool === undefined) {
    return { steps: [], error: "the 'deps_update_plan' tool is not registered", runnerFailures: [] };
  }
  const created = await createWorktree({ projectPath, branch: null });
  if (!created.ok) {
    return { steps: [], error: `could not create a worktree to plan in: ${created.reason}`, runnerFailures: [] };
  }
  let setAside: SetAside | null = null;
  try {
    const meta: ToolCallMeta = {
      ...(callMeta?.signal !== undefined ? { signal: callMeta.signal } : {}),
      ...(callMeta?.progressToken !== undefined ? { progressToken: callMeta.progressToken } : {}),
      originProjectPath: projectPath,
      ...(extraFixedVersions !== undefined ? { extraFixedVersions } : {}),
    };
    // The planner runs `npm outdated`, `composer outdated`, `cargo outdated`,
    // `go list -m -u` and `dotnet restore` in this tree (never Bundler):
    // the repository's own package-manager configuration is set aside first,
    // and every one of them runs with the package-manager environment.
    const planDir = inWorktree(created.worktree.path, prefix);
    setAside = setAsidePackageConfig(created.worktree.path, planDir);
    const composerRefused = composerChoosesRepository(planDir);
    const planFailures: PlanRunnerFailure[] = [];
    if (composerRefused !== null) {
      // composer.json IS the manifest: it cannot be set aside in the fix's
      // tree, so Composer is not planned at all.
      rmSync(join(planDir, 'composer.json'), { force: true });
      planFailures.push({ ecosystem: 'composer', code: 'repository_chosen_by_project', reason: composerRefused });
    }
    // `npm outdated` opens a `file:` dependency — on a network path, Windows
    // sends the user's credentials to its host. Not planned, and neither is a
    // project whose npm files could not all be checked (review of 3.0, W2E).
    const npmRefused = npmSourcesRefusal(checkNpmSources(planDir, created.worktree.path));
    if (npmRefused !== null) {
      rmSync(join(planDir, 'package.json'), { force: true });
      planFailures.push({ ecosystem: 'npm', code: 'network_path_chosen_by_project', reason: npmRefused });
    }
    const result = await withPackageManagerEnv(packageManagerEnv(), () =>
      depsPlanTool.handler({ project_path: planDir }, ctx, meta),
    );
    if (!result.ok) return { steps: [], error: `deps_update_plan failed: ${result.error.message}`, runnerFailures: [] };
    const r = result as unknown as { plan?: unknown; runner_failures?: unknown };
    return {
      steps: Array.isArray(r.plan) ? (r.plan as UpgradeStep[]) : [],
      error: null,
      runnerFailures: [
        ...planFailures,
        ...(Array.isArray(r.runner_failures) ? r.runner_failures.filter(isRunnerFailure) : []),
      ],
    };
  } catch (e) {
    return { steps: [], error: `could not prepare the planning tree: ${errorMessage(e)}`, runnerFailures: [] };
  } finally {
    await created.worktree.remove();
    setAside?.dispose();
  }
}

/** What create_fix_pr takes from `deps_update_plan`. */
interface PlanResult {
  steps: UpgradeStep[];
  /** The plan could not be computed at all. */
  error: string | null;
  /** Ecosystem runners that failed — their packages were never planned. */
  runnerFailures: PlanRunnerFailure[];
}

interface PlanRunnerFailure {
  ecosystem: string;
  code: string;
  reason: string;
  target?: string;
}

function isRunnerFailure(v: unknown): v is PlanRunnerFailure {
  if (typeof v !== 'object' || v === null) return false;
  const o = v as Record<string, unknown>;
  return typeof o['ecosystem'] === 'string' && typeof o['code'] === 'string' && typeof o['reason'] === 'string';
}
/** The project's directory inside a worktree: `prefix` (`app/`, or empty)
 *  under its root, with no trailing separator. */
function inWorktree(root: string, prefix: string): string {
  return join(root, ...prefix.split('/').filter((segment) => segment.length > 0));
}

/** A finding's file as a POSIX path relative to the project. */
function projectRelative(projectPath: string, filePath: string): string {
  const rel = isAbsolute(filePath) ? relative(projectPath, filePath) : filePath;
  return rel.replace(/\\/g, '/').replace(/^(\.\/)+/, '');
}

async function processGroup(opts: {
  group: FixGroup;
  allFindings: readonly OpenFinding[];
  /** Fingerprint → how that finding is re-scanned (see `rescanOriginOf`). */
  origins: ReadonlyMap<string, RescanOrigin>;
  projectPath: string;
  /** The project's place in its repository (`app/`, or empty at the root). */
  prefix: string;
  apply: boolean;
  /** `local_branch: true` (never with `apply`): commit the verified fix on its branch, push nothing, never run `gh`. */
  local: boolean;
  /** `GUARDIAN_PULL_REQUESTS` is off (`fixpr/policy.ts`): no `gh` question either. */
  pullRequestsOff: boolean;
  ctx: PluginContext;
  /** The host's, handed to the re-scan so cancelling this call aborts it. */
  callMeta: ToolCallMeta | undefined;
  /** The commands of this group's earlier rounds (`fixpr/raise.ts`): this round's follow them in `commands`. */
  earlierCommands?: readonly string[];
  /** What this round is trying, when it is a raised one: said in the result and the pull request if it verifies. */
  trying?: readonly Raised[];
  /** Handed the re-scan's findings once it ran: what the scan verdict was judged on. */
  onRescan?: (findings: readonly Finding[]) => void;
}): Promise<GroupResult> {
  const { group, allFindings, origins, projectPath, prefix, apply, local, ctx, callMeta } = opts;
  const earlier = [...(opts.earlierCommands ?? [])];
  const trying = opts.trying ?? [];
  const raised = trying.length > 0 ? { raised: [...trying] } : {};
  const raisedNote = trying.length > 0 ? `; target raised: ${describeRaised(trying)}` : '';
  const branch = branchName(group.source, group.key, group.hash);
  const targets = group.candidates.flatMap((c) => c.fingerprints);
  const findings = findingsForGroup(allFindings, group);
  const base: {
    key: string;
    source: FixSource;
    severity: Severity;
    branch: string;
    findings: Finding[];
    package_config_set_aside?: string[];
    git_config_not_applied?: string[];
  } = { key: group.key, source: group.source, severity: group.severity, branch, findings };

  // A dry run changes nothing outside its worktree (Task 11 item 1): its
  // worktree is DETACHED, so no branch is ever written to the user's refs.
  // A branch of the group's name — one an earlier apply=true run kept
  // (KEEPS_BRANCH), or a local delivery's commit — decides what the next
  // run can do, so a dry run reports it, and a local delivery stops there
  // (its worktree would collide on it): nothing applied, no worktree, the
  // branch left as it is. Only a dry run without the policy asks `gh`
  // whether it is a pull request's; the local delivery never runs `gh`.
  if (!apply) {
    const tip = await localBranchTip(projectPath, branch);
    if (tip !== null) {
      if (!local && !opts.pullRequestsOff) {
        const existing = await prExists({ projectPath, branch });
        if (existing.known && existing.exists) {
          const pr = existsOutcome(branch);
          return { ...base, commands: earlier, outcome: PR_STATUS_OUTCOME[pr.status], scan: null, tests: null, pr, note: prNote(pr) };
        }
      }
      return {
        ...base,
        commands: earlier,
        outcome: 'local_branch_exists',
        scan: null,
        tests: null,
        pr: null,
        note:
          `local_branch_exists: branch '${branch}' already holds a fix from an earlier run (${shortSha(tip)}): ` +
          `merge it (git merge --no-ff ${branch}) or delete it — nothing was applied`,
      };
    }
  }

  const created = await createWorktree({ projectPath, branch: apply || local ? branch : null });
  if (!created.ok) {
    // The module comment (I1) explains why this is reachable at all: a
    // branch collision here can only mean a PREVIOUS run reached `openPr`
    // and kept this exact branch (KEEPS_BRANCH). Ask `prExists` before
    // reporting an infrastructure failure — if a pull request genuinely
    // exists, that is the honest report, not `worktree_failed`. No worktree
    // was ever created on this path, so there is nothing to clean up and
    // nothing that could make deleting the branch here safe (see below).
    // The local delivery never runs `gh`, nor does a run under the policy:
    // a collision was answered above, and any other failure is reported as
    // it is.
    const existing = local || opts.pullRequestsOff ? null : await prExists({ projectPath, branch });
    if (existing !== null && existing.known && existing.exists) {
      const pr = existsOutcome(branch);
      return {
        ...base,
        commands: earlier,
        outcome: PR_STATUS_OUTCOME[pr.status],
        scan: null,
        tests: null,
        pr,
        note: prNote(pr),
      };
    }
    return {
      ...base,
      commands: earlier,
      outcome: 'worktree_failed',
      scan: null,
      tests: null,
      pr: null,
      note: `worktree_failed: could not create an isolated worktree for branch '${branch}': ${created.reason}`,
    };
  }
  const { worktree } = created;
  if (worktree.notApplied.length > 0) base.git_config_not_applied = gitKeysSaid(worktree.notApplied);

  // Set true only at the two points below where openPr's own status says the
  // branch should survive (see the module comment, C2, and KEEPS_BRANCH) or
  // the local commit landed. A dry run's worktree is detached: there is no
  // branch to delete at all.
  let keepBranch = !apply && !local;
  let semgrepFix: SemgrepFixPlan | undefined;
  let setAside: SetAside | null = null;

  try {
    // The test command must be known BEFORE applyGroup runs — it decides
    // lockfileOnly, which applyGroup needs as an input — so manifests are
    // read from the worktree (the fix has not been applied yet, but the
    // worktree already reflects the exact committed content that will be
    // tested, which projectPath's own possibly-dirty working tree might not).
    // The project's own directory inside the worktree (a checkout of the
    // whole repository): where the fix, the test run and the re-scan happen.
    // Git operations (openPr) use the worktree root.
    const projectDir = inWorktree(worktree.path, prefix);
    const commands: string[] = [...earlier];

    // Before any package manager runs here: the repository's own
    // package-manager configuration (`.npmrc`, `.yarnrc*`, pip's, Cargo's,
    // Bundler's, NuGet's) is moved out of this tree — it would decide where
    // the user's credentials go — and put back before anything is committed.
    setAside = setAsidePackageConfig(worktree.path, projectDir);
    if (setAside.moved.length > 0) base.package_config_set_aside = setAside.moved;
    const derivedTest = deriveTestCommand(readManifests(projectDir));
    const refused = installRefusal({
      projectDir,
      checkoutRoot: worktree.path,
      stepEcosystems: group.candidates.flatMap((c) => (c.steps ?? []).map((st) => st.ecosystem)),
      stepFiles: group.candidates.flatMap((c) => (c.steps ?? []).flatMap((st) => (st.file !== undefined ? [st.file] : []))),
      rescanTools: findings.flatMap((f) => {
        const o = origins.get(f.fingerprint);
        return o === undefined ? [] : [o.toolName];
      }),
      // The test environment's `npm ci` (fixpr/testEnv.ts) installs too.
      npmInstalls: derivedTest?.command === 'npm',
    });
    if (refused !== null) {
      return { ...base, commands, outcome: 'refused', scan: null, tests: null, pr: null, note: `refused: ${refused}` };
    }

    // The same dependency install the base-commit tree gets, if any — see
    // fixpr/testEnv.ts: the test differential compares like with like.
    const env = await prepareTestEnvironment({ treePath: projectDir, derived: derivedTest });
    if (env.command !== null) commands.push(`${env.command} (test environment)`);
    if (!env.ok) {
      return {
        ...base,
        commands,
        outcome: 'apply_failed',
        scan: null,
        tests: null,
        pr: null,
        note: `apply_failed: could not prepare the test environment — ${env.reason}`,
      };
    }

    if (group.source === 'semgrep') {
      const planned = planSemgrepFix(semgrepFixSources(findings, origins, projectPath, ctx));
      if (!planned.ok) {
        return {
          ...base,
          commands,
          outcome: 'apply_failed',
          scan: null,
          tests: null,
          pr: null,
          note: `apply_failed: the fix could not be applied — ${planned.reason}`,
        };
      }
      semgrepFix = planned.plan;
    }

    let applied: ApplyResult;
    try {
      applied = await applyGroup({
        group,
        worktreePath: projectDir,
        lockfileOnly: derivedTest === null,
        ...(semgrepFix !== undefined ? { semgrepFix } : {}),
      });
    } finally {
      if (semgrepFix !== undefined) disposeSemgrepFixPlan(semgrepFix);
    }
    commands.push(...applied.commands);
    if (!applied.applied) {
      return {
        ...base,
        commands,
        outcome: 'apply_failed',
        scan: null,
        tests: null,
        pr: null,
        note: applyFailedNote(applied.failure),
      };
    }

    const rescan = await withPackageManagerEnv(packageManagerEnv(), () =>
      rescanAfterFix(findings, origins, projectDir, projectPath, ctx, callMeta),
    );
    if (!rescan.ok) {
      return {
        ...base,
        commands,
        outcome: 'verification_failed',
        scan: null,
        tests: null,
        pr: null,
        note: `verification_failed: could not verify the fix — ${rescan.reason}`,
      };
    }
    opts.onRescan?.(rescan.findings);

    // "Before" is exactly the scans that produced the targets — the same
    // tools and packs the re-scan just ran (Task 11 item 2) — never "the
    // project's latest scan of any type".
    const sourceScanIds = [...new Set(findings.map((f) => f.scan_id))].sort();
    const before = sourceScanIds.flatMap((id) => ctx.storage.findings.listByScan(id));
    const scanVerdict = judgeScan(
      targets,
      { scan_id: sourceScanIds.join(','), findings: before },
      { scan_id: rescan.scanIds.join(','), findings: rescan.findings },
    );
    // The project's suite runs on the tree that passed the scan differential, and on no other: a group may now
    // take more than one round, and no pull request opens on a failed scan whatever the tests say.
    const testVerdict = await testsAfterScan(scanVerdict, () =>
      judgeTests({
        derived: derivedTest,
        worktreePath: projectDir,
        baseTree: baseTreeProvider(projectPath, prefix, derivedTest),
        ...(env.ok && env.unprepared !== undefined ? { unprepared: env.unprepared } : {}),
      }),
    );

    if (!mayOpenPr(scanVerdict, testVerdict)) {
      const why = !scanVerdict.passed
        ? `the scan differential did not pass (${scanVerdict.still_present.length} target(s) still ` +
          `present, ${scanVerdict.new_findings.length} new finding(s))`
        : testVerdict.outcome === 'unattributed'
          ? 'the test suite failed after the fix and the failure could not be attributed (the tree was not ' +
            'prepared, or the base-commit comparison could not be run — see tests.output_head)'
          : 'the fix broke the test suite';
      return {
        ...base,
        commands,
        outcome: 'not_verified',
        scan: scanVerdict,
        tests: testVerdict,
        pr: null,
        note: `not_verified: ${why} — no pull request opened${trying.length > 0 ? ` (after raising ${describeRaised(trying)})` : ''}`,
      };
    }

    if (!apply && !local) {
      return {
        ...base,
        commands,
        outcome: 'verified_dry_run',
        scan: scanVerdict,
        tests: testVerdict,
        pr: null,
        note:
          'verified: dry run — re-run with local_branch=true to commit it to a local branch' +
          `${opts.pullRequestsOff ? '' : ', or apply=true to open a pull request'}${raisedNote}`,
        ...raised,
      };
    }

    // The commit is the fix and nothing else: what was set aside goes back
    // first, so the commit neither deletes nor changes it.
    setAside.restore();
    const title = buildPrTitle(group, targets.length);
    if (!apply) {
      // The local delivery: the fix committed on its branch, which is kept;
      // nothing is pushed and `gh` never runs. The user reviews and merges it.
      // Its message carries what a pull request's body would (3.22.0): once the tool's response is gone, the commit is
      // the record of what dev-guardian verified — by rule id, never a finding's text or the test output.
      const committed = await commitFix({
        worktreePath: worktree.path,
        title,
        body: buildPrBody({ group, findings, commands, scan: scanVerdict, tests: testVerdict, raised: trying, delivery: 'commit' }),
        scope: commitScopeFor(group, prefix),
      });
      const tip = committed.status === 'committed' ? await localBranchTip(projectPath, branch) : null;
      const localResult = localOutcomeOf(committed, branch, tip);
      keepBranch = localResult.status === 'committed';
      return {
        ...base,
        commands,
        outcome: LOCAL_STATUS_OUTCOME[localResult.status],
        scan: scanVerdict,
        tests: testVerdict,
        pr: null,
        local: localResult,
        note: `${localNote(localResult)}${raisedNote}`,
        ...raised,
      };
    }
    const body = buildPrBody({ group, findings, commands, scan: scanVerdict, tests: testVerdict, raised: trying });
    const pr = await openPr({ projectPath, worktreePath: worktree.path, branch, title, body, scope: commitScopeFor(group, prefix) });
    keepBranch = KEEPS_BRANCH.has(pr.status);
    return {
      ...base,
      commands,
      outcome: PR_STATUS_OUTCOME[pr.status],
      scan: scanVerdict,
      tests: testVerdict,
      pr,
      note: `${prNote(pr)}${raisedNote}`,
      ...raised,
    };
  } finally {
    // Per group, on every path above — success, every early return, and any
    // throw. `await`ed so the worktree is actually gone (or reported unable
    // to be) before this group's turn ends, matching worktree.ts's own
    // "teardown verified by observing the world" discipline rather than
    // trusting a fire-and-forget call.
    await worktree.remove();
    setAside?.dispose();
    // C2: best-effort, like worktree.remove() above — a branch that fails to
    // delete is a stray local ref, not a lie the tool tells.
    if (!keepBranch) {
      await deleteLocalBranch({ projectPath, branch });
    }
  }
}

/**
 * The commit `refs/heads/<branch>` names in the user's repository, or null
 * when there is no such branch. A read. (An answer with no output still means
 * the branch exists: the empty string.)
 */
async function localBranchTip(projectPath: string, branch: string): Promise<string | null> {
  const r = await runProcess({
    command: GIT_COMMAND,
    args: ['-C', projectPath, 'rev-parse', '--verify', '--quiet', `refs/heads/${branch}`],
    cwd: projectPath,
  });
  return r.outcome === 'completed' ? r.stdout.trim() : null;
}

/** A commit as the notes name it: its first 12 hex digits, or "unknown commit" when it could not be read. */
function shortSha(sha: string | null): string {
  return sha !== null && sha !== '' ? sha.slice(0, 12) : 'unknown commit';
}

/**
 * The human-readable half of a `LocalOutcome`, as `prNote` for a pull
 * request. Never proposes one: the branch is the delivery, and its merge is
 * the user's.
 */
function localNote(local: LocalOutcome): string {
  return local.status === 'committed'
    ? `committed locally: commit ${shortSha(local.commit)} on branch '${local.branch}' — nothing was pushed. ` +
        `Review it, then merge it yourself (git merge --no-ff ${local.branch}).`
    : `nothing committed (${local.status}): ${local.detail ?? 'no further detail'}`;
}

/**
 * The base-commit tree the test differential compares a failing run against:
 * a fresh DETACHED worktree of HEAD, prepared exactly like the fix's tree
 * (`prepareTestEnvironment`), removed after the run — never the user's own
 * working tree (Task 11 item 1).
 */
function baseTreeProvider(projectPath: string, prefix: string, derived: DerivedTestCommand | null): BaseTreeProvider {
  return async () => {
    const created = await createWorktree({ projectPath, branch: null });
    if (!created.ok) return { ok: false, reason: created.reason };
    const dir = inWorktree(created.worktree.path, prefix);
    // Prepared exactly like the fix's tree: its own package-manager
    // configuration set aside first (never put back — the tree is disposable).
    let setAside: SetAside;
    try {
      setAside = setAsidePackageConfig(created.worktree.path, dir);
    } catch (e) {
      await created.worktree.remove();
      return { ok: false, reason: `could not set the project's package-manager configuration aside: ${errorMessage(e)}` };
    }
    const env = await prepareTestEnvironment({ treePath: dir, derived });
    if (!env.ok) {
      await created.worktree.remove();
      setAside.dispose();
      return { ok: false, reason: env.reason };
    }
    return {
      ok: true,
      path: dir,
      dispose: async () => {
        await created.worktree.remove();
        setAside.dispose();
      },
    };
  };
}

/**
 * The human-readable half of a `PrOutcome` (`GroupResult.note` is always
 * populated — see the module comment, I6). Shared by both places
 * `processGroup` learns a `PrOutcome`: the normal path, where `openPr` itself
 * just ran, and the `createWorktree`-collision path (I1), where `prExists`
 * alone determined it — same shape, same wording, either way.
 */
function prNote(pr: PrOutcome): string {
  return pr.status === 'created'
    ? `pull request opened: ${pr.url ?? '(gh reported no URL)'}`
    : `pull request not opened (${pr.status}): ${pr.detail ?? 'no further detail'}`;
}

function readManifests(worktreePath: string): Record<string, string> {
  const files: Record<string, string> = {};
  for (const name of TEST_MANIFESTS) {
    // A checkout of the repository: read contained in the worktree, bounded,
    // regular files only (`platform/projectFs.ts`). Unreadable or refused is
    // treated as absent — deriveTestCommand cannot use content it cannot
    // read, and this is not a failure worth aborting the group over: the
    // other manifests are still tried.
    const text = readProjectTextOrUndefined(worktreePath, name);
    if (text !== undefined) files[name] = text;
  }
  return files;
}

/**
 * The `apply_failed` note: what went wrong applying the group. A Semgrep pass
 * whose fix was written but whose run is incomplete (`fixpr/apply.ts`,
 * outcome `incomplete`) is said as such — the fix was applied in the
 * disposable worktree and discarded with it, because the scan that would
 * verify it would be incomplete; nothing "could not be applied".
 */
export function applyFailedNote(failure: { command: string; outcome: string; exit_code: number | null; stderr_head: string } | null): string {
  if (failure?.outcome === 'incomplete') {
    return `apply_failed: applied, then discarded: the verification scan would be incomplete (${failure.stderr_head})`;
  }
  return `apply_failed: the fix could not be applied — ${describeApplyFailure(failure)}`;
}

function describeApplyFailure(failure: { command: string; outcome: string; exit_code: number | null; stderr_head: string } | null): string {
  if (failure === null) return 'unknown failure';
  const exit = failure.exit_code !== null ? ` (exit ${failure.exit_code})` : '';
  return `'${failure.command}' ${failure.outcome}${exit}: ${failure.stderr_head}`;
}


/**
 * For each origin among the group's Semgrep targets: the targets, the LOCAL
 * rule files that origin's scan loads for this project, and whether it loads
 * the registry at all — what `planSemgrepFix` needs to apply exactly the
 * target rules.
 */
function semgrepFixSources(
  targets: readonly Finding[],
  origins: ReadonlyMap<string, RescanOrigin>,
  projectPath: string,
  ctx: PluginContext,
): SemgrepFixSource[] {
  const byKey = new Map<string, { origin: RescanOrigin; targets: Array<{ rule_id: string; file_path: string }> }>();
  for (const f of targets) {
    const origin = origins.get(f.fingerprint);
    if (origin === undefined) continue;
    const entry = byKey.get(origin.key) ?? { origin, targets: [] };
    entry.targets.push({ rule_id: f.rule_id ?? '', file_path: f.file_path ?? '' });
    byKey.set(origin.key, entry);
  }
  return [...byKey.values()].map(({ origin, targets: t }) => {
    if (origin.toolName === 'bug_hunt') {
      return { targets: t, localConfigs: bugHuntLocalConfigs(ctx, projectPath), registryAllowed: true };
    }
    const localOnly = origin.input['local_only'] === true;
    const plan = planSemgrepConfigs(projectPath, ctx, localOnly);
    return {
      targets: t,
      localConfigs: plan.rulePacks.filter((p) => !plan.registry.includes(p)),
      registryAllowed: !localOnly,
    };
  });
}

/**
 * Re-runs, inside the already-fixed worktree, the tool and rule packs that
 * produced each target (see {@link rescanOriginOf}) — with the ORIGINAL
 * project's rule configuration (`ToolCallMeta.originProjectPath`: its own
 * `.semgrep.yml`, its registered rules), since the worktree is a different
 * path and may not even hold an uncommitted config.
 *
 * **Every scanner that produced a target must have run ok in the re-scan**,
 * or the verification fails: an empty after-set from a scanner that did not
 * run would read "fixed". That is checked per target on the re-scan's own
 * bookkeeping — including Trivy's per-ecosystem gaps (`trivy:<ecosystem>` in
 * `missing_tools`) for the target's own ecosystem, which leave Trivy's own
 * status `ok` while that ecosystem went unscanned (Task 10 handoff).
 *
 * **The re-scan's rows are deleted once read** (Task 11 item 1): they
 * describe a disposable worktree, and a dry run leaves the database as it
 * found it.
 */
async function rescanAfterFix(
  targets: readonly Finding[],
  origins: ReadonlyMap<string, RescanOrigin>,
  worktreePath: string,
  projectPath: string,
  ctx: PluginContext,
  callMeta: ToolCallMeta | undefined,
): Promise<{ ok: true; scanIds: string[]; findings: Finding[] } | { ok: false; reason: string }> {
  const byKey = new Map<string, { origin: RescanOrigin; targets: Finding[] }>();
  for (const f of targets) {
    const origin = origins.get(f.fingerprint);
    if (origin === undefined) return { ok: false, reason: `no tool can re-scan the target ${f.fingerprint.slice(0, 12)}` };
    const entry = byKey.get(origin.key) ?? { origin, targets: [] };
    entry.targets.push(f);
    byKey.set(origin.key, entry);
  }

  const meta: ToolCallMeta = {
    ...(callMeta?.signal !== undefined ? { signal: callMeta.signal } : {}),
    ...(callMeta?.progressToken !== undefined ? { progressToken: callMeta.progressToken } : {}),
    originProjectPath: projectPath,
  };
  const scanIds: string[] = [];
  const findings: Finding[] = [];
  for (const { origin, targets: own } of byKey.values()) {
    const subTool = TOOLS.find((t) => t.name === origin.toolName);
    if (subTool === undefined) return { ok: false, reason: `the '${origin.toolName}' tool is not registered` };
    const result = await subTool.handler({ project_path: worktreePath, force: true, ...origin.input }, ctx, meta);
    if (!result.ok) return { ok: false, reason: `${origin.toolName} failed: ${result.error.message}` };
    const scanId = (result as unknown as { scan_id?: unknown }).scan_id;
    if (typeof scanId !== 'string') return { ok: false, reason: `${origin.toolName} returned no scan_id` };

    const row = ctx.storage.scans.getById(scanId);
    const rows = ctx.storage.findings.listByScan(scanId);
    try {
      deleteScans(ctx.storage.rawHandle(), [scanId]);
    } catch {
      /* best effort — a stray row describes a deleted worktree, nothing more */
    }
    if (row === null) return { ok: false, reason: `${origin.toolName}'s scan row is missing` };

    const unverified = [...new Set(own.map((t) => scannerNotVerified(t, row)).filter((x): x is string => x !== null))];
    if (unverified.length > 0) {
      return {
        ok: false,
        reason:
          `${unverified.join(', ')} did not run ok inside the worktree (${origin.toolName} reported it ` +
          'missing, failed or partial for this target, or cannot check it at all) — cannot verify',
      };
    }
    scanIds.push(scanId);
    findings.push(...rows);
  }
  return { ok: true, scanIds, findings };
}


function buildPrTitle(group: FixGroup, findingCount: number): string {
  const noun = group.source === 'deps' ? `${group.key} dependency` : 'Semgrep';
  const plural = findingCount === 1 ? '' : 's';
  return `dev-guardian: automated ${noun} fix (${findingCount} finding${plural})`;
}

/**
 * States exactly what the design of record requires: the findings covered, the exact
 * commands run, the scan differential, and the test verdict — including,
 * VERBATIM when the outcome is `not_run`, "behaviour was not verified: this
 * project declares no test command".
 *
 * Exported (task-7-review.md M7), unlike every other helper in this file:
 * it is pure (typed inputs in, a string out, no I/O), the same reason
 * `fixpr/*.ts`'s own pure modules export their logic for direct unit
 * testing rather than only through a real tool call. No test in this
 * feature reached a genuinely created PR through `gh` alone — the stub
 * `gh.cmd`'s own `echo %*` truncates a multi-line `--body` argument at its
 * first embedded newline, a real limitation of that capture mechanism, not
 * something a differently-shaped integration test could route around —
 * so the verbatim phrase this function's own doc comment promises had zero
 * regression protection until this export made a direct test possible.
 */
export function buildPrBody(opts: {
  group: FixGroup;
  findings: Finding[];
  commands: string[];
  scan: ScanVerdict;
  tests: TestVerdict;
  /** Packages installed above the first plan's version, and why (`fixpr/raise.ts`). */
  raised?: readonly Raised[];
  /**
   * Where the text goes (3.22.0): a pull request's description (the default — byte-identical to before), or the body
   * of `create_fix_pr { local_branch: true }`'s commit, worded for a commit. A commit message enters the repository's
   * history at the next push, so it names each finding by its rule id (the tool's name when it has none), never its
   * title — a Semgrep title is the rule's message with its metavariables filled from the matched code — and carries
   * no test output. The tool's response still carries both.
   */
  delivery?: 'pull_request' | 'commit';
}): string {
  const { group, findings, commands, scan, tests } = opts;
  const raised = opts.raised ?? [];
  const commit = opts.delivery === 'commit';
  const thisChange = commit ? 'this commit' : 'this pull request';
  const lines: string[] = [];

  lines.push(
    `Automated fix ${commit ? 'committed' : 'opened'} by dev-guardian's \`create_fix_pr\` for the **${group.key}** ` +
      `(${group.source}) group.`,
  );

  lines.push('', '## Findings covered');
  for (const f of findings) {
    const loc = f.file_path ? ` (\`${f.file_path}${f.line_start ? `:${f.line_start}` : ''}\`)` : '';
    const what = commit ? `\`${f.rule_id ?? f.tool}\`` : f.title;
    lines.push(`- \`${f.fingerprint.slice(0, 12)}\` [${f.severity}] ${what}${loc}`);
  }

  lines.push('', '## Commands run');
  for (const c of commands) lines.push(`- \`${c}\``);

  if (raised.length > 0) {
    lines.push(
      '',
      '## Target raised',
      'The lowest version that resolves the findings above has an advisory of its own, so a first attempt at it ' +
        `did not verify. ${commit ? 'This commit' : 'This pull request'} installs the version that clears that one too; the commands above are ` +
        'every attempt, each made from the base commit.',
    );
    for (const r of raised) {
      lines.push(`- \`${r.package_name}\`: planned ${r.planned_version}, applied ${r.applied_version} — ${r.advisories.join(', ')}`);
    }
  }

  lines.push(
    '',
    '## Scan differential',
    `- Resolved: ${scan.resolved.length}`,
    `- Still present: ${scan.still_present.length}`,
    `- New findings introduced: ${scan.new_findings.length}`,
  );
  for (const nf of scan.new_findings) {
    // Never reached for a commit (`mayOpenPr` wants none); its title left out there all the same.
    lines.push(`  - \`${nf.fingerprint.slice(0, 12)}\` [${nf.severity}]${commit ? '' : ` ${nf.title}`}`);
  }

  lines.push('', '## Test verdict');
  switch (tests.outcome) {
    case 'not_run':
      lines.push('behaviour was not verified: this project declares no test command');
      break;
    case 'passed':
      lines.push(`Passed: \`${tests.command ?? ''}\` (${tests.origin ?? 'unknown origin'}).`);
      break;
    case 'already_failing':
      lines.push(
        `The test suite was already failing on the base commit BEFORE this change ` +
          `(not caused by this fix): \`${tests.command ?? ''}\` (${tests.origin ?? 'unknown origin'}).`,
      );
      // Test output can hold anything — a home path, a value: never in a commit.
      if (tests.output_head && !commit) lines.push('', '```', tests.output_head, '```');
      break;
    case 'broken_by_fix':
      // Never actually reaches here — mayOpenPr refuses a PR whenever
      // outcome === 'broken_by_fix'. Handled anyway so every TestOutcome has
      // an explicit branch rather than a silently-missing one.
      lines.push(`the fix broke the test suite; ${thisChange} should not exist.`);
      break;
    case 'unattributed':
      // Never reaches here either — mayOpenPr refuses it too.
      lines.push(`the tests failed and the base-commit comparison could not run; ${thisChange} should not exist.`);
      break;
  }

  lines.push(
    '',
    "_Generated by dev-guardian's `create_fix_pr`. This tool verifies that the target findings " +
      'resolved, that no new finding appeared, and that the test suite still passes — it does not ' +
      'review the change itself. Verify before merging._',
  );

  return lines.join('\n');
}

/** The Finding objects a group's candidates target — by fingerprint set
 *  membership, not array order, so a fingerprint's origin candidate never
 *  matters to which findings end up attached to the group's own report. */
function findingsForGroup<T extends Finding>(allFindings: readonly T[], group: FixGroup): T[] {
  const targetSet = new Set(group.candidates.flatMap((c) => c.fingerprints));
  return allFindings.filter((f) => targetSet.has(f.fingerprint));
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function failDomain(code: DomainError['code'], message: string): ToolResult<Record<string, unknown>> {
  return { ok: false, error: { code, message } };
}
