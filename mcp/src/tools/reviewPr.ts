/**
 * `review_pr` — the scans of a pull request, scoped to what it changes.
 *
 *   - Semgrep over every file the PR adds, copies, modifies or renames
 *     (`git diff -z --diff-filter=ACMR base...head`), with the same rule
 *     sources as `scan_sast`. The files are read from the working tree when
 *     head is what is checked out; otherwise from head's own tree, checked
 *     out for the scan with `git worktree add --detach` and removed after —
 *     the working tree would hold other versions of the files, and none of
 *     the files only head has. A changed file missing from that tree is a
 *     coverage gap;
 *   - gitleaks over exactly the PR's commits (`--log-opts=<base>..<head>`),
 *     so a secret added in one commit and removed in the next is still found,
 *     plus the uncommitted files when head is what is checked out;
 *   - Bandit over the changed `.py` files;
 *   - gosec over the packages that hold a changed Go file — it reads a
 *     package whole — its findings kept to the changed files
 *     (`runners/gosecRun.ts`);
 *   - cppcheck over the changed C and C++ translation units — a changed
 *     header is read through the changed files that include it
 *     (`runners/cppcheckRun.ts`);
 *   - Trivy over the project when a dependency manifest or lockfile changed;
 *   - dev-guardian's client-trust checks over the changed `.env*` files and
 *     the Supabase migrations of a changed migration directory
 *     (`clienttrust/clientTrustPass.ts`), their findings kept to the diff;
 *   - squawk over the changed `.sql` files when the reviewed tree has a root
 *     `.squawk.toml` (`runners/squawkRun.ts`), the opt-in;
 *   - the test-integrity check over the diff itself (`testintegrity/`): a
 *     skipped or focused test, a deleted test file, fewer assertions, a test
 *     script made to pass regardless — from the merge base to head, and to
 *     the working tree (untracked files included) when head is checked out;
 *     and, as a pass of its own (`guardian-suppressions`), the suppressions
 *     the diff adds with no reason (`testintegrity/suppressions.ts`), then
 *     the deferral markers it adds (`guardian-deferrals`,
 *     `testintegrity/deferrals.ts`) and this machine's personal data it adds
 *     (`guardian-personal-data`, `testintegrity/personalData.ts`).
 *
 * It used to hand a space-joined file list to `scripts/scan/review-scan.sh`,
 * which lost every one of: deleted files (one aborted the whole Semgrep run),
 * paths with spaces (split), non-ASCII paths (git-quoted), long lists (xargs
 * batches overwriting one report), files named `-x` (read as options), and the
 * branch's commits (`gitleaks protect --staged` reads the index). See
 * `runners/git.ts`, `runners/argBatches.ts` and `runners/fileBatchScan.ts`.
 *
 * Refs are resolved before anything runs: an unresolvable `base_ref` (a typo,
 * a `master` repository asked about `main`) is `target_not_found`, never "no
 * files changed". The resolved commit ids are what the scan is keyed and
 * cached by, so a moved branch is a new review, not a stale hit.
 */

import {
  PROJECT_LANGUAGES_META_KEY,
  resolveProjectLanguagesAsync,
  type ProjectLanguages,
} from '../frameworks/projectLanguages.js';
import { lstatSync } from 'node:fs';
import { basename, join } from 'node:path';
import { z } from 'zod';
import { clientTrustParser, runClientTrustChecks } from '../clienttrust/clientTrustPass.js';
import { makeSourceReader } from '../fingerprint/findingIdentity.js';
import { describeNotApplied } from '../platform/gitSafety.js';
import { GUARDIAN_IGNORE_FILE, treePathTest } from '../platform/guardianIgnore.js';
import { InvalidProjectPathError, resolveProjectPath } from '../platform/projectPath.js';
import { banditOnFiles, semgrepOnFiles } from '../runners/fileBatchScan.js';
import {
  changedFiles,
  git,
  gitlinksAmong,
  headTopLevel,
  materialiseCommit,
  repoState,
  resolveCommit,
  showPrefix,
  splitNul,
  type MaterialisedTree,
} from '../runners/git.js';
import { applySemgrepCoverageGaps, markMissing, semgrepCoverageGaps } from '../runners/semgrepCoverageGaps.js';
import { semgrepScanFlags } from '../runners/semgrepRun.js';
import { gitleaksWithoutAllow, runGitleaksScan } from '../runners/gitleaksScan.js';
import { restoreSemgrep, type SemgrepRunTrace } from '../runners/semgrepRestore.js';
import { restoreBandit, type BanditRunTrace } from '../runners/banditRestore.js';
import {
  judgeTrivyFs,
  PROJECT_TRIVYIGNORE,
  runTrivy as spawnTrivy,
  TRIVY_MANIFEST_WALK_GAP,
  TRIVY_MAVEN_OFFLINE_GAP,
  trivyFailureReason,
  withHonoured,
  type TrivyFsJudgement,
} from '../runners/trivyRun.js';
import { cppcheckSources, cppSources } from '../runners/cppcheckRun.js';
import { GOSEC, gosecIssuesIn, gosecOnPackages, isGoSource } from '../runners/gosecRun.js';
import { lineDirectivesOf, placedBy } from '../runners/lineDirectives.js';
import { banditParser } from '../runners/scannerParsers/bandit.js';
import { cppcheckParser } from '../runners/scannerParsers/cppcheck.js';
import { gosecParser } from '../runners/scannerParsers/gosec.js';
import { semgrepParserFor } from '../runners/scannerParsers/semgrep.js';
import { squawkParser } from '../runners/scannerParsers/squawk.js';
import { isSqlFile, SQUAWK, squawkConfigWarning, squawkMigrations, squawkOptIn } from '../runners/squawkRun.js';
import { MANIFEST_ECOSYSTEM_LOCKFILES, trivyParser } from '../runners/scannerParsers/trivy.js';
import { planSemgrepConfigs, semgrepEngineNote } from '../runners/semgrepConfigs.js';
import { semgrepEngineOf } from '../runners/semgrepReport.js';
import { mayHoldTaintRules, pluginPackCheckIds } from '../runners/semgrepRuleIds.js';
import { Force, ProjectPath, SeverityMin } from '../schemas.js';
import type { DomainError, Finding, ToolResult, ToolRun } from '../types.js';
import { TEST_INTEGRITY_TOOL } from '../testintegrity/detect.js';
import { DEFERRALS_TOOL } from '../testintegrity/deferrals.js';
import { runDeferralCheck, runPersonalDataCheck, runSuppressionCheck, runTestIntegrityCheck } from '../testintegrity/gitChanges.js';
import { PERSONAL_DATA_TOOL } from '../testintegrity/personalData.js';
import { scannerConfigChanges } from '../ci/configChanged.js';
import { filesToRerun, hiddenFindings } from '../testintegrity/hiddenByDirective.js';
import { SUPPRESSIONS_TOOL, type DirectiveHandOff } from '../testintegrity/suppressions.js';
import { defineTool, registerToolModule } from './index.js';
import { ensureReportDir, readJsonSafe, scannerAvailable } from './scanHelpers.js';
import { gitKeysSaid } from '../redaction/urlSaid.js';
import {
  makeScanTool,
  type InvokeContext,
  type ScannerInvocation,
  type ScanToolBaseInput,
} from './scanToolFactory.js';

type ReviewPrInput = ScanToolBaseInput & {
  base_ref?: string;
  head_ref?: string;
  local_only?: boolean;
};

/** A change to one of these means the dependency set may have changed. */
const MANIFEST_RE =
  /^(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements.*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(\.lock)?|composer\.(json|lock)|Gemfile(\.lock)?|Cargo\.(toml|lock)|go\.(mod|sum)|.*\.csproj|packages\.lock\.json|pom\.xml|build\.gradle(\.kts)?|gradle\.lockfile)$/;

const inputSchema = {
  project_path: ProjectPath,
  base_ref: z
    .string()
    .optional()
    .describe('Base ref for the diff. Defaults to origin/HEAD, then main, then master.'),
  head_ref: z.string().optional().describe('Head ref. Defaults to HEAD.'),
  local_only: z
    .boolean()
    .optional()
    .describe(
      "Semgrep with rules on disk only (the project's, registered, the plugin's LLM and other packs). " +
        'Trivy may still go out.',
    ),
  severity_min: SeverityMin,
  force: Force,
};

const reviewPr = makeScanTool({
  name: 'review_pr',
  title: 'Pre-PR diff review',
  description:
    "Scan a branch's changes between base_ref and head_ref: Semgrep (scan_sast's rules), Bandit, gosec and cppcheck on " +
    'changed files, gitleaks on those commits (and uncommitted files when head is checked out), Trivy ' +
    'when a manifest changed, changed .env files and Supabase migrations, and weakened tests (a skip, .only, ' +
    'a deleted file, fewer assertions) or new suppressions. An unresolvable ref is an error, never "no files changed". ' +
    '`preexisting_manifest_gaps`: manifests Trivy could not read that the diff did not touch — the ' +
    "project's gap, not the review's.",
  scan_type: 'review_pr',
  category: 'security',
  supportsAutoFix: false,
  rulePacks: (input, { projectPath, plugin }) =>
    planSemgrepConfigs(projectPath, plugin, input.local_only === true).rulePacks,
  inputSchema,
  invoke: async (input, ctx): Promise<ScannerInvocation> => {
    // The handler below resolved both refs to commit ids; re-resolved here so
    // no other caller of `invoke` can pass an unchecked ref to git.
    const base = await resolveCommit(ctx.projectPath, input.base_ref ?? '');
    const head = await resolveCommit(ctx.projectPath, input.head_ref ?? 'HEAD');
    if (base === null || head === null) throw new Error('review_pr: base_ref/head_ref do not name commits');

    const reportDir = ensureReportDir(ctx.projectPath, ctx.scanId, 'review');
    const out: Collected = { tools_run: [], missing_tools: [], parser_inputs: [], cancelled: false };
    const changed = await changedFiles(ctx.projectPath, base, head);
    // Every path the diff touches, deletions included: a deleted lock file is
    // what leaves a manifest unreadable (round 3).
    const touched = await touchedPaths(ctx.projectPath, base, head, changed);

    // Which files ARE the head: the working tree only when head is what is
    // checked out. Otherwise the head's own tree, checked out for this scan —
    // the working tree would hold another version of every file, and no copy
    // at all of the files only the head has.
    const headIsCheckedOut = (await resolveCommit(ctx.projectPath, 'HEAD')) === head;
    let tree: MaterialisedTree | null = null;
    let cleanupNote: string | null = null;
    let projectLanguages: ProjectLanguages | null = null;
    // The lines the findings' identities hash, from the tree the scanners read.
    let readSource: ScannerInvocation['readSource'];
    // Whether a finding's path is in the project, for the .guardianignore result filter, from the tree the
    // passes read: head's, whenever head is not checked out, never the working tree's (another commit's, which
    // still holds a listed tree head deleted and lacks one head added). Taken before, and whatever becomes of,
    // the checkout: a change that only deletes is never checked out, and the git passes run either way. A
    // listing git does not answer keeps the working tree's answer, the 3.17 rule.
    let inProject: ScannerInvocation['inProject'];
    // 3.21.0 (HD-3): Semgrep's run as made (Bandit's too, 3.22.0), and what the suppressions pass hands on — for the
    // second runs.
    let semgrepTrace: SemgrepRunTrace | null = null;
    let banditTrace: BanditRunTrace | null = null;
    let handOff: DirectiveHandOff | null = null;
    if (!headIsCheckedOut) {
      const top = await headTopLevel(ctx.projectPath, head);
      if (top !== null) inProject = treePathTest(top);
    }
    try {
      let scanRoot = ctx.projectPath;
      let unavailable: string | null = null;
      if (!headIsCheckedOut && changed.length > 0) {
        try {
          tree = await materialiseCommit(ctx.projectPath, head);
          scanRoot = join(tree.root, await showPrefix(ctx.projectPath));
        } catch (e) {
          unavailable = `could not check out head ${head.slice(0, 12)}: ${e instanceof Error ? e.message : String(e)}`;
        }
      }
      const where = headIsCheckedOut ? 'the working tree' : `head ${head.slice(0, 12)}`;
      // The languages of the tree this review reads — the head's own when it
      // is not checked out — listed before that tree is removed below. A
      // head that is not checked out and changes no file was never
      // materialised: the working tree is not the head, so nothing is
      // recorded rather than the wrong tree's languages.
      projectLanguages =
        unavailable !== null
          ? { languages: null, source: `could not be determined (${unavailable})` }
          : !headIsCheckedOut && tree === null
            ? { languages: null, source: `not recorded: head ${head.slice(0, 12)} was not checked out (no file changed)` }
            : await resolveProjectLanguagesAsync(ctx.plugin.storage.stack, ctx.projectPath, { walkRoot: scanRoot });

      if (unavailable !== null) {
        // gitleaks reads commits, not files, and still runs below.
        out.tools_run.push({ name: 'semgrep', status: 'failed', reason: unavailable });
        if (changed.some(isPython)) out.tools_run.push({ name: 'bandit', status: 'failed', reason: unavailable });
        if (changed.some(isGoSource)) out.tools_run.push({ name: GOSEC, status: 'failed', reason: unavailable });
        if (cppSources(changed).length > 0) out.tools_run.push({ name: 'cppcheck', status: 'failed', reason: unavailable });
        if (touched.some(isManifest)) out.tools_run.push({ name: 'trivy', status: 'failed', reason: unavailable });
        // The opt-in cannot be read either: a changed .sql file is squawk's.
        if (changed.some(isSqlFile)) out.tools_run.push({ name: SQUAWK, status: 'failed', reason: unavailable });
      } else {
        const present = changed.filter((f) => isFileOnDisk(join(scanRoot, f)));
        // Read before the checkout is removed below: the identities are
        // computed after this returns, and from the working tree they hashed
        // another version of each file, or none.
        if (tree !== null) readSource = snapshotSources(scanRoot, present);
        const submodules = await gitlinksAmong(ctx.projectPath, head, changed);
        semgrepTrace = await runSemgrep(ctx, input, out, { scanRoot, reportDir, changed, present, where, submodules });
        if (!out.cancelled) banditTrace = await runBandit(ctx, out, { scanRoot, reportDir, files: present.filter(isPython) });
        if (!out.cancelled) await runGosec(ctx, out, { scanRoot, reportDir, files: present.filter(isGoSource) });
        if (!out.cancelled) await runCppcheck(ctx, out, { scanRoot, reportDir, files: cppSources(present), present });
        if (!out.cancelled && touched.some(isManifest)) await runTrivy(ctx, out, { scanRoot, reportDir, touched });
        if (!out.cancelled) await runClientTrust(out, { scanRoot, files: present });
        if (!out.cancelled) await runSquawk(ctx, out, { scanRoot, files: present.filter(isSqlFile) });
      }

      // The diff itself, for weakened tests and added suppressions: git reads it, whichever tree the scanners read.
      if (!out.cancelled) {
        const target: { kind: 'worktree'; untracked: true } | { kind: 'commit'; sha: string } = headIsCheckedOut
          ? { kind: 'worktree', untracked: true }
          : { kind: 'commit', sha: head };
        const integrity = await runTestIntegrityCheck(ctx.projectPath, { base, head, target });
        if (integrity !== null) {
          out.tools_run.push(integrity.toolRun);
          out.missing_tools.push(...integrity.missing);
          const findings = integrity.findings;
          out.parser_inputs.push({ parser: { name: TEST_INTEGRITY_TOOL, parse: () => ({ findings, cves: [] }) }, input: null });
        }
        // Its own pass and name, never a gap: its bounds are said in its reason. It lists only what
        // .guardianignore does not ignore, before the bounds, so a left-out tree never fills them — one the change
        // deletes whole too (a git listing holds only project paths). The factory's result filter keeps its rule.
        const exclusions = ctx.exclusions;
        const member = exclusions !== null ? (p: string): boolean => !exclusions.ignores(p) : null;
        const suppressions = await runSuppressionCheck(ctx.projectPath, { base, head, target, ...(member !== null ? { member } : {}) });
        if (suppressions !== null) {
          out.tools_run.push(suppressions.toolRun);
          const added = suppressions.findings;
          out.parser_inputs.push({ parser: { name: SUPPRESSIONS_TOOL, parse: () => ({ findings: added, cves: [] }) }, input: null });
          handOff = suppressions.handOff ?? null;
        }
        // What a Semgrep directive the change adds hides (3.21.0): Semgrep again over those files, its own arguments.
        if (handOff !== null && semgrepTrace !== null) {
          const r = await restoreSemgrep(semgrepTrace, handOff, { reportDir, env: ctx.scriptEnv, signal: ctx.signal, ...(ctx.onLog ? { onLog: ctx.onLog } : {}) });
          if (r.toolRun !== null) restoredInto(out, r.toolRun, r.gap, [...r.restored, ...r.reasoned]);
          out.cancelled ||= r.cancelled;
        }
        // And a Bandit one (3.22.0): Bandit again over those files, --ignore-nosec, as its run was made.
        if (handOff !== null && banditTrace !== null && !out.cancelled) {
          const r = await restoreBandit(banditTrace, handOff, { reportDir, env: ctx.scriptEnv, signal: ctx.signal, ...(ctx.onLog ? { onLog: ctx.onLog } : {}) });
          if (r.toolRun !== null) restoredInto(out, r.toolRun, r.gap, [...r.restored, ...r.reasoned]);
          out.cancelled ||= r.cancelled;
        }
        // The deferral markers the change adds (3.21.0): the same reader, its own pass and name, the same member — a path
        // the list leaves out read when the merge base's list keeps it (3.22.0), the pass's findings filtered by that rule.
        const deferrals = await runDeferralCheck(ctx.projectPath, {
          base,
          head,
          target,
          ...(member !== null && exclusions !== null ? { member, ignored: (p: string): boolean => exclusions.ignores(p) } : {}),
        });
        if (deferrals !== null) {
          out.tools_run.push(deferrals.toolRun);
          const deferred = deferrals.findings;
          out.parser_inputs.push({ parser: { name: DEFERRALS_TOOL, parse: () => ({ findings: deferred, cves: [] }) }, input: null });
        }
        // This machine's personal data the change adds (3.21.0): every path, the same member.
        const personal = await runPersonalDataCheck(ctx.projectPath, { base, head, target, ...(member !== null ? { member } : {}) });
        if (personal !== null) {
          out.tools_run.push(personal.toolRun);
          const leaked = personal.findings;
          out.parser_inputs.push({ parser: { name: PERSONAL_DATA_TOOL, parse: () => ({ findings: leaked, cves: [] }) }, input: null });
        }
      }

      // gitleaks over the PR's commits — and, when head is what is checked
      // out, over the files no commit holds yet (`protect --staged` used to
      // look at the index; this looks at everything uncommitted).
      if (!out.cancelled) {
        const secrets = await runGitleaksScan({
          projectPath: ctx.projectPath,
          reportDir,
          scope: { kind: 'range', base, head, workingTree: headIsCheckedOut },
          env: ctx.scriptEnv,
          signal: ctx.signal,
          ...(ctx.onLog ? { onLog: ctx.onLog } : {}),
        });
        out.tools_run.push(...secrets.tools_run);
        out.missing_tools.push(...secrets.missing_tools);
        out.parser_inputs.push(...secrets.parser_inputs);
        out.cancelled ||= secrets.cancelled;
        // What a gitleaks directive the change adds hides (3.21.0): gitleaks again over a copy of those files.
        const leaks = handOff !== null ? filesToRerun(handOff, 'gitleaks', () => true) : [];
        if (handOff !== null && leaks.length > 0 && !out.cancelled) {
          const g = await gitleaksWithoutAllow({ projectPath: ctx.projectPath, readFrom: scanRoot, reportDir, env: ctx.scriptEnv, signal: ctx.signal, ...(ctx.onLog ? { onLog: ctx.onLog } : {}) }, leaks);
          const normal = secrets.parser_inputs.flatMap((t) => t.parser.parse(t.input, { project_path: ctx.projectPath }).findings);
          const h = hiddenFindings(handOff, 'gitleaks', normal, g.findings);
          restoredInto(out, g.toolRun, g.gap, [...h.restored, ...h.reasoned]);
          out.cancelled ||= g.cancelled;
        }
      }
      // The scanner configuration the change edits (3.21.0, HD-4), last: each file a reader that ran here read.
      if (!out.cancelled) {
        const cfg = await scannerConfigChanges(ctx.projectPath, { base, head, against: headIsCheckedOut ? 'worktree' : { commit: head }, refApplied: false }, out.tools_run);
        const named = cfg.findings;
        if (named.length > 0) out.parser_inputs.push({ parser: { name: SUPPRESSIONS_TOOL, parse: () => ({ findings: named, cves: [] }) }, input: null });
        if (cfg.note !== null) out.tools_run.push({ name: SUPPRESSIONS_TOOL, status: 'ok', reason: cfg.note });
      }
    } finally {
      if (tree) cleanupNote = await tree.remove();
    }

    // A pull request that edits .guardianignore changes what every scan of
    // the project leaves out — this review's included. Say so, every time.
    const warnings = changed.includes(GUARDIAN_IGNORE_FILE)
      ? [
          `This diff changes ${GUARDIAN_IGNORE_FILE}, which decides what every dev-guardian scan of this ` +
            "project leaves out (this review applied the working tree's copy). Review that change before " +
            'trusting a quiet result: a pattern added there hides findings, it does not fix them.',
        ]
      : [];
    // The same for Trivy's suppression file, which this review honoured from the tree it read.
    if (changed.includes(PROJECT_TRIVYIGNORE)) {
      warnings.push(
        `This diff changes ${PROJECT_TRIVYIGNORE}, which Trivy honours: every vulnerability id listed there is ` +
          "not reported (this review applied the reviewed tree's copy). Review that change before trusting a " +
          'quiet dependency result: an entry added there hides a finding, it does not fix it.',
      );
    }
    // squawk's opt-in: an edit decides what it reports, a deletion turns it off (runners/squawkRun.ts).
    const squawkNote = await squawkConfigWarning(ctx.projectPath, base, head);
    if (squawkNote !== null) warnings.push(squawkNote);
    // Manifest gaps the diff did not touch: named, never the review's coverage.
    const preexisting = preexistingNote(out.preexistingGaps);
    if (preexisting !== null) warnings.push(preexisting);
    // A head checkout made without the repository's own filter drivers (or
    // anything else its git configuration names) says so.
    const notApplied = tree === null ? null : describeNotApplied(gitKeysSaid(tree.notApplied));
    if (notApplied !== null) warnings.push(`Head checkout: ${notApplied}.`);

    return {
      outcome: out.cancelled ? 'cancelled' : 'completed',
      tools_run: out.tools_run,
      missing_tools: [...new Set(out.missing_tools)],
      parser_inputs: out.parser_inputs,
      report_paths: [reportDir],
      ...(readSource !== undefined ? { readSource } : {}),
      ...(inProject !== undefined ? { inProject } : {}),
      ...(warnings.length > 0 ? { warnings } : {}),
      extras: {
        base_sha: base,
        head_sha: head,
        scanned_tree: headIsCheckedOut ? 'working_tree' : 'head_checkout',
        changed_files: changed.length,
        // Whether the Semgrep registry ran — OWASP coverage
        // (`frameworks/coverage.ts`) claims registry categories only when
        // the row says `false`, as scan_sast's rows always have.
        local_only: input.local_only === true,
        ...(projectLanguages !== null ? { [PROJECT_LANGUAGES_META_KEY]: projectLanguages } : {}),
        ...(cleanupNote !== null ? { cleanup_warning: cleanupNote } : {}),
        ...(out.manifestGaps !== undefined && out.manifestGaps.length > 0 ? { manifest_coverage_gaps: out.manifestGaps } : {}),
        ...(out.preexistingGaps !== undefined && out.preexistingGaps.length > 0
          ? { preexisting_manifest_gaps: out.preexistingGaps }
          : {}),
      },
    };
  },
});

interface Collected {
  tools_run: ToolRun[];
  missing_tools: string[];
  parser_inputs: ScannerInvocation['parser_inputs'];
  cancelled: boolean;
  /** Trivy's manifest gaps the diff touched (`judgeTrivyFs`), for the coverage warning. */
  manifestGaps?: TrivyFsJudgement['gaps'];
  /** Trivy's manifest gaps the diff did not touch: the project's, noted, never the review's. */
  preexistingGaps?: TrivyFsJudgement['gaps'];
}

/**
 * A second run's entry and what it restored (3.21.0, `testintegrity/hiddenByDirective.ts`): its `tools_run` entry —
 * a gap when it failed, was cancelled or read its files only in part — and its findings, judged like the others.
 */
function restoredInto(out: Collected, toolRun: ToolRun, gap: boolean, findings: readonly Finding[]): void {
  out.tools_run.push(toolRun);
  if (gap) markMissing(out.missing_tools, toolRun.name);
  const found = [...findings];
  out.parser_inputs.push({ parser: { name: SUPPRESSIONS_TOOL, parse: () => ({ findings: found, cves: [] }) }, input: null });
}

/** The most a head checkout's snapshot holds; a file past it reads as unreadable (the snippet stands in). */
const SOURCE_SNAPSHOT_MAX_CHARS = 64 * 1024 * 1024;

/**
 * The text of `files` (project-relative) under `root`, held in memory for
 * the identities the factory computes once `root` — a head checkout — is
 * gone: a reader over them, null for a file it does not hold.
 */
function snapshotSources(root: string, files: readonly string[]): (filePath: string) => string | null {
  const read = makeSourceReader(root);
  const texts = new Map<string, string>();
  let total = 0;
  for (const file of files) {
    const text = read(file);
    if (text === null) continue;
    if (total + text.length > SOURCE_SNAPSHOT_MAX_CHARS) break;
    total += text.length;
    texts.set(file, text);
  }
  return (filePath) => texts.get(filePath.replace(/\\/g, '/')) ?? null;
}

const isPython = (f: string): boolean => f.toLowerCase().endsWith('.py');
const isManifest = (f: string): boolean => MANIFEST_RE.test(basename(f));

/**
 * Semgrep over the changed files present in `scanRoot`. A changed file that
 * is not there (deleted in the working tree since, a submodule) was not
 * scanned: that is a gap in coverage, never a note on a full run.
 */
async function runSemgrep(
  ctx: InvokeContext,
  input: ReviewPrInput,
  out: Collected,
  args: {
    scanRoot: string;
    reportDir: string;
    changed: readonly string[];
    present: readonly string[];
    where: string;
    /** The submodules the diff bumped (`git.ts#gitlinksAmong`): their new commits are read by nothing here. */
    submodules: readonly string[];
  },
): Promise<SemgrepRunTrace | null> {
  // The shared Semgrep coverage gaps (runners/semgrepCoverageGaps.ts): the
  // changed files over the size limit, the submodules the diff bumped — on
  // the entry just pushed, for a Semgrep that ran or was meant to.
  const withGaps = async (scannedNothing: boolean): Promise<void> => {
    const at = out.tools_run.length - 1;
    const entry = out.tools_run[at];
    if (entry === undefined || entry.name !== 'semgrep') return;
    const gaps = await semgrepCoverageGaps(args.scanRoot, { files: args.present, submodules: args.submodules });
    const applied = applySemgrepCoverageGaps(entry, gaps, { scannedNothing });
    out.tools_run[at] = applied.toolRun;
    if (applied.missing) markMissing(out.missing_tools, 'semgrep');
  };
  const missing = args.changed.length - args.present.length;
  const gap = missing > 0 ? `${missing} changed file(s) not in ${args.where} were not scanned` : null;
  if (args.changed.length === 0) {
    out.tools_run.push({ name: 'semgrep', status: 'skipped', reason: 'no changed file between base and head' });
    return null;
  }
  if (args.present.length === 0) {
    out.tools_run.push({ name: 'semgrep', status: 'skipped', reason: gap ?? 'nothing to scan' });
    out.missing_tools.push('semgrep');
    await withGaps(false);
    return null;
  }
  if (!(await scannerAvailable('semgrep'))) {
    out.tools_run.push({ name: 'semgrep', status: 'skipped', reason: 'not_installed' });
    out.missing_tools.push('semgrep');
    return null;
  }
  const plan = planSemgrepConfigs(ctx.projectPath, ctx.plugin, input.local_only === true);
  if (plan.nothingToRun) {
    out.tools_run.push({
      name: 'semgrep',
      status: 'skipped',
      reason: 'local_only=true but this project has no local Semgrep rules — nothing to run',
    });
    out.missing_tools.push('semgrep');
    return null;
  }
  // `.guardian/scan.yml`'s timeouts and jobs, `.guardian/` excluded (runners/semgrepRun.ts).
  const configArgs = [...plan.args, ...semgrepScanFlags(args.scanRoot).args];
  const rules = {
    configs: plan.rulePacks,
    ctx: { projectPath: ctx.projectPath, cwd: args.scanRoot },
    loadedFrom: plan.ruleConfigs,
    // The plugin's pack's own fixpoint timeouts are its gap, not the review's.
    packCheckIds: pluginPackCheckIds(plan.pluginPacks, { cwd: args.scanRoot }),
    nonPackTaintRules: mayHoldTaintRules(plan.ruleConfigs),
  };
  const run = await semgrepOnFiles({
    configArgs,
    files: args.present,
    cwd: args.scanRoot,
    reportDir: args.reportDir,
    env: ctx.scriptEnv,
    signal: ctx.signal,
    ...(ctx.onLog ? { onLog: ctx.onLog } : {}),
    rules,
  });
  // Run from `scanRoot` (a temporary tree for a ref), Semgrep names the
  // project's rules by their absolute path; stored canonical, as scan_sast's.
  const parser = semgrepParserFor(plan.rulePacks, { projectPath: ctx.projectPath, cwd: args.scanRoot });
  for (const raw of run.reports) out.parser_inputs.push({ parser, input: raw });
  // What the engine cannot do — report taint fixpoint timeouts, resolve the
  // LLM pack's node: imports — said once, as scan_sast says it.
  const engineNote = semgrepEngineNote(semgrepEngineOf(run.reports[0] ?? null));
  out.tools_run.push(
    withNotes(run.toolRun, [...plan.notes, ...(gap !== null ? [gap] : []), ...(engineNote !== null ? [engineNote] : [])]),
  );
  // Scanned nothing at all, not every changed file, or some only partly
  // parsed or rules that did not load (`ok` + missing, runners/semgrepReport.ts):
  // a gap, not a clean result.
  // The plugin's LLM pack missing from disk (runners/semgrepConfigs.ts) is a gap too.
  const partial = run.toolRun.status === 'ok' && (run.partial.length > 0 || run.failedRules.length > 0 || plan.packMissing);
  if (run.nothingScanned || gap !== null || partial) out.missing_tools.push('semgrep');
  await withGaps(run.nothingScanned);
  out.cancelled ||= run.cancelled;
  // The run as made (3.21.0): what the second run over the files holding a directive the change adds repeats.
  return { configArgs, cwd: args.scanRoot, rules, reports: run.reports };
}

/** Bandit over the changed `.py` files present in `scanRoot`; the run as made (3.22.0), null when none ran. */
async function runBandit(
  ctx: InvokeContext,
  out: Collected,
  args: { scanRoot: string; reportDir: string; files: readonly string[] },
): Promise<BanditRunTrace | null> {
  if (args.files.length === 0) return null;
  if (!(await scannerAvailable('bandit'))) {
    out.tools_run.push({ name: 'bandit', status: 'skipped', reason: 'not_installed' });
    out.missing_tools.push('bandit');
    return null;
  }
  const run = await banditOnFiles({
    files: args.files,
    cwd: args.scanRoot,
    reportDir: args.reportDir,
    env: ctx.scriptEnv,
    signal: ctx.signal,
    ...(ctx.onLog ? { onLog: ctx.onLog } : {}),
  });
  for (const raw of run.reports) out.parser_inputs.push({ parser: banditParser, input: raw });
  out.tools_run.push(run.toolRun);
  out.cancelled ||= run.cancelled;
  // No --ini: review_pr's Bandit reads no configuration, and its second run reads none either.
  return { cwd: args.scanRoot, reports: run.reports };
}

/**
 * gosec over the packages of the changed Go files present in `scanRoot`, its
 * issues kept to those files: the rest of a package is read for its types,
 * not reviewed.
 */
async function runGosec(
  ctx: InvokeContext,
  out: Collected,
  args: { scanRoot: string; reportDir: string; files: readonly string[] },
): Promise<void> {
  if (args.files.length === 0) return;
  const pass = await gosecOnPackages({
    files: args.files,
    cwd: args.scanRoot,
    reportDir: args.reportDir,
    env: ctx.scriptEnv,
    signal: ctx.signal,
    ...(ctx.onLog ? { onLog: ctx.onLog } : {}),
  });
  const reviewed = new Set(args.files);
  const directives = pass.reports.length > 0 ? lineDirectivesOf(args.scanRoot, args.files, 'go') : null;
  for (const raw of pass.reports) {
    const theirs = gosecIssuesIn(raw, args.scanRoot, (f, line) => reviewed.has(f) || (directives?.holderOf(f, line) ?? null) !== null);
    out.parser_inputs.push({ parser: placedBy(gosecParser, directives), input: theirs });
  }
  if (pass.toolRun !== null) out.tools_run.push(pass.toolRun);
  for (const name of pass.missing) if (!out.missing_tools.includes(name)) out.missing_tools.push(name);
  out.cancelled ||= pass.cancelled;
}

/**
 * cppcheck over the changed C/C++ translation units present in `scanRoot` — from the list, never a compile database.
 * `present`: every changed file there, for a header's line directives (`runners/lineDirectives.ts`).
 */
async function runCppcheck(
  ctx: InvokeContext,
  out: Collected,
  args: { scanRoot: string; reportDir: string; files: readonly string[]; present: readonly string[] },
): Promise<void> {
  if (args.files.length === 0) return;
  const pass = await cppcheckSources({
    projectPath: args.scanRoot,
    files: args.files,
    scoped: true,
    reportDir: args.reportDir,
    env: ctx.scriptEnv,
    signal: ctx.signal,
    ...(ctx.onLog ? { onLog: ctx.onLog } : {}),
  });
  const parser = placedBy(cppcheckParser, pass.reports.length > 0 ? lineDirectivesOf(args.scanRoot, args.present, 'c') : null);
  for (const report of pass.reports) out.parser_inputs.push({ parser, input: report });
  if (pass.toolRun !== null) out.tools_run.push(pass.toolRun);
  for (const name of pass.missing) if (!out.missing_tools.includes(name)) out.missing_tools.push(name);
  out.cancelled ||= pass.cancelled;
}

/** The client-trust checks over the changed files present in `scanRoot` (findings kept to them). */
async function runClientTrust(out: Collected, args: { scanRoot: string; files: readonly string[] }): Promise<void> {
  const result = await runClientTrustChecks(args.scanRoot, { files: args.files });
  if (result === null) return;
  out.tools_run.push(result.toolRun);
  out.missing_tools.push(...result.missing);
  out.parser_inputs.push({ parser: clientTrustParser(result.findings), input: null });
}

/**
 * squawk over the changed `.sql` files present in `scanRoot`, when it opts in with a root `.squawk.toml`: without
 * one, nothing — no entry, no gap. With one, a missing squawk is a gap (the project asked for it), and so is a file
 * squawk could not parse.
 */
async function runSquawk(ctx: InvokeContext, out: Collected, args: { scanRoot: string; files: readonly string[] }): Promise<void> {
  if (args.files.length === 0) return;
  const optIn = squawkOptIn(args.scanRoot);
  if (optIn === 'absent') return;
  if (optIn === 'unusable') {
    out.tools_run.push({ name: SQUAWK, status: 'failed', reason: 'the root .squawk.toml is not a regular file inside the project, and was not read' });
    out.missing_tools.push(SQUAWK);
    return;
  }
  if (!(await scannerAvailable(SQUAWK))) {
    out.tools_run.push({ name: SQUAWK, status: 'skipped', reason: 'not_installed' });
    out.missing_tools.push(SQUAWK);
    return;
  }
  const pass = await squawkMigrations({ scanRoot: args.scanRoot, files: args.files, signal: ctx.signal, ...(ctx.onLog ? { onLog: ctx.onLog } : {}) });
  for (const report of pass.reports) out.parser_inputs.push({ parser: squawkParser, input: report });
  out.tools_run.push(pass.toolRun);
  if (pass.missing) out.missing_tools.push(SQUAWK);
  out.cancelled ||= pass.cancelled;
}

/** Trivy over the head's dependency manifests, when one of them changed. */
async function runTrivy(
  ctx: InvokeContext,
  out: Collected,
  args: { scanRoot: string; reportDir: string; touched: readonly string[] },
): Promise<void> {
  if (!(await scannerAvailable('trivy'))) {
    out.tools_run.push({ name: 'trivy', status: 'skipped', reason: 'not_installed' });
    out.missing_tools.push('trivy');
    return;
  }
  const outFile = join(args.reportDir, 'deps.json');
  // Never in the tree under review, never its trivy.yaml: a pull request
  // could otherwise add one that silences its own dependency
  // (runners/trivyRun.ts). Its .trivyignore is honoured and named — and a
  // diff that edits it is called out beside .guardianignore.
  const run = await spawnTrivy({
    args: ['fs', '--scanners', 'vuln', '--format', 'json', '--output', outFile, '--quiet'],
    target: args.scanRoot,
    workDir: args.reportDir,
    ignoreFrom: args.scanRoot,
    env: ctx.scriptEnv,
    signal: ctx.signal,
    onLog: ctx.onLog,
  });
  const raw = readJsonSafe(outFile);
  if (run.outcome === 'cancelled') out.cancelled = true;
  if (run.outcome === 'completed' && raw !== null) {
    out.parser_inputs.push({ parser: trivyParser, input: raw });
    // The judgement scan_deps, deps_audit and scan_wordpress share (round 2,
    // item 1): a manifest in the reviewed tree Trivy read nothing for is a
    // named gap. Why Trivy ran goes after its verdict: `no_supported_manifest`
    // leads a reason the coverage warning reads.
    const judged = judgeTrivyFs({ projectPath: args.scanRoot, raw, run, exclusions: ctx.exclusions });
    const scoped = scopeManifestGaps(judged, args.touched);
    const why = 'a dependency manifest changed';
    out.tools_run.push({ ...scoped.toolRun, reason: scoped.toolRun.reason !== undefined ? `${scoped.toolRun.reason}; ${why}` : why });
    out.missing_tools.push(...scoped.missing);
    out.manifestGaps = scoped.gaps;
    out.preexistingGaps = scoped.preexisting;
  } else {
    out.tools_run.push(
      withHonoured(
        {
          name: 'trivy',
          status: 'failed',
          reason: raw === null ? `no report: ${trivyFailureReason(run)}` : trivyFailureReason(run),
        },
        run,
      ),
    );
  }
}

/**
 * Every path `base...head` touches, relative to the project — added,
 * modified, renamed AND deleted (`changedFiles` leaves deletions out: they
 * are nothing to scan, but a deleted lock file leaves its manifest
 * unreadable). `changed` when git cannot answer.
 */
async function touchedPaths(cwd: string, base: string, head: string, changed: readonly string[]): Promise<string[]> {
  const r = await git(cwd, ['diff', '-z', '--name-only', '--relative', '--no-renames', `${base}...${head}`, '--']);
  return r.exitCode === 0 ? splitNul(r.stdout) : [...changed];
}

/** Pre-existing gaps named in the note, at most. */
const MAX_PREEXISTING_NAMED = 5;

/**
 * A review's Trivy verdict, scoped to its diff (round 3) — as its Semgrep
 * gaps are (M1 / M2: only what the diff touched). A manifest Trivy read
 * nothing for is the REVIEW's gap only when the diff touches it or a lock
 * file of its ecosystem beside it; an unchanged, unlocked manifest is the
 * project's, would make every review of the project partial, and is
 * returned as `preexisting` — a note, bounded, never lower coverage. The
 * walk's own gap (`trivy:manifest-walk`) stays: a cut walk cannot say
 * whether the diff's manifests were read. So does the Maven offline gap
 * (`trivy:maven-offline`): a pom scanned offline is the whole scan's, diff or
 * not.
 */
function scopeManifestGaps(
  judged: TrivyFsJudgement,
  touched: readonly string[],
): TrivyFsJudgement & { preexisting: TrivyFsJudgement['gaps'] } {
  if (judged.gaps.length === 0) return { ...judged, preexisting: [] };
  const set = new Set(touched.map((p) => p.split('\\').join('/')));
  const locks = new Map(MANIFEST_ECOSYSTEM_LOCKFILES.map((e) => [e.ecosystem, e.lockfiles]));
  const isTouched = (ecosystem: string, file: string): boolean => {
    if (set.has(file)) return true;
    const dir = file.includes('/') ? file.slice(0, file.lastIndexOf('/') + 1) : '';
    return (locks.get(ecosystem) ?? []).some((lock) => set.has(`${dir}${lock}`));
  };
  const gaps: TrivyFsJudgement['gaps'] = [];
  const preexisting: TrivyFsJudgement['gaps'] = [];
  for (const g of judged.gaps) {
    const mine = g.files.filter((f) => isTouched(g.ecosystem, f));
    const theirs = g.files.filter((f) => !isTouched(g.ecosystem, f));
    if (mine.length > 0) gaps.push({ ecosystem: g.ecosystem, files: mine });
    if (theirs.length > 0) preexisting.push({ ecosystem: g.ecosystem, files: theirs });
  }
  const walk = judged.missing.filter((m) => m === TRIVY_MANIFEST_WALK_GAP || m === TRIVY_MAVEN_OFFLINE_GAP);
  let toolRun: ToolRun = judged.toolRun;
  let missing: string[];
  if (gaps.length > 0) {
    // Trivy read nothing at all (skipped, bare `trivy`), or missed ecosystems the diff touched.
    missing = judged.toolRun.status === 'skipped' ? ['trivy', ...walk] : [...gaps.map((g) => `trivy:${g.ecosystem}`), ...walk];
  } else {
    // Nothing the diff touched is unread: Trivy's run is the review's, ok.
    const reason = judged.toolRun.reason?.replace(/^no_supported_manifest(; )?/, '');
    toolRun = { ...judged.toolRun, status: 'ok' };
    if (reason !== undefined && reason.length > 0) toolRun.reason = reason;
    else delete toolRun.reason;
    missing = walk;
  }
  return { toolRun, missing, gaps, preexisting };
}

/** The review's note for gaps its diff did not touch, or null. */
function preexistingNote(gaps: TrivyFsJudgement['gaps'] | undefined): string | null {
  const files = (gaps ?? []).flatMap((g) => g.files);
  if (files.length === 0) return null;
  const shown = files.slice(0, MAX_PREEXISTING_NAMED).join(', ');
  const more = files.length > MAX_PREEXISTING_NAMED ? ` and ${files.length - MAX_PREEXISTING_NAMED} more` : '';
  return (
    `pre-existing: ${files.length} manifest(s) Trivy cannot read, not changed by this diff: ${shown}${more} — ` +
    'a gap of the project (scan_deps names it), not of this review'
  );
}

function isFileOnDisk(path: string): boolean {
  try {
    return lstatSync(path).isFile();
  } catch {
    return false;
  }
}

function withNotes(run: ToolRun, notes: readonly string[]): ToolRun {
  if (notes.length === 0) return run;
  return { ...run, reason: [run.reason, ...notes].filter((s) => s !== undefined).join('; ') };
}

/** origin/HEAD, then main, master, origin/main, origin/master — the first that names a commit. */
async function defaultBaseRef(cwd: string): Promise<string | null> {
  const originHead = await git(cwd, ['symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD']);
  const candidates: string[] = [];
  if (originHead.exitCode === 0) candidates.push(originHead.stdout.trim().replace(/^refs\/remotes\//, ''));
  candidates.push('main', 'master', 'origin/main', 'origin/master');
  for (const ref of candidates) {
    if (ref.length > 0 && (await resolveCommit(cwd, ref)) !== null) return ref;
  }
  return null;
}

function refused(code: DomainError['code'], message: string): ToolResult<Record<string, unknown>> {
  return { ok: false, error: { code, message } };
}

const tool = defineTool({
  ...reviewPr,
  inputSchema,
  handler: async (inp, plugin, callMeta): Promise<ToolResult<Record<string, unknown>>> => {
    let projectPath: string;
    try {
      projectPath = resolveProjectPath(inp.project_path).path;
    } catch (e) {
      // The pipeline reports an invalid project_path itself.
      if (e instanceof InvalidProjectPathError) return reviewPr.handler(inp, plugin, callMeta);
      throw e;
    }

    const state = await repoState(projectPath);
    if (state.kind === 'not_git') {
      return refused('not_a_git_repo', `${projectPath} is not inside a git repository — there is no diff to review.`);
    }
    if (state.kind === 'error') return refused('not_a_git_repo', `git could not read ${projectPath}: ${state.message}`);
    if (state.kind === 'no_commits') {
      return refused('target_not_found', 'The repository has no commits yet — there is no base or head to diff.');
    }

    const headLabel = typeof inp.head_ref === 'string' && inp.head_ref.length > 0 ? inp.head_ref : 'HEAD';
    let baseLabel: string;
    if (typeof inp.base_ref === 'string' && inp.base_ref.length > 0) {
      baseLabel = inp.base_ref;
    } else {
      const found = await defaultBaseRef(projectPath);
      if (found === null) {
        return refused(
          'target_not_found',
          'No base ref given and none found (no origin/HEAD, main, master, origin/main or origin/master). ' +
            'Pass base_ref.',
        );
      }
      baseLabel = found;
    }
    const baseSha = await resolveCommit(projectPath, baseLabel);
    if (baseSha === null) return refused('target_not_found', `base_ref "${baseLabel}" does not name a commit.`);
    const headSha = await resolveCommit(projectPath, headLabel);
    if (headSha === null) return refused('target_not_found', `head_ref "${headLabel}" does not name a commit.`);

    const result = await reviewPr.handler({ ...inp, base_ref: baseSha, head_ref: headSha }, plugin, callMeta);
    return result.ok ? { ...result, base_ref: baseLabel, head_ref: headLabel } : result;
  },
});

registerToolModule(tool);
