/**
 * Ordered scan pipeline for the headless CI entry point.
 *
 * Builds an ephemeral `PluginContext` — a throwaway SQLite database under a
 * fresh `mkdtemp` directory, a probed shell, a no-op progress notifier — and
 * drives it through the SAME tool handlers `server.ts` registers for an
 * interactive MCP session (`TOOLS.find(t => t.name === …).handler(...)`).
 * That is `host-rules/AGENTS.md`'s own rule — "invoke the MCP tools rather
 * than shelling out to the scanners" — applied to the CLI itself: there is
 * no second implementation of any scan, so when e.g. `scan_sast` changes, CI
 * changes with it (the design of record).
 *
 * Order is not cosmetic (the design of record): `map_attack_surface` persists the
 * route inventory that `scan_dast` and `validate_finding` both refuse
 * without. `SCAN_SEQUENCE` documents the full order; `scan_dast` is included
 * only when the caller supplies a base url (the design of record — starting the
 * application is a separate, explicit capability, deliberately withheld from
 * the MCP tool itself).
 *
 * A step that refuses (`ok: false`), throws, or names a tool this build does
 * not register is RECORDED, never allowed to abort the run: the remaining
 * steps still execute, and the gap feeds the coverage signal `gate.ts`
 * reads. Stopping at the first gap would report less than continuing and
 * saying what was missed.
 *
 * The files a step's scanner could read only in part travel with the step
 * (`ScanStepResult.partial_parses`, see {@link partialParsesOf}), keyed by
 * the `missing_tools` name they cause, so the gate can match
 * `--accept-partial-parse` against exactly that gap.
 *
 * Findings are read back OUT of the ephemeral database after every step has
 * run, never out of a step's own return payload — the tools that produce
 * findings (`security_scan_full`, `scan_dast`) already persist them as a
 * side effect of their own handlers, the same way they do for an
 * interactive MCP session.
 *
 * `rulesRef` (`--rules-ref`): the project's Semgrep rules and the scanner
 * configuration `ci/refConfig.ts` lists are copied from that commit into this
 * run's temporary directory, and every step reads the copy
 * (`PluginContext.repoConfigFromRef`) — never the tree's. The result says
 * what was copied and which configuration files the tree changes
 * (`rulesSource`). A file the ref has but that cannot be copied stops the run
 * before any step, with `CiRefError`.
 *
 * `diffBase` (`--diff-base`, else the `--baseline-ref` / `--rules-ref`
 * ref): one more step reads the CHANGE from that ref's merge base to the
 * working tree, untracked files included, for weakened tests
 * (`testintegrity/`, {@link TEST_INTEGRITY_STEP}) — a whole-project scan has
 * no diff of its own to read them from. Its findings join the scan's, so the
 * gate judges them like any other: a focused `.only` is high, the rest medium.
 * A second step, `guardian-suppressions`, reads the same change for the
 * suppressions it adds with no reason (`testintegrity/suppressions.ts`):
 * medium or low, so nothing of it blocks at the default `--fail-on high`, and
 * what its bounds left unread is a note (`ScanStepResult.notes`), never a gap.
 * That step lists only what `.guardianignore` keeps — the `rulesRef` copy's
 * when given — before its bounds, as `review_pr`'s and a diff-scoped
 * `scan_sast`'s pass do (3.17.0). The weakened-tests step reads every path,
 * as it always has: a focused test in a path the file lists still blocks.
 * Then, the same way (3.21.0), `guardian-deferrals` (the deferral markers the
 * change adds, `testintegrity/deferrals.ts`: medium) and
 * `guardian-personal-data` (this machine's personal data it adds,
 * `testintegrity/personalData.ts`: medium, low for the git email).
 *
 * A run's own notes (`ToolRun.notes`: what the secrets working-tree pass left
 * unread past a bound that is no gap — a file under a `working-tree-encoding`
 * over the copy's size bounds, or not on disk) are its step's `notes` too,
 * each prefixed with the run's name (3.20.0, fix round 3).
 */

import { mkdirSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { PluginContext } from '../context.js';
import { isScopedScan } from '../history/scanRoles.js';
import { keptByExclusions, loadProjectExclusions } from '../platform/guardianIgnore.js';
import { canonicalPath, resolveProjectPath } from '../platform/projectPath.js';
import { resolveScriptsDir } from '../platform/scriptsDir.js';
import { assignIdentities, makeSourceReader } from '../fingerprint/findingIdentity.js';
import { dedupeFindings } from '../runners/findingMerge.js';
import { GITLEAKS_HISTORY, GITLEAKS_WORKING_TREE, gitleaksWithoutAllow } from '../runners/gitleaksScan.js';
import { gitleaksParser } from '../runners/scannerParsers/gitleaks.js';
import { restoreBandit } from '../runners/banditRestore.js';
import { restoreSemgrep } from '../runners/semgrepRestore.js';
import { FIXPOINT_TIMEOUT_PACK_TYPE } from '../runners/semgrepReport.js';
import { probeShell } from '../platform/shellProbe.js';
import { jobsAboveDefaultNote, loadScanSettings, type ScanSettingsLoad } from '../platform/scanSettings.js';
import { BANDIT_TOOL_NAME } from '../runners/scannerParsers/bandit.js';
import { SEMGREP_TOOL_NAME } from '../runners/scannerParsers/semgrep.js';
import { GuardianDatabase } from '../storage/db.js';
import { runMigrations } from '../storage/migrations/runner.js';
import { Storage } from '../storage/index.js';
import { TOOLS } from '../tools/index.js';
import type { Finding, ToolRun } from '../types.js';
import { namesTheIgnoreList, scannerConfigChanges } from './configChanged.js';
import { changeMergeBase, configDifferences, copyConfigFromRef, type RefConfigCopy, type ResolvedRef } from './refConfig.js';
import { shallowBoundary } from '../runners/git.js';
import { filesChangedFrom } from './changedSince.js';
import { acceptedByHistoryIgnores } from './gitleaksIgnore.js';
import { readInHistoryHunks } from './historyHunks.js';
import { DEFERRALS_TOOL } from '../testintegrity/deferrals.js';
import { TEST_INTEGRITY_TOOL } from '../testintegrity/detect.js';
import { runDeferralCheck, runPersonalDataCheck, runSuppressionCheck, runTestIntegrityCheck } from '../testintegrity/gitChanges.js';
import { PERSONAL_DATA_TOOL } from '../testintegrity/personalData.js';
import { filesToRerun, hiddenFindings } from '../testintegrity/hiddenByDirective.js';
import { SUPPRESSIONS_TOOL, type DirectiveHandOff } from '../testintegrity/suppressions.js';
import { rememberSecretValues, secretValueFormsOf } from './secretValues.js';
import type { PartialParseRef, RulesSource, ScanStepResult } from './types.js';
import { nameTable } from '../platform/nameTable.js';

// Side-effect registration of every tool — populates TOOLS. See
// registerAll.ts's own doc comment; server.ts imports it for the same reason,
// and this module needs the same full registry to look tools up by name.
import '../registerAll.js';

/**
 * The full documented order (the design of record). `scan_dast` always appears
 * here: it is `buildSequence` below that removes it for a run with no base
 * url, never this constant — so `SCAN_SEQUENCE` always names "the order" in
 * full, and any given run's actual sequence is a sub-sequence of it.
 *
 * Exported so the test asserts the implementation and the test share one
 * constant, but the ORDER test itself must assert a literal expected array,
 * not this constant — asserting against `SCAN_SEQUENCE` would pass even if
 * this were defined in the wrong order.
 */
export const SCAN_SEQUENCE: readonly string[] = [
  'detect_stack',
  'security_scan_full',
  'license_compatibility',
  'map_attack_surface',
  'scan_dast',
  'validate_finding',
];

const TEMP_DIR_PREFIX = 'dev-guardian-ci-';

export interface RunScansOptions {
  projectPath: string;
  /** Passed to scan_dast when present; absent means the DAST step is skipped. */
  baseUrl?: string;
  authorizedTarget?: boolean;
  /**
   * `--local-only`: `security_scan_full` runs Semgrep with only the rules on
   * disk and `--metrics=off` — no registry download, no telemetry.
   */
  localOnly?: boolean;
  /** `--rules-ref`, resolved (`ci/refConfig.ts#resolveCiRef`): see the module comment. */
  rulesRef?: ResolvedRef;
  /**
   * The ref a pull request is judged against (`--baseline-ref`, else
   * `--rules-ref`): one more secrets pass reads the FULL content of every file
   * changed since it ({@link FULL_CONTENT_STEP}). gitleaks reads history as
   * `-U0` hunks, and a private key replaced in place, or added directly above
   * a baselined one, left its BEGIN / END lines outside every hunk: the
   * multi-line rule matched nothing and the gate passed (review 12, finding 11).
   */
  changedSince?: ResolvedRef;
  /**
   * Why no step may build the tree (`PluginContext.buildRefused`): the CLI sets
   * it when it judges a pull request against a ref without `--build-pr`.
   */
  buildRefused?: string;
  /** The ref whose change is read for weakened tests — see the module comment. */
  diffBase?: ResolvedRef;
}

/** The step that reads the change since {@link RunScansOptions.diffBase} for weakened tests: its pass's own name. */
export const TEST_INTEGRITY_STEP = TEST_INTEGRITY_TOOL;

/** The step that reads the same change for the suppressions it adds: its pass's own name. */
const SUPPRESSIONS_STEP = SUPPRESSIONS_TOOL;

/** The step that reads the same change for the deferral markers it adds (3.21.0): its pass's own name. */
const DEFERRALS_STEP = DEFERRALS_TOOL;

/** The step that reads the same change for this machine's personal data it adds (3.21.0): its pass's own name. */
const PERSONAL_DATA_STEP = PERSONAL_DATA_TOOL;

/**
 * The extra step under a ref: `scan_secrets` with `scope.paths` — the files
 * changed since the ref (`ci/changedSince.ts#filesChangedFrom`) — which reads
 * each file whole from the working tree and runs no history pass (the
 * whole-project scan read the history). Not `scope.diff`: for a commit range
 * that reads the commits only, as `-U0` hunks again. A step lists at most
 * {@link FULL_CONTENT_BATCH} files (`scope.paths`' limit); more take more
 * steps. A listing git cannot make is a failed step — a gap, never a pass.
 * Its matches over several lines are taken, and its one-line matches whose
 * line the history pass read in no hunk ({@link fullContentFindings}), less
 * those the project's `.gitleaksignore` accepts by their history fingerprint
 * (`ci/gitleaksIgnore.ts`).
 */
const FULL_CONTENT_STEP = 'scan_secrets';
const FULL_CONTENT_BATCH = 1000;

export interface RunScansResult {
  findings: Finding[];
  steps: ScanStepResult[];
  /** Where the rules and configuration came from: the tree, or `rulesRef`. */
  rulesSource: RulesSource;
  /**
   * The project's `.guardian/scan.yml` as the scans read it — the
   * `rulesRef` copy's when given (a pull request cannot accept its own
   * timeouts): the gate's `semgrep.accept_timeouts`, and an `invalid` file
   * the CLI refuses (`platform/scanSettings.ts`).
   */
  scanSettings: ScanSettingsLoad;
}

export async function runScans(opts: RunScansOptions): Promise<RunScansResult> {
  const tmpDir = await mkdtemp(join(tmpdir(), TEMP_DIR_PREFIX));
  try {
    const db = new GuardianDatabase(join(tmpDir, 'guardian.db'));
    try {
      runMigrations(db);
      const storage = new Storage(db);
      const shell = await probeShell(storage.runtimeMeta);
      const ctx: PluginContext = {
        storage,
        shell,
        scriptsDir: resolveScriptsDir(),
        // CI has no progress channel to report to — a no-op sink, same
        // ProgressNotifier shape server.ts wires to the real MCP transport.
        progressNotifier: { send: () => {} },
        ...(opts.buildRefused !== undefined ? { buildRefused: opts.buildRefused } : {}),
        // 3.21.0: scan_sast's whole-project run, as made — what the second run over the files holding a directive the
        // change adds repeats (runners/semgrepRestore.ts; Bandit's, 3.22.0, runners/banditRestore.ts).
        ...(opts.diffBase !== undefined ? { semgrepRuns: [], banditRuns: [] } : {}),
      };

      let rulesSource: RulesSource = { from: 'tree' };
      let refCopy: Pick<RefConfigCopy, 'copied' | 'absent'> | undefined;
      const at = opts.rulesRef;
      if (at !== undefined) {
        const copy = await copyConfigFromRef(opts.projectPath, at, join(tmpDir, 'config-from-ref'));
        refCopy = copy;
        ctx.repoConfigFromRef = { root: copy.root, ref: at.ref, commit: at.commit };
        rulesSource = {
          from: 'ref',
          ref: at.ref,
          commit: at.commit,
          copied: copy.copied,
          absent: copy.absent,
          tree_differences: await configDifferences(opts.projectPath, at, copy),
        };
      }

      // Read before the copy goes with the temporary directory.
      const scanSettings = loadScanSettings(ctx.repoConfigFromRef?.root ?? opts.projectPath);

      const steps: ScanStepResult[] = [];
      for (const name of buildSequence(opts)) {
        steps.push(await runStep(name, buildInput(name, opts), ctx));
        if (name === 'security_scan_full' && opts.changedSince !== undefined) {
          steps.push(...(await fullContentSteps(opts.projectPath, opts.changedSince, ctx)));
        }
      }
      // A `semgrep.jobs` above the default ran at the default: said on the first step Semgrep ran in, as a note.
      const jobsNote = jobsAboveDefaultNote(scanSettings.settings);
      const semgrepStep = jobsNote !== null ? steps.find((s) => s.ran && s.tools_run.some((r) => r.name === SEMGREP_TOOL_NAME)) : undefined;
      if (jobsNote !== null && semgrepStep !== undefined) semgrepStep.notes = [...(semgrepStep.notes ?? []), `semgrep: ${jobsNote}`];

      // 3.22.0 (-08): a change that shares no commit with its base, in a clone that is not shallow, is a gap.
      const unrelated = opts.diffBase !== undefined ? await noMergeBaseStep(opts.projectPath, opts.diffBase) : null;
      if (unrelated !== null) steps.push(unrelated);
      const integrity = opts.diffBase !== undefined ? await testIntegrityStep(opts.projectPath, opts.diffBase) : null;
      if (integrity !== null) steps.push(integrity.step);
      // No tool handler makes the suppressions step's findings, so .guardianignore is applied here: what it
      // lists is not listed (before the step's bounds), nor kept by the factory's rule when a rename leads into it.
      const declared = opts.diffBase !== undefined ? await declaredPaths(opts.projectPath, ctx) : null;
      const suppressions = opts.diffBase !== undefined ? await suppressionsStep(opts.projectPath, opts.diffBase, declared?.member ?? null) : null;
      if (suppressions !== null) steps.push(suppressions.step);
      // The same change's deferral markers (3.21.0): a step of their own, the same member — and, since 3.22.0 (DG-IGN),
      // a path the list leaves out read when the merge base's list keeps it, the pass's findings filtered by that rule.
      const deferrals =
        opts.diffBase !== undefined ? await tokenStep(DEFERRALS_STEP, runDeferralCheck, opts.projectPath, opts.diffBase, declared?.member ?? null, declared?.ignored) : null;
      if (deferrals !== null) steps.push(deferrals.step);
      // This machine's personal data the change adds (3.21.0): its own step, every path, the same member and filter.
      const personal = opts.diffBase !== undefined ? await tokenStep(PERSONAL_DATA_STEP, runPersonalDataCheck, opts.projectPath, opts.diffBase, declared?.member ?? null) : null;
      if (personal !== null) steps.push(personal.step);
      const notIgnored = (f: Finding): boolean => declared === null || f.file_path === undefined || f.file_path === '' || declared.kept(f.file_path);

      const collected = collectFindings(storage, opts.projectPath);
      // 3.21.0 (HD-3): what a directive the change adds hides — Semgrep and gitleaks again, each with its off switch, over
      // the files the suppressions step hands on; their runs join that step (one that failed is its gap).
      const restore =
        suppressions !== null && suppressions.handOff !== undefined
          ? await restoreStep(opts.projectPath, ctx, suppressions.handOff, join(tmpDir, 'restore'), collected, suppressions.step, steps)
          : null;
      // 3.21.0 (HD-4), last of the diff's passes: the scanner configuration the change edits, read by a reader that ran.
      const configs = opts.diffBase !== undefined ? await configChangesStep(opts, refCopy, steps, suppressions?.step ?? null) : [];
      const read = fullContentFindings(storage, opts.projectPath);
      const accepted = await acceptedByHistoryIgnores(scannedProject(opts.projectPath), read);
      const wholeFiles = read.filter((f) => !accepted.has(f));
      const all = dedupeFindings([
        ...collected.map((f) => restore?.rekeyed.get(f) ?? f),
        ...(restore?.findings ?? []).filter(notIgnored),
        // The list's own edit stays, whatever it lists (review 1 of 3.22.0): a .guardianignore never hides itself.
        ...configs.filter((f) => namesTheIgnoreList(f) || notIgnored(f)),
        ...wholeFiles,
        ...(integrity?.findings ?? []),
        ...(suppressions?.findings ?? []).filter(notIgnored),
        // The pass applied its own rule (the tree's list united with the merge base's): never the tree's alone here.
        ...(deferrals?.findings ?? []),
        ...(personal?.findings ?? []).filter(notIgnored),
      ]);
      // The gate keys secrets by their values, read in memory from where
      // gitleaks' reports of this run locate them (ci/secretValues.ts): a
      // secret replaced in place, or added above another, is new.
      await rememberSecretValues(scannedProject(opts.projectPath), all, {
        reportDirs: reportDirsOf(storage, opts.projectPath),
      });
      const kept = withoutRepeats(all, new Set(wholeFiles));
      // A one-line secret the history pass read in a hunk was judged there (a declared file's: its hunk held the match,
      // the secret cut where the step's report locates it).
      const oneLine = kept.filter((f) => wholeFiles.includes(f) && (f.line_end ?? 0) <= (f.line_start ?? 0));
      const judged = await readInHistoryHunks(scannedProject(opts.projectPath), oneLine, { reportDirs: reportDirsOf(storage, opts.projectPath) });
      return { findings: kept.filter((f) => !judged.has(f)), steps, rulesSource, scanSettings };
    } finally {
      try {
        db.close();
      } catch {
        /* already closed, or never fully opened — nothing left to release */
      }
    }
  } finally {
    try {
      await rm(tmpDir, { recursive: true, force: true });
    } catch {
      /* best-effort cleanup; a stray temp dir is a leak, not a correctness bug */
    }
  }
}

/** The step that says a `--diff-base` change shares no commit with its base: git, which found no merge base. */
const NO_MERGE_BASE_STEP = 'git';

/**
 * A gating gap (3.22.0, -08) when `ref` and HEAD have no merge base and this clone is not shallow — an orphan branch,
 * or a base from another history: the diff passes then read no change and the baseline, the accepted timeouts and the
 * configuration check read nothing at the base, so the change's own accepts would stand unjudged. Null otherwise. A
 * shallow clone (or one git cannot tell, `runners/git.ts#shallowBoundary`) keeps the note the baseline reading gives,
 * whose remedy is to fetch the history. A `.git/shallow` written by hand reads as shallow: stated in docs/ci.md.
 * Cost: the merge-base call the passes make; `shallowBoundary`'s calls only when there is none.
 */
async function noMergeBaseStep(projectPath: string, ref: ResolvedRef): Promise<ScanStepResult | null> {
  if ((await changeMergeBase(projectPath, ref)) !== null) return null;
  if ((await shallowBoundary(projectPath)) !== null) return null;
  return refusedStep(
    NO_MERGE_BASE_STEP,
    `no_merge_base: no merge base of ${ref.ref} and HEAD, and this clone is not shallow: the change shares no commit with ` +
      'its base (an orphan branch, or a base from another history) — nothing was judged against the base',
  );
}

/**
 * {@link TEST_INTEGRITY_STEP} over the change since `ref` — null when the
 * change touches no test file (nothing to record, as for a scanner that does
 * not apply). A change git cannot read is a step that ran and failed: a gap.
 * Every note of its reason — a bound or a read that left something unread
 * that is no gap: the flagged test files past its bound (3.20.0), a file over
 * 2 MiB, the `ident` bounds, a cut move search (3.21.0) — is one of its `notes`
 * (the verdict's `coverage_notes`, as the suppressions step's): no CLI output
 * prints a step's reason.
 */
async function testIntegrityStep(projectPath: string, ref: ResolvedRef): Promise<{ step: ScanStepResult; findings: Finding[] } | null> {
  const result = await runTestIntegrityCheck(projectPath, {
    base: ref.commit,
    target: { kind: 'worktree', untracked: true },
    label: ref.ref,
  });
  if (result === null) return null;
  const notes = result.notes ?? [];
  return {
    step: {
      tool: TEST_INTEGRITY_STEP,
      ran: true,
      reads_change: true,
      tools_run: [result.toolRun],
      missing_tools: result.missing,
      ...(notes.length > 0 ? { notes: notes.map((n) => `${TEST_INTEGRITY_STEP}: ${n}`) } : {}),
    },
    findings: result.findings,
  };
}

/**
 * {@link SUPPRESSIONS_STEP} over the same change — null when the change has
 * no file to read. Never a gap: a bound that left files unread, or a change
 * git could not list, is one of the step's `notes` (the verdict's
 * `coverage_notes`), and nothing it reports is high. `member`: the paths
 * `.guardianignore` does not ignore ({@link declaredPaths}), when it lists any.
 */
async function suppressionsStep(
  projectPath: string,
  ref: ResolvedRef,
  member: ((path: string) => boolean) | null,
): Promise<{ step: ScanStepResult; findings: Finding[]; handOff?: DirectiveHandOff } | null> {
  return tokenStep(SUPPRESSIONS_STEP, runSuppressionCheck, projectPath, ref, member);
}

/**
 * One of the change's token passes (`testintegrity/gitChanges.ts#readTokenChanges`' callers: the suppressions, the
 * deferral-marker and the personal-data passes) as the step `step`, over the change since `ref` (the working tree,
 * untracked files included): null when the pass does not apply; never a gap; its notes prefixed with the step's name,
 * the step flagged `reads_change` (3.22.0, the verdict's `diff_passes`).
 */
async function tokenStep(
  step: string,
  check: typeof runSuppressionCheck,
  projectPath: string,
  ref: ResolvedRef,
  member: ((path: string) => boolean) | null,
  ignored?: (path: string) => boolean,
): Promise<{ step: ScanStepResult; findings: Finding[]; handOff?: DirectiveHandOff } | null> {
  const result = await check(projectPath, {
    base: ref.commit,
    target: { kind: 'worktree', untracked: true },
    label: ref.ref,
    ...(member !== null ? { member } : {}),
    ...(ignored !== undefined ? { ignored } : {}),
  });
  if (result === null) return null;
  return {
    step: {
      tool: step,
      ran: true,
      reads_change: true,
      tools_run: [result.toolRun],
      missing_tools: [],
      ...(result.notes.length > 0 ? { notes: result.notes.map((n) => `${step}: ${n}`) } : {}),
    },
    findings: result.findings,
    ...(result.handOff !== undefined ? { handOff: result.handOff } : {}),
  };
}

/**
 * The scanner configuration files the change edits (3.21.0, HD-4 — `ci/configChanged.ts`), against the merge base of
 * the change's base with HEAD (the diff passes' one resolver), each read by a reader that ran in one of `steps`: under
 * `--rules-ref` the files the gate still read from the tree, without one every file. Their findings join the scan's;
 * the suppressions step — or a step of that name, made for them when that pass did not apply — stands for the check
 * when it names a file, and carries a note when the files could not be compared.
 */
async function configChangesStep(
  opts: RunScansOptions,
  refCopy: Pick<RefConfigCopy, 'copied' | 'absent'> | undefined,
  steps: ScanStepResult[],
  suppressions: ScanStepResult | null,
): Promise<Finding[]> {
  const base = opts.diffBase;
  if (base === undefined) return [];
  const r = await scannerConfigChanges(
    opts.projectPath,
    { base: base.commit, against: 'worktree', refApplied: opts.rulesRef !== undefined, ...(refCopy !== undefined ? { fromRef: refCopy } : {}) },
    steps.flatMap((s) => s.tools_run),
  );
  if (r.findings.length > 0 || r.note !== null) {
    // A step made for the findings or the note when the suppressions pass did not apply is that pass's: it reads the
    // change (W4), and the verdict's `diff_passes` names every pass a change finding comes from (review 1 of 3.22.0).
    const step = suppressions ?? { tool: SUPPRESSIONS_STEP, ran: true, reads_change: true, tools_run: [], missing_tools: [] };
    if (r.note !== null) step.notes = [...(step.notes ?? []), `${SUPPRESSIONS_STEP}: ${r.note}`];
    if (suppressions === null) steps.push(step);
  }
  return r.findings;
}

/**
 * What the directives the change adds hide (3.21.0, `testintegrity/hiddenByDirective.ts`), for the suppressions step
 * `step`: Semgrep again with its whole-project run's own arguments (`PluginContext.semgrepRuns`) and `--disable-nosem`,
 * Bandit again with its own `--ini` and `-x` (`PluginContext.banditRuns`, 3.22.0) and `--ignore-nosec`, and gitleaks
 * again over a copy with `--ignore-gitleaks-allow`, over the files `handOff` holds — each only when the security scan of
 * `steps` ran it (one that did not run hid nothing; its own step says so); `collected`, the scan's findings, is what
 * each normal run reported. Each run joins `step` — one that failed, was cancelled or read its files only in part is the
 * step's gap, never "nothing hidden" — and so is a Semgrep or Bandit directive when that scanner ran but left no run to
 * repeat (Semgrep through Docker, Bandit with no report). `findings`: the restored ones, their identities counted with the normal
 * findings of their tool and file (`rekeyed`: those, keyed again — one more of a group of identical lines is one more
 * new), and the reasoned directives' mediums.
 */
async function restoreStep(
  projectPath: string,
  ctx: PluginContext,
  handOff: DirectiveHandOff,
  reportDir: string,
  collected: readonly Finding[],
  step: ScanStepResult,
  steps: readonly ScanStepResult[],
): Promise<{ findings: Finding[]; rekeyed: Map<Finding, Finding> }> {
  mkdirSync(reportDir, { recursive: true });
  const io = { reportDir, env: process.env, signal: new AbortController().signal };
  const runs: ToolRun[] = [];
  const gaps: string[] = [];
  const restored: Finding[] = [];
  const reasoned: Finding[] = [];
  // A scanner the gate's security scan did not run hid nothing: only what ran there is run again.
  const ran = (...names: string[]): boolean =>
    steps.some((s) => s.tool === 'security_scan_full' && s.tools_run.some((r) => names.includes(r.name) && r.status !== 'skipped'));
  const trace = ctx.semgrepRuns?.at(-1);
  if (trace !== undefined) {
    const r = await restoreSemgrep(trace, handOff, io);
    if (r.toolRun !== null) {
      runs.push(r.toolRun);
      if (r.gap) gaps.push(r.toolRun.name);
      restored.push(...r.restored);
      reasoned.push(...r.reasoned);
    }
  } else if (handOff.directives.some((d) => d.kind === 'semgrep') && ran(SEMGREP_TOOL_NAME)) {
    runs.push({
      name: SEMGREP_TOOL_NAME,
      status: 'skipped',
      reason: 'this scan ran Semgrep with no run of its own to repeat (through Docker): what a directive this change adds hides was not looked for',
    });
    gaps.push(SEMGREP_TOOL_NAME);
  }
  // Bandit again (3.22.0), with its whole-project run's own --ini and -x and --ignore-nosec.
  const banditTrace = ctx.banditRuns?.at(-1);
  if (banditTrace !== undefined) {
    const r = await restoreBandit(banditTrace, handOff, io);
    if (r.toolRun !== null) {
      runs.push(r.toolRun);
      if (r.gap) gaps.push(r.toolRun.name);
      restored.push(...r.restored);
      reasoned.push(...r.reasoned);
    }
  } else if (handOff.directives.some((d) => d.kind === 'bandit') && ran(BANDIT_TOOL_NAME)) {
    runs.push({
      name: BANDIT_TOOL_NAME,
      status: 'skipped',
      reason: 'this scan ran Bandit with no report of its own to repeat: what a # nosec this change adds hides was not looked for',
    });
    gaps.push(BANDIT_TOOL_NAME);
  }
  const leaks = ran(GITLEAKS_HISTORY, GITLEAKS_WORKING_TREE) ? filesToRerun(handOff, 'gitleaks', () => true) : [];
  if (leaks.length > 0) {
    const g = await gitleaksWithoutAllow({ projectPath: scannedProject(projectPath), ...io }, leaks);
    runs.push(g.toolRun);
    if (g.gap) gaps.push(g.toolRun.name);
    const h = hiddenFindings(handOff, 'gitleaks', collected.filter((f) => f.tool === gitleaksParser.name), g.findings);
    restored.push(...h.restored);
    reasoned.push(...h.reasoned);
  }
  step.tools_run.push(...runs);
  for (const name of gaps) if (!step.missing_tools.includes(name)) step.missing_tools.push(name);
  const partial = partialParsesOf(step.tool, {}, step.tools_run, step.missing_tools);
  if (partial !== null) step.partial_parses = partial;
  // One batch for the identities: the restored findings with their tool's normal ones in their files.
  const key = (f: Finding): string => `${f.tool}\0${(f.file_path ?? '').replace(/\\/g, '/')}`;
  const touched = new Set(restored.map(key));
  const peers = collected.filter((f) => touched.has(key(f)));
  const batch = assignIdentities([...peers, ...restored], { projectPath, readSource: makeSourceReader(projectPath) });
  const rekeyed = new Map<Finding, Finding>();
  peers.forEach((p, i) => {
    const again = batch[i];
    if (again !== undefined) rekeyed.set(p, again);
  });
  return { findings: [...batch.slice(peers.length), ...reasoned], rekeyed };
}

/**
 * The project-relative paths the suppressions step reads and reports, by the
 * project's `.guardianignore` — the `--rules-ref` copy's when given
 * (`ci/refConfig.ts`) — as `review_pr`'s and a diff-scoped `scan_sast`'s pass
 * apply it. `member`, the paths the step lists: every one the file does not
 * ignore — a git listing holds only project paths, so one of a listed tree the
 * change deletes whole is left out too. `kept`, the step's findings: the
 * scan-tool factory's result filter
 * (`platform/guardianIgnore.ts#keptByExclusions`). `ignored`, the file's own
 * test, for the deferral-marker step (3.22.0: a path it lists is read there
 * when the merge base's list keeps it). Null when there is no such
 * file, or it cannot be read — then nothing is left out (the scans' own
 * warning says so).
 */
async function declaredPaths(
  projectPath: string,
  ctx: PluginContext,
): Promise<{ member: (path: string) => boolean; ignored: (path: string) => boolean; kept: (path: string) => boolean } | null> {
  const project = scannedProject(projectPath);
  const exclusions = await loadProjectExclusions(project, ctx.repoConfigFromRef?.root ?? project);
  if (exclusions === null || 'error' in exclusions) return null;
  return { member: (p) => !exclusions.ignores(p), ignored: (p) => exclusions.ignores(p), kept: keptByExclusions(exclusions, project) };
}

/** `SCAN_SEQUENCE`, minus `scan_dast` when the caller gave no base url. */
function buildSequence(opts: RunScansOptions): readonly string[] {
  if (opts.baseUrl !== undefined) return SCAN_SEQUENCE;
  return SCAN_SEQUENCE.filter((name) => name !== 'scan_dast');
}

/** Every step shares `project_path`; `scan_dast` additionally needs the
 *  target it is meant to probe, and `security_scan_full` `local_only`. */
function buildInput(name: string, opts: RunScansOptions): Record<string, unknown> {
  if (name === 'security_scan_full' && opts.localOnly === true) {
    return { project_path: opts.projectPath, local_only: true };
  }
  if (name !== 'scan_dast') return { project_path: opts.projectPath };

  const input: Record<string, unknown> = {
    project_path: opts.projectPath,
    base_url: opts.baseUrl,
  };
  if (opts.authorizedTarget !== undefined) input.authorized_target = opts.authorizedTarget;
  return input;
}

/**
 * Run one step. Every way it can end up NOT contributing a result —
 * refusal (`ok: false`), an unregistered name, or a thrown exception — is
 * turned into `ran: false` with a `reason` and returned rather than thrown,
 * so the caller's loop never has to special-case this step to keep going.
 */
async function runStep(
  name: string,
  input: Record<string, unknown>,
  ctx: PluginContext,
): Promise<ScanStepResult> {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) {
    return refusedStep(name, `no tool named '${name}' is registered`);
  }

  try {
    const result = await tool.handler(input, ctx);
    if (!result.ok) {
      return refusedStep(name, `${result.error.code}: ${result.error.message}`);
    }
    const tools_run = toToolRunArray(result.tools_run);
    const missing_tools = toStringArray(result.missing_tools);
    const partial_parses = partialParsesOf(name, result, tools_run, missing_tools);
    // A run's own notes (`ToolRun.notes`, the secrets working-tree pass's bounds): the verdict's `coverage_notes`, as
    // the weakened-tests step's — no CLI output prints a run's reason (fix round 3 of 3.20.0).
    const notes = tools_run.flatMap((run) => (run.status === 'failed' ? [] : (run.notes ?? []).map((n) => `${run.name}: ${n}`)));
    return {
      tool: name,
      ran: true,
      tools_run,
      missing_tools,
      ...(partial_parses !== null ? { partial_parses } : {}),
      ...(notes.length > 0 ? { notes } : {}),
    };
  } catch (e) {
    return refusedStep(name, e instanceof Error ? e.message : String(e));
  }
}

/** {@link FULL_CONTENT_STEP} over the files changed since `ref`: none when nothing changed. */
async function fullContentSteps(projectPath: string, ref: ResolvedRef, ctx: PluginContext): Promise<ScanStepResult[]> {
  const listed = await filesChangedFrom(projectPath, ref.commit);
  if ('error' in listed) {
    return [refusedStep(FULL_CONTENT_STEP, `the files changed since ${ref.ref} could not be listed, so none was read whole for secrets: ${listed.error}`)];
  }
  const steps: ScanStepResult[] = [];
  for (let i = 0; i < listed.files.length; i += FULL_CONTENT_BATCH) {
    const paths = listed.files.slice(i, i + FULL_CONTENT_BATCH);
    steps.push(await runStep(FULL_CONTENT_STEP, { project_path: projectPath, force: true, scope: { paths } }, ctx));
  }
  return steps;
}

function refusedStep(tool: string, reason: string): ScanStepResult {
  return { tool, ran: false, reason, tools_run: [], missing_tools: [] };
}

function toToolRunArray(value: unknown): ToolRun[] {
  return Array.isArray(value) ? (value as ToolRun[]) : [];
}

function toStringArray(value: unknown): string[] {
  return Array.isArray(value) ? (value as string[]) : [];
}

/**
 * `{ file, type }` of every well-formed entry of a `partially_parsed` list
 * (type `unknown` when absent) — except the plugin's pack's own fixpoint
 * timeouts (`FIXPOINT_TIMEOUT_PACK_TYPE`): the pack's gap, kept on the run
 * for history, is not the scan's and never reaches the gate (review of the
 * LLM pack, round 3, N-1).
 */
function partialFiles(value: unknown): PartialParseRef[] {
  if (!Array.isArray(value)) return [];
  const out: PartialParseRef[] = [];
  for (const entry of value as unknown[]) {
    if (entry === null || typeof entry !== 'object') continue;
    const { file, type } = entry as { file?: unknown; type?: unknown };
    if (typeof file !== 'string' || file.length === 0) continue;
    if (type === FIXPOINT_TIMEOUT_PACK_TYPE) continue;
    out.push({ file, type: typeof type === 'string' && type.length > 0 ? type : 'unknown' });
  }
  return out;
}

/** The DAST partial-surface marker, as scan_dast writes it (`${DAST_ENGINE}:partial-surface`). */
const DAST_PARTIAL_SURFACE = 'guardian-dast:partial-surface';

/**
 * Per `missing_tools` name whose whole cause is files only partly parsed —
 * `ScanStepResult.partial_parses` — or null when there is none:
 *
 *   - an `ok` run that carries `partially_parsed` (the shared Semgrep judge's
 *     `partial` verdict: scan_sast inside security_scan_full, and
 *     map_attack_surface) and whose name the step lists missing;
 *   - scan_dast's `guardian-dast:partial-surface`, when the surface it probed
 *     was partial for no other reason than its partly parsed files: nothing
 *     but `semgrep` missing from the surface and no failed step of its run
 *     (a lost route recovery is a gap no file acceptance covers).
 *
 * Anything else stays a plain gap: the gate can only accept what is listed.
 */
function partialParsesOf(
  name: string,
  result: Record<string, unknown>,
  toolsRun: readonly ToolRun[],
  missingTools: readonly string[],
): Record<string, PartialParseRef[]> | null {
  const out: Record<string, PartialParseRef[]> = nameTable();
  const add = (key: string, refs: readonly PartialParseRef[]): void => {
    const list = out[key] ?? [];
    for (const ref of refs) {
      if (!list.some((r) => r.file === ref.file && r.type === ref.type)) list.push(ref);
    }
    if (list.length > 0) out[key] = list;
  };
  for (const run of toolsRun) {
    if (run.status !== 'ok' || !missingTools.includes(run.name)) continue;
    add(run.name, partialFiles(run.partially_parsed));
  }
  if (name === 'scan_dast' && missingTools.includes(DAST_PARTIAL_SURFACE)) {
    const summary = result['summary'];
    const gaps = summary !== null && typeof summary === 'object' ? (summary as Record<string, unknown>)['surface_gaps'] : undefined;
    if (gaps !== null && typeof gaps === 'object') {
      const g = gaps as Record<string, unknown>;
      const failed = Array.isArray(g['failed_steps']) ? g['failed_steps'].length : 0;
      const onlySemgrep = toStringArray(g['missing_tools']).every((t) => t === 'semgrep');
      if (failed === 0 && onlySemgrep) add(DAST_PARTIAL_SURFACE, partialFiles(g['partially_parsed']));
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

/**
 * Every finding this run persisted for the scanned project, read back out of
 * the ephemeral database rather than out of any step's return payload (see
 * the module doc comment): each UNSCOPED row of THIS project, whatever its
 * status.
 *
 * - Project-scoped (Task 24): it used to be every row of `listHistory(50)`,
 *   whatever project each belonged to. The database being fresh narrows what
 *   can be in it, not what a step may write there — a row filed under
 *   another path is not this project's measurement. Resolved the way every
 *   step resolved the `project_path` it was given, so both sides compare the
 *   same spelling.
 * - Never a scoped row (`meta.scope`): part of the project, whose silence
 *   about the rest is not evidence — and whose findings the whole-project
 *   rows already hold.
 * - Status-agnostic, deliberately NOT the interactive open set (fix round 1,
 *   I1): the open set reads completed rows only and falls back to an older
 *   one, which a throwaway database never has. A `failed` row often carries
 *   real findings — scan_iac fails the whole row when one pass exits
 *   non-zero, yet keeps Trivy's results — and `gate.ts`'s rule is that a
 *   real regression (GATE_FAILED) outranks a coverage gap (INCOMPLETE_SCAN),
 *   never hides behind it. The gap itself still reaches the gate through
 *   each step's `tools_run` / `missing_tools`.
 *
 * Deduplicated across rows by `runners/findingMerge.ts` (an orchestrated
 * `security_full` parent repeats its children's findings; two scanners can
 * report one issue): the same issue must not be counted twice by the gate.
 */
function collectFindings(storage: Storage, projectPath: string): Finding[] {
  const project = scannedProject(projectPath);
  const rows = storage.scans.listHistoryForProject(project, storage.scans.countForProject(project));
  const all: Finding[] = [];
  for (const scan of rows) {
    if (isScopedScan(scan)) continue;
    all.push(...storage.findings.listByScan(scan.scan_id));
  }
  return dedupeFindings(all);
}

/**
 * The findings of {@link FULL_CONTENT_STEP}'s scoped secrets scans — every
 * secret in the full content of the files changed since the ref, read from
 * the working tree (no `;commit=` in the locator). Empty when no step ran.
 * One over several lines is in no `-U0` hunk whole. A one-line secret is
 * whole in the hunk that adds it — when there is one: the history pass judged
 * it with what applies only to history (`.gitleaksignore`'s `<commit>:…`
 * entries, a `.gitleaks.toml` allowlist of commits), and taken from here as
 * well an accepted key came back as new whenever its file changed; so `runScans`
 * keeps it only when its line was read in no hunk (`ci/historyHunks.ts`: a
 * merge's own change, a file git reads as binary, a file under a
 * `working-tree-encoding` whose hunk did not hold the secret).
 */
function fullContentFindings(storage: Storage, projectPath: string): Finding[] {
  const project = scannedProject(projectPath);
  const rows = storage.scans.listHistoryForProject(project, storage.scans.countForProject(project));
  return rows
    .filter((scan) => isScopedScan(scan) && scan.scan_type === 'secrets')
    .flatMap((scan) => storage.findings.listByScan(scan.scan_id))
    .filter((f) => f.tool.toLowerCase() === 'gitleaks' && !/;commit=[0-9a-f]+$/i.test(f.snippet ?? ''))
    .filter((f) => f.line_start !== undefined);
}

/**
 * `findings` without each full-content finding (of `wholeFiles`) whose secret
 * another pass already reported in that file — same rule, same value: a key
 * a pull request committed whole is in its history too, and was listed
 * twice. One whose value was not read is kept (strict: never a silent drop).
 * Every form of a value is compared (`ci/secretValues.ts#secretValueFormsOf`:
 * the gate's, and the one gitleaks counted — a CRLF line end, a Latin-1
 * line): one shared is one secret, so nothing 3.19.0 left out is kept.
 */
function withoutRepeats(findings: readonly Finding[], wholeFiles: ReadonlySet<Finding>): Finding[] {
  const keys = (f: Finding): string[] => secretValueFormsOf(f).map((value) => JSON.stringify([f.rule_id ?? '', f.file_path ?? '', value]));
  const seen = new Set(findings.filter((f) => !wholeFiles.has(f)).flatMap(keys));
  return findings.filter((f) => !wholeFiles.has(f) || !keys(f).some((k) => seen.has(k)));
}

/** The report directories of this run's scans of the project (the gitleaks reports among them, the scoped pass's too). */
function reportDirsOf(storage: Storage, projectPath: string): string[] {
  const project = scannedProject(projectPath);
  const rows = storage.scans.listHistoryForProject(project, storage.scans.countForProject(project));
  return rows.flatMap((scan) => scan.report_paths);
}

/** `resolveProjectPath`'s spelling of `projectPath`, or its canonical form when it no longer resolves. */
function scannedProject(projectPath: string): string {
  try {
    return resolveProjectPath(projectPath).path;
  } catch {
    return canonicalPath(projectPath);
  }
}
