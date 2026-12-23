/**
 * The gate: findings + baseline + threshold + coverage -> verdict and exit
 * code. Pure — every input arrives as an argument, so it can be tested from
 * fixtures with no filesystem or scanner involved.
 *
 * This module exists to enforce two rules:
 *
 *   1. Historical debt must not fail the build. A finding already present in
 *      the baseline never blocks, however severe — that is the whole point
 *      of a baseline: a repository adopting this tool with 200 existing
 *      findings must go green on day one.
 *   2. A missing scanner is not a green build. "Zero new findings" from a
 *      scan that did not run is not a pass; it is a scan that says nothing.
 *      `computeCoverage` (see `../tools/scanCoverage.ts`) is the single,
 *      shared definition of "did the scan actually run" — this module reuses
 *      it rather than re-deriving a second one that could disagree.
 *
 * `GATE_FAILED` outranks `INCOMPLETE_SCAN` when both apply: a real regression
 * is the actionable failure a pipeline must see, and the coverage gaps are
 * still reported alongside it, not swallowed by it.
 *
 * ---- What does not force exit 2 ------------------------------------------
 *
 * A step that ran with a narrower gap — files a scanner read only in part
 * (the shared judge's `partial` verdict), named per file in
 * `partial_parses` — gates on those files, each by its type:
 *
 *   - a PARSE problem (`ACCEPTABLE_PARSE_TYPES`) is accepted when the caller
 *     named the file with `--accept-partial-parse` (argv only);
 *   - a per-file `Timeout` (Semgrep gave up on the file for one rule) is
 *     accepted when the project lists the file under
 *     `semgrep.accept_timeouts` in its committed `.guardian/scan.yml`
 *     (`acceptedTimeouts`; read from the `--rules-ref` ref when given, so a
 *     pull request cannot accept its own) — and, under `--baseline-ref` or
 *     `--rules-ref`, only while the file is as it was at the ref
 *     (`timeoutAcceptanceRef`): a pull request appended a command injection
 *     to an accepted file, the rule that would have caught it timed out, and
 *     the gate passed (review 11, finding 1);
 *   - a taint `Fixpoint timeout` — the dataflow analysis of a function ran
 *     past its budget, 0.2 s of the whole Semgrep process's CPU time, which
 *     every analysis domain spends at once (the budget has no setting;
 *     `semgrep.jobs` — the machine's cores, at most 4, by default since
 *     3.18.0, and never more — sets the domains, and at 1 a function gets
 *     all of it) — never
 *     gates: it is a NOTE, reported, not a coverage gap (review
 *     8, finding 3 — a medium-sized codebase never reached exit 0:
 *     dev-spec-driven's own tree had taint timeouts in 210 functions);
 *   - a file at a path too long for Windows (`Path too long`) was never
 *     opened, and nothing accepts it.
 *
 * A run whose gap is not only its files — rules that did not load, files
 * over the size limit, submodules, a stopped listing (`ToolRun.unscanned`),
 * or a skipped or failed run of the same scanner in the step — is never
 * cleared by naming files. Everything not cleared is a coverage gap and
 * exits 2.
 *
 * `coverage` is computed over every gap, accepted ones and notes included, so
 * it stays `partial` in the verdict, the JSON and the SARIF: accepting a gap
 * is not measuring it. The exit code reads only the gaps that gate
 * (`gatingCoverage`).
 *
 * ---- Every gap, as data -----------------------------------------------------
 *
 * `coverageGapDetails` describes each gap for a program reading the JSON
 * (dev-spec-driven's finish gate): one entry per `coverageGaps` line, same
 * order — its `kind` ({@link GapKind}), the line itself as `detail`, a
 * `remedy` (one English sentence, runnable where it names a command) and
 * `gating` — followed by one entry per accepted gap and per note, with
 * `gating: false` (those are not in `coverageGaps`). `acceptedGapDetails`
 * holds one entry per `acceptedGaps` line — the scanner, the kind, the file
 * and why — and every accepted line names one file (3.4.0).
 */

import { SEVERITY_ORDER, type Finding, type RepoSuppression, type ScanCoverage, type Severity, type ToolRun } from '../types.js';
import { computeCoverage } from '../tools/scanCoverage.js';
import { FIXPOINT_TIMEOUT_TYPE } from '../runners/semgrepReport.js';
import { PATH_TOO_LONG_TYPE } from '../runners/semgrepCoverageGaps.js';
import { DEFERRALS_TOOL } from '../testintegrity/deferrals.js';
import { PERSONAL_DATA_TOOL } from '../testintegrity/personalData.js';
import { TEST_INTEGRITY_TOOL } from '../testintegrity/detect.js';
import { SUPPRESSIONS_TOOL } from '../testintegrity/suppressions.js';
import { SEMGREP_TOOL_NAME } from '../runners/scannerParsers/semgrep.js';
import { newAgainstBoth, newFindings } from './baseline.js';
import { BASELINE_RELATIVE_PATH } from './baseline.js';
import type { GateTaintIncomplete } from './taintIncomplete.js';
import {
  CI_EXIT,
  type AcceptedGapDetail,
  type BaselineFile,
  type BaselineSource,
  type CiExitCode,
  type CoverageGapDetail,
  type ExclusionReset,
  type GapCause,
  type GapKind,
  type MergeBaseBaselineSource,
  type PartialParseRef,
  type RulesSource,
  type ScanStepResult,
  type TimeoutAcceptanceRef,
} from './types.js';
import { nameTable } from '../platform/nameTable.js';

export type { AcceptedGapDetail, CoverageGapDetail, GapCause, GapKind } from './types.js';

/**
 * The baseline at the merge base of `scan --diff-base <ref>` with HEAD (3.21.0, {@link MergeBaseBaselineSource}),
 * read as the tree's is: its entries (`baseline`; null — none there, every finding new against it), how many could
 * not be read (`dropped`), the files renamed since the merge base and the merge base's own taint-incomplete records
 * still unchanged — or why it was not read (`error`): then the tree's reading alone, and a note.
 */
export type MergeBaseReading =
  | {
      ref: string;
      commit: string;
      baseline: BaselineFile | null;
      dropped: number;
      renamedFrom?: ReadonlyMap<string, string>;
      taintIncomplete?: GateTaintIncomplete;
    }
  | { ref: string; commit: string | null; error: string };

/** The start of every note about the baseline at the merge base — never `baseline: `, the dropped-entries note's (SARIF). */
const MERGE_BASE_NOTE = 'baseline at the merge base';

export interface GateInput {
  findings: readonly Finding[];
  baseline: BaselineFile | null;
  failOn: Severity;
  steps: readonly ScanStepResult[];
  /**
   * Baseline entries `parseBaseline` could not validate — see
   * `BaselineParseResult['dropped']` in `./types.ts` (a future severity, a
   * corrupt line). Zero when the baseline is absent or parsed with nothing
   * dropped.
   *
   * Purely informational: a NOTE (`coverageNotes`, a `coverage_gap_details`
   * entry with `gating: false`), never in `coverageGaps` — "one line per gap
   * that gates" (it was there until 3.4, review 10) — nor in `coverage` or
   * `exitCode`. A corrupt baseline LINE is not a scanner
   * that failed to run, so it does not get to invent a second, independent
   * reason to fail or flag the build — and it does not need to, because any
   * finding a dropped entry actually un-suppresses is still caught, on its
   * own severity merits, by the ordinary blocking-findings path below. What
   * this field adds is the other half of the story: naming WHY a fingerprint
   * that used to be known is not known any more, so a reader can tell "the
   * bug came back" apart from "the parser lost a line".
   */
  droppedBaselineEntries: number;
  /**
   * `--accept-partial-parse <path>` (repeatable; argv only, never read from a
   * repository file): project-relative files the caller accepts as only
   * partly parsed. Matched exactly against each step's `partial_parses`
   * after {@link normalizeAcceptedPath} — no globs, no directories, no case
   * folding.
   */
  acceptedPartialParses?: readonly string[];
  /**
   * `semgrep.accept_timeouts` of the project's committed `.guardian/scan.yml`
   * (`platform/scanSettings.ts`; the `--rules-ref` ref's when given): files
   * whose per-file Semgrep `Timeout` the gate accepts. Matched like
   * `acceptedPartialParses`.
   */
  acceptedTimeouts?: readonly string[];
  /**
   * Under `--baseline-ref` / `--rules-ref`: which `acceptedTimeouts` files
   * changed since the ref ({@link TimeoutAcceptanceRef}). A timeout on one is
   * not accepted. Omitted: no ref, every listed file is accepted.
   */
  timeoutAcceptanceRef?: TimeoutAcceptanceRef;
  /**
   * Where `baseline` and the scan's rules came from (`--baseline-ref`,
   * `--rules-ref`; `ci/refConfig.ts`). Visibility only, like
   * `suppressedByRepoConfig`: carried to every format, never into the exit
   * code. Omitted: the scanned tree's own.
   */
  baselineSource?: BaselineSource;
  rulesSource?: RulesSource;
  /** What `--reset-exclusions-from` put back before the scan; omitted: nothing was reset. */
  exclusionsReset?: ExclusionReset | null;
  /**
   * Files renamed since the baseline was recorded (`ci/renames.ts`): new
   * project-relative path → the path the baseline knew. A finding in a
   * renamed file matches its entry under the old path (review 8, finding 6).
   */
  renamedFrom?: ReadonlyMap<string, string>;
  /**
   * The baseline's taint-incomplete files still unchanged since it was
   * recorded (`ci/taintIncomplete.ts#unchangedTaintIncomplete`, 3.18.0): a
   * Semgrep finding new to the baseline in one of them — a pack rule's only,
   * for a `packOnly` one — is not counted as new
   * ({@link GateVerdict.taintIncompleteAtBaseline}). Omitted: none.
   */
  taintIncomplete?: GateTaintIncomplete;
  /**
   * `scan --diff-base` with the tree's baseline (3.21.0): the baseline at the merge base too ({@link MergeBaseReading}).
   * A finding is new when either reading says so (`ci/baseline.ts#newAgainstBoth`) — never fewer than the tree's alone —
   * and the tree's `baselineSource` carries `merge_base`. Each reading relaxes by its own taint-incomplete records: one
   * only the tree has relaxes nothing. Omitted: the tree's reading alone.
   */
  mergeBaseBaseline?: MergeBaseReading;
}

export interface GateVerdict {
  exitCode: CiExitCode;
  newFindings: Finding[];
  /** New findings at or above `failOn`. Subset of `newFindings`. */
  blocking: Finding[];
  /**
   * Semgrep findings the baseline does not know, in files its run named as
   * taint-incomplete and unchanged since (`GateInput.taintIncomplete`,
   * 3.18.0): not in `newFindings`, never blocking — listed, with one note.
   */
  taintIncompleteAtBaseline: Finding[];
  coverage: ScanCoverage;
  /**
   * Coverage over the gaps that gate only — what the exit code is decided on
   * (`baseline update` too): accepted gaps and notes left out.
   */
  gatingCoverage: ScanCoverage;
  /** One line per gap, naming the scanner and why. Empty only when none. */
  coverageGaps: string[];
  /**
   * Every gap as data — see "Every gap, as data" in the module comment: one
   * per `coverageGaps` line (same order), then the accepted gaps and the
   * notes, `gating: false`.
   */
  coverageGapDetails: CoverageGapDetail[];
  /**
   * Gaps reported but never gating — the taint fixpoint timeouts, and the
   * baseline entries that could not be read. Not in `coverageGaps`, not in
   * the exit code; `coverage` still reads the taint ones.
   */
  coverageNotes: string[];
  /**
   * The steps that read the change itself (`ScanStepResult.reads_change`, 3.22.0), in step order — the verdict JSON's
   * `diff_passes`, which a reader takes its set of diff passes from. Empty without `--diff-base`.
   */
  diffPasses: string[];
  /**
   * True exactly when `GateInput.baseline` was `null` — no baseline file
   * could be read at all (absent, unparseable, or the wrong shape at the
   * document level; see `parseBaseline`'s module doc in `./baseline.ts`),
   * as distinct from a baseline that WAS read and simply lists nothing.
   * `newFindings` treats those two cases identically (nothing is known
   * either way, so everything is new) — which is exactly why this can't be
   * inferred from `newFindings`/`blocking`/`coverage` after the fact, and
   * has to be carried forward from `baseline` directly. Visibility only:
   * it must never feed `exitCode` or `coverage` — historical debt on a
   * repository's first scan is still historical debt once a baseline is
   * adopted, not a reason to fail or flag THIS build.
   */
  baselineAbsent: boolean;
  /**
   * One line per gap accepted — by `--accept-partial-parse` (every file its
   * scanner only partly parsed was named) or by the project's
   * `semgrep.accept_timeouts`. Not in `coverageGaps` and not in the exit
   * code — but still in `coverage`, which stays `partial`.
   */
  acceptedGaps: string[];
  /** One per `acceptedGaps` line, same order: the scanner, the kind, the file and why ({@link AcceptedGapDetail}). */
  acceptedGapDetails: AcceptedGapDetail[];
  /** `--accept-partial-parse` paths no step reported as partly parsed (normalised). */
  unusedPartialParseAcceptances: string[];
  /**
   * `semgrep.accept_timeouts` entries no step reported a per-file `Timeout`
   * on (normalised): an entry that outlived its file's timeout, or one that
   * never named a file — said on every run, as an unused
   * `--accept-partial-parse` is, so a stale acceptance does not sit in the
   * committed file unnoticed (review 10).
   */
  unusedTimeoutAcceptances: string[];
  /**
   * Findings the scanned repository's own configuration suppressed — its
   * `.trivyignore` (`ToolRun.suppressed_by_repo_config`), per step and
   * scanner (round 4, item 2). They left no trace before. Visibility only:
   * not new findings, not blocking, not a coverage gap — the repository
   * decided it; the gate says so, in every format.
   */
  suppressedByRepoConfig: RepoSuppressionEntry[];
  /** See `GateInput.baselineSource` — the tree's own when the input said nothing. */
  baselineSource: BaselineSource;
  /** See `GateInput.rulesSource`. */
  rulesSource: RulesSource;
  /** See `GateInput.exclusionsReset`; null when the flag was not given. */
  exclusionsReset: ExclusionReset | null;
}

/** One scanner run's repository-suppressed findings, and the step that ran it. */
export interface RepoSuppressionEntry extends RepoSuppression {
  step: string;
  tool: string;
}

/**
 * The one spelling `--accept-partial-parse` paths and the scanners' partial
 * files are compared in: `/`-separated, without a leading `./`. Nothing else
 * — "matched exactly" means a directory, a glob or another case is another
 * path.
 */
export function normalizeAcceptedPath(path: string): string {
  let out = path.replace(/\\/g, '/');
  while (out.startsWith('./')) out = out.slice(2);
  return out;
}

/**
 * Coverage in, exit code out — the half of the gate's exit-code rule that
 * does not depend on findings at all. Exported so a caller that has no
 * `blocking` concept of its own (`dev-guardian baseline update`: it writes
 * the baseline unconditionally and has no pass/fail gate, but still has to
 * say whether the write it just made reflects every scanner running) can
 * reuse this exact mapping instead of re-encoding it as a second ternary
 * outside this module. `evaluateGate` below calls this too, so there is
 * only ever one definition of "what does an incomplete scan's coverage
 * value mean for an exit code", not two that could drift apart. Pass it
 * `GateVerdict.gatingCoverage`: an accepted gap or a note is no reason for 2.
 */
export function exitCodeForCoverage(coverage: ScanCoverage): CiExitCode {
  return coverage === 'full' ? CI_EXIT.PASS : CI_EXIT.INCOMPLETE_SCAN;
}

const withReason = (reason: string | undefined): string => (reason ? ` (${reason})` : '');

/** What `describeMissing` found the gap to be, before any file of it is judged. */
type MissingShape = 'reduced' | 'skipped' | 'part' | 'not_installed' | 'failed';

/**
 * The gap line for one `missing_tools` name, worded from what that step's
 * `tools_run` says about it — or null when the failed-run line below
 * already names it. "Not installed" is said only when nothing says
 * otherwise: a step lists a scanner missing for reasons other than absence,
 * and every one of them has sent a reader to reinstall a working scanner.
 *
 *   - an `ok` run of the same name ran, but did not cover everything (files
 *     it could not read, a pack that failed to load) — scanCoverage.ts's
 *     own convention;
 *   - a `failed` run of the same name is reported as failed, once;
 *   - a run `skipped` for a reason other than `not_installed` did not scan,
 *     and its reason says why (scan_deps: `trivy` recognised no manifest);
 *   - `<scanner>:<part>` with no run of its own is one part of a scanner
 *     that ran (scan_deps: `trivy:dotnet`, a manifest ecosystem Trivy
 *     produced nothing for) and is worded from that scanner's run.
 */
function describeMissing(name: string, toolsRun: readonly ToolRun[]): { line: string | null; shape: MissingShape; reason?: string } {
  const own = toolsRun.filter((run) => run.name === name);
  const ok = own.find((run) => run.status === 'ok');
  if (ok !== undefined) return { line: `${name} ran with reduced coverage${withReason(ok.reason)}`, shape: 'reduced', ...reasonOf(ok) };
  if (own.some((run) => run.status === 'failed')) return { line: null, shape: 'failed' };
  const skipped = own.find((run) => run.status === 'skipped' && run.reason && run.reason !== 'not_installed');
  if (skipped !== undefined) return { line: `${name} skipped${withReason(skipped.reason)}`, shape: 'skipped', ...reasonOf(skipped) };
  const colon = name.indexOf(':');
  if (own.length === 0 && colon > 0) {
    const scanner = name.slice(0, colon);
    const part = name.slice(colon + 1);
    const base = toolsRun.find((run) => run.name === scanner && run.status === 'ok');
    if (base !== undefined) {
      return {
        line: `${scanner} ran with reduced coverage — ${part} not covered${withReason(base.reason)}`,
        shape: 'part',
        ...reasonOf(base),
      };
    }
  }
  return { line: `${name} not installed`, shape: 'not_installed' };
}

function reasonOf(run: ToolRun): { reason?: string } {
  return run.reason !== undefined ? { reason: run.reason } : {};
}

/**
 * Semgrep error types `--accept-partial-parse` can accept: the file was
 * read, only part of it could be parsed. Every other per-file type the
 * shared judge calls partial (a `Timeout`, …) means the file was not
 * analysed, and stays a gap whatever is accepted there.
 */
export const ACCEPTABLE_PARSE_TYPES: readonly string[] = ['PartialParsing', 'Syntax error', 'Lexical error'];

/** The per-file Semgrep type `semgrep.accept_timeouts` accepts. */
export const ACCEPTABLE_TIMEOUT_TYPE = 'Timeout';

/** What the project's own accept-list is called, in the lines that name it. */
const ACCEPT_TIMEOUTS_SOURCE = '.guardian/scan.yml semgrep.accept_timeouts';

/** One `missing_tools` entry of a step, judged against what was accepted (see the module comment). */
interface MissingJudgement {
  /** It still gates: a coverage gap, exit 2. */
  gating: boolean;
  /** The ` — not accepted: …` suffix of its gap line; '' when there is nothing to say. */
  note: string;
  /** The kind its files make it, when they decide it. */
  kind?: GapKind;
  /** Lines for `acceptedGaps`, one per file, with the detail `acceptedGapDetails` holds. */
  accepted: Array<{ line: string; detail: AcceptedGapDetail }>;
  /** Lines for `coverageNotes`. */
  notes: string[];
  /** Why it gates, when a reader must tell it apart from its kind's usual cause (`CoverageGapDetail.cause`). */
  cause?: GapCause;
}

/**
 * Whether a per-file `Timeout` on `file` is accepted: listed in
 * `semgrep.accept_timeouts`, and the same content as when the acceptance was
 * reviewed — at the `--baseline-ref` / `--rules-ref` ref, or without one at
 * the last commit of `.guardian/scan.yml` (review 11 finding 1, review 12
 * finding 10).
 */
function timeoutAccepted(file: string, accept: Acceptances): boolean {
  if (!accept.timeouts.has(file)) return false;
  const at = accept.timeoutRef;
  return at === undefined || (at.error === undefined && !at.changed.has(file));
}

function judgeMissing(
  step: string,
  name: string,
  refs: readonly PartialParseRef[],
  toolsRun: readonly ToolRun[],
  accept: Acceptances,
): MissingJudgement {
  const out: MissingJudgement = { gating: true, note: '', accepted: [], notes: [] };
  if (refs.length === 0) return out;

  const taint = refs.filter((r) => r.type === FIXPOINT_TIMEOUT_TYPE);
  const files = refs.filter((r) => r.type !== FIXPOINT_TIMEOUT_TYPE);
  const parseOk = files.filter((r) => ACCEPTABLE_PARSE_TYPES.includes(r.type) && accept.parse.has(r.file));
  const timeoutOk = files.filter((r) => r.type === ACCEPTABLE_TIMEOUT_TYPE && timeoutAccepted(r.file, accept));
  const gatingRefs = files.filter((r) => !parseOk.includes(r) && !timeoutOk.includes(r));

  if (taint.length > 0) out.notes.push(`${step}: ${name} ${describeTaint(taint)}`);
  // One line per file, so `acceptedGapDetails` is one entry per line.
  for (const file of uniqueFiles(parseOk)) {
    const types = [...new Set(parseOk.filter((r) => r.file === file).map((r) => r.type))];
    out.accepted.push({
      line: `${step}: ${name} only partly parsed ${file} — accepted (--accept-partial-parse)`,
      detail: { tool: name, kind: 'partial_parse', file, reason: `${types.join(', ')} — accepted by --accept-partial-parse` },
    });
  }
  for (const file of uniqueFiles(timeoutOk)) {
    out.accepted.push({
      line: `${step}: ${name} timed out on ${file} — accepted (${ACCEPT_TIMEOUTS_SOURCE})`,
      detail: { tool: name, kind: 'file_timeout', file, reason: `${ACCEPTABLE_TIMEOUT_TYPE} — accepted by ${ACCEPT_TIMEOUTS_SOURCE}` },
    });
  }

  // A gap that is not only its files is never cleared by naming files.
  const sameName = toolsRun.filter((run) => run.name === name);
  const blocker = sameName.find((run) => run.status !== 'ok');
  const ok = sameName.find((run) => run.status === 'ok');
  const otherCause =
    ok !== undefined && ((ok.failed_rules?.length ?? 0) > 0 || ok.unscanned !== undefined || ok.plugin_pack_missing === true);

  if (gatingRefs.length === 0 && blocker === undefined && !otherCause) {
    out.gating = false;
    return out;
  }
  // It gates after all: what it accepted is not accepted on its own.
  out.accepted = [];
  if (gatingRefs.length > 0) {
    out.kind = kindOfRefs(gatingRefs);
    out.note = notAcceptedNote(gatingRefs, accept);
    // Every file listed, and refused for having changed: its own remedy —
    // "list it under accept_timeouts" says nothing to someone who did.
    if (accept.timeoutRef !== undefined && gatingRefs.every((r) => r.type === ACCEPTABLE_TIMEOUT_TYPE && accept.timeouts.has(r.file))) {
      out.cause = 'accepted_file_changed';
    }
  } else if (blocker !== undefined) {
    out.note = ` — its partial parse is accepted, but ${name} also ${blocker.status} in this step`;
  }
  return out;
}

/** The files of `refs`, once each, in order. */
function uniqueFiles(refs: readonly PartialParseRef[]): string[] {
  return [...new Set(refs.map((r) => r.file))];
}

/** The kind a set of gating files makes a gap, by the most decisive type among them. */
function kindOfRefs(refs: readonly PartialParseRef[]): GapKind {
  if (refs.some((r) => r.type === PATH_TOO_LONG_TYPE)) return 'path_too_long';
  if (refs.some((r) => r.type === ACCEPTABLE_TIMEOUT_TYPE)) return 'file_timeout';
  if (refs.some((r) => ACCEPTABLE_PARSE_TYPES.includes(r.type))) return 'partial_parse';
  return 'other';
}

/**
 * ` — not accepted: a.php, Timeout on b.js (…what accepts each…)`: a parse
 * gap by its file, any other by its type, and what would accept them.
 */
function notAcceptedNote(refs: readonly PartialParseRef[], accept: Acceptances): string {
  const parse = refs.filter((r) => ACCEPTABLE_PARSE_TYPES.includes(r.type));
  if (parse.length > 0) {
    return ` — not accepted: ${uniqueFiles(parse).join(', ')} (--accept-partial-parse <path> accepts one file, matched exactly)`;
  }
  // Listed in accept_timeouts, refused for what the ref says (review 11, finding 1).
  const at = accept.timeoutRef;
  const listed = refs.filter((r) => r.type === ACCEPTABLE_TIMEOUT_TYPE && accept.timeouts.has(r.file));
  if (at !== undefined && listed.length === refs.length) {
    const files = uniqueFiles(listed).join(', ');
    return at.error !== undefined
      ? ` — not accepted: Timeout on ${files}, listed in ${ACCEPT_TIMEOUTS_SOURCE}, but whether it changed since ${at.ref} could not be told (${at.error}), and an acceptance covers a file only as it was when it was reviewed`
      : ` — not accepted: Timeout on ${files}, listed in ${ACCEPT_TIMEOUTS_SOURCE}, but changed since ${at.ref}: an acceptance covers a file only as it was when it was reviewed — review the change as if no SAST ran on it, or raise semgrep.timeout`;
  }
  const named = refs.map((r) => `${r.type} on ${r.file}`);
  const hints = [`--accept-partial-parse accepts parse errors only: ${ACCEPTABLE_PARSE_TYPES.join(', ')}`];
  if (refs.some((r) => r.type === ACCEPTABLE_TIMEOUT_TYPE)) hints.push(`a reviewed per-file Timeout is accepted in ${ACCEPT_TIMEOUTS_SOURCE}`);
  if (listed.length > 0 && at !== undefined) {
    const why = at.error !== undefined ? `whether it changed since ${at.ref} could not be told` : `it changed since ${at.ref}`;
    hints.push(`${uniqueFiles(listed).join(', ')} is listed there but not accepted: ${why}`);
  }
  if (refs.some((r) => r.type === PATH_TOO_LONG_TYPE)) hints.push('a file at a path too long for Windows was never opened and is never accepted');
  return ` — not accepted: ${named.join(', ')} (${hints.join('; ')})`;
}

/** `taint analysis incomplete in N function(s) across M file(s): a, b, +K more — not gating`. */
function describeTaint(refs: readonly PartialParseRef[]): string {
  const files = uniqueFiles(refs);
  const shown = files.slice(0, 5);
  const more = files.length > shown.length ? `, +${files.length - shown.length} more` : '';
  return (
    `taint analysis incomplete (Semgrep fixpoint timeout) in ${files.length} file(s): ${shown.join(', ')}${more} — ` +
    'taint findings in those functions may be missing (not gating)'
  );
}

/**
 * The findings of `unknown` (new to the baseline) that are Semgrep's, in a
 * file of `taint.unchanged` — for a `packOnly` file, of a pack rule only
 * (`ci/taintIncomplete.ts`, "two rules, two predicates").
 */
function taintIncompleteAtBaseline(unknown: readonly Finding[], taint: GateTaintIncomplete | undefined): Finding[] {
  if (taint === undefined || taint.unchanged.length === 0) return [];
  const packOnly = new Map(taint.unchanged.map((u) => [normalizeAcceptedPath(u.file), u.packOnly]));
  return unknown.filter((f) => {
    if (f.tool !== SEMGREP_TOOL_NAME || f.file_path === undefined) return false;
    const only = packOnly.get(normalizeAcceptedPath(f.file_path));
    if (only === undefined) return false;
    return !only || (f.rule_id !== undefined && taint.packRuleIds.has(f.rule_id));
  });
}

/** The prefix of the note {@link describeTaintIncompleteAtBaseline} writes, and its remedy's key. */
const TAINT_AT_BASELINE_NOTE = /^semgrep: \d+ finding\(s\) in \d+ file\(s\) not counted as new — /;

/** `semgrep: N finding(s) in M file(s) not counted as new — …: a.js, b.js, +K more`. */
function describeTaintIncompleteAtBaseline(found: readonly Finding[]): string {
  const files = [...new Set(found.map((f) => normalizeAcceptedPath(f.file_path ?? '')))].sort();
  const shown = files.slice(0, 5);
  const more = files.length > shown.length ? `, +${files.length - shown.length} more` : '';
  return (
    `semgrep: ${found.length} finding(s) in ${files.length} file(s) not counted as new — unchanged since the baseline was ` +
    'recorded, and its taint analysis had given up in them, so a finding a rule or Semgrep update now reports there reads ' +
    `the same: ${shown.join(', ')}${more}`
  );
}

/** The kind of a gap line `describeMissing` wrote. */
function kindOfMissing(shape: MissingShape, reason: string | undefined): GapKind {
  if (shape === 'not_installed') return 'missing_tool';
  if (shape === 'failed') return 'scanner_failed';
  if (reason !== undefined && /\bno_supported_manifest\b/.test(reason)) return 'no_lockfile';
  if (shape === 'skipped') return /\bnot_installed\b|not installed/.test(reason ?? '') ? 'missing_tool' : 'skipped';
  return 'other';
}

/** The kind of a step that did not run, from its refusal (`<code>: <message>`, `runScans.ts`). */
function kindOfRefusal(reason: string | undefined): GapKind {
  if (reason === undefined) return 'other';
  if (/^missing_scanner\b/.test(reason)) return 'missing_tool';
  if (/^scanner_failed\b/.test(reason)) return 'scanner_failed';
  // `scan --diff-base` in a clone that is not shallow, with no merge base (3.22.0, `runScans.ts#noMergeBaseStep`).
  if (/^no_merge_base:/.test(reason)) return 'no_merge_base';
  return 'other';
}

/** Install hints a missing-tool remedy can name. */
const INSTALL_HINT: Readonly<Record<string, string>> = nameTable({
  semgrep: 'pipx install semgrep',
  bandit: 'pipx install bandit',
  zizmor: 'pipx install zizmor',
});

/**
 * One short English sentence saying what clears a gap of `kind` — runnable
 * where it names a command. The `other` and `skipped` ones are chosen by what
 * the line says, since those kinds hold several causes.
 */
export function remedyFor(kind: GapKind, tool: string, detail: string, cause?: GapCause): string {
  const scanner = tool.split(':')[0] ?? tool;
  if (cause === 'accepted_file_changed') {
    // The file IS listed (review 12, finding 10): "list it" would say nothing. Under --diff-base (3.21.0) the merge base
    // is compared too, so a file the change adds or edits is accepted only once it is on the base, as under a ref.
    return (
      'The file is listed in .guardian/scan.yml semgrep.accept_timeouts, but it changed since that acceptance was reviewed ' +
      '(the --baseline-ref / --rules-ref ref; without one the last commit of .guardian/scan.yml and, under --diff-base, the ' +
      'merge base): review the change as if no SAST ran on it, then raise semgrep.timeout so the file is analysed — or, after ' +
      'review, commit .guardian/scan.yml again to accept the file as it is now (under a ref or --diff-base, on the base ' +
      'branch, once the file is there as it is now).'
    );
  }
  switch (kind) {
    case 'missing_tool': {
      // The Go toolchain gosec loads packages through: never installed for you (installCatalog.ts MANUAL_ONLY_TOOLS).
      if (scanner === 'go') {
        return 'Install the Go toolchain your go.mod names (https://go.dev/doc/install; on GitHub Actions, actions/setup-go) and put it on PATH, then rerun the scan — install_toolchain never installs it.';
      }
      // The PHP runtime Psalm runs on: never installed for you either.
      if (scanner === 'php') {
        return 'Install PHP 8.2 or newer with its xml and mbstring extensions (Debian and Ubuntu: php-cli php-xml php-mbstring) and put it on PATH, then rerun the scan — install_toolchain never installs it.';
      }
      // The Java runtime SpotBugs runs on, over the classes a build left: never installed for you either.
      if (scanner === 'java') {
        return 'Install Java 11 or newer (Debian and Ubuntu: default-jre-headless; on GitHub Actions, actions/setup-java) and put it on PATH, then rerun the scan — install_toolchain never installs it.';
      }
      // SpotBugs reads the bytecode the job's own build left (runners/spotbugsRun.ts): installed where it runs.
      if (scanner === 'spotbugs') {
        return 'Install SpotBugs with FindSecBugs where the scan runs (the install_toolchain MCP tool installs both, sha256-checked; or set SPOTBUGS_HOME to a SpotBugs with FindSecBugs in its plugin/ directory), then rerun the scan.';
      }
      const hint = INSTALL_HINT[scanner];
      return hint !== undefined
        ? `Install ${scanner} (\`${hint}\`) and put it on PATH, then rerun the scan.`
        : `Install ${scanner} and put it on PATH (the install_toolchain MCP tool can), then rerun the scan.`;
    }
    case 'no_merge_base': {
      // The ref as the detail names it (no blank in a branch or tag name); one with a blank reads as the flag's. No merge
      // of the ref: git refuses one of unrelated histories.
      const ref = /no merge base of (\S+) and HEAD, and this clone is not shallow/.exec(detail)?.[1] ?? 'the --diff-base ref';
      return `Base the change on ${ref} — rebase it onto ${ref} (or re-create the branch from ${ref}) — or name the commit it was made from in --diff-base, and rerun.`;
    }
    case 'no_lockfile':
      return 'Commit the lockfile Trivy reads for that ecosystem (package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, packages.lock.json, …) and rerun.';
    case 'partial_parse':
      return 'Review the named file; if the gap is acceptable, pass `--accept-partial-parse <path>` on the scan command line (never from a repository file).';
    case 'file_timeout':
      return 'Raise semgrep.timeout in .guardian/scan.yml, or after review list the file under semgrep.accept_timeouts there and commit it.';
    case 'taint_timeout':
      return (
        'Nothing to do for the gate (not gating): taint findings in the named functions may be missing. Semgrep\'s ' +
        'analysis domains share the taint budget (semgrep.jobs in .guardian/scan.yml, at most 4 by default): semgrep.jobs: 1 ' +
        'gives each function all of it, at a cost in time; at 1, the function is genuinely heavy.'
      );
    case 'path_too_long':
      return (
        'Move the project to a shorter path. dev-guardian already hands Semgrep and Bandit such files as ' +
        'extended-length paths (\\\\?\\C:\\…), so a file named here could not be read even that way; Windows long ' +
        'paths (LongPathsEnabled=1) do not help Semgrep, whose engine is not long-path aware.'
      );
    case 'scanner_failed':
      // Before the rule test (a "timed_out" line can name the rules): Semgrep
      // past the run's time limit, whole runs and batches alike
      // (`checkSemgrepReport`) — the cost a low `semgrep.jobs` adds (3.18.0).
      // The run-time limit only: more domains would buy the time with
      // findings, and `semgrep.jobs` can only lower them (3.18.0 review 1).
      if (/semgrep did not finish \(timed_out\)/.test(detail)) {
        return "Semgrep ran past dev-guardian's time limit (GUARDIAN_SCAN_TIMEOUT_MS, 10 minutes by default): raise it for the scan, then rerun.";
      }
      // Before the rule test: the line says "registry rules" (review 11, finding 10).
      if (/SEMGREP_SEND_METRICS=\S* is set in the environment, a value Semgrep refuses/.test(detail)) {
        return 'Unset SEMGREP_SEND_METRICS, or set it to on, off or auto (Semgrep refuses any other value, in any case), then rerun the scan.';
      }
      if (/SEMGREP_SEND_METRICS=/.test(detail)) {
        return 'Unset SEMGREP_SEND_METRICS for the scan (Semgrep cannot build --config=auto with metrics off), or scan with --local-only.';
      }
      return /did not load|rule/i.test(detail)
        ? 'Fix or remove the rule the detail names, then rerun the scan.'
        : 'Fix the cause the detail names (the scanner, its configuration or its rules), then rerun the scan.';
    case 'skipped':
      // A pull request's .NET build refused (PluginContext.buildRefused): its MSBuild is its own code.
      if (/\bnot built: .*--build-pr/.test(detail)) {
        return (
          "The .NET analyzers need a build, and a pull request's build runs its own MSBuild in this job. Pass " +
          '`--build-pr` on the scan command line (never from a repository file) only for a pull request you trust — ' +
          "one from this repository, not a fork's; otherwise review its .NET changes by hand: the push run on the " +
          'base branch builds and covers them once merged.'
        );
      }
      // Psalm's PHP older than it runs (runners/psalmRun.ts#PHP_MIN_VERSION).
      if (/ needs PHP \d+\.\d+ or newer and /.test(detail)) {
        return 'Install PHP 8.2 or newer and put it first on PATH, then rerun the scan.';
      }
      // cppcheck or Psalm older than it runs (runners/cppcheckRun.ts, runners/psalmRun.ts).
      if (/ or newer is needed and /.test(detail)) {
        return `Install a newer ${scanner} — the detail names the oldest it runs — and put it first on PATH, then rerun the scan.`;
      }
      return /local_only|--local-only/i.test(detail)
        ? 'Add rules of the project\'s own (a committed .semgrep.yml, or the init_project tool), or drop --local-only.'
        : 'Read why the scanner was skipped in the detail and give it something it can scan, or rerun where it can run.';
    default:
      // First: the note names files, and a file named "shallow.js" or "a-submodule.js" is not those gaps.
      if (TAINT_AT_BASELINE_NOTE.test(detail)) {
        return (
          'Nothing to do for the gate (not gating): these findings are in code unchanged since the baseline was recorded; ' +
          'review them, then re-record the baseline on the base commit to accept them.'
        );
      }
      // The baseline at the merge base (3.21.0): before the shallow test, as the ref it names may hold any word.
      if (tool === 'baseline' && detail.startsWith(`${MERGE_BASE_NOTE}: no merge base `)) {
        return 'Fetch the history between the --diff-base ref and HEAD (`git fetch --unshallow`, or fetch-depth: 0 in CI) and rerun, so the baseline is read at the merge base too.';
      }
      if (tool === 'baseline' && detail.startsWith(MERGE_BASE_NOTE)) {
        return (
          "Nothing to do for the gate (not gating): the merge base's .guardian/baseline.json is the base branch's own — " +
          "regenerate it there with a dev-guardian that reads it; meanwhile review this change's own edits to " +
          '.guardian/baseline.json by hand.'
        );
      }
      // `ci/runScans.ts`: the setting only lowers the domains (platform/scanSettings.ts).
      if (/semgrep\.jobs \d+ is above dev-guardian's default/.test(detail)) {
        return 'Nothing to do for the gate (not gating): Semgrep ran at the default. Remove semgrep.jobs from .guardian/scan.yml, or set it at or below the default.';
      }
      if (/shallow|history truncated/i.test(detail)) return 'Fetch the whole history (`git fetch --unshallow`, or fetch-depth: 0 in CI) and rerun.';
      if (/^baseline: /.test(detail)) return 'Regenerate .guardian/baseline.json with a dev-guardian that reads its entries, or fix the entries by hand.';
      if (tool === SUPPRESSIONS_TOOL) {
        return 'Nothing to do for the gate (not gating): the suppressions the note counts were not read — review the new suppressions in those files by hand.';
      }
      if (tool === PERSONAL_DATA_TOOL) {
        return 'Nothing to do for the gate (not gating): the files the note counts were not read for your personal data — check their added lines before you push.';
      }
      if (tool === DEFERRALS_TOOL) {
        return 'Nothing to do for the gate (not gating): the deferral markers the note counts were not read — review the new TODO / FIXME / XXX / HACK comments in those files by hand.';
      }
      // The weakened-tests step's flags note (`testintegrity/gitChanges.ts#flagsUnreadNote`), as the suppressions one's.
      if (tool === TEST_INTEGRITY_TOOL && /were not read: clear the flags/.test(detail)) {
        return 'Nothing to do for the gate (not gating): the test files the note counts were not read — review their changes by hand, or clear their flags (the note says how).';
      }
      if (/\.guardian\/'s generated output/.test(detail)) {
        return "Stop tracking the named files (`git rm --cached <file>`) and move any code they hold out of .guardian/ — dev-guardian's reports, database and dashboard are never committed, and no scan reads them.";
      }
      if (/target limit|size limit/i.test(detail)) return "Split the files over Semgrep's 1 MB target limit, or list them in .guardianignore after review.";
      if (/submodule/i.test(detail)) return 'Scan each submodule as a project of its own, or list it in .guardianignore after review.';
      if (/did not load/i.test(detail)) return 'Fix or remove the rule the detail names, then rerun the scan.';
      if (/\b(Type error|Package not loaded) on /.test(detail)) {
        return "Make each named Go package build where the scan runs — the Go version go.mod names, its modules downloaded (`go mod download`) — then rerun: gosec skipped the SSA and taint rules of every package that does not type-check.";
      }
      // cppcheck's (runners/cppcheckRun.ts): the file was not configured, or not read at all.
      if (/\b(Unknown macro|Not analysed) on /.test(detail)) {
        return "Give cppcheck the build's configuration — a compile_commands.json at the root or in build/ (CMake: -DCMAKE_EXPORT_COMPILE_COMMANDS=ON), with any header the build generates in place — then rerun; or, after review, list the named file in .guardianignore.";
      }
      if (/\bNot read on /.test(detail)) return 'Check that the named file exists and is readable where the scan runs, then rerun.';
      return 'Read the detail; docs/ci.md says what each gap means and what clears it.';
  }
}

function detailOf(tool: string, kind: GapKind, detail: string, gating: boolean, cause?: GapCause): CoverageGapDetail {
  return { tool, kind, detail, remedy: remedyFor(kind, tool, detail, cause), gating, ...(cause !== undefined ? { cause } : {}) };
}

/**
 * What the steps say about coverage, tallied once ({@link tallySteps}).
 *
 * Coverage comes from a single call to computeCoverage over the union of
 * every step's tool bookkeeping — never a second, hand-rolled notion of
 * "complete". A step that refused to run (`ran: false`) contributes its own
 * `tool` name into the "missing" side of that union: it is a gap in exactly
 * the sense computeCoverage already understands (something expected did not
 * happen), so `coverage` itself comes out 'partial' or 'none' rather than
 * leaving `coverage: 'full'` sitting next to an INCOMPLETE_SCAN exit code.
 */
interface StepTally {
  allToolsRun: ToolRun[];
  allMissingTools: string[];
  /** The same, minus the accepted gaps and the notes: what the exit code is decided on. */
  gatingMissingTools: string[];
  coverageGaps: string[];
  gapDetails: CoverageGapDetail[];
  acceptedGaps: string[];
  acceptedDetails: CoverageGapDetail[];
  acceptedGapDetails: AcceptedGapDetail[];
  coverageNotes: string[];
  noteDetails: CoverageGapDetail[];
  suppressedByRepoConfig: RepoSuppressionEntry[];
  /** Files a step reported only partly parsed, of any type (normalised). */
  reported: Set<string>;
  /** Files a step reported a per-file Semgrep `Timeout` on. */
  timedOut: Set<string>;
}

/** What the gate accepts, normalised: `--accept-partial-parse` and `semgrep.accept_timeouts`. */
interface Acceptances {
  parse: ReadonlySet<string>;
  timeouts: ReadonlySet<string>;
  /** Under a ref: the listed files that changed since it (see {@link timeoutAccepted}). */
  timeoutRef?: TimeoutAcceptanceRef;
}

function pushGap(t: StepTally, line: string, tool: string, kind: GapKind, gating: boolean, cause?: GapCause): void {
  t.coverageGaps.push(line);
  t.gapDetails.push(detailOf(tool, kind, line, gating, cause));
}

function pushNote(t: StepTally, note: string, tool: string, kind: GapKind): void {
  t.coverageNotes.push(note);
  t.noteDetails.push(detailOf(tool, kind, note, false));
}

function tallySteps(steps: readonly ScanStepResult[], accept: Acceptances): StepTally {
  const t: StepTally = {
    allToolsRun: [],
    allMissingTools: [],
    gatingMissingTools: [],
    coverageGaps: [],
    gapDetails: [],
    acceptedGaps: [],
    acceptedDetails: [],
    acceptedGapDetails: [],
    coverageNotes: [],
    noteDetails: [],
    suppressedByRepoConfig: [],
    reported: new Set(),
    timedOut: new Set(),
  };
  for (const step of steps) tallyStep(t, step, accept);
  return t;
}

function tallyStep(t: StepTally, step: ScanStepResult, accept: Acceptances): void {
  t.allToolsRun.push(...step.tools_run);
  for (const run of step.tools_run) {
    const s = run.suppressed_by_repo_config;
    if (s !== undefined) t.suppressedByRepoConfig.push({ step: step.tool, tool: run.name, ...s });
  }

  if (!step.ran) {
    t.allMissingTools.push(step.tool);
    t.gatingMissingTools.push(step.tool);
    pushGap(t, `${step.tool}: ${step.reason ?? 'did not run'}`, step.tool, kindOfRefusal(step.reason), true);
    return;
  }

  for (const missing of step.missing_tools) tallyMissing(t, step, missing, accept);
  // A step's own notes (`ScanStepResult.notes`): said, never gating.
  for (const note of step.notes ?? []) pushNote(t, note, step.tool, 'other');

  for (const run of step.tools_run) {
    if (run.status === 'failed') {
      pushGap(t, `${step.tool}: ${run.name} failed${run.reason ? ` (${run.reason})` : ''}`, run.name, 'scanner_failed', true);
    }
    // status 'skipped' (nothing to do, e.g. no Dockerfile) is deliberately
    // not a gap — computeCoverage's own contract, see scanCoverage.ts.
  }
}

/** One `missing_tools` entry of a step: a note, an accepted gap, or a gap that gates. */
function tallyMissing(t: StepTally, step: ScanStepResult, missing: string, accept: Acceptances): void {
  t.allMissingTools.push(missing);
  const refs = (step.partial_parses?.[missing] ?? []).map((r) => ({ ...r, file: normalizeAcceptedPath(r.file) }));
  for (const ref of refs) {
    t.reported.add(ref.file);
    if (ref.type === ACCEPTABLE_TIMEOUT_TYPE) t.timedOut.add(ref.file);
  }
  const judged = judgeMissing(step.tool, missing, refs, step.tools_run, accept);
  for (const note of judged.notes) pushNote(t, note, missing, 'taint_timeout');
  if (!judged.gating) {
    for (const a of judged.accepted) {
      t.acceptedGaps.push(a.line);
      t.acceptedDetails.push(detailOf(missing, a.detail.kind, a.line, false));
      t.acceptedGapDetails.push(a.detail);
    }
    return;
  }
  t.gatingMissingTools.push(missing);
  const described = describeMissing(missing, step.tools_run);
  if (described.line !== null) {
    pushGap(t, `${step.tool}: ${described.line}${judged.note}`, missing, judged.kind ?? kindOfMissing(described.shape, described.reason), true, judged.cause);
  }
}

export function evaluateGate(input: GateInput): GateVerdict {
  const { findings, baseline, failOn, steps, droppedBaselineEntries } = input;
  const accept: Acceptances = {
    parse: new Set((input.acceptedPartialParses ?? []).map(normalizeAcceptedPath)),
    timeouts: new Set((input.acceptedTimeouts ?? []).map(normalizeAcceptedPath)),
    ...(input.timeoutAcceptanceRef !== undefined
      ? {
          timeoutRef: {
            ...input.timeoutAcceptanceRef,
            changed: new Set([...input.timeoutAcceptanceRef.changed].map(normalizeAcceptedPath)),
          },
        }
      : {}),
  };
  const t = tallySteps(steps, accept);

  if (droppedBaselineEntries > 0) {
    const noun = droppedBaselineEntries === 1 ? 'entry' : 'entries';
    const verb = droppedBaselineEntries === 1 ? 'is' : 'are';
    // Visible, never gating (see `GateInput.droppedBaselineEntries`): a note,
    // not a line of `coverageGaps`, which are the gaps that gate.
    pushNote(t, `baseline: ${droppedBaselineEntries} ${noun} could not be read and ${verb} no longer suppressed`, 'baseline', 'other');
  }

  // Every gap, accepted ones and notes included: an accepted partial parse is
  // still partial coverage, and says so in the JSON and the SARIF.
  const coverage = computeCoverage(t.allToolsRun, t.allMissingTools);
  const gatingCoverage = computeCoverage(t.allToolsRun, t.gatingMissingTools);

  // Historical debt must not fail the build: `newFindings` already excludes
  // anything the baseline recognises, however severe.
  // A Semgrep finding the baseline does not know, in a file its run gave up
  // the taint analysis of and unchanged since, is not the change's
  // (`ci/taintIncomplete.ts`): listed, never new, never blocking.
  const tree = readAgainst(findings, baseline, input.renamedFrom, input.taintIncomplete);
  let newlyFound = tree.newFindings;
  let atBaseline = tree.atBaseline;
  // 3.21.0: under --diff-base, the merge base's baseline too — a finding new to either reading is new.
  let mergeBase: MergeBaseBaselineSource | undefined;
  const mb = input.mergeBaseBaseline;
  if (mb !== undefined && 'error' in mb) {
    // Not beside the `no_merge_base` gap (3.22.0): it says why and what clears it, where this note's remedy names
    // `--unshallow` (git refuses that on a complete repository).
    if (!t.gapDetails.some((d) => d.kind === 'no_merge_base')) {
      pushNote(t, `${MERGE_BASE_NOTE}: ${mb.error} — only the scanned tree's ${BASELINE_RELATIVE_PATH} was applied`, 'baseline', 'other');
    }
    mergeBase = { ref: mb.ref, commit: mb.commit, present: false, not_applied: 0, error: mb.error };
  } else if (mb !== undefined) {
    if (mb.dropped > 0) {
      pushNote(
        t,
        `${MERGE_BASE_NOTE} with ${mb.ref} (${mb.commit.slice(0, 12)}): ${mb.dropped} ${mb.dropped === 1 ? 'entry' : 'entries'} ` +
          'could not be read and accept nothing there',
        'baseline',
        'other',
      );
    }
    const base = readAgainst(findings, mb.baseline, mb.renamedFrom, mb.taintIncomplete);
    const both = newAgainstBoth(findings, tree.newFindings, base.newFindings);
    newlyFound = both.newFindings;
    const relaxed = new Set([...tree.atBaseline, ...base.atBaseline]);
    const counted = new Set(newlyFound);
    atBaseline = findings.filter((f) => relaxed.has(f) && !counted.has(f));
    mergeBase = { ref: mb.ref, commit: mb.commit, present: mb.baseline !== null, not_applied: both.notApplied.length };
  }
  if (atBaseline.length > 0) pushNote(t, describeTaintIncompleteAtBaseline(atBaseline), SEMGREP_TOOL_NAME, 'other');
  const source: BaselineSource = input.baselineSource ?? { from: 'tree', path: BASELINE_RELATIVE_PATH };
  const blocking = newlyFound.filter(
    (finding) => SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[failOn],
  );

  // GATE_FAILED outranks whatever exitCodeForCoverage would say on its own:
  // a real regression is the actionable failure a pipeline must see, ahead
  // of an incomplete-scan signal that is still reported (via coverageGaps)
  // but does not get to hide a blocking finding behind it.
  //
  // The exit code reads coverage WITHOUT the accepted gaps and the notes.
  const exitCode: CiExitCode = blocking.length > 0 ? CI_EXIT.GATE_FAILED : exitCodeForCoverage(gatingCoverage);

  return {
    exitCode,
    newFindings: newlyFound,
    blocking,
    taintIncompleteAtBaseline: atBaseline,
    coverage,
    gatingCoverage,
    coverageGaps: t.coverageGaps,
    coverageGapDetails: [...t.gapDetails, ...t.acceptedDetails, ...t.noteDetails],
    coverageNotes: t.coverageNotes,
    diffPasses: steps.filter((s) => s.reads_change === true).map((s) => s.tool),
    baselineAbsent: baseline === null,
    acceptedGaps: t.acceptedGaps,
    acceptedGapDetails: t.acceptedGapDetails,
    unusedPartialParseAcceptances: [...accept.parse].filter((path) => !t.reported.has(path)),
    unusedTimeoutAcceptances: [...accept.timeouts].filter((path) => !t.timedOut.has(path)),
    suppressedByRepoConfig: t.suppressedByRepoConfig,
    baselineSource: source.from === 'tree' && mergeBase !== undefined ? { ...source, merge_base: mergeBase } : source,
    rulesSource: input.rulesSource ?? { from: 'tree' },
    exclusionsReset: input.exclusionsReset ?? null,
  };
}

/**
 * One reading of the baseline: the findings it does not accept — less those its taint-incomplete records relax, which
 * are listed apart (`atBaseline`).
 */
function readAgainst(
  findings: readonly Finding[],
  baseline: BaselineFile | null,
  renamedFrom: ReadonlyMap<string, string> | undefined,
  taint: GateTaintIncomplete | undefined,
): { newFindings: Finding[]; atBaseline: Finding[] } {
  const unknown = newFindings(findings, baseline, renamedFrom);
  const atBaseline = taintIncompleteAtBaseline(unknown, taint);
  return { newFindings: atBaseline.length === 0 ? unknown : unknown.filter((f) => !atBaseline.includes(f)), atBaseline };
}
