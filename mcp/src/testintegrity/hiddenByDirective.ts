/**
 * What a scanner directive the change adds hides (3.21.0, HD-3): a diff cannot gate itself.
 *
 * The suppressions pass (`suppressions.ts`) reads every directive a change adds; for a bare one it reports the
 * directive (a medium) and, with a reason, only counts it — but the finding the directive hides never reached a gate.
 * Semgrep, gitleaks and Bandit each have an off switch for their own directive (`--disable-nosem`,
 * `--ignore-gitleaks-allow`, `--ignore-nosec`): the files the pass hands on ({@link DirectiveHandOff}) are scanned once
 * more with it, and a finding that second run reports which the normal run did not — counted on the same scanner's
 * output, by rule, file and lines, the two runs being one scanner over the same files with the same configuration — is
 * what an added directive hides where its scanner honours it ({@link covers}): Semgrep's on the finding's first line,
 * or on the line above it read as Semgrep reads that line; gitleaks' on any line of the finding's match; Bandit's
 * (3.22.0) on any line of the statement it reports, from {@link Finding.span_start}, and on line 1 for a check of the
 * whole file ({@link Finding.file_check}: B613, 3.22.0 review 1). In a file the pass did not judge
 * (`notJudged`: no known line, no known reason), every such finding is taken, at most medium.
 *
 *   - no reason → the scanner's own finding, at its own severity, marked {@link Finding.hidden_by_added_directive}:
 *     judged against the baseline like any other, so a high one blocks;
 *   - a reason (in comment text: the pass's `reasonedInComments`) → one `guardian-suppressions` finding
 *     `suppressed-finding-added` per directive, however many findings it hides (3.23.0): at the worst one's severity
 *     capped at medium, naming each one's rule, file and lines, the worst first — never the directive's text nor its
 *     line's (gitleaks' allow line holds the secret): the documented route (`<directive>: <rule> -- <reason>`) keeps
 *     passing at `--fail-on high`, and dev-spec-driven's finish shows it to the user;
 *   - in a file not judged → the scanner's own finding, marked, at its severity capped at medium: whether a directive
 *     there gives a reason is not known, so a fixture's or a mock's reasoned one does not fail the gate, and its finding
 *     still reaches the finish batch.
 *
 * A directive a removed one carries (3.22.0: a moved block, an edited line that kept its directive) is handed on too,
 * and covers a finding only where the change writes new code under it — a line of the finding's range among its
 * {@link AddedScannerDirective.newCode} — at the tier its form gives: code moved with it keeps the accept it had.
 *
 * Several added directives over one finding: a bare one decides (louder). The directive's own medium stays beside the
 * restored finding: dropping it would be quieter at `--fail-on medium`. Pure: the callers run the scanners.
 */

import { makeFinding } from '../runners/scannerParsers/index.js';
import { SEVERITY_ORDER, type Finding, type Severity } from '../types.js';
import { SUPPRESSIONS_TOOL, type AddedScannerDirective, type DirectiveHandOff, type ScannerDirectiveKind } from './suppressions.js';

/** The rule of a reasoned directive's finding: what it hides, at most medium. */
const SUPPRESSED_FINDING_ADDED = 'suppressed-finding-added';

/** The files of `handOff` to scan with `kind`'s off switch: those holding one of its directives, and those not judged. */
export function filesToRerun(handOff: DirectiveHandOff, kind: ScannerDirectiveKind, normallyScanned: (path: string) => boolean): string[] {
  const files = new Set([...handOff.directives.filter((d) => d.kind === kind).map((d) => d.file), ...handOff.notJudged]);
  return [...files].filter(normallyScanned).sort();
}

/** A finding's place on its scanner's output: rule, file, first and last line. */
function placeOf(f: Finding): string {
  const file = (f.file_path ?? '').replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  return `${f.rule_id ?? ''}\0${file}\0${String(f.line_start ?? 0)}\0${String(f.line_end ?? f.line_start ?? 0)}`;
}

/** The findings of `rerun` beyond `normal`: counted per place, so a second finding on a place the normal run reported once is one more. */
function beyondNormal(normal: readonly Finding[], rerun: readonly Finding[]): Finding[] {
  const left = new Map<string, number>();
  for (const f of normal) left.set(placeOf(f), (left.get(placeOf(f)) ?? 0) + 1);
  const out: Finding[] = [];
  for (const f of rerun) {
    const k = placeOf(f);
    const n = left.get(k) ?? 0;
    if (n > 0) left.set(k, n - 1);
    else out.push(f);
  }
  return out;
}

/**
 * Whether directive `d` hides a finding over lines `first`–`last`, as its scanner honours it (measured: Semgrep 1.182,
 * gitleaks 8.30.1, Bandit 1.9.4). Semgrep reads a match's first line and the line above it (`d.coversNext`: as Semgrep
 * reads that line); gitleaks reads every line of its match, and Bandit every line of its statement (`first` its
 * {@link Finding.span_start}; never the line above: its `coversNext` is false). The line above a gitleaks finding
 * stays covered when the directive is alone on its line (the first reading of 3.21.0: a union, never fewer lines). A
 * Semgrep directive read on its line as the line above alone (`d.nextOnly`, 3.22.0) covers the next line only. A check
 * Bandit runs over the whole file (`fileCheck`: {@link Finding.file_check}, 3.22.0 review 1) is hidden by a `# nosec` on
 * line 1 too — never by one on another line of the file.
 */
function covers(d: AddedScannerDirective, first: number, last: number, fileCheck: boolean): boolean {
  if (d.coversNext && d.line + 1 === first) return true;
  if (d.kind === 'semgrep') return d.line === first && d.nextOnly !== true;
  return (d.line >= first && d.line <= last) || (fileCheck && d.kind === 'bandit' && d.line === 1);
}

/** Whether the change writes new code over lines `first`–`last` under a carried directive: any line of them is its new code. */
function writesNewCode(d: AddedScannerDirective, first: number, last: number): boolean {
  return (d.newCode ?? []).some((n) => n >= first && n <= last);
}

/**
 * The directive of `kind` the change adds over `f` — a bare one when any covers it — or undefined. A carried one covers
 * it only where the change writes new code over its lines (3.22.0).
 */
function directiveOver(directives: readonly AddedScannerDirective[], kind: ScannerDirectiveKind, f: Finding): AddedScannerDirective | undefined {
  const file = (f.file_path ?? '').replace(/\\/g, '/');
  const start = f.line_start;
  if (start === undefined) return undefined;
  const last = Math.max(start, f.line_end ?? start);
  // Bandit's statement, from its first line (3.22.0); every other scanner's match from the line it reports.
  const first = kind === 'bandit' ? Math.min(start, f.span_start ?? start) : start;
  const over = directives.filter(
    (d) => d.kind === kind && d.file === file && covers(d, first, last, f.file_check === true) && (d.carried !== true || writesNewCode(d, first, last)),
  );
  return over.find((d) => !d.reasoned) ?? over[0];
}

function cappedAtMedium(s: Severity): Severity {
  return SEVERITY_ORDER[s] > SEVERITY_ORDER.medium ? 'medium' : s;
}

/** The findings one directive hides: one at least. */
type HiddenUnder = [Finding, ...Finding[]];

/**
 * What the directives of `kind` the change adds hide: the second run's findings beyond the normal run's, each one where
 * an added directive covers it (or anywhere in a file the pass did not judge). `restored`: the scanner's own findings,
 * for a directive with no reason (and, at most medium, in a file not judged); `reasoned`: one `suppressed-finding-added`
 * medium (at most) per directive with a reason that hides any, naming them (3.23.0). One per finding it hides would all
 * take the directive's place, and the scan keeps the first of one place: a low could stand for a high.
 */
export function hiddenFindings(
  handOff: DirectiveHandOff,
  kind: ScannerDirectiveKind,
  normal: readonly Finding[],
  rerun: readonly Finding[],
): { restored: Finding[]; reasoned: Finding[] } {
  const notJudged = new Set(handOff.notJudged);
  const restored: Finding[] = [];
  const under = new Map<AddedScannerDirective, HiddenUnder>();
  for (const f of beyondNormal(normal, rerun)) {
    const file = (f.file_path ?? '').replace(/\\/g, '/');
    const d = directiveOver(handOff.directives, kind, f);
    if (d === undefined) {
      if (!notJudged.has(file)) continue;
      restored.push({
        ...f,
        severity: cappedAtMedium(f.severity),
        message:
          `${f.message ?? f.title} — hidden by a ${kind} directive in ${file}, a file this change touches whose added lines ` +
          `were not read: reported at medium at most (${f.severity} as the scanner finds it), as whether that directive gives a reason is not known.`,
        hidden_by_added_directive: { file, line: f.line_start ?? 0, kind: `a ${kind} directive` },
      });
      continue;
    }
    if (d.reasoned) {
      const found = under.get(d);
      if (found === undefined) under.set(d, [f]);
      else found.push(f);
      continue;
    }
    restored.push({
      ...f,
      message: `${f.message ?? f.title} — hidden by a ${d.label} this change adds at ${d.file}:${String(d.line)}, with no reason: reported as the scanner finds it.`,
      hidden_by_added_directive: { file: d.file, line: d.line, kind: d.label },
    });
  }
  return { restored, reasoned: [...under].map(([d, found]) => reasonedFinding(found, d)) };
}

/** How many of the findings a reasoned directive hides its finding's message names; past it, how many more. */
const NAMED_HIDDEN = 10;

/** A hidden finding as a reasoned directive's finding names it: its rule and severity — its title only where it has no rule. */
function hiddenRule(f: Finding): string {
  return `${f.rule_id ?? f.title} (${f.severity})`;
}

/** {@link hiddenRule} and the finding's place. */
function hiddenPlace(f: Finding): string {
  const first = f.line_start ?? 0;
  const last = f.line_end ?? first;
  return `${hiddenRule(f)} at ${(f.file_path ?? '').replace(/\\/g, '/')}:${String(first)}${last > first ? `-${String(last)}` : ''}`;
}

/** A reasoned directive's one finding: what it hides, the worst first — no text of the directive's line, nor of theirs. */
function reasonedFinding(found: HiddenUnder, d: AddedScannerDirective): Finding {
  const [worst] = found.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  const others = found.length - 1;
  const named = found.slice(0, NAMED_HIDDEN).map(hiddenPlace).join(', ');
  const past = found.length - NAMED_HIDDEN;
  return makeFinding({
    tool: SUPPRESSIONS_TOOL,
    rule_id: SUPPRESSED_FINDING_ADDED,
    severity: cappedAtMedium(worst.severity),
    category: 'quality',
    // The pass's kind, keyed like its other findings (`fingerprint/findingIdentity.ts#keyedWithoutLine`).
    subcategory: `suppression:hidden-${d.kind}`,
    title: `${d.file}:${String(d.line)} hides ${hiddenRule(worst)}${others > 0 ? ` and ${String(others)} more` : ''} with a ${d.label} this change adds`,
    message:
      `${named}${past > 0 ? ` and ${String(past)} more` : ''} ${others > 0 ? 'are' : 'is'} hidden by a ${d.label} this change adds at ${d.file}:${String(d.line)}, with a reason — ` +
      `${others > 0 ? 'they stay' : 'it stays'} accepted once it is on the base; confirm it with the change, or fix the code.`,
    file_path: d.file,
    line_start: d.line,
    line_end: d.line,
  });
}
