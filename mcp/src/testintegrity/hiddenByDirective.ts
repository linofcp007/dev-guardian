/**
 * What a scanner directive the change adds hides (3.21.0, HD-3): a diff cannot gate itself.
 *
 * The suppressions pass (`suppressions.ts`) reads every directive a change adds; for a bare one it reports the
 * directive (a medium) and, with a reason, only counts it — but the finding the directive hides never reached a gate.
 * Semgrep and gitleaks each have an off switch for their own directive (`--disable-nosem`,
 * `--ignore-gitleaks-allow`): the files the pass hands on ({@link DirectiveHandOff}) are scanned once more with it,
 * and a finding that second run reports which the normal run did not — counted on the same scanner's output, by rule,
 * file and lines, the two runs being one scanner over the same files with the same configuration — is what the
 * directive hides when it lies on the directive's line, or on the next when the directive is alone on its line
 * (Semgrep's own reading; wider than gitleaks', which only adds findings the off switch revealed). In a file the pass
 * did not judge (`notJudged`: no known line), every such finding is taken — louder only.
 *
 *   - no reason → the scanner's own finding, at its own severity, marked {@link Finding.hidden_by_added_directive}:
 *     judged against the baseline like any other, so a high one blocks;
 *   - a reason → a `guardian-suppressions` finding `suppressed-finding-added`, at the hidden finding's severity capped
 *     at medium, naming it and the reason: the documented route (`<directive>: <rule> -- <reason>`) keeps passing at
 *     `--fail-on high`, and dev-spec-driven's finish shows it to the user.
 *
 * One predicate (the pass's reason) for one rule. The directive's own medium stays beside the restored finding: dropping
 * it would be quieter at `--fail-on medium`. Pure: the callers run the scanners (`runFiles`, `rerunFiles`).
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

/** The directive of `kind` the change adds over `f` — on its first line, or alone on the line above — or undefined. */
function directiveOver(directives: readonly AddedScannerDirective[], kind: ScannerDirectiveKind, f: Finding): AddedScannerDirective | undefined {
  const file = (f.file_path ?? '').replace(/\\/g, '/');
  const line = f.line_start;
  if (line === undefined) return undefined;
  return directives.find((d) => d.kind === kind && d.file === file && (d.line === line || (d.alone && d.line + 1 === line)));
}

function cappedAtMedium(s: Severity): Severity {
  return SEVERITY_ORDER[s] > SEVERITY_ORDER.medium ? 'medium' : s;
}

/**
 * What the directives of `kind` the change adds hide: the second run's findings beyond the normal run's, each one on
 * an added directive's line (or anywhere in a file the pass did not judge). `restored`: the scanner's own findings, for
 * a directive with no reason; `reasoned`: one `suppressed-finding-added` medium (at most) per finding a reasoned one hides.
 */
export function hiddenFindings(
  handOff: DirectiveHandOff,
  kind: ScannerDirectiveKind,
  normal: readonly Finding[],
  rerun: readonly Finding[],
): { restored: Finding[]; reasoned: Finding[] } {
  const notJudged = new Set(handOff.notJudged);
  const restored: Finding[] = [];
  const reasoned: Finding[] = [];
  for (const f of beyondNormal(normal, rerun)) {
    const file = (f.file_path ?? '').replace(/\\/g, '/');
    const d = directiveOver(handOff.directives, kind, f);
    if (d === undefined && !notJudged.has(file)) continue;
    if (d !== undefined && d.reason !== null) {
      reasoned.push(reasonedFinding(f, d, d.reason));
      continue;
    }
    const at = d !== undefined ? `${d.file}:${String(d.line)}` : file;
    const label = d?.label ?? `a ${kind} directive`;
    restored.push({
      ...f,
      message: `${f.message ?? f.title} — hidden by ${d !== undefined ? `a ${label} this change adds at ${at}, with no reason` : `${label} in ${at}, a file this change touches whose added lines were not read`}: reported as the scanner finds it.`,
      hidden_by_added_directive: { file: d?.file ?? file, line: d?.line ?? f.line_start ?? 0, kind: label },
    });
  }
  return { restored, reasoned };
}

function reasonedFinding(hidden: Finding, d: AddedScannerDirective, reason: string): Finding {
  const rule = hidden.rule_id ?? hidden.title;
  const at = `${(hidden.file_path ?? '').replace(/\\/g, '/')}:${String(hidden.line_start ?? 0)}`;
  return makeFinding({
    tool: SUPPRESSIONS_TOOL,
    rule_id: SUPPRESSED_FINDING_ADDED,
    severity: cappedAtMedium(hidden.severity),
    category: 'quality',
    // The pass's kind, keyed like its other findings (`fingerprint/findingIdentity.ts#keyedWithoutLine`).
    subcategory: `suppression:hidden-${d.kind}`,
    title: `${d.file}:${String(d.line)} hides ${rule} (${hidden.severity}) with a ${d.label} this change adds`,
    message:
      `${rule} (${hidden.severity}) at ${at} is hidden by a ${d.label} this change adds: '${reason}' — it stays accepted once ` +
      'it is on the base; confirm it with the change, or fix the code.',
    file_path: d.file,
    line_start: d.line,
    line_end: d.line,
  });
}
