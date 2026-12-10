/**
 * Merging findings from several scans into one list — the one place that
 * decides when two findings are "the same".
 *
 * Today that is the fingerprint (tool, rule, path, lines, snippet). A
 * line-independent identity is being introduced alongside it; when a finding
 * carries one, change {@link findingMergeKey} and every merge follows.
 */

import { computeFingerprint } from '../fingerprint/findingFingerprint.js';
import { SUPPRESSIONS_TOOL } from '../testintegrity/suppressions.js';
import type { Finding } from '../types.js';

/** What two findings must share to be one finding in a merged list. */
export function findingMergeKey(f: Finding): string {
  return f.fingerprint;
}

/**
 * `findings`, the suppressions pass's of several kinds at one place told apart (3.24.0). They hold nothing of their line
 * but their kind (the subcategory), so they share a fingerprint, and the first stood for the rest — a low for a medium.
 * The first keeps it (an accept or a stored row of before names it); one of another kind takes its kind's own.
 */
export function kindsApart(findings: readonly Finding[]): Finding[] {
  const first = new Map<string, string | undefined>();
  return findings.map((f) => {
    if (f.tool !== SUPPRESSIONS_TOOL) return f;
    if (!first.has(f.fingerprint)) first.set(f.fingerprint, f.subcategory);
    if (first.get(f.fingerprint) === f.subcategory) return f;
    return { ...f, fingerprint: computeFingerprint({ ...f, snippet: f.subcategory ?? '' }) };
  });
}

/** `findings` in order ({@link kindsApart}), keeping the first of each {@link findingMergeKey}. */
export function dedupeFindings(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of kindsApart(findings)) {
    const key = findingMergeKey(f);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
