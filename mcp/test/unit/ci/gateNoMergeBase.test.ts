/**
 * -08 (3.22.0): `scan --diff-base <ref>` whose change shares no commit with its base, in a clone that is not shallow,
 * is a gating gap — tool `git`, kind `no_merge_base`, exit 2 — whose remedy is to base the change on the ref. The step
 * comes from `ci/runScans.ts#noMergeBaseStep` (the real CLI rows: `test/e2e/ciDiffBaseNoMergeBase.test.ts`).
 */
import { describe, expect, it } from 'vitest';
import { evaluateGate, remedyFor, type GateInput } from '../../../src/ci/gate.js';
import { renderJson } from '../../../src/ci/report.js';
import { CI_EXIT, type ScanStepResult } from '../../../src/ci/types.js';

const DETAIL =
  'no merge base of main and HEAD, and this clone is not shallow: the change shares no commit with its base (an orphan ' +
  'branch, or a base from another history) — nothing was judged against the base';
// No "merge main into it" (3.22.0 cross-plugin review): git refuses to merge unrelated histories.
const REMEDY =
  'Base the change on main — rebase it onto main (or re-create the branch from main) — or name the commit it was made from in --diff-base, and rerun.';
// What `ci/refConfig.ts#readBaselineAtMergeBase` reads when there is no merge base, and the note the gate makes of it.
const MB_ERROR = 'no merge base of main and HEAD in this clone (a shallow fetch?)';
const MB_NOTE = `baseline at the merge base: ${MB_ERROR} — only the scanned tree's .guardian/baseline.json was applied`;

function input(steps: ScanStepResult[], extra: Partial<GateInput> = {}): GateInput {
  return { findings: [], baseline: { version: 1, generated_at: 'x', entries: [] }, failOn: 'high', steps, droppedBaselineEntries: 0, ...extra };
}
const refused = (reason: string): ScanStepResult => ({ tool: 'git', ran: false, reason, tools_run: [], missing_tools: [] });
const noBase = { mergeBaseBaseline: { ref: 'main', commit: null, error: MB_ERROR } };

describe('-08: no merge base in a clone that is not shallow (3.22.0)', () => {
  it('a gating gap of kind no_merge_base, exit 2, its remedy naming the ref', () => {
    const v = evaluateGate(input([refused(`no_merge_base: ${DETAIL}`)]));
    expect(v.exitCode).toBe(CI_EXIT.INCOMPLETE_SCAN);
    expect(v.coverageGapDetails).toEqual([{ tool: 'git', kind: 'no_merge_base', gating: true, detail: `git: no_merge_base: ${DETAIL}`, remedy: REMEDY }]);
    const json = JSON.parse(renderJson(v)) as { coverage_gap_details: Array<{ kind: string; remedy: string }> };
    expect(json.coverage_gap_details.map((d) => [d.kind, d.remedy])).toEqual([['no_merge_base', REMEDY]]);
  });

  it('only the code at the start is the kind: a refusal that merely names it is not', () => {
    expect(evaluateGate(input([refused(`scanner_failed: ${DETAIL}`)])).coverageGapDetails[0]?.kind).toBe('scanner_failed');
    expect(evaluateGate(input([refused(`files: no_merge_base: ${DETAIL}`)])).coverageGapDetails[0]?.kind).toBe('other');
  });

  it('the ref the detail names, any branch spelling; one it does not name as one word reads as the flag', () => {
    expect(remedyFor('no_merge_base', 'git', 'no_merge_base: x')).toBe(
      'Base the change on the --diff-base ref — rebase it onto the --diff-base ref (or re-create the branch from the --diff-base ref) — or name the commit it was made from in --diff-base, and rerun.',
    );
    expect(remedyFor('no_merge_base', 'git', `git: no_merge_base: ${DETAIL.split('main').join('origin/release-2')}`)).toBe(
      'Base the change on origin/release-2 — rebase it onto origin/release-2 (or re-create the branch from origin/release-2) — or name the commit it was made from in --diff-base, and rerun.',
    );
  });

  it('the remedy offers no merge of the ref: git refuses to merge unrelated histories', () => {
    expect(remedyFor('no_merge_base', 'git', `git: no_merge_base: ${DETAIL}`)).not.toMatch(/\bmerge\b/);
  });

  // The shallow clone's own reading is unchanged: the baseline's note, its remedy to fetch the history.
  it('the shallow note keeps its remedy', () => {
    expect(remedyFor('other', 'baseline', 'baseline at the merge base: no merge base of main and HEAD in this clone (a shallow fetch?)')).toMatch(/^Fetch the history/);
  });

  // 3.22.0 cross-plugin review: beside the gap, the note's "(a shallow fetch?)" and its `--unshallow` remedy contradicted
  // the gap's "this clone is not shallow".
  it('with the no_merge_base gap, the baseline note at the merge base and its fetch remedy are not given; the reading is still recorded', () => {
    const v = evaluateGate(input([refused(`no_merge_base: ${DETAIL}`)], noBase));
    expect(v.exitCode).toBe(CI_EXIT.INCOMPLETE_SCAN);
    expect(v.coverageNotes).toEqual([]);
    expect(v.coverageGapDetails.map((d) => [d.tool, d.kind, d.remedy])).toEqual([['git', 'no_merge_base', REMEDY]]);
    expect(JSON.stringify(v.coverageGapDetails)).not.toMatch(/unshallow|shallow fetch/);
    expect(v.baselineSource).toEqual({
      from: 'tree',
      path: '.guardian/baseline.json',
      merge_base: { ref: 'main', commit: null, present: false, not_applied: 0, error: MB_ERROR },
    });
  });

  it('without that gap — a shallow clone, or a gap of another kind — the note and its fetch remedy stay', () => {
    const fetchNote = (v: ReturnType<typeof evaluateGate>): Array<[string, string]> =>
      v.coverageGapDetails.filter((d) => d.tool === 'baseline').map((d) => [d.detail, d.remedy]);
    const shallow = evaluateGate(input([], noBase));
    expect(shallow.coverageNotes).toEqual([MB_NOTE]);
    expect(fetchNote(shallow)).toEqual([[MB_NOTE, expect.stringMatching(/^Fetch the history between the --diff-base ref and HEAD \(`git fetch --unshallow`/)]]);
    // A gating gap of another kind (a failed scanner), and a refusal that names the code but is not it (kind other).
    for (const reason of [`scanner_failed: ${DETAIL}`, `files: no_merge_base: ${DETAIL}`]) {
      const v = evaluateGate(input([refused(reason)], noBase));
      expect(v.coverageNotes).toEqual([MB_NOTE]);
      expect(fetchNote(v)).toEqual(fetchNote(shallow));
    }
  });
});
