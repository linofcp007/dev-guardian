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
const REMEDY = 'Base the change on main — rebase it onto main, or merge main into it — or name the commit it was made from in --diff-base, and rerun.';

function input(steps: ScanStepResult[]): GateInput {
  return { findings: [], baseline: { version: 1, generated_at: 'x', entries: [] }, failOn: 'high', steps, droppedBaselineEntries: 0 };
}
const refused = (reason: string): ScanStepResult => ({ tool: 'git', ran: false, reason, tools_run: [], missing_tools: [] });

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
      'Base the change on the --diff-base ref — rebase it onto the --diff-base ref, or merge the --diff-base ref into it — or name the commit it was made from in --diff-base, and rerun.',
    );
    expect(remedyFor('no_merge_base', 'git', `git: no_merge_base: ${DETAIL.split('main').join('origin/release-2')}`)).toMatch(
      /^Base the change on origin\/release-2 — rebase it onto origin\/release-2, or merge origin\/release-2 into it/,
    );
  });

  // The shallow clone's own reading is unchanged: the baseline's note, its remedy to fetch the history.
  it('the shallow note keeps its remedy', () => {
    expect(remedyFor('other', 'baseline', 'baseline at the merge base: no merge base of main and HEAD in this clone (a shallow fetch?)')).toMatch(/^Fetch the history/);
  });
});
