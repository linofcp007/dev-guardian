/**
 * HD-1 (3.21.0): `scan --diff-base <ref>` without `--baseline-ref` reads `.guardian/baseline.json` at the ref's merge
 * base with HEAD as well as in the tree (`GateInput.mergeBaseBaseline`), and a finding either reading does not accept
 * is new — so an entry the change adds to the tree's baseline accepts nothing it would not accept at the merge base.
 * What the gate does with each shape of that input, and what the verdict says (`baseline_source.merge_base`, keys only
 * added; the human lines; the notes and their remedies). The real CLI over real repositories:
 * `test/e2e/ciDiffBaseAccepts.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { buildBaseline } from '../../../src/ci/baseline.js';
import { evaluateGate, remedyFor, type MergeBaseReading } from '../../../src/ci/gate.js';
import { renderHuman, renderJson } from '../../../src/ci/report.js';
import { CI_EXIT, type BaselineFile, type ScanStepResult } from '../../../src/ci/types.js';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import type { Finding } from '../../../src/types.js';

const COMMIT = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: 'fp-eval',
    identity: 'id-eval',
    tool: 'semgrep',
    severity: 'high',
    category: 'security',
    title: 'eval of a value',
    rule_id: 'no-eval',
    file_path: 'src/new.js',
    line_start: 2,
    fix_available: false,
    ...over,
  };
}

const step: ScanStepResult = { tool: 'security_scan_full', ran: true, tools_run: [{ name: 'semgrep', status: 'ok' }], missing_tools: [] };

/** A baseline accepting `fs`, by their identities. */
const accepting = (fs: readonly Finding[]): BaselineFile => buildBaseline(fs, null, '2026-12-01T00:00:00.000Z');

function gate(findings: Finding[], tree: BaselineFile | null, mergeBaseBaseline?: MergeBaseReading) {
  return evaluateGate({
    findings,
    baseline: tree,
    failOn: 'high',
    steps: [step],
    droppedBaselineEntries: 0,
    baselineSource: { from: 'tree', path: '.guardian/baseline.json' },
    ...(mergeBaseBaseline !== undefined ? { mergeBaseBaseline } : {}),
  });
}

const read = (baseline: BaselineFile | null, over: Partial<Extract<MergeBaseReading, { baseline: unknown }>> = {}): MergeBaseReading => ({
  ref: 'main',
  commit: COMMIT,
  baseline,
  dropped: 0,
  ...over,
});

describe('the baseline at the merge base (HD-1)', () => {
  it('an entry only the tree has (the change ran baseline update on its branch): new, blocking, exit 1, not_applied 1', () => {
    const f = finding();
    const v = gate([f], accepting([f]), read(accepting([])));
    expect(v.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(v.blocking).toEqual([f]);
    expect(v.baselineSource).toEqual({
      from: 'tree',
      path: '.guardian/baseline.json',
      merge_base: { ref: 'main', commit: COMMIT, present: true, not_applied: 1 },
    });
    expect(JSON.parse(renderJson(v)).baseline_source.merge_base).toEqual({ ref: 'main', commit: COMMIT, present: true, not_applied: 1 });
    // Without the merge base's reading, the shipped gate: accepted.
    expect(gate([f], accepting([f])).exitCode).toBe(CI_EXIT.PASS);
  });

  it('accepted by both (the baseline recorded on the base before the change): exit 0, nothing not applied', () => {
    const f = finding();
    const v = gate([f], accepting([f]), read(accepting([f])));
    expect(v.exitCode).toBe(CI_EXIT.PASS);
    expect(v.newFindings).toEqual([]);
    expect(v.baselineSource).toMatchObject({ merge_base: { present: true, not_applied: 0 } });
  });

  it('never quieter than the tree alone: an entry the change removed (the finding still there) is new, and the tree\'s', () => {
    const f = finding();
    const v = gate([f], accepting([]), read(accepting([f])));
    expect(v.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(v.baselineSource).toMatchObject({ merge_base: { not_applied: 0 } });
  });

  it('no baseline at the merge base (the first one recorded on the branch): every finding new, present false', () => {
    const f = finding();
    const old = finding({ fingerprint: 'fp-old', identity: 'id-old', file_path: 'src/legacy.js', severity: 'medium' });
    const v = gate([f, old], accepting([f, old]), read(null));
    expect(v.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(v.newFindings).toEqual([f, old]);
    expect(v.baselineSource).toMatchObject({ merge_base: { present: false, not_applied: 2 } });
    expect(v.baselineAbsent).toBe(false);
  });

  it('the merge base\'s own renames: a finding in a file the change renamed matches the merge base\'s entry under the old path', () => {
    const at = (path: string) =>
      assignIdentities([finding({ fingerprint: `fp-${path}`, identity: undefined, file_path: path })], { readSource: () => 'x\nreturn eval(input);\n' });
    const [before] = at('src/old.js');
    const [after] = at('src/new.js');
    if (before === undefined || after === undefined) throw new Error('no findings');
    // The tree's baseline was recorded after the rename (its own renames: none); the merge base's before it.
    const renamed = new Map([['src/new.js', 'src/old.js']]);
    expect(gate([after], accepting([after]), read(accepting([before]), { renamedFrom: renamed })).exitCode).toBe(CI_EXIT.PASS);
    // Without the merge base's renames, the old path's entry is not this finding's: new.
    expect(gate([after], accepting([after]), read(accepting([before]))).exitCode).toBe(CI_EXIT.GATE_FAILED);
  });

  it("each reading relaxes by its own taint-incomplete records: one only the tree has relaxes nothing", () => {
    const f = finding({ file_path: 'src/heavy.js' });
    const taint = { unchanged: [{ file: 'src/heavy.js', packOnly: false }], packRuleIds: new Set<string>() };
    const treeOnly = evaluateGate({
      findings: [f],
      baseline: accepting([]),
      failOn: 'high',
      steps: [step],
      droppedBaselineEntries: 0,
      taintIncomplete: taint,
      mergeBaseBaseline: read(accepting([])),
    });
    expect(treeOnly.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(treeOnly.blocking).toEqual([f]);
    expect(treeOnly.taintIncompleteAtBaseline).toEqual([]);
    expect(treeOnly.coverageNotes).toEqual([]);
    // The merge base holds the record too: not new, listed once, its one note.
    const bothRecords = evaluateGate({
      findings: [f],
      baseline: accepting([]),
      failOn: 'high',
      steps: [step],
      droppedBaselineEntries: 0,
      taintIncomplete: taint,
      mergeBaseBaseline: read(accepting([]), { taintIncomplete: taint }),
    });
    expect(bothRecords.exitCode).toBe(CI_EXIT.PASS);
    expect(bothRecords.taintIncompleteAtBaseline).toEqual([f]);
    expect(bothRecords.coverageNotes).toHaveLength(1);
    // Accepted by the tree's entry, relaxed by the merge base's record alone: not new, and listed — never silently.
    const baseRelaxed = evaluateGate({
      findings: [f],
      baseline: accepting([f]),
      failOn: 'high',
      steps: [step],
      droppedBaselineEntries: 0,
      mergeBaseBaseline: read(accepting([]), { taintIncomplete: taint }),
    });
    expect(baseRelaxed.exitCode).toBe(CI_EXIT.PASS);
    expect(baseRelaxed.taintIncompleteAtBaseline).toEqual([f]);
    expect(baseRelaxed.coverageNotes).toHaveLength(1);
  });

  it('entries the merge base\'s file holds that this build cannot read: a note — the findings they named are new against it', () => {
    const f = finding();
    const v = gate([f], accepting([f]), read(accepting([]), { dropped: 2 }));
    expect(v.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(v.coverageNotes).toEqual([`baseline at the merge base with main (${COMMIT.slice(0, 12)}): 2 entries could not be read and accept nothing there`]);
    const note = v.coverageGapDetails.find((d) => d.detail === v.coverageNotes[0]);
    expect(note).toMatchObject({ tool: 'baseline', kind: 'other', gating: false });
    expect(note?.remedy).toMatch(/^Nothing to do for the gate \(not gating\): the merge base's \.guardian\/baseline\.json is the base branch's own/);
  });

  it('no merge base in the clone: the tree\'s reading alone, as before, and a note whose remedy fetches the history', () => {
    const f = finding();
    const error = 'no merge base of main and HEAD in this clone (a shallow fetch?)';
    const v = gate([f], accepting([f]), { ref: 'main', commit: null, error });
    expect(v.exitCode).toBe(CI_EXIT.PASS);
    expect(v.coverageNotes).toEqual([`baseline at the merge base: ${error} — only the scanned tree's .guardian/baseline.json was applied`]);
    const note = v.coverageGapDetails.find((d) => d.detail === v.coverageNotes[0]);
    expect(note).toMatchObject({ tool: 'baseline', kind: 'other', gating: false });
    expect(note?.remedy).toMatch(/^Fetch the history between the --diff-base ref and HEAD/);
    expect(v.baselineSource).toEqual({
      from: 'tree',
      path: '.guardian/baseline.json',
      merge_base: { ref: 'main', commit: null, present: false, not_applied: 0, error },
    });
  });

  it('a merge base whose baseline cannot be read: the tree\'s reading alone, a note naming why, the commit kept', () => {
    const error = `.guardian/baseline.json at the merge base with main (${COMMIT.slice(0, 12)}) cannot be read: not valid JSON (it holds merge-conflict markers): x`;
    const v = gate([finding()], accepting([finding()]), { ref: 'main', commit: COMMIT, error });
    expect(v.exitCode).toBe(CI_EXIT.PASS);
    expect(v.baselineSource).toMatchObject({ merge_base: { commit: COMMIT, present: false, not_applied: 0, error } });
    const note = v.coverageGapDetails.find((d) => d.detail.startsWith('baseline at the merge base: '));
    expect(note?.remedy).toMatch(/^Nothing to do for the gate \(not gating\)/);
  });

  it('without the input, the tree\'s source carries no merge_base key (a ref-less gate with no --diff-base, as before)', () => {
    const v = gate([finding()], accepting([finding()]));
    expect(v.baselineSource).toEqual({ from: 'tree', path: '.guardian/baseline.json' });
    expect('merge_base' in JSON.parse(renderJson(v)).baseline_source).toBe(false);
  });
});

describe('what the human report says of it', () => {
  const sha = COMMIT.slice(0, 12);

  it('the baseline line names the merge base, and a "not applied" line gives the remedy of each kind', () => {
    const f = finding();
    const text = renderHuman(gate([f], accepting([f]), read(accepting([]))));
    expect(text).toContain(
      `baseline: .guardian/baseline.json in the scanned tree (no --baseline-ref) and at the merge base with main (${sha}): a finding either one does not accept is new\n`,
    );
    expect(text).toContain(
      "not applied: 1 of them accepted by the scanned tree's .guardian/baseline.json alone, not at the merge base with main — " +
        'one in code this change adds or edits: fix it, or suppress it inline with a reason; one in code main already holds: ' +
        'record the baseline on main and merge main in\n',
    );
  });

  it('a base named by its commit (a feature with no branch of its own): no branch to record on — fix or suppress inline', () => {
    const f = finding();
    const text = renderHuman(gate([f], accepting([f]), { ...read(accepting([])), ref: COMMIT }));
    expect(text).toContain(
      `not applied: 1 of them accepted by the scanned tree's .guardian/baseline.json alone, not at the merge base with ${COMMIT} — ` +
        `fix them, or suppress them inline with a reason: ${COMMIT} is a commit, and a baseline entry recorded after it accepts nothing in a change judged from it\n`,
    );
    expect(text).not.toContain('record the baseline on');
    // A branch whose name holds hex digits is still a branch.
    const branch = renderHuman(gate([f], accepting([f]), { ...read(accepting([])), ref: 'fix/deadbeef1234' }));
    expect(branch).toContain('record the baseline on fix/deadbeef1234 and merge fix/deadbeef1234 in\n');
  });

  it('no "not applied" line when the merge base accepts the same; "none at the merge base" when it has no baseline', () => {
    const f = finding();
    expect(renderHuman(gate([f], accepting([f]), read(accepting([f]))))).not.toContain('not applied:');
    expect(renderHuman(gate([f], accepting([f]), read(null)))).toContain(
      `baseline: .guardian/baseline.json in the scanned tree (no --baseline-ref), and none at the merge base with main (${sha}), so every finding is new\n`,
    );
  });

  it('not read there: says so on the baseline line, the why in the notes', () => {
    const text = renderHuman(gate([finding()], accepting([finding()]), { ref: 'main', commit: null, error: 'no merge base of main and HEAD in this clone (a shallow fetch?)' }));
    expect(text).toContain("baseline: .guardian/baseline.json in the scanned tree (no --baseline-ref) — not read at the merge base with main, so the tree's alone (see the notes)\n");
    expect(text).toContain('notes (not gating):\n  - baseline at the merge base: no merge base of main and HEAD');
  });
});

describe('an accepted timeout on a file changed since the merge base (HD-1b): its remedy', () => {
  it('names the merge base among what the file is compared with, and accepting it as it is now on the base', () => {
    const remedy = remedyFor('file_timeout', 'semgrep', 'semgrep: x', 'accepted_file_changed');
    expect(remedy).toContain('under --diff-base, the merge base');
    expect(remedy).toContain('(under a ref or --diff-base, on the base branch, once the file is there as it is now)');
  });
});
