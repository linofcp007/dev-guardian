/**
 * HD-3 (3.21.0), the pure half (`testintegrity/hiddenByDirective.ts`): which files a scanner runs over again, and which
 * of the second run's findings a directive the change adds hid — the scanner's own finding for a bare directive, a
 * medium (at most) for a reasoned one. The scanners themselves: `test/e2e/ciDiffBaseHidden.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { filesToRerun, hiddenFindings } from '../../../src/testintegrity/hiddenByDirective.js';
import type { AddedScannerDirective, DirectiveHandOff } from '../../../src/testintegrity/suppressions.js';
import type { Finding } from '../../../src/types.js';

const LABEL = ['no', 'semgrep'].join('');

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: `fp-${over.file_path ?? 'src/a.js'}-${String(over.line_start ?? 2)}-${over.rule_id ?? 'no-eval'}`,
    tool: 'semgrep',
    rule_id: 'no-eval',
    severity: 'high',
    category: 'security',
    title: 'eval of a value',
    file_path: 'src/a.js',
    line_start: 2,
    line_end: 2,
    fix_available: false,
    ...over,
  };
}

const directive = (over: Partial<AddedScannerDirective> = {}): AddedScannerDirective => ({
  file: 'src/a.js',
  line: 2,
  kind: 'semgrep',
  label: LABEL,
  alone: false,
  reason: null,
  ...over,
});

const handOff = (directives: AddedScannerDirective[], notJudged: string[] = []): DirectiveHandOff => ({ directives, notJudged });

describe('filesToRerun', () => {
  it("the files holding the scanner's directives and the files not judged, only those its normal run scanned", () => {
    const h = handOff([directive(), directive({ file: 'src/b.js' }), directive({ file: 'src/c.js', kind: 'gitleaks' })], ['fixtures/d.js', 'vendor/e.js']);
    const scanned = new Set(['src/a.js', 'src/b.js', 'src/c.js', 'fixtures/d.js']);
    expect(filesToRerun(h, 'semgrep', (p) => scanned.has(p))).toEqual(['fixtures/d.js', 'src/a.js', 'src/b.js']);
    expect(filesToRerun(h, 'gitleaks', () => true)).toEqual(['fixtures/d.js', 'src/c.js', 'vendor/e.js']);
    // Nothing handed on: no file, so no run.
    expect(filesToRerun(handOff([]), 'semgrep', () => true)).toEqual([]);
  });
});

describe('hiddenFindings', () => {
  it("a bare directive: the second run's finding on its line is the scanner's own, at its own severity, marked", () => {
    const f = finding();
    const { restored, reasoned } = hiddenFindings(handOff([directive()]), 'semgrep', [], [f]);
    expect(reasoned).toEqual([]);
    expect(restored).toHaveLength(1);
    expect(restored[0]).toMatchObject({ tool: 'semgrep', rule_id: 'no-eval', severity: 'high', hidden_by_added_directive: { file: 'src/a.js', line: 2, kind: LABEL } });
    expect(restored[0]?.message).toContain(`hidden by a ${LABEL} this change adds at src/a.js:2, with no reason`);
  });

  it('a finding the normal run reported too is not hidden — counted per place, so one more on the same place is', () => {
    const f = finding();
    expect(hiddenFindings(handOff([directive()]), 'semgrep', [f], [f]).restored).toEqual([]);
    // Two results on one place in the second run, one in the normal: one hidden.
    expect(hiddenFindings(handOff([directive()]), 'semgrep', [f], [f, finding({ fingerprint: 'other' })]).restored).toHaveLength(1);
  });

  it('alone on its line, the directive covers the next line; on a line of code, its own line only', () => {
    const below = finding({ line_start: 3, line_end: 3 });
    expect(hiddenFindings(handOff([directive({ alone: true })]), 'semgrep', [], [below]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([directive({ alone: false })]), 'semgrep', [], [below]).restored).toEqual([]);
    // Neither covers a line above, nor two below.
    expect(hiddenFindings(handOff([directive({ alone: true })]), 'semgrep', [], [finding({ line_start: 1 }), finding({ line_start: 4 })]).restored).toEqual([]);
  });

  it("a finding beyond the normal run's off every added directive's lines was hidden by an older one: not restored", () => {
    expect(hiddenFindings(handOff([directive()]), 'semgrep', [], [finding({ line_start: 9, line_end: 9 })]).restored).toEqual([]);
    // Another scanner's directive does not hide this scanner's findings.
    expect(hiddenFindings(handOff([directive({ kind: 'gitleaks' })]), 'semgrep', [], [finding()]).restored).toEqual([]);
  });

  it('in a file the pass did not judge, every finding the second run adds is taken (no known line)', () => {
    const anywhere = finding({ file_path: 'fixtures/x.js', line_start: 40, line_end: 40 });
    const r = hiddenFindings(handOff([], ['fixtures/x.js']), 'semgrep', [], [anywhere]);
    expect(r.restored).toHaveLength(1);
    expect(r.restored[0]?.hidden_by_added_directive).toEqual({ file: 'fixtures/x.js', line: 40, kind: 'a semgrep directive' });
  });

  it('a reasoned directive: one suppressed-finding-added finding naming what it hides and the reason, at most medium', () => {
    const reason = `${LABEL}: no-eval -- the input is a constant here`;
    const { restored, reasoned } = hiddenFindings(handOff([directive({ reason })]), 'semgrep', [], [finding()]);
    expect(restored).toEqual([]);
    expect(reasoned).toHaveLength(1);
    expect(reasoned[0]).toMatchObject({ tool: 'guardian-suppressions', rule_id: 'suppressed-finding-added', severity: 'medium', file_path: 'src/a.js', line_start: 2 });
    expect(reasoned[0]?.message).toBe(`no-eval (high) at src/a.js:2 is hidden by a ${LABEL} this change adds: '${reason}' — it stays accepted once it is on the base; confirm it with the change, or fix the code.`);
    // A low it hides stays low.
    expect(hiddenFindings(handOff([directive({ reason })]), 'semgrep', [], [finding({ severity: 'low' })]).reasoned[0]?.severity).toBe('low');
  });
});
