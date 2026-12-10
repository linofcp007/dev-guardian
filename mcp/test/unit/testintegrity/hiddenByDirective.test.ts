/**
 * HD-3 (3.21.0), the pure half (`testintegrity/hiddenByDirective.ts`): which files a scanner runs over again, and which
 * of the second run's findings a directive the change adds hid — the scanner's own finding for a bare directive, one
 * medium (at most) for a reasoned one, naming every finding it hides (3.23.0), and at most medium in a file the pass did
 * not judge. A directive covers a finding
 * where its scanner honours it: Semgrep's on the finding's first line or the line above (as Semgrep reads that line),
 * gitleaks' on any line of the finding. The scanners themselves: `test/e2e/ciDiffBaseHidden.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import { filesToRerun, hiddenFindings } from '../../../src/testintegrity/hiddenByDirective.js';
import type { AddedScannerDirective, DirectiveHandOff } from '../../../src/testintegrity/suppressions.js';
import type { Finding } from '../../../src/types.js';

const LABEL = ['no', 'semgrep'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');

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
  coversNext: false,
  reasoned: false,
  ...over,
});

/** A gitleaks key over lines `first`–`last` (a PEM block) and a gitleaks directive at `line`. */
const key = (first: number, last: number): Finding =>
  finding({ tool: 'gitleaks', rule_id: 'private-key', file_path: 'src/k.js', line_start: first, line_end: last, fingerprint: `k-${String(first)}-${String(last)}` });
const allowAt = (line: number, over: Partial<AddedScannerDirective> = {}): AddedScannerDirective =>
  directive({ file: 'src/k.js', kind: 'gitleaks', label: ALLOW, line, ...over });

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

  it('a directive that covers the next line (as its scanner reads the line above) covers it; one that does not, its own line only', () => {
    const below = finding({ line_start: 3, line_end: 3 });
    expect(hiddenFindings(handOff([directive({ coversNext: true })]), 'semgrep', [], [below]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([directive({ coversNext: false })]), 'semgrep', [], [below]).restored).toEqual([]);
    // Neither covers a line above, nor two below.
    expect(hiddenFindings(handOff([directive({ coversNext: true })]), 'semgrep', [], [finding({ line_start: 1 }), finding({ line_start: 4 })]).restored).toEqual([]);
  });

  it('3.22.0: a Semgrep directive read on its line as the line above alone (nextOnly) covers the next line, never its own', () => {
    const d = directive({ coversNext: true, nextOnly: true });
    expect(hiddenFindings(handOff([d]), 'semgrep', [], [finding()]).restored).toEqual([]);
    expect(hiddenFindings(handOff([d]), 'semgrep', [], [finding({ line_start: 3, line_end: 3 })]).restored).toHaveLength(1);
    // A file not judged takes the finding whatever the directive.
    expect(hiddenFindings(handOff([d], ['src/a.js']), 'semgrep', [], [finding()]).restored).toHaveLength(1);
  });

  it('3.22.0 (-03): a carried directive covers a finding only where the change writes new code over its lines, at the tier of its form', () => {
    const carried = (over: Partial<AddedScannerDirective> = {}): AddedScannerDirective => directive({ carried: true, newCode: [], ...over });
    // The finding's line a removed line held (a pure move, a re-indent): nothing.
    expect(hiddenFindings(handOff([carried()]), 'semgrep', [], [finding()])).toEqual({ restored: [], reasoned: [] });
    expect(hiddenFindings(handOff([carried({ newCode: [1, 3] })]), 'semgrep', [], [finding()])).toEqual({ restored: [], reasoned: [] });
    // A new line under it: bare, the scanner's own finding at its severity; reasoned, the medium.
    const bare = hiddenFindings(handOff([carried({ newCode: [2] })]), 'semgrep', [], [finding()]);
    expect(bare.restored.map((f) => [f.severity, f.hidden_by_added_directive?.line])).toEqual([['high', 2]]);
    const reasoned = hiddenFindings(handOff([carried({ newCode: [2], reasoned: true })]), 'semgrep', [], [finding()]);
    expect(reasoned.restored).toEqual([]);
    expect(reasoned.reasoned.map((f) => [f.rule_id, f.severity])).toEqual([['suppressed-finding-added', 'medium']]);
    // A multi-line finding: ANY of its lines new is new code — its first line moved, an argument line changed.
    const spanning = finding({ line_start: 2, line_end: 4 });
    expect(hiddenFindings(handOff([carried({ newCode: [3] })]), 'semgrep', [], [spanning]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([carried({ newCode: [1, 5] })]), 'semgrep', [], [spanning]).restored).toEqual([]);
    // An added directive keeps today's rule: what it hides counts, over unchanged code too.
    expect(hiddenFindings(handOff([directive({ newCode: [] })]), 'semgrep', [], [finding()]).restored).toHaveLength(1);
    // A carried one over moved code and an added reasoned one over the same finding: the added one decides.
    const both = hiddenFindings(handOff([carried(), directive({ reasoned: true })]), 'semgrep', [], [finding()]);
    expect([both.restored.length, both.reasoned.length]).toEqual([0, 1]);
  });

  it("3.22.0: Bandit's directive covers its finding on any line of the statement — from span_start — and never the line above", () => {
    const nosec = (line: number, over: Partial<AddedScannerDirective> = {}): AddedScannerDirective =>
      directive({ file: 'app/b.py', kind: 'bandit', label: '# nosec', line, ...over });
    const b602 = finding({ tool: 'bandit', rule_id: 'B602', file_path: 'app/b.py', line_start: 5, line_end: 5, span_start: 4 });
    expect(hiddenFindings(handOff([nosec(4)]), 'bandit', [], [b602]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([nosec(5)]), 'bandit', [], [b602]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([nosec(3), nosec(6)]), 'bandit', [], [b602]).restored).toEqual([]);
    // span_start is read for Bandit only: a Semgrep finding carrying one (none does) keeps its first line.
    const semgrepAt5 = finding({ line_start: 5, line_end: 5, span_start: 4 });
    expect(hiddenFindings(handOff([directive({ line: 4 })]), 'semgrep', [], [semgrepAt5]).restored).toEqual([]);
  });

  it("3.22.0 review 1 (DGHD-03): a check of the whole file (file_check, B613) is hidden by a line-1 # nosec too; a statement's finding is not", () => {
    const nosec = (line: number, over: Partial<AddedScannerDirective> = {}): AddedScannerDirective =>
      directive({ file: 'app/t.py', kind: 'bandit', label: '# nosec', line, ...over });
    const b613 = finding({ tool: 'bandit', rule_id: 'B613', file_path: 'app/t.py', line_start: 4, line_end: 4, file_check: true });
    // Line 1: Bandit honours it for the file check (its context's lines are [0, 1]) — bare, the scanner's own finding.
    const bare = hiddenFindings(handOff([nosec(1)]), 'bandit', [], [b613]);
    expect(bare.restored.map((f) => [f.rule_id, f.severity, f.hidden_by_added_directive?.line])).toEqual([['B613', 'high', 1]]);
    // Reasoned: the medium.
    const reasoned = hiddenFindings(handOff([nosec(1, { reasoned: true })]), 'bandit', [], [b613]);
    expect([reasoned.restored.length, reasoned.reasoned.map((f) => f.severity)]).toEqual([0, ['medium']]);
    // On its own line too, as any Bandit finding; on another line of the file: nothing.
    expect(hiddenFindings(handOff([nosec(4)]), 'bandit', [], [b613]).restored).toHaveLength(1);
    expect(hiddenFindings(handOff([nosec(2), nosec(3), nosec(5)]), 'bandit', [], [b613]).restored).toEqual([]);
    // A statement's finding (no file_check) is never hidden by line 1 — an older # nosec there is not this one.
    const b602 = finding({ tool: 'bandit', rule_id: 'B602', file_path: 'app/t.py', line_start: 4, line_end: 4 });
    expect(hiddenFindings(handOff([nosec(1)]), 'bandit', [], [b602]).restored).toEqual([]);
    // Line 1 is Bandit's reading only: a Semgrep or gitleaks finding marked so (none is) keeps its own lines.
    const semgrep = finding({ file_path: 'app/t.py', line_start: 4, line_end: 4, file_check: true });
    expect(hiddenFindings(handOff([directive({ file: 'app/t.py', line: 1 })]), 'semgrep', [], [semgrep]).restored).toEqual([]);
    const leak = finding({ tool: 'gitleaks', rule_id: 'private-key', file_path: 'app/t.py', line_start: 4, line_end: 4, file_check: true });
    expect(hiddenFindings(handOff([directive({ file: 'app/t.py', kind: 'gitleaks', label: ALLOW, line: 1 })]), 'gitleaks', [], [leak]).restored).toEqual([]);
    // A carried line-1 # nosec over a file check: covered only where the change writes new code over the finding's lines.
    expect(hiddenFindings(handOff([nosec(1, { carried: true, newCode: [] })]), 'bandit', [], [b613]).restored).toEqual([]);
    expect(hiddenFindings(handOff([nosec(1, { carried: true, newCode: [4] })]), 'bandit', [], [b613]).restored).toHaveLength(1);
  });

  it('3.22.0 review 2 (R2-M6): line 1 follows the mark (file_check), never the rule name', () => {
    const nosec1 = directive({ file: 'app/t.py', kind: 'bandit', label: '# nosec', line: 1 });
    // A file check under another id (a Bandit plugin's `@test.checks("File")`): line 1 hides it, as B613.
    const plugin = finding({ tool: 'bandit', rule_id: 'P100', file_path: 'app/t.py', line_start: 6, line_end: 6, file_check: true });
    expect(hiddenFindings(handOff([nosec1]), 'bandit', [], [plugin]).restored.map((f) => [f.rule_id, f.hidden_by_added_directive?.line])).toEqual([['P100', 1]]);
    // B613 with no mark (a report with no end column): its own lines only — the stated limit, not the name.
    const unmarked = finding({ tool: 'bandit', rule_id: 'B613', file_path: 'app/t.py', line_start: 6, line_end: 6 });
    expect(hiddenFindings(handOff([nosec1]), 'bandit', [], [unmarked]).restored).toEqual([]);
  });

  it("Semgrep's directive covers a multi-line finding on its FIRST line only (Semgrep reads the match's first line)", () => {
    const spanning = finding({ line_start: 2, line_end: 4 });
    expect(hiddenFindings(handOff([directive({ line: 2 })]), 'semgrep', [], [spanning]).restored).toHaveLength(1);
    // On its middle or last line: not Semgrep's reading — an older directive hid it, not this one.
    expect(hiddenFindings(handOff([directive({ line: 3 }), directive({ line: 4 })]), 'semgrep', [], [spanning]).restored).toEqual([]);
  });

  it("gitleaks' directive covers its finding on ANY line of the match — the END line of a key block too — and nowhere else", () => {
    for (const line of [1, 4, 8]) {
      const r = hiddenFindings(handOff([allowAt(line)]), 'gitleaks', [], [key(1, 8)]);
      expect(r.restored.map((f) => f.hidden_by_added_directive?.line), `allow on line ${String(line)}`).toEqual([line]);
    }
    // Below the span, or above it on a line of code: nothing.
    expect(hiddenFindings(handOff([allowAt(9)]), 'gitleaks', [], [key(1, 8)]).restored).toEqual([]);
    expect(hiddenFindings(handOff([allowAt(2)]), 'gitleaks', [], [key(3, 8)]).restored).toEqual([]);
    // Alone on the line above: covered (3.21.0's first reading, kept beside gitleaks' own).
    expect(hiddenFindings(handOff([allowAt(2, { coversNext: true })]), 'gitleaks', [], [key(3, 8)]).restored).toHaveLength(1);
  });

  it('several added directives over one finding: a bare one decides — the high comes back, never only the medium', () => {
    const both = [directive({ line: 1, coversNext: true, reasoned: true }), directive({ line: 2 })];
    const r = hiddenFindings(handOff(both), 'semgrep', [], [finding()]);
    expect(r.reasoned).toEqual([]);
    expect(r.restored.map((f) => f.hidden_by_added_directive)).toEqual([{ file: 'src/a.js', line: 2, kind: LABEL }]);
    // The other order in the hand-off decides the same.
    expect(hiddenFindings(handOff([...both].reverse()), 'semgrep', [], [finding()]).restored).toHaveLength(1);
  });

  it("a finding beyond the normal run's off every added directive's lines was hidden by an older one: not restored", () => {
    expect(hiddenFindings(handOff([directive()]), 'semgrep', [], [finding({ line_start: 9, line_end: 9 })]).restored).toEqual([]);
    // Another scanner's directive does not hide this scanner's findings.
    expect(hiddenFindings(handOff([directive({ kind: 'gitleaks' })]), 'semgrep', [], [finding()]).restored).toEqual([]);
  });

  it('in a file the pass did not judge, every finding the second run adds is taken (no known line) — at medium at most', () => {
    const anywhere = finding({ file_path: 'fixtures/x.js', line_start: 40, line_end: 40 });
    const low = finding({ file_path: 'fixtures/x.js', line_start: 41, line_end: 41, severity: 'low', fingerprint: 'low' });
    const r = hiddenFindings(handOff([], ['fixtures/x.js']), 'semgrep', [], [anywhere, low]);
    expect(r.reasoned).toEqual([]);
    expect(r.restored.map((f) => `${f.rule_id ?? ''} ${f.severity} ${String(f.line_start)}`)).toEqual(['no-eval medium 40', 'no-eval low 41']);
    expect(r.restored[0]?.hidden_by_added_directive).toEqual({ file: 'fixtures/x.js', line: 40, kind: 'a semgrep directive' });
    expect(r.restored[0]?.message).toBe(
      'eval of a value — hidden by a semgrep directive in fixtures/x.js, a file this change touches whose added lines were not read: ' +
        'reported at medium at most (high as the scanner finds it), as whether that directive gives a reason is not known.',
    );
  });

  it('a reasoned directive: one suppressed-finding-added finding naming the rule, the file and the lines it hides — no text of its line — at most medium', () => {
    const { restored, reasoned } = hiddenFindings(handOff([directive({ reasoned: true })]), 'semgrep', [], [finding()]);
    expect(restored).toEqual([]);
    expect(reasoned).toHaveLength(1);
    expect(reasoned[0]).toMatchObject({ tool: 'guardian-suppressions', rule_id: 'suppressed-finding-added', severity: 'medium', file_path: 'src/a.js', line_start: 2 });
    expect(reasoned[0]?.message).toBe(
      `no-eval (high) at src/a.js:2 is hidden by a ${LABEL} this change adds at src/a.js:2, with a reason — it stays accepted once it is on the base; confirm it with the change, or fix the code.`,
    );
    expect(reasoned[0]?.title).toBe(`src/a.js:2 hides no-eval (high) with a ${LABEL} this change adds`);
    // A key block it hides is named by its lines.
    expect(hiddenFindings(handOff([allowAt(8, { reasoned: true })]), 'gitleaks', [], [key(1, 8)]).reasoned[0]?.message).toContain(
      `private-key (high) at src/k.js:1-8 is hidden by a ${ALLOW} this change adds at src/k.js:8, with a reason`,
    );
    // A low it hides stays low.
    expect(hiddenFindings(handOff([directive({ reasoned: true })]), 'semgrep', [], [finding({ severity: 'low' })]).reasoned[0]?.severity).toBe('low');
  });

  // 3.23.0: one finding per reasoned directive, naming every finding it hides — they all took the directive's place, so
  // the scan kept the first its scanner reports and dropped the rest (a low kept, a high dropped).
  describe('a reasoned directive that hides several findings (3.23.0)', () => {
    const nosec1 = (over: Partial<AddedScannerDirective> = {}): AddedScannerDirective =>
      directive({ file: 'app/t.py', kind: 'bandit', label: '# nosec', line: 1, reasoned: true, ...over });
    const b404 = finding({ tool: 'bandit', rule_id: 'B404', severity: 'low', file_path: 'app/t.py', line_start: 1, line_end: 1 });
    const b613 = finding({ tool: 'bandit', rule_id: 'B613', file_path: 'app/t.py', line_start: 5, line_end: 6, file_check: true });

    it('one finding, at the worst one\'s severity capped at medium, naming the worst first — whatever order the scanner reports them in', () => {
      for (const found of [[b404, b613], [b613, b404]]) {
        const { restored, reasoned } = hiddenFindings(handOff([nosec1()]), 'bandit', [], found);
        expect(restored).toEqual([]);
        expect(reasoned).toHaveLength(1);
        expect(reasoned[0]).toMatchObject({ rule_id: 'suppressed-finding-added', severity: 'medium', file_path: 'app/t.py', line_start: 1, line_end: 1 });
        expect(reasoned[0]?.title).toBe('app/t.py:1 hides B613 (high) and 1 more with a # nosec this change adds');
        expect(reasoned[0]?.message).toBe(
          'B613 (high) at app/t.py:5-6, B404 (low) at app/t.py:1 are hidden by a # nosec this change adds at app/t.py:1, with a reason — they stay accepted once it is on the base; confirm it with the change, or fix the code.',
        );
      }
    });

    it('ten are named and the rest counted — the worst among the ten, wherever its scanner reports it', () => {
      const lows = Array.from({ length: 11 }, (_, i) => finding({ tool: 'bandit', rule_id: `B1${String(i).padStart(2, '0')}`, severity: 'low', file_path: 'app/t.py', line_start: 1, line_end: 1 }));
      const one = hiddenFindings(handOff([nosec1()]), 'bandit', [], [...lows, b613]).reasoned;
      expect(one.map((f) => [f.severity, f.title])).toEqual([['medium', 'app/t.py:1 hides B613 (high) and 11 more with a # nosec this change adds']]);
      const named = ['B613 (high) at app/t.py:5-6', ...lows.slice(0, 9).map((f) => `${f.rule_id ?? ''} (low) at app/t.py:1`)];
      expect(one[0]?.message).toBe(
        `${named.join(', ')} and 2 more are hidden by a # nosec this change adds at app/t.py:1, with a reason — they stay accepted once it is on the base; confirm it with the change, or fix the code.`,
      );
      // Ten in all: every one named, none counted.
      const ten = hiddenFindings(handOff([nosec1()]), 'bandit', [], [...lows.slice(0, 9), b613]).reasoned[0]?.message ?? '';
      expect(ten.startsWith(`${named.join(', ')} are hidden by`)).toBe(true);
    });

    it('one finding per directive: two of one file give two, each with its own', () => {
      const b602 = finding({ tool: 'bandit', rule_id: 'B602', file_path: 'app/t.py', line_start: 9, line_end: 9 });
      const { reasoned } = hiddenFindings(handOff([nosec1(), nosec1({ line: 9 })]), 'bandit', [], [b404, b602]);
      expect(reasoned.map((f) => [f.severity, f.title])).toEqual([
        ['low', 'app/t.py:1 hides B404 (low) with a # nosec this change adds'],
        ['medium', 'app/t.py:9 hides B602 (high) with a # nosec this change adds'],
      ]);
    });

    it("its identity is the directive's, whatever it hides: an accept recorded over one finding holds over two", () => {
      const identityOver = (found: Finding[]): string[] => assignIdentities(hiddenFindings(handOff([nosec1()]), 'bandit', [], found).reasoned).map((f) => f.identity);
      const [one] = identityOver([b404]);
      // 3.22.0's own, so what a baseline accepted there still matches.
      expect(one).toBe('222bf388808192f90477c0aa0c96a420a2ac41ba75c9fd4b72e8021118e28e56');
      expect(identityOver([b404, b613])).toEqual([one]);
      expect(identityOver([b613])).toEqual([one]);
    });

    it("no text of a hidden finding's own: not its message, its snippet, nor its title where it has a rule", () => {
      const secret = (f: Finding): Finding => ({ ...f, title: 'SENTINEL-TITLE', message: 'SENTINEL-MESSAGE', snippet: 'SENTINEL-SNIPPET' });
      const { reasoned } = hiddenFindings(handOff([nosec1()]), 'bandit', [], [secret(b404), secret(b613)]);
      expect(reasoned).toHaveLength(1);
      expect(JSON.stringify(reasoned)).not.toContain('SENTINEL');
    });
  });
});
