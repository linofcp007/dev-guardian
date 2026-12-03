/**
 * HD-3 (3.21.0): what the suppressions pass hands on for the scanners' second runs (`suppressions.ts`) — every
 * Semgrep and gitleaks directive the change adds, reasoned ones too, with its line, whether it is alone on its line
 * and its reason; never one a removed directive carries; once each across the pass's readings, with no reason when any
 * reading gave it none. The files it did not judge: `test/integration/suppressionsHandOff.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { detectSuppressions, mergedDirectives, type AddedScannerDirective, type SuppressionFile } from '../../../src/testintegrity/suppressions.js';

const SEM = ['no', 'semgrep'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');

function file(path: string, lines: string[], removed: string[] = []): SuppressionFile {
  return {
    path,
    added: lines.map((text, i) => ({ line: i + 1, text })),
    removed: removed.map((text, i) => ({ line: i + 1, text })),
    after: lines.join('\n'),
  };
}

describe('the restorable directives the change adds', () => {
  it("Semgrep's and gitleaks', bare or reasoned, each with its line, its alone flag and its reason", () => {
    const { scannerDirectives } = detectSuppressions([
      file('src/a.js', [
        'export function run(input) {',
        `  return eval(input); // ${SEM}`,
        `  // ${SEM}`,
        '  return eval(input);',
        `  return eval(x); // ${SEM}: no-eval -- the input is a constant here`,
        '}',
      ]),
      file('src/config.js', [`export const token = "x"; // ${ALLOW} -- a test value`, `const b = "y"; // ${ALLOW}`]),
    ]);
    expect(scannerDirectives).toEqual<AddedScannerDirective[]>([
      { file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, alone: false, reason: null },
      { file: 'src/a.js', line: 3, kind: 'semgrep', label: SEM, alone: true, reason: null },
      { file: 'src/a.js', line: 5, kind: 'semgrep', label: SEM, alone: false, reason: `${SEM}: no-eval -- the input is a constant here` },
      { file: 'src/config.js', line: 1, kind: 'gitleaks', label: ALLOW, alone: false, reason: `${ALLOW} -- a test value` },
      { file: 'src/config.js', line: 2, kind: 'gitleaks', label: ALLOW, alone: false, reason: null },
    ]);
  });

  it('a reason on the line above counts, quoted from there; a directive a removed one carries is not added', () => {
    const above = detectSuppressions([file('src/a.js', ['// the input is a constant here', `eval(x); // ${SEM}`])]).scannerDirectives;
    expect(above).toEqual([{ file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, alone: false, reason: '// the input is a constant here' }]);
    const moved = detectSuppressions([file('src/a.js', [`eval(x); // ${SEM}`], [`eval(x); // ${SEM}`])]).scannerDirectives;
    expect(moved).toEqual([]);
  });

  it("Bandit's and gosec's directives and the linters' are not handed on (no off switch is run for them)", () => {
    const { scannerDirectives, findings } = detectSuppressions([
      file('app.py', ['import subprocess', ['subprocess.call(x)  # no', 'sec'].join('')]),
      file('src/b.js', [['// eslint', '-disable-next-line'].join(''), 'eval(x);']),
    ]);
    expect(findings.length).toBeGreaterThan(0);
    expect(scannerDirectives).toEqual([]);
  });

  it('mergedDirectives: once per kind, file and line — with no reason when any reading gave it none, alone when any reads it so', () => {
    const d: AddedScannerDirective = { file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, alone: false, reason: 'why' };
    expect(mergedDirectives([[d], [{ ...d, reason: null }]])).toEqual([{ ...d, reason: null }]);
    expect(mergedDirectives([[{ ...d, reason: null }], [d]])).toEqual([{ ...d, reason: null }]);
    expect(mergedDirectives([[d], [{ ...d, alone: true }]])).toEqual([{ ...d, alone: true }]);
    expect(mergedDirectives([[d], [{ ...d, line: 3 }]])).toHaveLength(2);
  });
});
