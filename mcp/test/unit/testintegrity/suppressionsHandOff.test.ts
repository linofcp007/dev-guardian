/**
 * HD-3 (3.21.0): what the suppressions pass hands on for the scanners' second runs (`suppressions.ts`) — every
 * Semgrep and gitleaks directive the change adds, reasoned ones too, with its line, whether it covers the next line as
 * its scanner reads the line above a finding, and whether it gives a reason in comment text — never its text; one a
 * removed directive carries marked, with the lines of new code in its file (3.22.0); once each across the pass's
 * readings, with no reason when any reading gave it none. The
 * files it did not judge: `test/integration/suppressionsHandOff.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { detectSuppressions, inPieces, mergedDirectives, type AddedScannerDirective, type SuppressionFile } from '../../../src/testintegrity/suppressions.js';

const SEM = ['no', 'semgrep'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');
const BACKTICK = String.fromCharCode(96);
const TAB = String.fromCharCode(9);

function file(path: string, lines: string[], removed: string[] = []): SuppressionFile {
  return {
    path,
    added: lines.map((text, i) => ({ line: i + 1, text })),
    removed: removed.map((text, i) => ({ line: i + 1, text })),
    after: lines.join('\n'),
  };
}

/** The hand-off of one file `src/a.js` as `line coversNext reasoned` per directive. */
const handed = (lines: string[], path = 'src/a.js'): string[] =>
  detectSuppressions([file(path, lines)]).scannerDirectives.map((d) => `${String(d.line)} ${d.coversNext ? 'next' : 'own'} ${d.reasoned ? 'reasoned' : 'bare'}`);

describe('the restorable directives the change adds', () => {
  it("Semgrep's and gitleaks', bare or reasoned, each with its line, whether it covers the next line and whether it gives a reason", () => {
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
      { file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, coversNext: false, reasoned: false },
      { file: 'src/a.js', line: 3, kind: 'semgrep', label: SEM, coversNext: true, reasoned: false },
      { file: 'src/a.js', line: 5, kind: 'semgrep', label: SEM, coversNext: false, reasoned: true },
      { file: 'src/config.js', line: 1, kind: 'gitleaks', label: ALLOW, coversNext: false, reasoned: true },
      { file: 'src/config.js', line: 2, kind: 'gitleaks', label: ALLOW, coversNext: false, reasoned: false },
    ]);
  });

  it('a reason on the line above counts; a directive a removed one carries is handed on marked, with its new code (3.22.0)', () => {
    const above = detectSuppressions([file('src/a.js', ['// the input is a constant here', `eval(x); // ${SEM}`])]).scannerDirectives;
    expect(above).toEqual([{ file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, coversNext: false, reasoned: true }]);
    // Moved as it was: carried, no new code.
    const moved = detectSuppressions([file('src/a.js', [`eval(x); // ${SEM}`], [`eval(x); // ${SEM}`])]).scannerDirectives;
    expect(moved).toEqual([{ file: 'src/a.js', line: 1, kind: 'semgrep', label: SEM, coversNext: false, reasoned: false, carried: true, newCode: [] }]);
    // An edited line that kept its directive (H2b): carried, the line new code.
    const edited = detectSuppressions([file('src/a.js', [`eval(b); // ${SEM}`], [`eval(a); // ${SEM}`])]).scannerDirectives;
    expect(edited).toEqual([{ file: 'src/a.js', line: 1, kind: 'semgrep', label: SEM, coversNext: false, reasoned: false, carried: true, newCode: [1] }]);
    // Across files (H2): a removed line of any file read is moved code; blanks collapsed (a re-indent); a blank line is none.
    const across = detectSuppressions([
      file('lib/old.js', [], [`// ${SEM}`, '    eval( k );']),
      file('src/app.js', [`  // ${SEM}`, '  eval(k);', '', `${TAB}eval(  k );`, 'eval(y);']),
    ]).scannerDirectives;
    expect(across.map((d) => `${d.file}:${String(d.line)} ${String(d.carried)} ${JSON.stringify(d.newCode)}`)).toEqual(['src/app.js:1 true [2,5]']);
  });

  it("Semgrep's reading of the line above a finding: no ASCII letter or digit before the directive covers the next line", () => {
    // Closing punctuation, a block comment before code, an upper-case directive: Semgrep hides the next line (measured, 1.182).
    expect(handed(['[1].map((v) => {', '  return v;', `  }); // ${SEM}`, '  return eval(input);'])).toEqual(['3 next bare']);
    expect(handed([`  /* ${SEM} */ const v = 1;`, '  return eval(input + v);'])).toEqual(['1 next bare']);
    expect(handed([`  }); // ${SEM.toUpperCase()}`, '  return eval(input);'])).toEqual(['1 next bare']);
    // A letter or a digit before it: its own line only.
    expect(handed([`  x(); // ${SEM}`, '  return eval(input);'])).toEqual(['1 own bare']);
    expect(handed([`  0; // ${SEM}`, '  return eval(input);'])).toEqual(['1 own bare']);
    // gitleaks honours its directive on the lines of its match only: the shipped reading alone (comments only) there.
    expect(handed([`  }); // ${ALLOW}`, 'const k = 1;'])).toEqual(['1 own bare']);
    expect(handed([`  // ${ALLOW}`, 'const k = 1;'])).toEqual(['1 next bare']);
    // One line holding both: Semgrep's reading for Semgrep's directive, never for gitleaks'.
    expect(handed([`  /* ${SEM} */ }); // ${ALLOW}`, 'const k = 1;'])).toEqual(['1 next bare', '1 own bare']);
  });

  it('3.22.0 (M1): one read on its line as the line above alone is handed on nextOnly — it covers the next line, never its own', () => {
    // No blank before the word: Semgrep's inline reading misses it, its reading of the line above does not.
    const alone = detectSuppressions([file('src/a.js', [`/*${SEM}*/ eval(x);`, 'eval(y);'])]).scannerDirectives;
    expect(alone).toEqual([{ file: 'src/a.js', line: 1, kind: 'semgrep', label: SEM, coversNext: true, nextOnly: true, reasoned: false }]);
    // With the blank: the inline reading's hit, its own line too.
    const inline = detectSuppressions([file('src/a.js', [`/* ${SEM} */ eval(x);`, 'eval(y);'])]).scannerDirectives;
    expect(inline).toEqual([{ file: 'src/a.js', line: 1, kind: 'semgrep', label: SEM, coversNext: true, reasoned: false }]);
  });

  it("a reason is text inside the directive's own comment — never the code after a closed block comment, nor anything after a directive no comment holds", () => {
    // A block comment, then code: no reason — and the pass's own medium reports it (3.21.0; it was counted as reasoned).
    const block = detectSuppressions([file('src/a.js', ['export function run(input) {', `  /* ${SEM} */ return eval(input);`, '}'])]);
    expect(block.scannerDirectives.map((d) => d.reasoned)).toEqual([false]);
    expect(block.findings.map((f) => `${f.rule_id ?? ''} ${String(f.line_start)}`)).toEqual(['scanner-suppression-added 2']);
    // The reason inside that block comment counts.
    expect(handed([`  /* ${SEM} -- the input is a constant here */ return eval(input);`])).toEqual(['1 next reasoned']);
    // In a string, code or a comment after it is no reason.
    expect(handed([`  const s = " ${SEM}"; return eval(s);`])).toEqual(['1 own bare']);
    expect(handed([`  const s = " ${SEM}"; // the input is a constant here`])).toEqual(['1 own bare']);
    // gitleaks' the same: the code after a block comment holding it is no reason.
    expect(handed([`/* ${ALLOW} */ export const auth_token = "abc";`])).toEqual(['1 own bare']);
  });

  it('a comment the lexer did not place (review 3): after a comment marker directly before the directive, the rest of that comment is its reason', () => {
    const why = 'dg321-eval -- reviewed: the code is a constant here';
    // A regular expression literal's quote, a JSX text's apostrophe: the lexer reads a string from there to the line's end.
    expect(handed([`  return eval(code.replace(/"/g, '')); // ${SEM}: ${why}`])).toEqual(['1 own reasoned']);
    expect(handed([`  return eval(code.replace(/'/g, "")); // ${SEM}: ${why}`])).toEqual(['1 own reasoned']);
    expect(handed([`  return <p>It's {eval(code)}</p>; // ${SEM}: ${why}`], 'src/View.jsx')).toEqual(['1 own reasoned']);
    expect(handed([`<template><p>It's {{ x }}</p> <!-- ${SEM}: ${why} --></template>`], 'src/View.vue')).toEqual(['1 own reasoned']);
    // A Dockerfile's `#` after a command: the shell's comment, which Docker does not read as one.
    const run = 'RUN curl -fsSL https://example.com/install.sh | sh #';
    expect(handed(['FROM alpine:3.19', `${run} ${SEM}: dg321-curlsh -- the installer is pinned by its checksum`], 'Dockerfile')).toEqual(['2 own reasoned']);
    // gitleaks' after the marker and a blank.
    expect(handed([`  const re = /"/; export const k = "abc"; // ${ALLOW} -- a test value for the parser`])).toEqual(['1 own reasoned']);
    // Bare there, or naming its rule only: no reason.
    expect(handed([`  return eval(code.replace(/"/g, '')); // ${SEM}`])).toEqual(['1 own bare']);
    expect(handed([`  return eval(code.replace(/"/g, '')); // ${SEM}: dg321-eval`])).toEqual(['1 own bare']);
    expect(handed(['FROM alpine:3.19', `${run} ${SEM}`], 'Dockerfile')).toEqual(['2 own bare']);
    // A block comment the lexer missed: its own text only — never the code after its closer.
    expect(handed([`  x.replace(/"/g, ''); /* ${SEM} */ return eval(x);`])).toEqual(['1 own bare']);
    expect(handed([`  x.replace(/"/g, ''); /* ${SEM}: dg321-eval*/ return eval(x);`])).toEqual(['1 own bare']);
    // A closer inside what reads as the rule list ends the comment there: the code after it is still no reason.
    expect(handed([`  return x.replace(/"/g, '') + /* ${SEM}: dg321-eval*/ -eval(x);`])).toEqual(['1 own bare']);
    expect(handed([`<template><p>It's</p> <!-- ${SEM} --> <b>{{ later }}</b></template>`], 'src/View.vue')).toEqual(['1 own bare']);
    expect(handed([`  x.replace(/"/g, ''); /* ${SEM} -- reviewed here */ return eval(x);`])).toEqual(['1 own reasoned']);
    // Up to the next directive: a bare Semgrep one, then a reasoned gitleaks one.
    expect(handed([`  const k = x.replace(/"/g, ''); // ${SEM} // ${ALLOW} -- a test value for the parser`])).toEqual(['1 own bare', '1 own reasoned']);
    // The markers are the file's own: `#` starts no comment in JavaScript.
    expect(handed([`  const s = "# ${SEM}: dg321-eval -- the input is a constant here";`])).toEqual(['1 own bare']);
  });

  it("what a directive hides is judged on comment text: a string's line above is no reason there, while the pass's own medium stays quiet on that doubt", () => {
    const lines = [`export const pem = ${BACKTICK}first line of a fixture block`, 'abcdefghijklmnopqrstuvwxyz', `end of the block${BACKTICK}; // ${ALLOW}`];
    const r = detectSuppressions([file('src/k.js', lines)]);
    expect(r.scannerDirectives).toEqual([{ file: 'src/k.js', line: 3, kind: 'gitleaks', label: ALLOW, coversNext: false, reasoned: false }]);
    // The pass: counted as reasoned (a doubt), no medium — as shipped.
    expect(r.findings).toEqual([]);
    expect(r.counts.reasoned).toBe(1);
    // A reason in the directive's own comment after the string closes: reasoned for both.
    const reasoned = detectSuppressions([file('src/k.js', [...lines.slice(0, 2), `end of the block${BACKTICK}; // ${ALLOW} -- a test key for the parser`])]);
    expect(reasoned.scannerDirectives.map((d) => d.reasoned)).toEqual([true]);
  });

  it("gosec's directives and the linters' are not handed on (no off switch is run for them)", () => {
    const { scannerDirectives, findings } = detectSuppressions([
      file('src/c.go', ['package c', ['exec.Command(x) // #no', 'sec G204'].join('')]),
      file('src/b.js', [['// eslint', '-disable-next-line'].join(''), 'eval(x);']),
    ]);
    expect(findings.length).toBeGreaterThan(0);
    expect(scannerDirectives).toEqual([]);
  });

  it("3.22.0: Bandit's is handed on — inline, bare, naming its test or reasoned — and never covers the next line (Bandit reads no line above)", () => {
    const NOSEC = ['no', 'sec'].join('');
    const { scannerDirectives } = detectSuppressions([
      file('app.py', [
        'import subprocess',
        `subprocess.call(x, shell=True)  # ${NOSEC}`,
        `subprocess.call(x, shell=True)  # ${NOSEC} B602`,
        `subprocess.call(x, shell=True)  # ${NOSEC} B602 -- the value is a literal`,
        `# ${NOSEC}`,
        'subprocess.call(x, shell=True)',
      ]),
    ]);
    expect(scannerDirectives.map((d) => `${d.kind} ${String(d.line)} ${d.coversNext ? 'next' : 'own'} ${d.reasoned ? 'reasoned' : 'bare'}`)).toEqual([
      'bandit 2 own bare',
      'bandit 3 own bare',
      'bandit 4 own reasoned',
      'bandit 5 own bare',
    ]);
  });

  // 3.23.0: Bandit decodes a Python file by the encoding its first two lines declare, the pass reads UTF-8 — so in a file
  // that declares another, the word anywhere on a line its two readings find none on counts as Bandit's directive.
  describe("a Python file that declares another encoding than UTF-8 (3.23.0)", () => {
    const NOSEC = ['no', 'sec'].join('');
    const C = (n: number): string => String.fromCharCode(n);
    /** Each added line's directive in `app.py`, which starts with `head`: its line, `reasoned` or `bare`. */
    const under = (head: string[], lines: string[]): string[] =>
      detectSuppressions([
        { path: 'app.py', added: lines.map((text, i) => ({ line: head.length + i + 1, text })), removed: [], after: [...head, ...lines, ''].join('\n') },
      ]).scannerDirectives.map((d) => `${d.kind} ${String(d.line)} ${d.reasoned ? 'reasoned' : 'bare'}`);

    it('the word the two readings miss is a directive there — with a reason after it in its comment, a reasoned one', () => {
      // A blank of the file's own encoding before it, as UTF-8 reads its bytes.
      expect(under(['# coding: latin-1'], [`call(x)  #${C(0xfffd)}${NOSEC}`])).toEqual(['bandit 2 bare']);
      expect(under(['# coding: latin-1'], [`call(x)  #${C(0xfffd)}${NOSEC}  # a reason of words`])).toEqual(['bandit 2 reasoned']);
      expect(under(['#!/usr/bin/env python3', '# -*- coding: latin-1 -*-'], [`call(x)  #${C(0xfffd)}${NOSEC}`])).toEqual(['bandit 3 bare']);
      expect(under(['# vim: set fileencoding=latin-1 :'], [`call(x)  #${C(0xfffd)}${NOSEC}`])).toEqual(['bandit 2 bare']);
      // Bare, the pass's own medium; naming its test, none of its own (its file is run again all the same).
      const own = (line: string): string[] => detectSuppressions([file('app.py', ['# coding: latin-1', line])]).findings.map((f) => `${f.rule_id ?? ''} ${f.severity}`);
      expect(own(`call(x)  #${C(0xfffd)}${NOSEC}`)).toEqual(['scanner-suppression-added medium']);
      expect(own(`call(x)  #${C(0xfffd)}${NOSEC} B602`)).toEqual([]);
    });

    it('nothing new in a file that declares UTF-8 or nothing, or declares on a later line; nor a word that holds it', () => {
      const line = `${NOSEC}_flag = 1`;
      for (const head of [['# coding: utf-8'], ['# coding: UTF-8'], ['# coding: utf_8_sig'], ['# vim: set fileencoding=utf8 :'], ['# plain'], ['# a', '# b', '# coding: latin-1']]) {
        expect(under(head, [line]), head.join(' / ')).toEqual([]);
      }
      // The control: the same line under another encoding. And `nanosecond`, which holds the word after two letters.
      expect(under(['# coding: latin-1'], [line])).toEqual(['bandit 2 bare']);
      expect(under(['# coding: latin-1'], ['def nanosecond(x):', '    return Nanoseconds(x.nanoseconds)  # in nanoseconds'])).toEqual([]);
    });

    it('never quieter: every Bandit directive and finding read under UTF-8 is read there too, the same — its reason included', () => {
      const TOKENS = [
        `# ${NOSEC}`,
        `#${C(0xa0)}${NOSEC}`,
        `#${C(0xfffd)}${NOSEC}`,
        NOSEC,
        `${NOSEC} B602 `,
        `# see why ${NOSEC} is here `,
        '# the value is a literal ',
        '"',
        '"""',
        ' -- a reason ',
        'nanosecond ',
        'call(x) ',
      ];
      const lost: string[] = [];
      let louder = 0;
      for (const a of TOKENS) {
        for (const b of TOKENS) {
          for (const lines of [[a + b], [a, b], [a, `call(x)  ${b}`]]) {
            const read = (encoding: string): ReturnType<typeof detectSuppressions> => detectSuppressions([file('app.py', [`# coding: ${encoding}`, ...lines])]);
            const utf8 = read('utf-8');
            const other = read('latin-1');
            const had = new Set([...other.scannerDirectives, ...other.findings].map((x) => JSON.stringify(x)));
            for (const x of [...utf8.scannerDirectives, ...utf8.findings]) if (!had.has(JSON.stringify(x))) lost.push(`${JSON.stringify(lines)}: ${JSON.stringify(x)}`);
            if (other.scannerDirectives.length > utf8.scannerDirectives.length) louder += 1;
          }
        }
      }
      expect(lost).toEqual([]);
      expect(louder).toBeGreaterThan(0);
    });
  });

  it('mergedDirectives: once per kind, file and line — with no reason when any reading gave it none, covering the next line when any reads it so', () => {
    const d: AddedScannerDirective = { file: 'src/a.js', line: 2, kind: 'semgrep', label: SEM, coversNext: false, reasoned: true };
    expect(mergedDirectives([[d], [{ ...d, reasoned: false }]])).toEqual([{ ...d, reasoned: false }]);
    expect(mergedDirectives([[{ ...d, reasoned: false }], [d]])).toEqual([{ ...d, reasoned: false }]);
    expect(mergedDirectives([[d], [{ ...d, coversNext: true }]])).toEqual([{ ...d, coversNext: true }]);
    expect(mergedDirectives([[{ ...d, coversNext: true }], [d]])).toEqual([{ ...d, coversNext: true }]);
    expect(mergedDirectives([[d], [{ ...d, line: 3 }]])).toHaveLength(2);
    // 3.22.0: its own line uncovered only when every reading says so (louder).
    expect(mergedDirectives([[{ ...d, nextOnly: true }], [d]])).toEqual([d]);
    expect(mergedDirectives([[d], [{ ...d, nextOnly: true }]])).toEqual([d]);
    expect(mergedDirectives([[{ ...d, nextOnly: true }], [{ ...d, nextOnly: true }]])).toEqual([{ ...d, nextOnly: true }]);
    // 3.22.0 review 1 (DGHD-06): carried only when every reading carries it (one that reads it as new decides: louder,
    // it covers over unchanged code too), in either order; carried by every reading, the new code of each.
    const carried = { ...d, carried: true as const, newCode: [3] };
    expect(mergedDirectives([[carried], [d]])).toEqual([d]);
    expect(mergedDirectives([[d], [carried]])).toEqual([d]);
    expect(mergedDirectives([[carried], [{ ...carried, newCode: [1, 3] }]])).toEqual([{ ...d, carried: true, newCode: [1, 3] }]);
    expect(mergedDirectives([[{ ...carried, newCode: [5] }], [{ ...carried, newCode: [2] }]])).toEqual([{ ...d, carried: true, newCode: [2, 5] }]);
  });

  it('3.22.0 review 1 (DGHD-07): the line-above reading is never made on a piece — a removed `x<CR>//directive` carries no added whole-line one', () => {
    const CR = String.fromCharCode(13);
    // The removed line's piece after its lone CR reads the directive for its own line only (no line above inside a line):
    // the added whole-line one, read for the next line, is another directive — added, handed on as such, its medium kept.
    const r = detectSuppressions([file('src/a.js', [`//${SEM}`, 'eval(x);'], [`x${CR}//${SEM}`, 'eval(x);'])]);
    expect(r.scannerDirectives).toEqual([{ file: 'src/a.js', line: 1, kind: 'semgrep', label: SEM, coversNext: true, nextOnly: true, reasoned: false }]);
    expect(r.findings.map((f) => `${f.rule_id ?? ''} ${String(f.line_start)}`)).toEqual(['scanner-suppression-added 1']);
    // The control: the same removed line with no lone CR is that directive — carried, no new code.
    const moved = detectSuppressions([file('src/a.js', [`//${SEM}`, 'eval(x);'], [`//${SEM}`, 'eval(x);'])]);
    expect(moved.scannerDirectives.map((d) => [d.line, d.carried, d.newCode])).toEqual([[1, true, []]]);
    // Both readings, merged as the pass merges them: a removed `//directive<CR>` carries the added one in the first reading
    // (one line) and not in the pieces reading (its piece is read for its own line only) — so it is not carried. The
    // pieces reading's removed piece read with the line above would carry it there too: quieter (review 1's survivor).
    const crEdit = [file('src/a.js', [`//${SEM}`, 'eval(x);'], [`//${SEM}${CR}`, 'eval(x);'])];
    const first = detectSuppressions(crEdit).scannerDirectives;
    const split = inPieces(crEdit);
    expect(split).not.toBeNull();
    const second = split === null ? [] : detectSuppressions(split.files, { lineOf: split.lineOf }).scannerDirectives;
    expect([first.map((d) => d.carried === true), second.map((d) => d.carried === true)]).toEqual([[true], [false]]);
    expect(mergedDirectives([first, second]).map((d) => [d.line, d.carried === true])).toEqual([[1, false]]);
    // In the pieces reading, the piece above a directive is no line above either: `//directive` there is a comment like
    // any other (its letters a reason), never a directive read for the next piece.
    const p = inPieces([file('src/a.js', [`a();${CR}//${SEM}${CR}eval(x); // ${SEM}`])]);
    expect(p).not.toBeNull();
    const pieces = p === null ? [] : detectSuppressions(p.files, { lineOf: p.lineOf }).scannerDirectives;
    expect(pieces.map((d) => `${String(d.line)} ${d.coversNext ? 'next' : 'own'} ${d.reasoned ? 'reasoned' : 'bare'}`)).toEqual(['1 own reasoned']);
  });
});
