/**
 * The suppressions pass's reader (`testintegrity/suppressions.ts`), on the
 * cases of `test/fixtures/suppressions/examples.json`: one per directive's
 * bare and reasoned forms, the scanners' own readings (Semgrep inside a
 * string, Bandit and gosec in comments only), the literal doubts, the reason
 * rule, carried directives — and dev-spec-driven's launcher, which reads as
 * counts only. The cases live in a fixture folder the pass never reads, so no
 * test source holds a bare directive (dev-guardian's own branches are read by
 * the pass too).
 *
 * What must STILL hold, beside this file: every test of the test-integrity
 * pass (`detect.test.ts`, `testIntegrityGit.test.ts`) is unchanged.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  detectSuppressions,
  inPieces,
  louderOutcome,
  mayHoldRestorable,
  mayHoldSuppression,
  mergedDirectives,
  PICKAXE_ERE,
  readLines,
  SUPPRESSION_ROWS,
  SUPPRESSIONS_TOOL,
  suppressionLanguageOf,
  type DirectiveOutcome,
  type SuppressionFile,
} from '../../../src/testintegrity/suppressions.js';
import { SUPPRESSION_CASES as CASES, SUPPRESSION_FIXTURES as FIXTURES, suppressionCase, type SuppressionCase as Case } from '../../helpers/suppressionCases.js';

function fileOf(c: Case): SuppressionFile {
  return {
    path: c.path,
    added: (c.added ?? c.lines.map((_, i) => i + 1)).map((line) => ({ line, text: c.lines[line - 1] ?? '' })),
    removed: (c.removed ?? []).map((text) => ({ line: 1, text })),
    after: c.lines.join('\n'),
  };
}

/** M / L per finding, then N, R, C per count — sorted: the order of directives on a line does not matter. */
function outOf(files: readonly SuppressionFile[]): string {
  const { findings, counts } = detectSuppressions(files);
  const letters =
    findings.map((f) => (f.severity === 'medium' ? 'M' : f.severity === 'low' ? 'L' : '?')).join('') +
    'N'.repeat(counts.named) +
    'R'.repeat(counts.reasoned) +
    'C'.repeat(counts.carried);
  return [...letters].sort().join('');
}

const sorted = (s: string): string => [...s].sort().join('');

describe('the suppressions table, case by case', () => {
  it.each(CASES.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    expect(outOf([fileOf(c)])).toBe(sorted(c.out));
  });

  it('every row has a case, and every case names a row', () => {
    const ids = new Set(SUPPRESSION_ROWS.map((r) => r.id));
    expect(CASES.filter((c) => !ids.has(c.row)).map((c) => c.name)).toEqual([]);
    const covered = new Set(CASES.filter((c) => c.out !== '').map((c) => c.row));
    expect([...ids].filter((id) => !covered.has(id))).toEqual([]);
  });

  // The -G listing and the rows can only drift apart if a row reads a line no token names: then git never lists the
  // file. Every case's line that the reader takes for a directive holds one of ITS row's own tokens.
  it("every directive the reader finds holds one of its row's own tokens, and so the pickaxe", () => {
    const tokens = new Map(SUPPRESSION_ROWS.map((r) => [r.id, r.tokens.map((t) => new RegExp(t))]));
    const missed: string[] = [];
    for (const c of CASES.filter((x) => /[MLNRC]/.test(x.out))) {
      const lines = (c.added ?? c.lines.map((_, i) => i + 1)).map((n) => c.lines[n - 1] ?? '');
      const own = tokens.get(c.row) ?? [];
      if (!lines.some((l) => own.some((t) => t.test(l)))) missed.push(`${c.name} (own token)`);
      if (!lines.some((l) => mayHoldSuppression(l))) missed.push(`${c.name} (pickaxe)`);
    }
    expect(missed).toEqual([]);
  });

  it("the pickaxe is literals, bracket classes, optional characters and groups of literal alternatives joined by | — git's ERE and V8 read it alike", () => {
    const tokens = [...new Set(SUPPRESSION_ROWS.flatMap((r) => r.tokens))];
    for (const token of tokens) {
      // No `\s`, `\b`, `\d`, `\w` or lookaround: what POSIX ERE spells differently or not at all.
      expect(token, token).not.toMatch(/\\[sbdwSBDW]|\(\?/);
      // A group holds literal alternatives only (3.22.0: Semgrep's word as Unicode folds it) — no nesting, nothing else.
      expect(token.replace(/\((?:[^()|]+\|)+[^()|]+\)/g, ''), token).not.toMatch(/[()|]/);
    }
    expect(PICKAXE_ERE).toBe(tokens.join('|'));
  });
});

describe('the findings', () => {
  const one = (path: string, ...lines: string[]): ReturnType<typeof detectSuppressions> =>
    detectSuppressions([{ path, added: lines.map((text, i) => ({ line: i + 1, text })), removed: [], after: lines.join('\n') }]);
  const byName = suppressionCase;

  it("a scanner's bare blanket form: scanner-suppression-added medium, on its line, with no snippet (a gitleaks:allow line holds a secret)", () => {
    const c = byName('gitleaks: a comment');
    const { findings } = detectSuppressions([fileOf(c)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      tool: SUPPRESSIONS_TOOL,
      rule_id: 'scanner-suppression-added',
      severity: 'medium',
      category: 'quality',
      // The directive's kind, its row of the table: part of its identity, never the line (R2-DG-D-4).
      subcategory: 'suppression:gitleaks-allow',
      file_path: 'cfg/a.py',
      line_start: 1,
      line_end: 1,
    });
    expect(findings[0]?.snippet).toBeUndefined();
    expect(findings[0]?.title).not.toContain('not-a-real-token');
    expect(findings[0]?.message).toMatch(/dev-guardian's gate included/);
  });

  it("a linter's: suppression-added, medium for the whole file and every rule, low for a line", () => {
    const file = detectSuppressions([fileOf(byName('ESLint: the whole file, every rule'))]).findings;
    expect(file.map((f) => `${f.rule_id ?? ''} ${f.severity}`)).toEqual(['suppression-added medium']);
    expect(file[0]?.title).toMatch(/for the whole file and every rule/);
    const line = detectSuppressions([fileOf(byName('noqa: every code'))]).findings;
    expect(line.map((f) => `${f.rule_id ?? ''} ${f.severity}`)).toEqual(['suppression-added low']);
    expect(line[0]?.title).toMatch(/for every rule on its line/);
  });

  it("each title names the directive in its tool's own form", () => {
    const labels: Array<[string, string]> = [
      ['PHPStan: the next line', '`@phpstan-ignore-next-line`'],
      ['phpcs: ignoreFile', '`phpcs:ignoreFile`'],
      ['phpcs: disable', '`phpcs:disable`'],
      ['phpcs: ignore a line', '`phpcs:ignore`'],
      ['Rust: the whole crate', '`#![allow(…)]`'],
      ['oxlint: the next line, every rule', '`oxlint-disable-next-line`'],
      ['ESLint: a line, every rule', '`eslint-disable-line`'],
      ['TypeScript: @ts-expect-error outside a test', '`@ts-expect-error`'],
      ['C#: the whole assembly, a rule', '`[assembly: SuppressMessage]`'],
      ['Kotlin: the whole file', '`@file:Suppress`'],
      ['Pylint: skip-file', '`# pylint: skip-file`'],
      ['Pylint: all', '`# pylint: disable`'],
      ['staticcheck: the whole file, no reason', '`//lint:file-ignore`'],
      ['Semgrep: a comment', '`nosemgrep`'],
    ];
    for (const [name, label] of labels) {
      const titles = detectSuppressions([fileOf(byName(name))]).findings.map((f) => f.title);
      expect(titles.length, name).toBe(1);
      expect(titles[0], name).toContain(label);
    }
  });

  it('nothing is high, in any case', () => {
    const all = CASES.flatMap((c) => detectSuppressions([fileOf(c)]).findings);
    expect(all.length).toBeGreaterThan(20);
    expect(all.filter((f) => f.severity !== 'medium' && f.severity !== 'low')).toEqual([]);
  });

  // Review 1 of 3.17.0, R1-DG-D-10: "adds a the C# compiler suppression".
  it("each title's article fits its tool's name", () => {
    const titles = CASES.flatMap((c) => detectSuppressions([fileOf(c)]).findings.map((f) => f.title));
    expect(titles.some((t) => t.includes('C# compiler'))).toBe(true);
    expect(titles.filter((t) => /\ban? the\b/.test(t))).toEqual([]);
  });

  it("dev-spec-driven's launcher (.specs/guardian.cjs, 1.40) reads as counts only: three rule-naming nosemgrep lines, no finding", () => {
    const text = readFileSync(join(FIXTURES, 'guardian.cjs'), 'utf8');
    const { findings, counts } = one('.specs/guardian.cjs', ...text.split('\n'));
    expect(findings).toEqual([]);
    expect(counts.added).toBe(3);
    expect(counts.named + counts.reasoned).toBe(3);
  });

  it('a file whose text was not read: its added lines are not judged, and counted unread', () => {
    const c = byName('ESLint: the whole file, every rule');
    const r = detectSuppressions([{ ...fileOf(c), after: null }]);
    expect(r.findings).toEqual([]);
    expect(r.counts).toMatchObject({ files: 1, unread: 1, added: 0 });
  });

  // 3.19.0, on purpose (it was "that line is not read"): git's diff reads a conversion of the file — a Latin-1
  // `working-tree-encoding` one, where the text read from disk differs on every non-ASCII line — so a directive there
  // was skipped. The diff's line is judged by itself: lexed from code, no leading scope, no reason from the lines above.
  it("a file whose diff and text disagree on a line: the diff's line is judged by itself", () => {
    const blanket = byName('ESLint: the whole file, every rule').lines[0] ?? '';
    const r = detectSuppressions([{ path: 'src/a.ts', added: [{ line: 1, text: blanket }], removed: [], after: 'const x = 1;' }]);
    expect(r.findings.map((f) => `${f.rule_id ?? ''}:${String(f.line_start)} ${f.severity}`)).toEqual(['suppression-added:1 medium']);
    // A reason on the text's line above is not the diff line's: the two disagree.
    const above = detectSuppressions([{ path: 'src/a.ts', added: [{ line: 2, text: blanket }], removed: [], after: '// generated by the build step\nconst x = 1;\n' }]);
    expect(above.findings.map((f) => f.line_start)).toEqual([2]);
    // A reason on its own line still is.
    const own = byName('ESLint: the whole file, a reason (-- is no rule name)').lines[0] ?? '';
    expect(detectSuppressions([{ path: 'src/a.ts', added: [{ line: 1, text: own }], removed: [], after: 'x' }]).counts).toMatchObject({ reasoned: 1, reported: 0 });
    // No leading scope either: a mypy `# type: ignore` the text's leading comments would widen to the module is its line's.
    const leading = byName('mypy: # type: ignore before any code (the whole module)').lines[0] ?? '';
    const scoped = detectSuppressions([{ path: 'pkg/a.py', added: [{ line: 1, text: leading }], removed: [], after: '# a comment\nimport foo\n' }]);
    expect(scoped.findings.map((f) => f.severity)).toEqual(['low']);
  });

  // Review 1 of 3.17.0, R1-DG-D-5: the other side of the line above — the text holds a directive on a line the
  // diff says it added as something else (a stale read, a rewrite between the diff and the read). Not read
  // either: only what the diff added is judged (kills mutant M15, the comparison dropped).
  it("a text whose line holds a directive the diff did not add: that line is not read", () => {
    const blanket = byName('ESLint: the whole file, every rule').lines[0] ?? '';
    const r = detectSuppressions([{ path: 'src/a.ts', added: [{ line: 1, text: 'export const x = 1;' }], removed: [], after: `${blanket}\nexport const x = 1;\n` }]);
    expect(r.findings).toEqual([]);
    expect(r.counts).toMatchObject({ files: 1, added: 0, unread: 0 });
  });

  it('a removed directive in another file carries the added one (a file moved without git mv)', () => {
    const c = byName('ESLint: the whole file, every rule');
    const r = detectSuppressions([
      { path: 'src/old.ts', added: [], removed: [{ line: 1, text: c.lines[0] ?? '' }], after: null },
      fileOf({ ...c, path: 'src/new.ts' }),
    ]);
    expect(r.findings).toEqual([]);
    expect(r.counts).toMatchObject({ carried: 1, added: 0, files: 2, unread: 0 });
  });

  // 3.19.0: lines only a reading beyond git's own listing brought in (a file git judges binary, the bytes of a file
  // git converts) carry their own file's added directives, never another's — and they are spent first, so a
  // directive edited in place there leaves the change's own carries to the files that moved one.
  it('removedOwn carries its own file only, and before the change-wide carries', () => {
    const blanket = byName('ESLint: the whole file, every rule').lines[0] ?? '';
    const added = (path: string): SuppressionFile => ({ path, added: [{ line: 1, text: blanket }], removed: [], after: `${blanket}\n` });
    // Its own: carried. Another file's: not.
    expect(detectSuppressions([{ ...added('dist/a.js'), removedOwn: [{ line: 1, text: blanket }] }]).counts).toMatchObject({ carried: 1, added: 0 });
    const other = detectSuppressions([{ path: 'dist/a.js', added: [], removed: [], removedOwn: [{ line: 1, text: blanket }], after: null }, added('src/b.ts')]);
    expect(other.findings.map((f) => f.file_path)).toEqual(['src/b.ts']);
    // An own edit in place and a move between two text files, together: both carried.
    const both = detectSuppressions([
      { ...added('dist/a.js'), removedOwn: [{ line: 1, text: blanket }] },
      { path: 'src/old.ts', added: [], removed: [{ line: 1, text: blanket }], after: null },
      added('src/new.ts'),
    ]);
    expect(both.findings).toEqual([]);
    expect(both.counts).toMatchObject({ carried: 2, added: 0 });
  });

  // Review 1 of 3.17.0, R1-DG-D-7: a byte-order mark opening the file is no part of line 1 — git's diff keeps it, a
  // read of the working tree drops it (platform/projectFs.ts), and a grammar anchored at the line's start (C#'s
  // #pragma) misses it. Stripped from line 1 on both sides before they are compared; on any other line it is the
  // line's own text.
  it('a byte-order mark before line 1 is no part of it, on either side', () => {
    const BOM = String.fromCharCode(0xfeff);
    const blanket = byName('ESLint: the whole file, every rule').lines[0] ?? '';
    const pragma = byName('C# pragma: bare').lines[0] ?? '';
    const severities = (path: string, line: number, added: string, after: string): string[] =>
      detectSuppressions([{ path, added: [{ line, text: added }], removed: [], after }]).findings.map((f) => `${String(f.line_start)} ${f.severity}`);
    // The diff keeps it, the text does not (the working tree).
    expect(severities('src/a.ts', 1, `${BOM}${blanket}`, `${blanket}\n`)).toEqual(['1 medium']);
    // Both keep it (git show: a commit, the index), the anchored grammar included.
    expect(severities('src/A.cs', 1, `${BOM}${pragma}`, `${BOM}${pragma}\n`)).toEqual(['1 medium']);
    expect(severities('src/a.ts', 1, `${BOM}${blanket}`, `${BOM}${blanket}\n`)).toEqual(['1 medium']);
    // On line 2 it is the line's own: kept on both sides, read as they are.
    expect(severities('src/a.ts', 2, `${BOM}${blanket}`, `export {};\n${BOM}${blanket}\n`)).toEqual(['2 medium']);
  });

  // Review 2 of 3.17.0, R2-DG-D-2: the removed side is read the same way. A change that only strips the mark from
  // a pragma's line 1 adds nothing — the removed line, read without its mark, carries the added one; a removed line
  // other than 1 keeps a U+FEFF as its own text, as an added one does (the anchored grammar then reads no pragma).
  it('a byte-order mark before a removed line 1 is no part of it either', () => {
    const BOM = String.fromCharCode(0xfeff);
    const pragma = byName('C# pragma: bare').lines[0] ?? '';
    const change = (line: number, after: string): ReturnType<typeof detectSuppressions> =>
      detectSuppressions([{ path: 'src/A.cs', added: [{ line, text: pragma }], removed: [{ line, text: `${BOM}${pragma}` }], after }]);
    const stripped = change(1, `${pragma}\nclass A {}\n`);
    expect(stripped.findings).toEqual([]);
    expect(stripped.counts).toMatchObject({ carried: 1, added: 0 });
    const inside = change(3, `class A {}\n// x\n${pragma}\n`);
    expect(inside.findings.map((f) => `${String(f.line_start)} ${f.severity}`)).toEqual(['3 medium']);
    expect(inside.counts.carried).toBe(0);
  });

  it('a CRLF file reads as an LF one', () => {
    const c = byName('noqa: every code');
    const r = detectSuppressions([{ ...fileOf(c), after: `${c.lines.join('\r\n')}\r\n` }]);
    expect(r.findings.map((f) => f.severity)).toEqual(['low']);
  });
});

describe('the languages read, and the lexer', () => {
  it('by extension and name; anything else is not read', () => {
    expect(
      ['a.ts', 'a.vue', 'a.py', 'a.go', 'a.rs', 'A.java', 'A.kt', 'A.cs', 'a.php', 'a.rb', 'a.sh', 'a.cpp', 'a.h', 'main.tf', 'ci.yml', 'Dockerfile', 'Dockerfile.dev', 'api.dockerfile'].map(
        (p) => suppressionLanguageOf(`src/${p}`),
      ),
    ).toEqual(['js', 'html', 'py', 'go', 'rs', 'jvm', 'jvm', 'cs', 'php', 'rb', 'sh', 'c', 'c', 'tf', 'yaml', 'docker', 'docker', 'docker']);
    expect(['README.md', 'a.json', '.env', 'a.txt', 'Makefile'].map((p) => suppressionLanguageOf(p))).toEqual([null, null, null, null, null]);
  });

  it('a block comment over several lines: the lines after its first continue it', () => {
    const lines = readLines('/* a\n b\n c */ x();\n', 'js');
    expect(lines.map((l) => ({ cont: l.comments[0]?.cont ?? null, unclosed: l.comments[0]?.unclosed ?? null, code: l.code.trim() }))).toEqual([
      { cont: false, unclosed: true, code: '' },
      { cont: true, unclosed: true, code: '' },
      { cont: true, unclosed: false, code: 'x();' },
      { cont: null, unclosed: null, code: '' },
    ]);
  });

  it('strings are blanked in the code, at the same positions', () => {
    const [l] = readLines('foo("a // b", `c`); // d', 'js');
    expect(l?.code).toBe('foo(        ,    );     ');
    expect(l?.comments.map((c) => c.start)).toEqual([22]);
  });
});

/**
 * 3.20.0: a comment ends at a lone CR, U+2028, U+2029 or NEL for tsc, Roslyn, ESLint and CPython, so
 * `// x<CR>// @ts-expect-error` is obeyed — and the line's own reading read it as one comment. `inPieces` reads each
 * piece as a line of its own, a SEPARATE reading merged as `runSuppressionCheck` merges its others (`merged` below
 * mirrors it; `suppressionsGit.test.ts` holds the real merge): findings a union, each directive's loudest judgement.
 * Every row but the parity ones (the CRLF file, the union, the CRCRLF shape) fails on 3.19.0, which has no `inPieces`.
 */
describe('the pieces reading: a line end git does not split on (3.20.0)', () => {
  const CR = String.fromCharCode(0x0d);
  const LS = String.fromCharCode(0x2028);
  const NEL = String.fromCharCode(0x85);
  const FFFD = String.fromCharCode(0xfffd);
  const first = (name: string): string => suppressionCase(name).lines[0] ?? '';
  /** A case line's comment, from its marker on. */
  const from = (line: string, marker: string): string => line.slice(line.indexOf(marker));
  const TS_IGNORE = first('TypeScript: @ts-ignore');
  const TS_IGNORE_WHY = first('TypeScript: @ts-ignore and a reason');
  const TS_EXPECT = first('TypeScript: @ts-expect-error outside a test');
  const TS_NOCHECK = first('TypeScript: @ts-nocheck at the top');
  const ESLINT_FILE = first('ESLint: the whole file, every rule');
  const ESLINT_LINE = from(first('ESLint: a line, every rule'), '//');
  const NAMED_NEXT = first('ESLint: the next line, a rule');
  const ESLINT_NEXT = NAMED_NEXT.slice(0, NAMED_NEXT.indexOf(' no-console'));
  const PRAGMA = first('C# pragma: bare');
  const NOLINT_C = first('clang-tidy: bare');
  const NOLINT_GO = from(first('nolint: every linter'), '//');
  const NOQA = from(first('noqa: every code'), '#');

  /** Every added line of a new file as git's -U0 gives it: split on LF, one trailing CR dropped. */
  const newFile = (path: string, after: string): SuppressionFile => ({
    path,
    added: after
      .split('\n')
      .map((t, i) => ({ line: i + 1, text: t.endsWith(CR) ? t.slice(0, -1) : t }))
      .filter((l, i, all) => !(i === all.length - 1 && l.text === '')),
    removed: [],
    after,
  });
  const key = (f: { rule_id?: string; subcategory?: string; file_path?: string; line_start?: number }): string =>
    `${f.rule_id ?? ''}:${(f.subcategory ?? '').replace('suppression:', '')}@${String(f.line_start)}`;
  const rows = (r: { findings: ReadonlyArray<Parameters<typeof key>[0]> }): string[] => r.findings.map(key);
  /** The pieces reading alone, its lines mapped to git's, its split carries its files' own first (runSuppressionCheck's call). */
  const piecesOf = (files: SuppressionFile[]): ReturnType<typeof detectSuppressions> | null => {
    const p = inPieces(files);
    return p === null ? null : detectSuppressions(p.files, { lineOf: p.lineOf, ownFirst: p.ownFirst });
  };
  /** The line's own reading and the pieces reading, merged as runSuppressionCheck merges them (beyond: rule, kind, file, line). */
  const merged = (files: SuppressionFile[]): { rows: string[]; outcomes: Map<string, DirectiveOutcome> } => {
    const main = detectSuppressions(files);
    const pieces = piecesOf(files);
    const held = new Map(main.findings.map((f) => [`${f.file_path ?? ''} ${key(f)}`, key(f)]));
    for (const f of pieces?.findings ?? []) if (!held.has(`${f.file_path ?? ''} ${key(f)}`)) held.set(`${f.file_path ?? ''} ${key(f)}`, key(f));
    const outcomes = new Map(main.outcomes);
    for (const [k, o] of pieces?.outcomes ?? []) outcomes.set(k, louderOutcome(outcomes.get(k), o));
    return { rows: [...held.values()], outcomes };
  };
  const one = (path: string, after: string): string[] => merged([newFile(path, after)]).rows;

  it('a directive after a lone CR in a comment is read on its git line: TypeScript, ESLint, C#, clang-tidy', () => {
    expect(rows(detectSuppressions([newFile('src/a.ts', `const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`)]))).toEqual([]);
    expect(one('src/a.ts', `const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`)).toEqual(['suppression-added:ts-ignore@2']);
    expect(one('src/a.ts', `const a = 1;\n// x${CR}${TS_IGNORE}\nfoo(bar);\n`)).toEqual(['suppression-added:ts-ignore@2']);
    expect(one('src/a.ts', `// x${CR}${TS_NOCHECK}\nexport const x = 1;\n`)).toEqual(['suppression-added:ts-nocheck@1']);
    expect(one('src/a.js', `a();\n// x${CR}${ESLINT_FILE}\n`)).toEqual(['suppression-added:eslint-disable@2']);
    expect(one('src/A.cs', `class A {\n// x${CR}${PRAGMA}\n}\n`)).toEqual(['scanner-suppression-added:cs-pragma-warning@2']);
    // clang-tidy's NOLINT: the line's own reading counts it reasoned (the comment's words), the pieces reading reports it.
    const c = `int a;\n// x${CR}${NOLINT_C}\n`;
    expect(detectSuppressions([newFile('src/a.c', c)]).counts).toMatchObject({ reasoned: 1, reported: 0 });
    expect(one('src/a.c', c)).toEqual(['suppression-added:nolint-c@2']);
  });

  it('after U+2028: read the same way', () => {
    expect(one('src/a.ts', `const a = 1;\n// x${LS}${TS_EXPECT}\nconst b: string = 2;\n`)).toEqual(['suppression-added:ts-ignore@2']);
    expect(one('src/a.js', `a();\n// x${LS}${ESLINT_NEXT}\nconsole.log(1);\n`)).toEqual(['suppression-added:eslint-disable-line@2']);
  });

  it('louder where the character ends no line of the language (stated): a Go //nolint after a lone CR', () => {
    expect(one('pkg/a.go', `package a\n// x${CR}${NOLINT_GO}\n`)).toEqual(['suppression-added:nolint@2']);
  });

  it('louder, stated: a piece that starts inside a one-line string is read as code (U+2028 in a JavaScript string)', () => {
    expect(one('src/a.js', `var s = "a${LS}${ESLINT_LINE}";\n`)).toEqual(['suppression-added:eslint-disable-line@1']);
  });

  it('the union (parity): a directive the line reading reports and the pieces reading reads inside a block comment is still reported', () => {
    const file: SuppressionFile = { path: 'src/a.js', added: [{ line: 3, text: ESLINT_NEXT }], removed: [], after: ['x();', `// a${CR}/* b`, ESLINT_NEXT, '*/', ''].join('\n') };
    expect(rows(detectSuppressions([file]))).toEqual(['suppression-added:eslint-disable-line@3']);
    expect(rows(piecesOf([file]) ?? { findings: [] })).toEqual([]);
    expect(merged([file]).rows).toEqual(['suppression-added:eslint-disable-line@3']);
  });

  it('a CRLF file (parity): no piece at all — inPieces is null, the findings are the line reading\'s', () => {
    const crlf = newFile('src/a.ts', [`const a = 1;`, TS_IGNORE, '// reason: the fixture is generated', NAMED_NEXT, ''].join(`${CR}\n`));
    expect(inPieces([crlf])).toBeNull();
    expect(merged([crlf]).rows).toEqual(rows(detectSuppressions([crlf])));
  });

  it("a CRCRLF file (a CRLF text saved in text mode, parity): a reason two lines up is no reason — the tools see a blank line", () => {
    const why = "// false positive: the console is the CLI's output";
    const f = newFile('src/a.js', ['a();', why, ESLINT_NEXT, 'console.log(1);', ''].join(`${CR}${CR}\n`));
    expect(rows(detectSuppressions([f]))).toEqual(['suppression-added:eslint-disable-line@3']);
    expect(merged([f]).rows).toEqual(['suppression-added:eslint-disable-line@3']);
  });

  it('a classic-Mac file (one git line) edited around a directive it keeps: only the new one is reported', () => {
    const before = ['a();', ESLINT_NEXT, 'b();'].join(CR);
    const after = ['a();', ESLINT_NEXT, 'b();', TS_IGNORE, 'c();'].join(CR);
    const file: SuppressionFile = { path: 'src/a.ts', added: [{ line: 1, text: after }], removed: [{ line: 1, text: before }], after };
    expect(rows(detectSuppressions([file]))).toEqual([]);
    expect(merged([file]).rows).toEqual(['suppression-added:ts-ignore@1']);
    // The same through removedOwn (a reading beyond git's listing brought the removed line in).
    expect(merged([{ ...file, removed: [], removedOwn: [{ line: 1, text: before }] }]).rows).toEqual(['suppression-added:ts-ignore@1']);
  });

  it('a directive moved from a deleted classic-Mac file into a new one: carried by the deleted file\'s removed piece', () => {
    const gone: SuppressionFile = { path: 'src/old.ts', added: [], removed: [{ line: 1, text: ['x();', TS_IGNORE, 'y();'].join(CR) }], after: null };
    const after = ['a();', TS_IGNORE, 'foo_bar();'].join(CR);
    const moved: SuppressionFile = { path: 'src/new.ts', added: [{ line: 1, text: after }], removed: [], after };
    expect(merged([gone, moved]).rows).toEqual([]);
  });

  it('a reason above on a line holding a lone CR: the piece above the directive is code, so it is reported', () => {
    const f: SuppressionFile = { path: 'src/a.ts', added: [{ line: 2, text: TS_IGNORE }], removed: [], after: [`// the reason${CR}x = 1;`, TS_IGNORE, 'foo(bar);', ''].join('\n') };
    expect(rows(detectSuppressions([f]))).toEqual([]);
    expect(merged([f]).rows).toEqual(['suppression-added:ts-ignore@2']);
  });

  it('a reason in the piece directly above, in a CRLF file: reasoned, nothing reported', () => {
    const f = newFile('src/a.ts', ['a();', 'b();', `// the type is wrong upstream${CR}${TS_IGNORE}`, 'foo(bar);', ''].join(`${CR}\n`));
    const m = merged([f]);
    expect(m.rows).toEqual([]);
    expect([...m.outcomes]).toEqual([['suppression:ts-ignore\0src/a.ts\x003', 'reasoned']]);
  });

  it("a piece's finding and its directive key are its git line's: a break above shifts nothing", () => {
    const f: SuppressionFile = { path: 'src/a.ts', added: [{ line: 2, text: TS_IGNORE }], removed: [], after: [`// a${CR}b();`, TS_IGNORE, ''].join('\n') };
    const main = detectSuppressions([f]);
    const pieces = piecesOf([f]);
    expect(rows(pieces ?? { findings: [] })).toEqual(rows(main));
    expect([...(pieces?.outcomes.keys() ?? [])]).toEqual([...main.outcomes.keys()]);
    expect(merged([f]).rows).toEqual(['suppression-added:ts-ignore@2']);
  });

  it('two directives of one row in two pieces of one git line: one directive key, its outcome reported', () => {
    const c4 = newFile('src/a.ts', `a();\n// x${CR}${TS_IGNORE}${CR}${TS_IGNORE}\nb();\n`);
    const c5 = newFile('src/b.ts', ['a();', TS_IGNORE, 'b();', TS_IGNORE, 'c();', ''].join(CR));
    for (const [f, at] of [[c4, 2], [c5, 1]] as const) {
      const p = piecesOf([f]);
      // The pieces reading holds the finding twice (runSuppressionCheck's beyond keeps it once: suppressionsGit.test.ts).
      expect(rows(p ?? { findings: [] })).toEqual([`suppression-added:ts-ignore@${String(at)}`, `suppression-added:ts-ignore@${String(at)}`]);
      expect([...(p?.outcomes ?? [])]).toEqual([[`suppression:ts-ignore\0${f.path}\0${String(at)}`, 'reported']]);
    }
  });

  it("a directive key met twice in one reading keeps its LOUDEST judgement, whatever the order", () => {
    const keyOf = (path: string): string => `suppression:eslint-disable-line\0${path}\x002`;
    // Bare, then the same directive with a reason, in two pieces of one git line.
    const bareFirst = newFile('src/a.ts', `a();\n// x${CR}${ESLINT_NEXT}${CR}${ESLINT_NEXT} -- the generated code is checked upstream\nb();\n`);
    expect(piecesOf([bareFirst])?.outcomes.get(keyOf('src/a.ts'))).toBe('reported');
    const reasonFirst = newFile('src/a.ts', `a();\n// x${CR}${ESLINT_NEXT} -- the generated code is checked upstream${CR}${ESLINT_NEXT}\nb();\n`);
    expect(piecesOf([reasonFirst])?.outcomes.get(keyOf('src/a.ts'))).toBe('reported');
    // Bare, then a twin a removed line carries.
    const carriedLast = newFile('src/b.ts', `a();\n// x${CR}${TS_IGNORE}${CR}${TS_IGNORE_WHY}\nb();\n`);
    const removal: SuppressionFile = { path: 'src/c.ts', added: [], removed: [{ line: 1, text: TS_IGNORE_WHY }], after: null };
    expect(piecesOf([carriedLast, removal])?.outcomes.get(`suppression:ts-ignore\0src/b.ts\x002`)).toBe('reported');
  });

  it('a line git and the text disagree on (a Latin-1 0x85: NEL in git\'s text, U+FFFD on disk) is judged whole, at its line', () => {
    const f: SuppressionFile = {
      path: 'src/a.py',
      added: [
        { line: 2, text: `x = 1  # n${NEL}${NOQA}` },
        { line: 3, text: `b = 2${CR}c = 3` },
      ],
      removed: [],
      after: ['a = 0', `x = 1  # n${FFFD}${NOQA}`, `b = 2${CR}c = 3`, ''].join('\n'),
    };
    expect(rows(detectSuppressions([f]))).toEqual(['suppression-added:noqa@2']);
    expect(merged([f]).rows).toEqual(['suppression-added:noqa@2']);
  });

  it('an added line past the text\'s end (it changed between the two reads): judged at its own line', () => {
    const f: SuppressionFile = { path: 'src/a.ts', added: [{ line: 5, text: TS_IGNORE }], removed: [], after: `x();${CR}y();\nz();\n` };
    expect(rows(detectSuppressions([f]))).toEqual(['suppression-added:ts-ignore@5']);
    expect(merged([f]).rows).toEqual(['suppression-added:ts-ignore@5']);
  });

  // Review 1 of 3.20.0, R1-DGX-01: the pieces reading spent its carries change-wide in path order, so a NEW directive in
  // an earlier file took the removed piece a KEPT one needed (a classic-Mac file edited before it, or an LF line holding
  // U+2028 edited before it): the line reading reported the new one, the pieces reading the kept one — two findings for
  // one directive added, and the reason lost "kept or moved". The carries the split makes go to the file's own added
  // pieces first. The carries the unsplit line already makes (a kept BLOCK comment is the same key whole and split) stay
  // change-wide in path order, as the line reading spends them: reserving those too reports the other file's — the
  // mirror, two findings again. Both orders of every shape; the merge (beyond, loudest outcome) as runSuppressionCheck's.
  describe('a kept directive and a new one of the same text in another file: one finding, in both orders (R1-DGX-01)', () => {
    const MYPY_LINE = (suppressionCase('mypy: # type: ignore on a line').lines[1] ?? '').replace('foo.bar', 'os.f');
    const MYPY_MODULE = suppressionCase('mypy: # type: ignore before any code (the whole module)').lines[0] ?? '';
    const ESLINT_FILE_ONE = first('ESLint: the whole file, one rule');
    const edited = (path: string, before: string, after: string): SuppressionFile => ({ path, added: [{ line: 1, text: after }], removed: [{ line: 1, text: before }], after });
    const at = (fs: readonly { file_path?: string; rule_id?: string; subcategory?: string; line_start?: number; severity?: string }[]): string[] =>
      fs.map((f) => `${f.file_path ?? ''} ${key(f)}:${f.severity ?? ''}`);
    /** The line reading's findings, then the pieces reading's beyond them (rule, kind, file, line): runSuppressionCheck's merge. */
    const placed = (files: SuppressionFile[]): string[] => [...new Set([...at(detectSuppressions(files).findings), ...at(piecesOf(files)?.findings ?? [])])];
    const mac = (...lines: string[]): string => lines.join(CR);
    const shapes: ReadonlyArray<readonly [string, SuppressionFile, SuppressionFile, string[] | null]> = [
      [
        'steal: a classic-Mac file edited before the @ts-ignore it keeps',
        newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`),
        edited('src/b.ts', mac('let x = 1;', TS_IGNORE, "const y: number = 's';"), mac('let x = 2;', TS_IGNORE, "const y: number = 's';")),
        ['src/a.ts suppression-added:ts-ignore@2:low'],
      ],
      [
        'stealLS: an LF line holding U+2028, edited before the @ts-ignore it keeps',
        newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`),
        { path: 'src/b.ts', added: [{ line: 1, text: `const y = f(1); // note${LS}${TS_IGNORE}` }], removed: [{ line: 1, text: `const y = f(); // note${LS}${TS_IGNORE}` }], after: `const y = f(1); // note${LS}${TS_IGNORE}\nz();\n` },
        ['src/a.ts suppression-added:ts-ignore@2:low'],
      ],
      [
        'stealSev: a classic-Mac script whose shebang is edited keeps its module-wide # type: ignore (medium were it new)',
        newFile('src/a.py', `import os\n${MYPY_LINE}\n`),
        edited('src/b.py', mac('#!/usr/bin/env python', MYPY_MODULE, 'import os', ''), mac('#!/usr/bin/env python3', MYPY_MODULE, 'import os', '')),
        ['src/a.py suppression-added:type-ignore@2:low'],
      ],
      [
        "the mirror: a kept BLOCK comment, its key whole and split alike — the line reading's attribution stands (path order, 3.19.0's)",
        newFile('src/a.ts', `x();\n${ESLINT_FILE_ONE}\nfoo();\n`),
        edited('src/b.ts', mac('let x = 1;', ESLINT_FILE_ONE, 'console.log(x);'), mac('let x = 2;', ESLINT_FILE_ONE, 'console.log(x);')),
        null,
      ],
    ];
    it.each(shapes)('%s', (_shape, added, kept, expected) => {
      for (const files of [
        [added, kept],
        [kept, added],
      ]) {
        const line = at(detectSuppressions(files).findings);
        // The merge reports what the line reading reports: one finding, never the kept one beside it.
        expect(placed(files)).toEqual(line);
        expect(line).toHaveLength(1);
        if (expected !== null) {
          expect(line).toEqual(expected);
          // The kept directive: carried in the pieces reading too.
          expect([...(piecesOf(files)?.outcomes ?? [])].filter(([k]) => k.includes(kept.path)).map(([, o]) => o)).toEqual(['carried']);
        }
      }
    });

    it("a split carry beyond the file's own need stays change-wide: a directive moved out of a classic-Mac file still carries in the pieces reading", () => {
      const moved = newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`);
      const out = edited('src/b.ts', mac('let x = 1;', TS_IGNORE, "const y: number = 's';"), mac('let x = 1;', "const y: number = 's';"));
      for (const files of [
        [moved, out],
        [out, moved],
      ]) {
        // The line reading reads b.ts's one git line whole (no key of the piece): it reports a.ts, as 3.19.0 does.
        expect(placed(files)).toEqual(['src/a.ts suppression-added:ts-ignore@2:low']);
        expect(piecesOf(files)?.outcomes.get('suppression:ts-ignore\0src/a.ts\x002')).toBe('carried');
      }
    });

    it("a classic-Mac file keeping a directive and adding a second of its text, beside another file's new one: one its own carry, two reported", () => {
      const other = newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`);
      const b = edited('src/b.ts', mac('let x = 1;', TS_IGNORE, "const y: number = 's';"), mac('let x = 2;', TS_IGNORE, "const y: number = 's';", TS_IGNORE, 'bar();'));
      for (const files of [
        [other, b],
        [b, other],
      ]) {
        expect([...placed(files)].sort()).toEqual(['src/a.ts suppression-added:ts-ignore@2:low', 'src/b.ts suppression-added:ts-ignore@1:low']);
        expect(piecesOf(files)?.counts).toMatchObject({ reported: 2, carried: 1 });
      }
    });

    it('removedOwn is spent first, then the split carry: two kept directives (one through removedOwn), nothing of them reported', () => {
      const other = newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`);
      const before = mac('let x = 1;', TS_IGNORE, "const y: number = 's';");
      const after = mac('let x = 2;', TS_IGNORE, "const y: number = 's';", TS_IGNORE, 'bar();');
      // b.ts's second kept directive came from a reading beyond git's listing (removedOwn); its first from the split.
      const b: SuppressionFile = { path: 'src/b.ts', added: [{ line: 1, text: after }], removed: [{ line: 1, text: before }], removedOwn: [{ line: 1, text: TS_IGNORE }], after };
      for (const files of [
        [other, b],
        [b, other],
      ]) {
        expect(piecesOf(files)?.findings.map((f) => f.file_path)).toEqual(['src/a.ts']);
        expect(piecesOf(files)?.counts).toMatchObject({ reported: 1, carried: 2 });
      }
    });

    // XA5's row: the kept file spends its own reserved carry, never the change-wide pool, so a directive removed in a
    // third file still carries the new one a later file adds (the line reading carries it too: nothing reported).
    it('the reservation is spent before the change-wide pool: a removal in a third file still carries a later file\'s new directive', () => {
      const b = edited('src/b.ts', mac('let x = 1;', TS_IGNORE, "const y: number = 's';"), mac('let x = 2;', TS_IGNORE, "const y: number = 's';"));
      const c: SuppressionFile = { path: 'src/c.ts', added: [], removed: [{ line: 2, text: TS_IGNORE }], after: 'x();\nfoo();\n' };
      const z = newFile('src/z.ts', `x();\n${TS_IGNORE}\nfoo();\n`);
      expect(placed([b, c, z])).toEqual([]);
      expect(piecesOf([b, c, z])?.counts).toMatchObject({ reported: 0, carried: 2 });
    });

    it('removedOwn is spent before the reservation: a file keeping its one directive through removedOwn leaves its split piece change-wide (moved into another file)', () => {
      const other = newFile('src/a.ts', `x();\n${TS_IGNORE}\nfoo();\n`);
      const after = mac('let x = 2;', TS_IGNORE, 'y();');
      const b: SuppressionFile = { path: 'src/b.ts', added: [{ line: 1, text: after }], removed: [{ line: 1, text: mac('let x = 1;', TS_IGNORE, 'y();') }], removedOwn: [{ line: 1, text: TS_IGNORE }], after };
      for (const files of [
        [other, b],
        [b, other],
      ]) {
        expect(piecesOf(files)?.findings).toEqual([]);
        expect(piecesOf(files)?.counts).toMatchObject({ reported: 0, carried: 2 });
      }
    });
  });

  it('never touches its input: frozen files read alike, a file with no break passed as it is', () => {
    const deepFreeze = <T>(o: T): T => {
      for (const v of Object.values(o as object)) if (typeof v === 'object' && v !== null) deepFreeze(v);
      return Object.freeze(o);
    };
    const build = (): SuppressionFile[] => [
      newFile('src/a.ts', `const a = 1;\n// x${CR}${TS_EXPECT}\nconst b: string = 2;\n`),
      { path: 'src/m.ts', added: [{ line: 1, text: ['a();', TS_IGNORE].join(CR) }], removed: [{ line: 1, text: ['a();', ESLINT_NEXT].join(CR) }], after: ['a();', TS_IGNORE].join(CR) },
      newFile('src/plain.ts', `${TS_IGNORE}\nfoo(bar);\n`),
    ];
    const frozen = deepFreeze(build());
    const p = inPieces(frozen);
    expect(p?.files[2]).toBe(frozen[2]);
    expect(rows(piecesOf(frozen) ?? { findings: [] })).toEqual(rows(piecesOf(build()) ?? { findings: [] }));
    expect(merged(frozen).rows).toEqual(merged(build()).rows);
    // m.ts's comment starts after the CR: the line reading reads it too. plain.ts has no break; a.ts only the pieces.
    expect(merged(frozen).rows).toEqual(['suppression-added:ts-ignore@1', 'suppression-added:ts-ignore@1', 'suppression-added:ts-ignore@2']);
  });
});

/**
 * 3.22.0 (M1): Semgrep honours a directive alone on the line ABOVE a finding with no blank before it, after anything but
 * a letter or a digit (`semgrep-core` 1.182: `^[^a-zA-Z0-9]* *nosem(?:grep)?`), and folds case by Unicode (U+017F reads
 * as `s`). The row reads both, one hit per line, never on a piece of a git line (Semgrep reads `\n` lines); its token
 * lists every spelling the fold reads (derived over the BMP, never a hand list). Each row of the first three tests reads
 * nothing on 3.21.1, whose row needs the blank and folds ASCII only.
 */
describe("Semgrep's reading of the line above a finding, case-folded as Semgrep folds it (3.22.0)", () => {
  const SHORT = ['no', 'sem'].join('');
  const SEM = `${SHORT}grep`;
  const LONG_S = String.fromCharCode(0x17f);
  const KELVIN = String.fromCharCode(0x212a);
  const CR = String.fromCharCode(0x0d);
  const LS = String.fromCharCode(0x2028);
  const NEL = String.fromCharCode(0x85);
  const TAB = String.fromCharCode(9);
  const newFile = (path: string, lines: readonly string[]): SuppressionFile => ({
    path,
    added: lines.map((text, i) => ({ line: i + 1, text })),
    removed: [],
    after: `${lines.join('\n')}\n`,
  });
  /** The restorable directives of the line's own reading and the pieces reading, merged as runSuppressionCheck merges them. */
  const directives = (files: SuppressionFile[]): Array<{ at: string; coversNext: boolean; reasoned: boolean }> => {
    const p = inPieces(files);
    const readings = [detectSuppressions(files).scannerDirectives];
    if (p !== null) readings.push(detectSuppressions(p.files, { lineOf: p.lineOf, ownFirst: p.ownFirst }).scannerDirectives);
    return mergedDirectives(readings).map((d) => ({ at: `${d.kind}@${String(d.line)}`, coversNext: d.coversNext, reasoned: d.reasoned }));
  };
  const above = (line: string, path = 'src/a.js', evalLine = 'eval(x);'): ReturnType<typeof directives> => directives([newFile(path, [line, evalLine])]);
  const bare = [{ at: 'semgrep@1', coversNext: true, reasoned: false }];

  it('one hit, covering the next line, for every shape Semgrep honours above a finding with no blank', () => {
    for (const line of [`  //${SEM}`, SEM, `  /*${SEM}*/`, `//${TAB}${SEM}`, `  //${SHORT.toUpperCase()}`, `//${SEM}: r-eval`, `  });//${SEM}`]) {
      expect(above(line), JSON.stringify(line)).toEqual(bare);
    }
    expect(above(`//${SEM} -- the input is a constant`)).toEqual([{ at: 'semgrep@1', coversNext: true, reasoned: true }]);
    // A block comment's gutter, Python's comment, an identifier Semgrep reads the same way.
    expect(directives([newFile('src/a.js', ['/*', ` *${SEM} */`, 'eval(x);'])])).toEqual([{ at: 'semgrep@2', coversNext: true, reasoned: false }]);
    expect(above(`#${SEM}`, 'src/a.py', 'eval(x)')).toEqual(bare);
    expect(above(`${SEM}_flag = 1`, 'src/a.py', 'eval(x)')).toEqual(bare);
  });

  it('U+017F reads as s in both readings, as Semgrep folds it: above, upper case, inline, Python', () => {
    expect(above(`  //no${LONG_S}emgrep`)).toEqual(bare);
    expect(above(`  //NO${LONG_S}EM`)).toEqual(bare);
    expect(above(`#no${LONG_S}emgrep`, 'src/a.py', 'eval(x)')).toEqual(bare);
    expect(directives([newFile('src/a.js', [`eval(x); // no${LONG_S}emgrep`])])).toEqual([{ at: 'semgrep@1', coversNext: false, reasoned: false }]);
  });

  it('a hit of the line-above reading alone covers the next line only (Semgrep reads its inline form with a blank); an inline hit, its own line too', () => {
    const lines = (files: SuppressionFile[]): string[] => {
      const p = inPieces(files);
      const readings = [detectSuppressions(files).scannerDirectives];
      if (p !== null) readings.push(detectSuppressions(p.files, { lineOf: p.lineOf, ownFirst: p.ownFirst }).scannerDirectives);
      return mergedDirectives(readings).map((d) => `${String(d.line)} next=${String(d.coversNext)} own=${String(d.nextOnly !== true)}`);
    };
    expect(lines([newFile('src/a.js', ['  // nothing', `  /*${SEM}*/ eval(x);`])])).toEqual(['2 next=true own=false']);
    expect(lines([newFile('src/a.js', [`  //${SEM}${CR}  eval(x);`])])).toEqual(['1 next=true own=false']);
    expect(lines([newFile('src/a.js', [`  //${SEM}${LS}  eval(x);`])])).toEqual(['1 next=true own=false']);
    expect(lines([newFile('src/a.js', [`eval(x); // ${SEM}`])])).toEqual(['1 next=false own=true']);
    expect(lines([newFile('src/a.js', [`  // ${SEM}`, 'eval(x);'])])).toEqual(['1 next=true own=true']);
    expect(lines([newFile('src/a.js', [`  // ${SEM}${CR}  eval(x);`])])).toEqual(['1 next=true own=true']);
  });

  it('a line still gives one hit: the blank-led form is the inline reading alone', () => {
    expect(above(`  // ${SEM}`)).toEqual(bare);
    expect(above(`  // ${SEM} -- reviewed`)).toEqual([{ at: 'semgrep@1', coversNext: true, reasoned: true }]);
  });

  it('no hit where Semgrep reads none: a letter or digit before it, inline with no blank, the Kelvin sign, a piece after a break', () => {
    for (const line of [`g(); //${SEM}`, `eval(x) //${SEM}`, `eval(x) //${TAB}${SEM}`, `  ${KELVIN}//${SEM}`, `1//${SEM}`]) {
      expect(above(line), JSON.stringify(line)).toEqual([]);
    }
    // Semgrep's lines are \n lines: after a lone CR, U+2028 or NEL on the line above, it hides nothing.
    for (const brk of [CR, LS, NEL]) expect(above(`g();${brk}//${SEM}`), JSON.stringify(brk)).toEqual([]);
  });

  it('a whole git line of a file holding a break elsewhere is still a git line: its reformat is carried in both readings', () => {
    const file: SuppressionFile = {
      path: 'src/a.js',
      added: [{ line: 2, text: `  // ${SEM}` }],
      removed: [{ line: 2, text: `  //${SEM}` }],
      after: [`g();${CR}h();`, `  // ${SEM}`, 'eval(x);', ''].join('\n'),
    };
    const p = inPieces([file]);
    expect(p).not.toBeNull();
    expect(detectSuppressions([file]).counts).toMatchObject({ carried: 1, added: 0 });
    expect(detectSuppressions(p?.files ?? [], { lineOf: p?.lineOf, ownFirst: p?.ownFirst }).counts).toMatchObject({ carried: 1, added: 0 });
  });

  it('a reformat of the directive line is carried both ways: its key starts at the word', () => {
    const carry = (removed: string, added: string): ReturnType<typeof detectSuppressions> =>
      detectSuppressions([{ path: 'src/a.js', added: [{ line: 1, text: added }], removed: [{ line: 1, text: removed }], after: `${added}\neval(x);\n` }]);
    for (const [from, to] of [
      [`  //${SEM}`, `  // ${SEM}`],
      [`  // ${SEM}`, `  //${SEM}`],
      [`//${SEM} -- the input is a constant`, `// ${SEM} -- the input is a constant`],
    ] as const) {
      const r = carry(from, to);
      expect(r.findings, `${from} -> ${to}`).toEqual([]);
      expect(r.counts, `${from} -> ${to}`).toMatchObject({ carried: 1, added: 0 });
    }
  });

  it("the token lists every spelling Unicode's case fold reads, letter by letter (derived over the BMP)", () => {
    const token = new RegExp(`^(?:${SUPPRESSION_ROWS.find((r) => r.id === 'nosemgrep')?.tokens.join('|') ?? '(?!)'})$`);
    const members: string[] = [];
    for (let i = 0; i < SHORT.length; i += 1) {
      const fold = new RegExp(`^${SHORT.charAt(i)}$`, 'iu');
      for (let cp = 0; cp <= 0xffff; cp += 1) {
        const ch = String.fromCharCode(cp);
        if (!fold.test(ch)) continue;
        const spelled = `${SHORT.slice(0, i)}${ch}${SHORT.slice(i + 1)}`;
        if (cp > 0x7f) members.push(`U+${cp.toString(16).toUpperCase()}`);
        expect(token.test(spelled), spelled).toBe(true);
        expect(mayHoldSuppression(`//${spelled}`), spelled).toBe(true);
        expect(mayHoldRestorable(`//${spelled}`), spelled).toBe(true);
        expect(above(`  //${spelled}grep`), spelled).toEqual(bare);
      }
    }
    // The fold has a member beyond ASCII today (U+017F): the row reads something.
    expect(members).toEqual(['U+17F']);
  });
});

/**
 * Review 1 of 3.17.0, R1-DG-D-9: dev-guardian's own branches are read by this
 * pass (`scan --diff-base`, review_pr), and its source by Semgrep and gitleaks
 * on every scan. So mcp/src holds no directive the tools that read a whole
 * line honour (Semgrep's two readings — inline after a blank, alone on the line
 * above with none (3.22.0) —, gitleaks' allow — its table builds them), and the
 * pass finds nothing in it: every file read as added, which is every range of a
 * release at once. By the readings' hits (3.22.0), never a token: the word is in
 * prose a letter precedes on its line.
 */
describe("dev-guardian's own source", () => {
  const SRC = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'src');
  const files = readdirSync(SRC, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => {
      const text = readFileSync(join(e.parentPath, e.name), 'utf8');
      const path = `src/${join(e.parentPath, e.name).slice(SRC.length + 1).split(/[\\/]/).join('/')}`;
      return { path, text };
    });
  /** Every file as added; one in no language the pass reads named as JavaScript — the whole-line rows take any language. */
  const wholeLineHits = (fs: ReadonlyArray<{ path: string; text: string }>): string[] =>
    detectSuppressions(
      fs.map((f) => ({
        path: suppressionLanguageOf(f.path) === null ? `${f.path}.js` : f.path,
        added: f.text.split('\n').map((text, i) => ({ line: i + 1, text })),
        removed: [],
        after: f.text,
      })),
    ).scannerDirectives.flatMap((d) => (d.kind === 'semgrep' || d.kind === 'gitleaks' ? [`${d.file}:${String(d.line)}`] : []));

  it('holds no directive of a row its tool reads on the whole line (Semgrep, gitleaks)', () => {
    expect(files.length).toBeGreaterThan(300);
    // The reading finds both of Semgrep's (the control: a line above, then an inline one), then none in the source.
    const SEM = ['no', 'semgrep'].join('');
    expect(wholeLineHits([{ path: 'x/control.ts', text: `  //${SEM}\neval(a);\neval(b); // ${SEM}\n` }])).toEqual(['x/control.ts:1', 'x/control.ts:3']);
    expect(wholeLineHits(files)).toEqual([]);
  });

  it('the pass reports nothing in it, every line read as added', () => {
    const { findings } = detectSuppressions(
      files.map((f) => ({ path: f.path, added: f.text.split('\n').map((text, i) => ({ line: i + 1, text })), removed: [], after: f.text })),
    );
    expect(findings.map((f) => f.title)).toEqual([]);
  });
});
