/**
 * One source file, read once for `quality/junk.ts` and `quality/weakTests.ts`:
 * its lines as written, the same lines with every comment and string blanked,
 * and what kind of file it is. Nothing here keeps a file: the caller takes what
 * it needs and lets it go.
 *
 * Every pattern run over a whole text is linear in it: a line past
 * {@link LONG_LINE} (a minified file, a picture in a string) is blanked first.
 */

import { isTestFile, languageOf, NOT_TESTS, type Lang } from '../testintegrity/detect.js';
import { readLines, splitLines, suppressionLanguageOf, withoutBom, type LineRead } from '../testintegrity/suppressions.js';

export interface SourceFile {
  path: string;
  text: string;
}

export interface Read {
  path: string;
  lang: Lang;
  /** A file of tests, by its name or by what is in it; Rust keeps some beside the code. */
  test: boolean;
  raw: string[];
  lines: LineRead[];
  /** The lines blanked for their length, 0-based. */
  long: ReadonlySet<number>;
}

const LONG_LINE = 2000;
const RE_LONG = new RegExp(`^[^\\n]{${LONG_LINE + 1},}$`, 'gm');
const RE_DATA = /(?:^|\/)(?:dist|build|out|vendor|node_modules|coverage|generated|__generated__|migrations?|public\/build)\/|\.(?:min|bundle|generated|d)\.[cm]?[jt]s$|\.stories\.[jt]sx?$/i;
const RE_TEST_NAME = /(?:\.(?:test|spec|e2e|cy)\.\w+|(?:_test|_spec|Tests?)\.\w+|(?:^|\/)(?:test_[^/]*|conftest)\.py)$/;
const RE_HAS_TESTS = /(?<![\w.$])(?:it|test|describe|suite)(?:\.\w+)?\s*\(|\bdef\s+test|\bfunction\s+test|#\[(?:\w+::)*test\b/;

const RE_WRITTEN = /\bCode generated\b.*\bDO NOT EDIT\b|@generated\b|\bauto-?(?:matically )?generated\b/i;

/** A file of data, of a build, or that a tool wrote: its words count, and nothing is said of it. */
export function isData(path: string, text: string): boolean {
  return NOT_TESTS.test(path) || RE_DATA.test(path) || RE_WRITTEN.test(text.slice(0, 600));
}

/** A product's own folder may be called `specs` or `tests`: there, what is in the file says whether it is one. */
export function isTest(path: string, text: string): boolean {
  return isTestFile(path) && (RE_TEST_NAME.test(path) || RE_HAS_TESTS.test(text));
}

/** The file read, or null: no language this pass knows. */
export function readSource(file: SourceFile, test: boolean): Read | null {
  const lang = languageOf(file.path);
  const lexer = suppressionLanguageOf(file.path);
  if (lang === null || lexer === null) return null;
  const long = new Set<number>();
  const whole = withoutBom(file.text);
  const at = lineCounter(whole);
  const text = whole.replace(RE_LONG, (_, from: number) => {
    long.add(at(from));
    return '';
  });
  return { path: file.path, lang, test, raw: splitLines(text), lines: readLines(lang === 'js' ? withoutRegexes(text) : text, lexer), long };
}

/** The lexer knows no regular expression: a quote or a bracket in one would be read as code. Same length, its inside blank. */
function withoutRegexes(text: string): string {
  return text.replace(/([(,=:[!&|?{;>][ \t]*|\breturn[ \t]+|^[ \t]*)\/(?![/*])((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+)\//gm, (_, before: string, inside: string) => `${before}/${' '.repeat(inside.length)}/`);
}

/** The 0-based line of a place in `text`, asked for in any order. */
export function lineCounter(text: string): (at: number) => number {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return (at) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((starts[mid] ?? 0) <= at) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };
}

const MAX_BLOCK = 400;
const indentOf = (code: string): number => code.length - code.trimStart().length;

/**
 * The last line of what line `i` opens, by how the code is indented (a bracket
 * in a regular expression or in a screen's text moves no indentation), or null
 * when that can't be told: a body written at its own head's margin.
 */
export function endOfBlock(r: Read, i: number): number | null {
  const head = r.lines[i]?.code ?? '';
  const margin = indentOf(head);
  const python = r.lang === 'py';
  let last = i;
  for (let k = i + 1; k < r.lines.length && k < i + MAX_BLOCK; k++) {
    const l = r.lines[k];
    if (l?.literal === true) last = k; // the inside of a string that began in it
    if (l === undefined || l.literal || l.code.trim() === '') continue;
    const code = l.code.trimEnd();
    if (indentOf(code) > margin) {
      last = k;
      continue;
    }
    const closes = /^\s*[)\]}]/.test(code);
    if ((closes && /[({[:,]$|=>$/.test(code)) || /^\s*\{$/.test(code) || (r.lang === 'rs' && /^\s*where\b/.test(code)) || (closes && headGoesOn(r, k))) {
      last = k; // `) => {`, `):`, a brace on its own line, Rust's `where`
      continue;
    }
    if (python && !closes) return last;
    return closes ? k : last === i && balanced(head) ? i : null;
  }
  return python || (last === i && balanced(head)) ? last : null;
}

/** Whether the bracket at line `k` closes a head, not its body: a lone brace, or `where`, comes next. */
function headGoesOn(r: Read, k: number): boolean {
  const next = r.lines.slice(k + 1, k + 4).find((l) => l.code.trim() !== '');
  return next !== undefined && /^\s*(?:\{\s*$|where\b)/.test(next.code);
}

function balanced(code: string): boolean {
  let n = 0;
  for (const c of code) n += '({['.includes(c) ? 1 : ')}]'.includes(c) ? -1 : 0;
  return n === 0;
}

/** The code of lines `from` to `to`. */
export function codeOf(r: Read, from: number, to: number): string {
  return r.lines.slice(from, to + 1).map((l) => l.code).join('\n');
}
