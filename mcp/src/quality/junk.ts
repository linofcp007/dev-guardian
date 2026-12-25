/**
 * Code nobody needs and tests that cannot fail (3.29.0) — `quality_check`'s own
 * in-process pass over the project's text, beside its analysers. Every finding
 * is `info`: a place to look at, never a defect, and never a reason to delete by
 * itself. What it says of a test is what can be READ; whether a test notices
 * when the code breaks is a question only running it answers
 * (dev-spec-driven's `test-review`).
 *
 *   | category  | rule                   | what                                                               |
 *   | --------- | ---------------------- | ------------------------------------------------------------------ |
 *   | junk      | unused-name            | a top-level function, class or constant whose name is nowhere else |
 *   |           |                        | in the project, strings and templates included                     |
 *   |           | only-tests-use-it      | the same, but for test files                                       |
 *   |           | commented-out-code     | three or more comment lines in a row that are code                 |
 *   |           | comment-repeats-code   | a comment whose every word is in the line under it                 |
 *   |           | catch-only-rethrows    | a catch that does nothing but throw what it caught                 |
 *   | weak-test | test-without-assertion | a test with no assertion, nor a call of a helper that has one      |
 *   |           | test-of-a-constant     | an assertion that compares a literal with itself                   |
 *   |           | test-reads-source      | a test that reads a source file as text and matches its words      |
 *   |           | test-of-a-deletion     | a test that a source file somebody deleted is still not there      |
 *
 * Quiet on purpose: a name counts as used when its word is anywhere (a string,
 * a template, a document's code), a decorated definition is its framework's, a
 * package's exports are its users'; a test's helpers count as assertions when
 * they hold one or are named like one (`expectX`, `assertX`, `checkX`, …).
 *
 * Pure: the files' text in, findings out (`quality_check` reads them).
 */

import { makeFinding } from '../runners/scannerParsers/index.js';
import { countAssertions, isTestFile, languageOf, NOT_TESTS, type Lang } from '../testintegrity/detect.js';
import { readLines, splitLines, suppressionLanguageOf, withoutBom, type LineRead } from '../testintegrity/suppressions.js';
import type { Finding } from '../types.js';

const JUNK_TOOL = 'guardian-junk';

export interface JunkFile {
  path: string;
  text: string;
}

interface Read {
  path: string;
  lang: Lang;
  test: boolean;
  raw: string[];
  lines: LineRead[];
}

const COMMENTED_MIN = 3;
/** One rule's findings in one file: past it, the file is the finding. */
const PER_FILE = 5;
const RE_DATA = /(?:^|\/)(?:dist|build|out|vendor|node_modules|coverage|generated|__generated__|migrations?|public\/build)\/|\.(?:min|bundle|generated|d)\.[cm]?[jt]s$|\.stories\.[jt]sx?$/i;
const RE_WORD = /[A-Za-z_$][\w$]*/g;
/** Where a test's helpers live, in the names `isTestFile` does not take for tests. */
const RE_TEST_SUPPORT = /(?:^|\/)(?:testes?|testing|test-?(?:utils?|helpers?|support)|e2e|pruebas?|spec|specs|__tests__|tests?)\//i;

/** Never text a name could be in. */
export const RE_NOT_TEXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|pdf|zip|t?gz|7z|rar|jar|mp[34]|wav|ogg|webm|mov|exe|dll|so|dylib|bin|onnx|node|wasm|sqlite3?|db|mo)$|(?:^|\/)(?:package-lock\.json|composer\.lock|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum)$/i;

/** `published`: a file whose exports other projects use (a package that is not private). `partial`: some file was not read. */
export function detectJunk(files: readonly JunkFile[], opts: { published: (path: string) => boolean; partial: boolean }): Finding[] {
  const reads: Read[] = [];
  /** A word → where it is: bit 1, once in source; 2, again in source; 4, in a test. */
  const words = new Map<string, number>();
  const tree: Tree = { sources: new Set(), folders: new Set() };
  for (const f of files) {
    const text = withoutBom(f.text);
    const test = isTestFile(f.path) || NOT_TESTS.test(f.path) || RE_TEST_SUPPORT.test(f.path);
    for (const m of text.matchAll(RE_WORD)) {
      const was = words.get(m[0]) ?? 0;
      words.set(m[0], test ? was | 4 : (was & 1) === 0 ? was | 1 : was | 2);
    }
    const lang = languageOf(f.path);
    const lexer = suppressionLanguageOf(f.path);
    if (f.path.includes('/')) tree.folders.add(f.path.slice(0, f.path.indexOf('/')));
    if (!test) tree.sources.add(f.path.slice(f.path.lastIndexOf('/') + 1));
    if (lang === null || lexer === null) continue;
    if (NOT_TESTS.test(f.path) || RE_DATA.test(f.path)) continue;
    reads.push({ path: f.path, lang, test, raw: splitLines(text), lines: readLines(lang === 'js' ? withoutRegexes(text) : text, lexer) });
  }
  const helpers = helpersThatCheck(reads.filter((r) => r.test));
  const out: Finding[] = [];
  for (const r of reads) {
    const found = r.test
      ? weakTests(r, helpers, tree)
      : [...(opts.partial ? [] : unusedNames(r, words, opts.published(r.path))), ...commentedCode(r), ...repeatingComments(r), ...uselessCatches(r)];
    const seen = new Map<string, number>();
    for (const f of found) {
      const n = (seen.get(f.rule) ?? 0) + 1;
      seen.set(f.rule, n);
      if (n <= PER_FILE) out.push(toFinding(r, f, found.filter((x) => x.rule === f.rule).length));
    }
  }
  return out;
}

/** The lexer knows no regular expression: a quote or a bracket in one would be read as code. Same length, its inside blank. */
function withoutRegexes(text: string): string {
  return text.replace(/([(,=:[!&|?{;]\s*|\breturn\s+|^\s*)\/(?![/*])((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+)\//gm, (_, before: string, inside: string) => `${before}/${' '.repeat(inside.length)}/`);
}

interface Tree {
  /** The names of the project's source files, tests left out. */
  sources: Set<string>;
  /** Its folders at the top. */
  folders: Set<string>;
}

type JunkRule = keyof typeof RULES;
interface Found {
  rule: JunkRule;
  /** 0-based. */
  line: number;
  what: string;
}

const RULES = {
  'unused-name': { category: 'junk', title: (w: string) => `${w} is used nowhere in this project`, message: 'Its name is nowhere else in the project — not in code, nor in a string or a template. Delete it, or say who uses it.' },
  'only-tests-use-it': { category: 'junk', title: (w: string) => `Only tests use ${w}`, message: 'No code of the project uses it: its tests keep it alive. If nothing outside needs it, it goes with them.' },
  'commented-out-code': { category: 'junk', title: (w: string) => `${w} lines of code in a comment`, message: 'Git keeps the old version. Delete it, or say in words what it is waiting for.' },
  'comment-repeats-code': { category: 'junk', title: (w: string) => `A comment that repeats the line under it: ${w}`, message: 'It says what the code already says. Say why, or delete it.' },
  'catch-only-rethrows': { category: 'junk', title: () => 'A catch that only throws the error again', message: 'Without it the error arrives just the same. Delete the try, or add what is missing: the context, the clean-up.' },
  'test-without-assertion': { category: 'weak-test', title: (w: string) => `A test that checks nothing: ${w}`, message: 'It has no assertion, nor calls a helper that has one: it only fails if something throws. Assert what should be true after the call.' },
  'test-of-a-constant': { category: 'weak-test', title: (w: string) => `An assertion that is always true: ${w}`, message: 'It compares a literal with itself, so no change to the code can make it fail.' },
  'test-reads-source': { category: 'weak-test', title: (w: string) => `A test that reads the code as text: ${w}`, message: 'It fails when the words change and passes when the behaviour breaks. Run the code and assert what it does; a rule about how the code is written belongs in a linter.' },
  'test-of-a-deletion': { category: 'weak-test', title: (w: string) => `A test that a deleted file is still deleted: ${w}`, message: 'It passes for ever once the file is gone, and says nothing of what the project does. Delete it.' },
} as const;

function toFinding(r: Read, f: Found, all: number): Finding {
  const rule = RULES[f.rule];
  return makeFinding({
    tool: JUNK_TOOL,
    rule_id: f.rule,
    severity: 'info',
    category: 'quality',
    subcategory: rule.category,
    title: rule.title(f.what),
    message: all > PER_FILE ? `${rule.message} (${all} in this file; the first ${PER_FILE} are listed.)` : rule.message,
    file_path: r.path,
    line_start: f.line + 1,
    line_end: f.line + 1,
    snippet: (r.raw[f.line] ?? '').trim(),
  });
}

// ---- names ------------------------------------------------------------------

/** A definition at the start of a line, its name in group 1. */
const DEFINITIONS: Partial<Record<Lang, RegExp>> = {
  js: /^(export\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let)\s+([A-Za-z_$][\w$]*)/,
  py: /^()(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)/,
  php: /^()(?:(?:final|abstract|readonly)\s+)*(?:function|class|trait)\s+([A-Za-z_]\w*)/,
  go: /^()func\s+([a-z]\w*)\s*\(/, // an exported one may be another module's
};
/** Called by a runtime or a framework by its name alone. */
const RE_CALLED_BY_NAME =
  /^(?:main|init|setup|teardown|handler|default|config|loader|action|middleware|register|activate|deactivate|metadata|viewport|revalidate|dynamic|runtime|preload|load|prerender|csr|ssr|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|get(?:Server|Static)(?:Side)?(?:Props|Paths)|generate(?:Metadata|StaticParams|Viewport)|setUp|tearDown|__\w+|_+)$/;

function unusedNames(r: Read, words: ReadonlyMap<string, number>, published: boolean): Found[] {
  const re = DEFINITIONS[r.lang];
  if (re === undefined) return [];
  const out: Found[] = [];
  for (const [i, l] of r.lines.entries()) {
    const m = l.literal ? null : re.exec(l.code);
    const name = m?.[2];
    if (m === null || name === undefined || name.length < 3 || RE_CALLED_BY_NAME.test(name)) continue;
    if (published && (m[1] ?? '') !== '') continue;
    if (/^\s*(?:@|#\[)/.test(r.raw[i - 1] ?? '')) continue; // a decorator, an attribute
    const where = words.get(name) ?? 0;
    if ((where & 2) !== 0) continue;
    const rest = l.code.slice(m[0].length);
    if (/^let|^const/.test(m[0].replace(/^export\s+/, '')) && !/=/.test(rest)) continue; // a destructuring, a declaration to come
    out.push({ rule: (where & 4) !== 0 ? 'only-tests-use-it' : 'unused-name', line: i, what: name });
  }
  return out;
}

// ---- comments ---------------------------------------------------------------

const RE_CODE: Partial<Record<Lang, RegExp>> = {
  py: /^\s*(?:def|class|if|for|while|elif|else|try|except|with)\b.*:\s*$|^\s*(?:return|import|from)\s+[\w.]+(?:\s+import\s.*)?$|^\s*[\w.]+\s*=\s*\S|^\s*[\w.]+\(.*\)\s*$/,
  rb: /^\s*(?:def|if|unless|class|module|end|return)\b(?:\s+[\w.:@]+)?(?:\(.*\))?\s*$|^\s*@?\w+\s*=\s*\S|^\s*[\w.]+\(.*\)\s*$/,
};
const RE_CODE_ELSEWHERE = /(?:[\w)\]]\s*(?:[-+*/|&?]{0,2}=|=>)\s*\S|\w\(|\breturn\b|\bconst\b|\blet\b|\bimport\b|[$>]\w+|^\s*[})\]]).*(?:[;{}]|\)\s*,)\s*$|^\s*[})\]]+[;,)]*\s*$/;
const RE_EXAMPLE = /@example|```|\be\.?g\.|\bexamples?\b|\bexemplos?\b|\bejemplos?\b|\busage\b|\buso\b/i;

/** The text of a line that is one line comment and nothing else (never a doc comment), or null. */
function lineComment(r: Read, i: number): string | null {
  const l = r.lines[i];
  if (l === undefined || l.literal || l.substance || l.comments.length === 0) return null;
  const raw = (r.raw[i] ?? '').trim();
  const m = r.lang === 'py' || r.lang === 'rb' ? /^#(?![!:])\s?(.*)$/.exec(raw) : /^\/\/(?![/!])\s?(.*)$/.exec(raw);
  return m === null ? null : (m[1] ?? '');
}

/** The lines of a block comment that opens at `i` alone on its line (never a doc comment), its marks off; or null. */
function blockComment(r: Read, i: number): string[] | null {
  const l = r.lines[i];
  if (l === undefined || l.literal || l.substance || !/^\s*\/\*(?![*!])/.test(r.raw[i] ?? '')) return null;
  const out: string[] = [];
  for (let k = i; k < r.lines.length; k++) {
    const raw = r.raw[k] ?? '';
    const end = raw.indexOf('*/');
    out.push(raw.slice(0, end < 0 ? undefined : end).replace(/^\s*\/\*/, ''));
    if (end >= 0) break;
  }
  return out;
}

function commentedCode(r: Read): Found[] {
  const out: Found[] = [];
  const re = RE_CODE[r.lang] ?? RE_CODE_ELSEWHERE;
  for (let i = 0; i < r.lines.length; i++) {
    let block = blockComment(r, i) ?? [];
    for (let c = lineComment(r, i); block.length === 0 && c !== null; ) {
      const lines: string[] = [];
      for (; c !== null; c = lineComment(r, i + lines.length)) lines.push(c);
      block = lines;
    }
    if (block.length === 0) continue;
    const said = block.filter((s) => s.trim() !== '');
    const code = said.filter((s) => re.test(s));
    if (code.length >= COMMENTED_MIN && code.length >= said.length * 0.6 && !RE_EXAMPLE.test(block.join('\n')) && !RE_EXAMPLE.test(r.raw[i - 1] ?? '')) {
      out.push({ rule: 'commented-out-code', line: i, what: String(said.length) });
    }
    i += block.length - 1;
  }
  return out;
}

const RE_SMALL = /^(?:the|a|an|of|to|for|and|or|in|on|is|it|this|that|if|with|from|by|we|o|os|as|um|uma|de|do|da|dos|das|e|ou|em|no|na|para|se|com|por|el|la|los|las|un|una|y|en|con|del|al)$/;
/** A title over a group of lines, not a sentence about the one under it. */
const RE_TITLE = /^\W*[-=─━═*#~]{2,}/;
const VERBS: Readonly<Record<string, string>> = { returns: 'return', sets: 'set', gets: 'get', creates: 'create', calls: 'call', adds: 'add', removes: 'remove', updates: 'update', checks: 'check', loops: 'for', iterates: 'for', increments: 'increment' };

/** An identifier or a sentence → its plain words: `userName` and "the user name" are both user, name. */
function plainWords(s: string): string[] {
  return (s.replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().match(/[\p{L}\d]+/gu) ?? []).map((w) => VERBS[w] ?? w);
}

function repeatingComments(r: Read): Found[] {
  const out: Found[] = [];
  for (let i = 0; i + 1 < r.lines.length; i++) {
    const said = lineComment(r, i);
    if (said === null || lineComment(r, i - 1) !== null || lineComment(r, i + 1) !== null) continue;
    const next = r.lines[i + 1];
    if (next === undefined || next.literal || next.code.trim() === '') continue;
    const all = plainWords(said);
    const words = all.filter((w) => !RE_SMALL.test(w));
    if (words.length < 2 || all.length > 8 || RE_TITLE.test(said) || /[:=`"'?!]|\d|https?|todo|eslint|ts-|noqa|region/i.test(said)) continue;
    const code = new Set(plainWords(next.code));
    if (words.every((w) => code.has(w) || (w.endsWith('s') && code.has(w.slice(0, -1))))) out.push({ rule: 'comment-repeats-code', line: i, what: said.trim() });
  }
  return out;
}

const RE_RETHROW: Partial<Record<Lang, RegExp>> = {
  js: /\bcatch\s*\(\s*(\w+)[^)]*\)\s*\{\s*throw\s+\1\s*;?\s*\}(?!\s*finally)/g,
  php: /\bcatch\s*\([^)]*?(\$\w+)\s*\)\s*\{\s*throw\s+\1\s*;\s*\}(?!\s*(?:finally|catch))/g,
  jvm: /\bcatch\s*\([^)]*?(\w+)\s*\)\s*\{\s*throw\s+\1\s*;?\s*\}(?!\s*(?:finally|catch))/g,
  cs: /\bcatch\s*(?:\([^)]*\)\s*)?\{\s*throw\s*;\s*\}(?!\s*(?:finally|catch))/g,
};
function uselessCatches(r: Read): Found[] {
  const re = RE_RETHROW[r.lang];
  if (re === undefined) return [];
  const code = r.lines.map((l) => l.code).join('\n');
  const at = lineCounter(code);
  return [...code.matchAll(re)].map((m) => ({ rule: 'catch-only-rethrows' as const, line: at(m.index), what: '' }));
}

/** The 0-based line of a place in `text`, asked for in any order. */
function lineCounter(text: string): (at: number) => number {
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

// ---- tests ------------------------------------------------------------------

/** Where a test begins, up to the bracket that opens its arguments. */
const TEST_STARTS: Partial<Record<Lang, RegExp>> = {
  js: /(?<![\w.$])(?:it|test)(?:\.(?:concurrent|only|sequential|fails))?\s*\(/g,
  php: /\bfunction\s+test\w+\s*\(/g,
  go: /^func\s+Test\w*\s*\(/gm,
  rs: /#\[(?:\w+::)*test\][^{;]*?\bfn\s+\w+\s*\(/g,
  py: /^[ \t]*(?:async\s+)?def\s+test\w*\s*\(/gm,
};
/** What fails by itself when something is missing, what a mock expects, and helpers named like a check. */
const RE_CHECKS =
  /\b(?:get|find)(?:All)?By[A-Z]\w*\s*\(|\bwaitFor\w*\s*\(|\bcy\.|\bexpectTypeOf\b|\bassertType\b|\b\w*(?:\b|_)(?:assert|expect|verify|should|check|ensure|must|require|confirm|valida|verifica|deve|espera|comprueba)\w*!?\s*\(|\bdone\b|\bpanic!|\bshould_panic\b|\.unwrap\w*\(|\bt\.(?:Error|Fatal|Fail|Run)\w*\(|\bpytest\.\w+\(/;
/** A mock that fails its test by itself when it is not called as it says. */
const RE_MOCK_EXPECTS = /\bshouldReceive\b|->\s*(?:expects|once|times|never)\s*\(|\bFunctions\\+expect\b/;
const RE_CONSTANT: Partial<Record<Lang, RegExp>> = {
  js: /\bexpect\s*\(\s*(true|false|null|\d+)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|\bexpect\s*\(\s*true\s*\)\s*\.\s*toBeTruthy\s*\(|\bassert\s*\(\s*true\s*[,)]/,
  php: /\bassertTrue\s*\(\s*true\s*[,)]|\bassertFalse\s*\(\s*false\s*[,)]|\bassertSame\s*\(\s*(\d+|true|false|null)\s*,\s*\1\s*[,)]/i,
  py: /^\s*assert\s+(?:True|1)\s*(?:$|,)|\bassertTrue\s*\(\s*True\s*[,)]/,
  rs: /\bassert!\s*\(\s*true\s*[,)]|\bassert_eq!\s*\(\s*(\d+|true|false)\s*,\s*\1\s*[,)]/,
  go: /\bassert\.True\s*\(\s*t\s*,\s*true\s*[,)]/,
};
/** A file of this language, read as text on this line: its name in group 1. */
const OWN_SOURCE: Partial<Record<Lang, string>> = { js: '(?:[cm]?[jt]sx?|svelte|vue)', php: 'php', py: 'py', go: 'go', rs: 'rs', rb: 'rb' };
const RE_MATCHES_TEXT = /\.(?:toMatch|toContain|match|includes|contains|test)\s*\(|\bassert(?:String|Matches|Does|Regex|In\b)\w*\s*\(|\bstr_contains\s*\(|\bpreg_match\s*\(|\bre\.search\s*\(/;
const RE_NOT_THERE = /\bassertFileDoesNotExist\s*\(|\bassertFalse\s*\(\s*(?:is_file|file_exists)\s*\(|\bexpect\s*\(\s*(?:fs\.)?existsSync\s*\(.*\)\s*\.\s*(?:toBe\s*\(\s*false|toBeFalsy)/;
const RE_QUOTED = /(['"`])([^'"`]*)\1/g;
/** "does not throw" is what such a test checks. */
const RE_NAMED_QUIET =
  /\b(?:does\s?n.?t|never|not|no|nunca|n[aã]o|sem|sin|without)\b.*(?:throw|crash|fail|explode|panic|lan[cç]a|rebenta|falha|erro|error|falla)/i;

interface TestBody {
  line: number;
  last: number;
  /** The whole test, its strings blanked. */
  text: string;
}

function testsOf(r: Read, code: string): TestBody[] {
  const starts = TEST_STARTS[r.lang];
  if (starts === undefined) return [];
  const out: TestBody[] = [];
  const at = lineCounter(code);
  for (const m of code.matchAll(starts)) {
    const args = m.index + m[0].length - 1;
    const line = at(m.index + (m[0].length - m[0].trimStart().length));
    let end = closing(code, args, 40, 41);
    if (r.lang === 'py') end = endOfIndented(code, m.index);
    else if (r.lang !== 'js') {
      const open = end < 0 ? -1 : code.indexOf('{', end);
      end = open < 0 ? -1 : closing(code, open, 123, 125);
    }
    if (end >= 0) out.push({ line, last: at(end), text: code.slice(m.index, end + 1) });
  }
  return out;
}

function weakTests(r: Read, helpers: ReadonlySet<string>, tree: Tree): Found[] {
  const out: Found[] = [];
  const code = r.lines.map((l) => l.code).join('\n');
  const tests = testsOf(r, code);
  for (const t of tests) {
    // A todo, a table's own call (`it.each`), a call that only looks like a test: no body here.
    if (r.lang === 'js' && !/=>|\bfunction\b/.test(t.text)) continue;
    const body = t.text.slice(t.text.search(/[({]/) + 1);
    if (countAssertions(body, r.lang) > 0 || RE_CHECKS.test(body) || RE_MOCK_EXPECTS.test(body) || /\bthrow\s+new\b/.test(body)) continue;
    if ([...body.matchAll(/([\w$]+)\s*!?\(/g)].some((c) => helpers.has(c[1] ?? ''))) continue;
    if (r.raw.slice(t.line, t.last + 1).some((l) => l.includes('@ts-expect-error'))) continue; // the compiler checks it
    const name = nameOf(r, t.line, t.last);
    if (!RE_NAMED_QUIET.test(name.replace(/_/g, ' '))) out.push({ rule: 'test-without-assertion', line: t.line, what: name });
  }
  const ext = OWN_SOURCE[r.lang] ?? '(?!)';
  const reads = new RegExp(`\\b(?:readFileSync|readFile|file_get_contents|read_to_string|include_str!|open)\\s*\\(.*?([\\w.-]+\\.${ext})['"\`]`);
  let textual = !RE_MATCHES_TEXT.test(code);
  for (const [i, l] of r.lines.entries()) {
    if (l.literal || !l.substance) continue;
    const m = RE_CONSTANT[r.lang]?.exec(l.code);
    if (m && !RE_MOCK_EXPECTS.test(tests.find((t) => t.line <= i && i <= t.last)?.text ?? '')) out.push({ rule: 'test-of-a-constant', line: i, what: m[0].trim() });
    const raw = r.raw[i] ?? '';
    const read = textual ? null : reads.exec(raw);
    if (read !== null && tree.sources.has(read[1] ?? '')) {
      textual = true; // once a file
      out.push({ rule: 'test-reads-source', line: i, what: read[1] ?? '' });
    }
    if (!RE_NOT_THERE.test(l.code)) continue;
    const gone = [...raw.matchAll(RE_QUOTED)].map((q) => q[2] ?? '').find((q) => /\.(?:[cm]?[jt]sx?|svelte|vue|php|py|go|rs|rb|java|kt|cs|s?css)$/.test(q) && tree.folders.has(q.replace(/^\.?\//, '').split('/')[0] ?? '') && q.includes('/'));
    if (gone !== undefined) out.push({ rule: 'test-of-a-deletion', line: i, what: gone });
  }
  return out;
}

/** The functions of the project's tests that hold an assertion, or call one that does. */
function helpersThatCheck(reads: readonly Read[]): Set<string> {
  const out = new Set<string>();
  const callers = new Map<string, string[]>();
  for (const r of reads) {
    const code = r.lines.map((l) => l.code).join('\n');
    for (const m of code.matchAll(/\bfunction\s+(\w+)\s*\(|\b(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=]+)?=>|\bfn\s+(\w+)\s*[(<]|^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(|^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(|^[ \t]+(?:async\s+)?(\w+)\s*\([^()\n]*\)\s*(?::[^{\n]+)?\{/gm)) {
      const name = m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? m[6] ?? '';
      if (/^(?:if|for|while|switch|catch|it|test|describe)$/.test(name)) continue;
      const from = m.index + m[0].length;
      const open = m[6] !== undefined ? from - 1 : code.indexOf('{', from);
      const stop = code.indexOf('\n', from);
      const oneLine = m[2] !== undefined && (open < 0 || (stop >= 0 && open > stop));
      const end = m[5] !== undefined ? endOfIndented(code, m.index) : oneLine ? (stop < 0 ? code.length : stop) : open < 0 ? -1 : closing(code, open, 123, 125);
      if (end < 0) continue;
      const body = code.slice(oneLine || m[5] !== undefined ? from : open, end);
      if (countAssertions(body, r.lang) > 0 || RE_CHECKS.test(body)) out.add(name);
      else for (const c of body.matchAll(/([\w$]+)\s*!?\(/g)) callers.set(c[1] ?? '', [...(callers.get(c[1] ?? '') ?? []), name]);
    }
  }
  for (const n of out) for (const c of callers.get(n) ?? []) out.add(c); // a Set's own loop reads what is added to it
  return out;
}

/** The last place of the Python block a line at `from` opens. */
function endOfIndented(code: string, from: number): number {
  const head = /^[ \t]*/.exec(code.slice(from, from + 200))?.[0].length ?? 0;
  let end = code.indexOf('\n', from);
  for (let at = end; at >= 0; ) {
    const next = code.indexOf('\n', at + 1);
    const line = code.slice(at + 1, next < 0 ? undefined : next);
    if (line.trim() !== '' && line.length - line.trimStart().length <= head && !/^[ \t]*[)\]]/.test(line)) return end;
    end = next < 0 ? code.length : next;
    at = next;
  }
  return end;
}

/** Where the bracket at `open` closes, or -1. */
function closing(code: string, open: number, opens: number, closes: number): number {
  let n = 0;
  for (let i = open; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === opens) n += 1;
    else if (c === closes) {
      n -= 1;
      if (n === 0) return i;
    }
  }
  return -1;
}

function nameOf(r: Read, line: number, last: number): string {
  for (let i = line; i <= Math.min(last, line + 3); i++) {
    const raw = r.raw[i] ?? '';
    const m = /(?:it|test)[\w.]*\s*\(\s*(["'`])((?:\\.|(?!\1).)*)\1|\b(?:function|fn|func|def)\s+(\w+)/.exec(raw);
    const said = m?.[2] ?? m?.[3];
    if (said !== undefined) return said.slice(0, 120);
  }
  return (r.raw[line] ?? '').trim().slice(0, 120);
}
