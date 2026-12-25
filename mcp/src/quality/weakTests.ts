/**
 * Tests that cannot fail, read from the text (3.29.0) — the `weak-test` half of
 * `quality/junk.ts`, whose table lists the rules.
 *
 * "A test that checks nothing" is said only when everything it calls can be
 * seen. A check may be in a helper, in a library, in the test's own argument
 * (`t.same`, `g.Expect`), in what it returns (Rust's `Result`), in an attribute
 * (`#[should_panic]`) or in the file's tear-down: a call to a function no file
 * of the project defines, and that is not a language's own, says nothing.
 */

import { countAssertions, type Lang } from '../testintegrity/detect.js';
import { codeOf, endOfBlock, type Read } from './readSource.js';

export type TestRule = 'test-without-assertion' | 'test-of-a-constant' | 'test-reads-source' | 'test-of-a-deletion';
interface FoundTest {
  file: string;
  snippet: string;
  rule: TestRule;
  /** 0-based. */
  line: number;
  what: string;
}

/** What a test, or a helper, asks for: its words, and the calls that must be known. */
interface Asks {
  words: ReadonlySet<string>;
  calls: readonly string[];
}
interface Pending extends FoundTest {
  asks?: Asks;
  /** A path of the project: as it would be written from its root, or the end of one. */
  target?: { exact: string[]; tail: string };
}

// ---- the words --------------------------------------------------------------

/** What fails by itself when something is missing, and helpers named like a check. */
const RE_CHECKS = new RegExp(
  [
    String.raw`\b(?:get|find)(?:All)?By[A-Z]\w*\s*\(|\bwaitFor\w*\s*\(|\bcy\.|\b(?:expect|assert)\b|\.(?:must|should)\b`,
    String.raw`\b\w*(?:\b|_)(?:assert|expect|verify|should|check|ensure|must|require|confirm|valida|verifica|deve|espera|comprueba)\w*!?\s*(?:<[^()\n]{0,200}>)?\s*\(`,
    String.raw`\bdone\b|\bthrow\b|\brej(?:ect)?\b|\bprocess\.exit\b|[rR]uleTester\b|\bpanic\w*!?|\bunreachable!|\.unwrap\w*\(|\?;|\.compile_fail\(|\.pass\w*\(`,
    String.raw`\braises?\b|\braise_\w+|\bcheck\s*=\s*True\b|\bfail\w*\s*\(|\.fail\b|\bpytest\.\w+\(|\blog\.Fatal|\baddToAssertionCount\b`,
  ].join('|'),
);
/** A mock that fails its test by itself when it is not called as it says. */
const RE_MOCK_EXPECTS = /\bshouldReceive\b|\bMockery\b|\bWP_Mock\b|->\s*(?:expects|once|times|never)\s*\(|\bFunctions\\+expect\b|\baddToAssertionCount\b/;
const RE_ATTRIBUTE_CHECKS = /should_panic|[dD]oesNotPerform|[eE]xpected?[A-Z]|@ts-expect-error/;
/** "does not throw" is what such a test checks. */
const RE_NAMED_QUIET =
  /\bcompil|\b(?:does\s?n.?t|never|not|no|nunca|n[aã]o|sem|sin|without)\b.*(?:throw|crash|fail|explode|panic|lan[cç]a|rebenta|falha|erro|error|falla)|\b(?:race|deadlock|hangs?|leaks?|smoke)\b/i;
const RE_TEARDOWN = /^\s*(?:afterEach|afterAll|teardown)\s*\(|\bfunction\s+(?:tearDown|assertPostConditions)\b|\bdef\s+(?:tearDown|teardown)\w*/;

/** The languages' and the runners' own functions: they check nothing, whoever calls them. */
const PLAIN: Partial<Record<Lang, ReadonlySet<string>>> = {
  js: new Set(
    ('if for while switch catch return typeof await async function super import require void delete in of yield render renderHook mount shallow act cleanup setTimeout setInterval setImmediate clearTimeout clearInterval ' +
      'fetch parseInt parseFloat structuredClone queueMicrotask describe it test beforeEach afterEach beforeAll afterAll readFileSync writeFileSync mkdirSync rmSync mkdtempSync existsSync join resolve dirname').split(' '),
  ),
  py: new Set('def if elif while for in not and or return with del except lambda yield await print len str int float bool bytes list dict set tuple range open isinstance type sorted enumerate zip map filter sum min max abs any all repr iter next getattr setattr hasattr super patch'.split(' ')),
  go: new Set('if for switch return func go defer select range make len cap append copy delete new string int int8 int16 int32 int64 uint uint8 uint32 uint64 byte rune bool float32 float64 close print println min max clear error'.split(' ')),
  rs: new Set('if while match for return fn drop println eprintln print eprint format vec dbg write writeln matches concat include_str include_bytes env stringify'.split(' ')),
  php: new Set('createMock createStub getMockBuilder createPartialMock createConfiguredMock setUp tearDown markTestSkipped markTestIncomplete'.split(' ')),
};
const RE_CALL = /(\bnew\s+|\$this->|\b(?:self|static)(?:::|\.)|\bthis\.|\b[a-z]\w*::|->|::|\.)?([A-Za-z_$][\w$]*)\s*(?:(?:::)?<[^()\n]{0,100}>)?\s*!?\(/g;
/** A Rust macro may write a check, or be one. */
const RE_MACRO = /\b([A-Za-z_]\w*)!\s*[({[]/g;
const KNOWN_CRATES = /^(?:std|core|alloc|tokio|serde_json|crate|super)::$/;

function asksOf(code: string, lang: Lang): Asks {
  const calls = new Set<string>();
  for (const m of code.matchAll(RE_CALL)) {
    const on = (m[1] ?? '').trim();
    const name = m[2] ?? '';
    if (on === 'new' || PLAIN[lang]?.has(name) === true || (lang === 'rs' && m[0].endsWith('!('))) continue;
    const own = /^(?:\$this->|self|static|this\.)/.test(on);
    const path = lang === 'rs' && /^[a-z]/.test(on) && !KNOWN_CRATES.test(on);
    const bare = on === '' && lang !== 'php' && !(lang !== 'go' && /^[A-Z]/.test(name));
    if (own || path || bare) calls.add(name);
  }
  const words = new Set(code.match(/[A-Za-z_$][\w$]*/g) ?? []);
  if (lang === 'rs') {
    for (const [, name = ''] of code.matchAll(RE_MACRO)) {
      words.add(`${name}!`); // as RE_DEFINED names a macro_rules! of the project: any other says nothing
      if (PLAIN.rs?.has(name) !== true) calls.add(`${name}!`);
    }
  }
  return { words, calls: [...calls] };
}

// ---- the functions a test may call --------------------------------------------

/** `Equal = self.assertEqual`: another name of a check. */
const RE_ALIAS = /^\s*(?:(?:const|let|var)\s+)?([\w$]+)\s*=\s*(?:[\w$]+\.)*(?:assert|expect|fail)\w*\s*;?\s*$/;
const RE_MACRO_RULES = /\bmacro_rules!\s*(\w+)/;
const RE_DEFINED: Partial<Record<Lang, readonly RegExp[]>> = {
  js: [
    /\bfunction\s*\*?\s*([\w$]+)/,
    /^\s*(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]{1,200})?=\s*(?:async\b|function\b|\(|<|[\w$]+\s*=>)/,
    /^\s*(?:(?:public|private|protected|static|readonly|async|override)\s+)*(?:(?:module\.)?exports\.)?#?([\w$]+)\s*(?:(?::[^=\n]{1,200})?=|:)\s*(?:async\b|function\b|\(|[\w$]+\s*=>)/,
    /^\s+(?:(?:public|private|protected|static|async|override|get|set)\s+)*#?([\w$]+)\s*(?:<[^()\n]{0,100}>)?\([^()\n]{0,300}\)\s*(?::[^{\n]{1,200})?\{/,
    /[{,]\s*([\w$]+)\s*:\s*(?:async\s*)?(?:function\b|\([^()\n]{0,200}\)\s*=>|[\w$]+\s*=>)/,
  ],
  py: [/^\s*(?:async\s+)?def\s+(\w+)/, /^\s*(\w+)\s*=\s*lambda\b/],
  php: [/\bfunction\s+&?\s*(\w+)/],
  go: [/^func\s+(?:\([^)]{0,200}\)\s*)?(\w+)/, /^\s*(\w+)\s*:?=\s*func\b/],
  rs: [/\bfn\s+(\w+)/, /^\s*let\s+(\w+)\s*=\s*(?:move\s*)?\|/, RE_MACRO_RULES],
};

/** A name some file defines: whether a call of it may check something. */
interface Defined {
  checks: boolean;
  asks: Asks[];
}

// ---- the tests ----------------------------------------------------------------

/** The line a test begins on, its name in the last group. */
const TEST_STARTS: Partial<Record<Lang, RegExp>> = {
  js: /^\s*(?:it|test)(?:\.(?:concurrent|only|sequential|serial|step))?\s*\(/,
  php: /^(?!.*\bstatic\b).*\bfunction\s+(test\w*(?<!Provider))\s*\(/,
  go: /^func\s+(Test\w*)\s*\(\s*(\w+)?/,
  rs: /\bfn\s+(\w+)/,
  py: /^\s*(?:async\s+)?def\s+(test\w*)\s*\(/,
};
/** What the compiler checks: an error it returns, a type it names. */
const RE_RUST_TYPED = /^[^{]*->|^\s*<|::<|\bfn\s+\w+\s*<|\b(?:let|const|static)\s+_\w*\s*:|\bimpl\b/;
/** Go's own methods of a test that check nothing. */
const RE_GO_PLAIN = /\.(?:Helper|Logf?|Parallel|Cleanup|Setenv|TempDir|Name|Skip\w*|Context|Chdir)\b/;
const RE_JS_PARAM = /(?:\(\s*([A-Za-z_$][\w$]*)\s*(?::[^)\n]{0,100})?\)|\b([A-Za-z_$][\w$]*))\s*=>|\bfunction\s*\w*\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/;
const RE_JS_PLAIN = /^\.(?:end|log|comment|diagnostic|timeout|teardown|after|before|beforeEach|afterEach|setTimeout|slow)\b/;

const RE_CONSTANT: Partial<Record<Lang, RegExp>> = {
  js: /\bexpect\s*\(\s*(true|false|null|\d+|[A-Za-z_$][\w$]*)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|\bexpect\s*\(\s*true\s*\)\s*\.\s*toBeTruthy\s*\(|\bassert\s*\(\s*true\s*[,)]/,
  php: /\bassertTrue\s*\(\s*true\s*[,)]|\bassertFalse\s*\(\s*false\s*[,)]|\bassertSame\s*\(\s*(\d+|true|false|null)\s*,\s*\1\s*[,)]/i,
  py: /^\s*assert\s+(?:True|1)\s*(?:$|,)|\bassertTrue\s*\(\s*True\s*[,)]/,
  rs: /\bassert!\s*\(\s*true\s*[,)]|\bassert_eq!\s*\(\s*(\d+|true|false)\s*,\s*\1\s*[,)]/,
  go: /\bassert\.True\s*\(\s*t\s*,\s*true\s*[,)]/,
};

const RE_CODE_FILE = /\.(?:[cm]?[jt]sx?|svelte|vue|php|py|go|rs|rb|java|kt|cs|s?css)$/;
/** A file of the test's own language. */
const OWN_SOURCE: Partial<Record<Lang, RegExp>> = { js: /\.(?:[cm]?[jt]sx?|svelte|vue)$/, php: /\.php$/, py: /\.py$/, go: /\.go$/, rs: /\.rs$/, rb: /\.rb$/ };
const RE_READS_FILE = /\b(?:readFileSync|readFile|file_get_contents|read_to_string|include_str!|open)\s*\(/;
const RE_MATCHES_TEXT = /\.(?:toMatch|toContain|match|includes|contains|test)\s*\(|\bassert(?:String|Matches|Does|Regex|In\b)\w*\s*\(|\bstr_contains\s*\(|\bpreg_match\s*\(|\bre\.search\s*\(/;
/** The text it read is run, or put in a copy: it tests what the code does. */
const RE_RUNS_TEXT = /\brunIn\w*Context\s*\(|\bcompileFunction\s*\(|\bnew\s+(?:vm\.)?(?:Script|Function|SourceTextModule)\s*\(|(?<![.\w])(?:eval|exec|compile)\s*\(|\bwrite\w*\s*\(.*\b(?:readFile\w*|read_to_string|file_get_contents|open)\s*\(/;
const RE_NOT_THERE = /\bassertFileDoesNotExist\s*\(|\bassertFalse\s*\(\s*(?:is_file|file_exists)\s*\(|\bexpect\s*\(\s*(?:fs\.)?existsSync\s*\(.*\)\s*\.\s*(?:toBe\s*\(\s*false|toBeFalsy)/;

const RE_ASKS_FILE = /\b(?:assertFileDoesNotExist|is_file|file_exists|existsSync)\s*\(/;

export class TestReader {
  private readonly defined = new Map<string, Defined>();
  private readonly pending: Pending[] = [];

  /** Any source file: what it defines, whether that holds a check; a test file: its tests too. */
  add(r: Read): void {
    const patterns = RE_DEFINED[r.lang];
    if (patterns === undefined) return;
    const tested = r.test || (r.lang === 'rs' && r.lines.some((l) => /#\[(?:\w+::)*test\]/.test(l.code)));
    const asserts = tested || countAssertions(r.lines.map((l) => l.code).join('\n'), r.lang) > 0;
    for (const [i, l] of r.lines.entries()) {
      if (l.literal || l.code.trim() === '') continue;
      const alias = RE_ALIAS.exec(l.code)?.[1];
      if (alias !== undefined) this.defined.set(alias, { checks: true, asks: [] });
      for (const re of patterns) {
        const said = re.exec(l.code)?.[1];
        if (said === undefined) continue;
        const name = re === RE_MACRO_RULES ? `${said}!` : said;
        const d = this.defined.get(name) ?? { checks: false, asks: [] };
        if (d.asks.length === 0 || asserts) this.defined.set(name, d);
        if (!asserts || d.checks) continue;
        const end = endOfBlock(r, i);
        const body = codeOf(r, i, end ?? i).replace(said, '');
        if (end === null && tested) d.checks = true; // where it ends can't be told
        else if (countAssertions(body, r.lang) > 0 || (tested && RE_CHECKS.test(body))) d.checks = true;
        else if (tested) d.asks.push(asksOf(body, r.lang));
      }
    }
    if (tested) this.tests(r);
  }

  private tests(r: Read): void {
    this.words(r);
    const start = TEST_STARTS[r.lang];
    if (start === undefined || r.lines[r.lines.length - 1]?.literal === true) return; // a string that never closes: the reading went wrong
    if (r.lang === 'py' && !/(?:^|\/)(?:test_[^/]*|[^/]*_tests?|tests?)\.py$/.test(r.path)) return; // a runner does not look there
    if (r.lang === 'js' && r.lines.some((l) => /^\s*(?:(?:const|let|var)\s+(?:it|test)\s*=(?!.*\.extend\b)|function\s+(?:it|test)\s*\()/.test(l.code))) return; // not a runner's
    if (r.lines.some((l, i) => RE_TEARDOWN.test(l.code) && RE_CHECKS.test(codeOf(r, i, endOfBlock(r, i) ?? i + 40).replace(RE_TEARDOWN, '')))) return;
    const python = r.lang === 'py' ? collected(r) : null;
    for (const [i, l] of r.lines.entries()) {
      const m = l.literal ? null : start.exec(l.code);
      if (m === null || (r.lang === 'rs' && !/#\[(?:\w+::)*test\]/.test(above(r, i))) || (python !== null && !python.has(i))) continue;
      const end = endOfBlock(r, i);
      if (end === null) continue; // where it ends can't be told
      const body = codeOf(r, i, end).slice(m.index + m[0].length);
      if (this.checks(r, i, end, m, body)) continue;
      const name = nameOf(r, i, end);
      if (!RE_NAMED_QUIET.test(name.replace(/_/g, ' ').replace(/([a-z\d])([A-Z])/g, '$1 $2'))) {
        this.say(r, 'test-without-assertion', i, name, { asks: asksOf(body, r.lang) });
      }
    }
  }

  private say(r: Read, rule: TestRule, line: number, what: string, more: Pick<Pending, 'asks' | 'target'> = {}): void {
    this.pending.push({ rule, line, what, file: r.path, snippet: (r.raw[line] ?? '').trim().slice(0, 200), ...more });
  }

  /** What can be seen without knowing the other files. */
  private checks(r: Read, from: number, to: number, start: RegExpExecArray, body: string): boolean {
    for (let k = from; k <= to; k++) if (r.long.has(k)) return true; // part of it was not read
    if (countAssertions(body, r.lang) > 0 || RE_CHECKS.test(body) || RE_MOCK_EXPECTS.test(body) || RE_ATTRIBUTE_CHECKS.test(above(r, from))) return true;
    if (r.raw.slice(from, to + 1).some((l) => l.includes('@ts-expect-error') || (r.lang === 'py' && />>> /.test(l)))) return true; // the compiler checks it, or doctest
    if (r.lang === 'rs') return RE_RUST_TYPED.test(body) || /\{\s*\}\s*$/.test(body); // an empty one has to compile
    if (r.lang === 'go') {
      const t = start[2];
      if (start[1] === 'TestMain' || /\bgo\s+(?:func\b|[\w.]+\()/.test(body)) return true; // (the race detector's, or it would hang)
      return t !== undefined && [...body.slice(body.indexOf('{')).matchAll(new RegExp(String.raw`\b${t}\b(\.\w+)?`, 'g'))].some((m) => !RE_GO_PLAIN.test(m[1] ?? ''));
    }
    if (r.lang !== 'js') return false;
    const fn = /=>|\bfunction\b/.exec(body); // a todo, or a call that only looks like a test: no body here
    if (fn === null) return true;
    const p = RE_JS_PARAM.exec(body);
    const t = p === null || p.index > fn.index + 1 ? undefined : (p[1] ?? p[2] ?? p[3]);
    if (t === undefined || t === 'async') return false;
    return [...body.slice((p?.index ?? 0) + (p?.[0].length ?? 0)).matchAll(new RegExp(String.raw`(?<![\w$.])${t.replace(/\$/g, '\\$')}(?![\w$])(\.\w+)?`, 'g'))].some((m) => !RE_JS_PLAIN.test(m[1] ?? ''));
  }

  /** The three rules a line is enough for. */
  private words(r: Read): void {
    let mocks: boolean | null = null;
    const textual = r.lines.some((l) => RE_MATCHES_TEXT.test(l.code)) && !r.lines.some((l) => RE_RUNS_TEXT.test(l.code));
    for (const [i, l] of r.lines.entries()) {
      if (l.literal || !l.substance) continue;
      const m = RE_CONSTANT[r.lang]?.exec(l.code);
      if (m && !(mocks ??= r.lines.some((x) => RE_MOCK_EXPECTS.test(x.code)))) this.say(r, 'test-of-a-constant', i, m[0].trim());
      const reads = textual ? RE_READS_FILE.exec(l.code) : null;
      const read = reads === null ? null : pathOf(r, i, reads.index + reads[0].length);
      if (read !== null && OWN_SOURCE[r.lang]?.test(read.tail) === true) {
        this.say(r, 'test-reads-source', i, read.tail, { target: read });
      }
      const gone = RE_NOT_THERE.test(l.code) ? RE_ASKS_FILE.exec(l.code) : null;
      const was = gone === null ? null : pathOf(r, i, gone.index + gone[0].length);
      if (was !== null && was.tail.includes('/') && RE_CODE_FILE.test(was.tail)) this.say(r, 'test-of-a-deletion', i, was.tail, { target: was });
    }
  }

  /** Once every file was read. `sources`: the project's own code; `paths`: every file of it. */
  *found(sources: ReadonlySet<string>, paths: ReadonlySet<string>): Generator<FoundTest> {
    const checks = this.whatChecks();
    const byName = new Map<string, string[]>();
    for (const p of paths) {
      const n = p.slice(p.lastIndexOf('/') + 1);
      const l = byName.get(n);
      if (l === undefined) byName.set(n, [p]);
      else l.push(p);
    }
    const ends = (set: ReadonlySet<string>, t: { exact: string[]; tail: string }): boolean =>
      t.exact.some((p) => set.has(p)) ||
      (t.exact.length === 0 && t.tail.includes('/') && (byName.get(t.tail.slice(t.tail.lastIndexOf('/') + 1)) ?? []).some((p) => set.has(p) && (p === t.tail || p.endsWith(`/${t.tail}`))));
    const folders = new Set([...paths].filter((p) => p.includes('/')).map((p) => p.slice(0, p.indexOf('/'))));
    const read = new Set<string>();
    for (const p of this.pending) {
      if (p.asks !== undefined && this.mayCheck(p.asks, checks)) continue;
      if (p.rule === 'test-reads-source') {
        if (p.target === undefined || read.has(p.file) || !ends(sources, p.target)) continue;
        read.add(p.file); // once a file
      }
      if (p.rule === 'test-of-a-deletion' && (p.target === undefined || ends(paths, p.target) || ![p.target.tail, ...p.target.exact].some((t) => folders.has(t.split('/')[0] ?? '')))) continue;
      yield p;
    }
  }

  private mayCheck(a: Asks, checks: ReadonlySet<string>): boolean {
    return a.calls.some((c) => !this.defined.has(c)) || [...a.words].some((w) => checks.has(w));
  }

  /** The names a call of which may check something: those that do, and the tests' own that call one, or what can't be seen. */
  private whatChecks(): Set<string> {
    const out = new Set<string>();
    const users = new Map<string, string[]>();
    for (const [name, d] of this.defined) {
      if (d.checks || d.asks.some((a) => a.calls.some((c) => !this.defined.has(c)))) out.add(name);
      else {
        for (const w of new Set(d.asks.flatMap((a) => [...a.words]))) {
          const l = users.get(w);
          if (l === undefined) users.set(w, [name]);
          else l.push(name);
        }
      }
    }
    for (const n of out) for (const u of users.get(n) ?? []) out.add(u); // a Set's own loop reads what is added to it
    return out;
  }
}

/** The attributes and comments right over a line, as they are written. */
function above(r: Read, i: number): string {
  let k = i;
  while (k > 0 && i - k < 20 && /^\s*(?:#\[|\/\/|\/?\*|@|#)/.test(r.raw[k - 1] ?? '')) k -= 1;
  return r.raw.slice(k, i).join('\n');
}

/** The functions pytest or unittest takes for a test, by their line: no fixture, no skipped one, in no other function, in no class of another kind. */
function collected(r: Read): ReadonlySet<number> {
  const out = new Set<number>();
  const around: { margin: number; open: boolean }[] = []; // open: a test may stand in it
  for (const [i, l] of r.lines.entries()) {
    const head = l.literal ? null : /^(\s*)(?:(?:async\s+)?(def)\b|class\s+(\w+)\s*(\(?))/.exec(l.code);
    if (head === null) continue;
    const margin = (head[1] ?? '').length;
    while ((around[around.length - 1]?.margin ?? -1) >= margin) around.pop();
    const open = around[around.length - 1]?.open ?? true;
    if (head[2] !== undefined && open && !/\bfixture\b|\bskip/i.test(above(r, i))) out.add(i);
    around.push({ margin, open: open && head[2] === undefined && ((head[3] ?? '').startsWith('Test') || head[4] === '(') });
  }
  return out;
}

function nameOf(r: Read, line: number, last: number): string {
  for (let i = line; i <= Math.min(last, line + 3); i++) {
    const raw = (r.raw[i] ?? '').slice(0, 400);
    const m = /(?:it|test)[\w.]*\s*\(\s*(["'`])((?:\\.|(?!\1)[^\\])*)\1|\b(?:function|fn|func|def)\s+(\w+)/.exec(raw);
    const said = m?.[2] ?? m?.[3];
    if (said !== undefined) return said.slice(0, 80);
  }
  return (r.raw[line] ?? '').trim().slice(0, 80);
}

// ---- a path a test names --------------------------------------------------------

/** Words a path is built with, that say where the project or the test is. */
const RE_PLACE = /^(?:join|resolve|path|dirname|fileURLToPath|URL|new|import|meta|url|filename|process|fs|__dirname|__filename|__DIR__|__FILE__|Path|parent|parents|os|str|Buffer|normalize|posix|realpath|plugin_dir_path|[A-Z][A-Z\d_]{2,})$/;
const RE_ELSEWHERE = /TE?MP|OUT|WORK|SANDBOX|FIXTURE|COPY/;
const RE_FROM_TEST = /__dirname|__DIR__|__FILE__|__filename|import\.meta|__file__/;

/**
 * The path in a call's arguments, from column `at` of line `i`: where it is
 * from the project's root, or its end when a constant says the rest. Null when
 * a variable is in it that the file does not set from such words: a temporary
 * folder, a copy the test made.
 */
function pathOf(r: Read, i: number, at: number): { exact: string[]; tail: string } | null {
  const line = r.lines[i]?.code ?? '';
  const raw = r.raw[i] ?? '';
  let n = 1;
  let end = at;
  for (; end < line.length && n > 0; end++) n += line[end] === '(' ? 1 : line[end] === ')' ? -1 : 0;
  let code = line.slice(at, end);
  let said = quoted(raw.slice(at, end));
  for (const w of [...code.matchAll(/(?<![\w$.])\$?[A-Za-z_]\w*/g)].map((m) => m[0])) {
    if (RE_PLACE.test(w) && !RE_ELSEWHERE.test(w)) continue;
    const set = firstSet(r).get(w) ?? -1;
    const how = set < 0 ? '' : (r.lines[set]?.code ?? '').replace(/^[^=]*=/, '');
    if (how === '' || [...how.matchAll(/(?<![\w$.])\$?[A-Za-z_]\w*/g)].some((m) => !RE_PLACE.test(m[0]) || RE_ELSEWHERE.test(m[0]))) return null;
    code += how;
    said = [...quoted(r.raw[set] ?? ''), ...said];
  }
  const parts = said.filter((s) => !/^(?:utf-?8|ascii|latin1|r|rb|rt)$/i.test(s)).flatMap((s) => s.split('/')).filter((s) => s !== '' && s !== '.');
  const tail = parts.filter((s) => s !== '..').join('/');
  if (tail === '' || /[*?{}<>|\n]/.test(tail)) return null;
  if (/\b[A-Z][A-Z\d_]{2,}\b/.test(code.replace(/__\w+__|\bURL\b/g, '')) || /\bdirname\s*\(/.test(code)) return { exact: [], tail };
  const here = r.path.split('/').slice(0, -1);
  // From the test's own folder, or from where the runner starts: the project, or a package of it.
  const from = RE_FROM_TEST.test(code) ? [here] : [...here.map((_, k) => here.slice(0, k)), here];
  return { exact: from.map((f) => walk(f, parts)), tail };
}

/** A name → the first line that sets it; found once for a file. */
const SET = new WeakMap<Read, ReadonlyMap<string, number>>();
function firstSet(r: Read): ReadonlyMap<string, number> {
  const was = SET.get(r);
  if (was !== undefined) return was;
  const out = new Map<string, number>();
  for (const [i, l] of r.lines.entries()) {
    const name = /^\s*(?:(?:const|let|var|static)\s+)?(\$?[A-Za-z_]\w*)\s*=[^=>]/.exec(l.code)?.[1];
    if (name !== undefined && !out.has(name)) out.set(name, i);
  }
  SET.set(r, out);
  return out;
}

function walk(from: readonly string[], parts: readonly string[]): string {
  const out = [...from];
  for (const p of parts) if (p !== '..') out.push(p);
    else out.pop();
  return out.join('/');
}

const quoted = (raw: string): string[] => [...raw.matchAll(/(['"`])([^'"`]*)\1/g)].map((m) => m[2] ?? '');
