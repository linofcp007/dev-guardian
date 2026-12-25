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
 *   | weak-test | test-without-assertion | a test with no assertion, nor a call of anything that may have one |
 *   |           | test-of-a-constant     | an assertion that compares a literal with itself                   |
 *   |           | test-reads-source      | a test that reads a source file as text and matches its words      |
 *   |           | test-of-a-deletion     | a test that a source file somebody deleted is still not there      |
 *
 * Quiet on purpose. A name counts as used when its word is anywhere: a string,
 * a template, a document's code, a file the scan leaves out; or when it begins
 * with text a program puts names together from (`'handle_' + kind`). What a
 * framework may call by its name is never said to be unused: a decorated
 * definition, an export of a file nothing imports, a class that extends
 * another, a library's own offer. The tests' half is `weakTests.ts`.
 *
 * Pure: the files' text in ({@link JunkReader.add}, one at a time, nothing of
 * it kept), findings out (`quality_check` reads them).
 */

import { maskSecrets } from '../redaction/maskSecrets.js';
import { parseJsonBounded } from '../platform/boundedJson.js';
import { nameTable } from '../platform/nameTable.js';
import { getProp, makeFinding } from '../runners/scannerParsers/index.js';
import type { Lang } from '../testintegrity/detect.js';
import type { Finding } from '../types.js';
import { codeOf, isData, isTest, lineCounter, readSource, type Read, type SourceFile } from './readSource.js';
import { TestReader, type TestRule } from './weakTests.js';

const JUNK_TOOL = 'guardian-junk';
const COMMENTED_MIN = 3;
/** One rule's findings in one file: past it, the file is the finding. */
const PER_FILE = 5;
const RE_WORD = /[A-Za-z_$][\w$]*/g;
const RE_DEFINES = /\b(?:function|class|const|let|var|def|func)\s+([A-Za-z_$][\w$]*)/g;

/** Never text a name could be in. */
export const RE_NOT_TEXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|pdf|zip|t?gz|7z|rar|jar|mp[34]|wav|ogg|webm|mov|exe|dll|so|dylib|bin|onnx|node|wasm|sqlite3?|db|mo)$|(?:^|\/)(?:package-lock\.json|composer\.lock|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum)$/i;

const RE_TEST_FOLDER = /(?:^|\/)(?:__tests__|__mocks__|tests?|testes|pruebas|specs?|e2e|testing)\//i;

type JunkRule = keyof typeof RULES;
interface Found {
  rule: JunkRule;
  /** 0-based. */
  line: number;
  what: string;
}
interface FoundIn extends Found {
  file: string;
  snippet: string;
}
interface Name extends FoundIn {
  lang: Lang;
  /** Another file may ask for it by name. */
  offered: boolean;
  /** Of a folder of tests: that only they use it is what it is for. */
  helper: boolean;
  /** Its own comment says it is there for them. */
  forTests: boolean;
}

const RULES = {
  'unused-name': { category: 'junk', title: (w: string) => `${w} is used nowhere in this project`, message: 'Its name is nowhere else in the project — not in code, nor in a string or a template. Delete it, or say who uses it.' },
  'only-tests-use-it': { category: 'junk', title: (w: string) => `Only tests use ${w}`, message: 'No code of the project uses it: its tests keep it alive. If nothing outside needs it, it goes with them.' },
  'commented-out-code': { category: 'junk', title: (w: string) => `${w} lines of code in a comment`, message: 'Git keeps the old version. Delete it, or say in words what it is waiting for.' },
  'comment-repeats-code': { category: 'junk', title: (w: string) => `A comment that repeats the line under it: ${w}`, message: 'It says what the code already says. Say why, or delete it.' },
  'catch-only-rethrows': { category: 'junk', title: () => 'A catch that only throws the error again', message: 'Without it the error arrives just the same. Delete it, or add what is missing: the context, the clean-up.' },
  'test-without-assertion': { category: 'weak-test', title: (w: string) => `A test that checks nothing: ${w}`, message: 'It has no assertion, nor calls anything that has one: it only fails if something throws. Assert what should be true after the call.' },
  'test-of-a-constant': { category: 'weak-test', title: (w: string) => `An assertion that is always true: ${w}`, message: 'It compares a value with itself, so no change to the code can make it fail.' },
  'test-reads-source': { category: 'weak-test', title: (w: string) => `A test that reads the code as text: ${w}`, message: 'It fails when the words change and passes when the behaviour breaks. Run the code and assert what it does; a rule about how the code is written belongs in a linter.' },
  'test-of-a-deletion': { category: 'weak-test', title: (w: string) => `A test that a deleted file is still deleted: ${w}`, message: 'It passes for ever once the file is gone, and says nothing of what the project does. Delete it.' },
} as const satisfies Record<TestRule | 'unused-name' | 'only-tests-use-it' | 'commented-out-code' | 'comment-repeats-code' | 'catch-only-rethrows', unknown>;

export class JunkReader {
  /** A word → where it is: bit 1, once in source; 2, again in source; 4, in a test. */
  private readonly words = new Map<string, number>();
  /** What a program puts names together from: `'handle_' + kind`. */
  private readonly beginnings = new Set<string>();
  private readonly imports = new Imports();
  private readonly names: Name[] = [];
  private readonly found: FoundIn[] = [];
  private readonly tests = new TestReader();
  private readonly offers = new Offers();
  private readonly sources = new Set<string>();
  private readonly paths = new Set<string>();
  /** Whether a file in a language this pass reads was seen. */
  any = false;
  /** Names of a library nothing here uses: for others, as far as can be seen. Known once `findings` was asked. */
  offered = 0;

  /** `quiet`: a file the scan leaves out — what it uses counts, nothing is said of it; `output`: a build's, that may hold a copy of the code. */
  add(file: SourceFile, quiet: boolean | 'output' = false): void {
    const { path, text } = file;
    const test = isTest(path, text);
    this.paths.add(path);
    this.count(text, test, quiet === 'output' ? new Set([...text.matchAll(RE_DEFINES)].map((m) => m[1] ?? '')) : null);
    if (!test) this.imports.read(path, text);
    this.offers.read(path, text);
    if (quiet !== false || isData(path, text)) return;
    const r = readSource(file, test);
    if (r === null) return;
    this.any = true;
    this.tests.add(r);
    if (test) return;
    this.sources.add(path);
    const cut = (f: Found): FoundIn => ({ ...f, file: path, snippet: (r.raw[f.line] ?? '').trim().slice(0, 200) });
    this.names.push(...definitions(r).map((n) => ({ ...cut(n), lang: r.lang, offered: n.offered, helper: RE_TEST_FOLDER.test(path), forTests: /\b(?:tests?|testing|testes|pruebas)\b/i.test(r.raw.slice(Math.max(0, n.line - 4), n.line + 5).filter((s) => /^\s*(?:\/\/|\/?\*|#|["']{3})/.test(s)).join('\n')) })));
    this.found.push(...[...commentedCode(r), ...repeatingComments(r), ...uselessCatches(r)].map(cut));
  }

  /** `partial`: some file was not read, so no name is called unused. */
  findings(partial: boolean): Finding[] {
    const all = [...(partial ? [] : this.unused()), ...this.found, ...this.tests.found(this.sources, this.paths)];
    const groups = new Map<string, FoundIn[]>();
    for (const f of all) {
      const k = `${f.file}\n${f.rule}`;
      const g = groups.get(k);
      if (g === undefined) groups.set(k, [f]);
      else g.push(f);
    }
    return [...groups.values()].flatMap((g) => g.slice(0, PER_FILE).map((f) => toFinding(f, g.length)));
  }

  private count(text: string, test: boolean, not: ReadonlySet<string> | null): void {
    for (const m of text.matchAll(RE_WORD)) {
      const w = m[0];
      if (not?.has(w) === true) continue;
      const was = this.words.get(w) ?? 0;
      this.words.set(w, test ? was | 4 : (was & 1) === 0 ? was | 1 : was | 2);
      const next = text[m.index + w.length];
      const cut = w.indexOf('$', 1);
      if (cut > 3) this.beginnings.add(w.slice(0, cut)); // `handle${kind}`, "handle_$kind"
      else if (w.length > 3 && ((next === '{' && w.endsWith('_')) || ((next === "'" || next === '"') && /^.\s{0,3}(?:\.(?!\w)|\+)/.test(text.slice(m.index + w.length, m.index + w.length + 5))))) this.beginnings.add(w);
    }
  }

  private unused(): Name[] {
    const php = new Map(this.names.filter((n) => n.lang === 'php').map((n) => [n.what.toLowerCase(), 0])); // its names have no case
    if (php.size > 0) for (const w of this.words.keys()) if (php.has(w.toLowerCase())) php.set(w.toLowerCase(), (php.get(w.toLowerCase()) ?? 0) + 1);
    const begun = (name: string): boolean => {
      for (let i = 4; i < name.length; i++) if (this.beginnings.has(name.slice(0, i))) return true;
      return false;
    };
    return this.names.flatMap((n) => {
      const where = this.words.get(n.what) ?? 0;
      if ((where & 2) !== 0 || begun(n.what) || (n.lang === 'php' && (php.get(n.what.toLowerCase()) ?? 0) > 1)) return [];
      if (n.offered && this.offers.has(n.file, n.lang)) {
        this.offered += 1;
        return [];
      }
      if (n.offered && !this.imports.wants(n.file, n.lang)) return [];
      if ((where & 4) !== 0 && (n.helper || n.forTests)) return [];
      return [{ ...n, rule: (where & 4) !== 0 ? ('only-tests-use-it' as const) : ('unused-name' as const) }];
    });
  }
}

function toFinding(f: FoundIn, all: number): Finding {
  const rule = RULES[f.rule];
  return makeFinding({
    tool: JUNK_TOOL,
    rule_id: f.rule,
    severity: 'info',
    category: 'quality',
    subcategory: rule.category,
    title: maskSecrets(rule.title(f.what)),
    message: all > PER_FILE ? `${rule.message} (${all} in this file; the first ${PER_FILE} are listed.)` : rule.message,
    file_path: f.file,
    line_start: f.line + 1,
    line_end: f.line + 1,
    snippet: maskSecrets(f.snippet),
  });
}

// ---- which file imports which ---------------------------------------------------

const RE_IMPORT_JS = /(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*(['"`])([^'"`\n]{1,300})\1/g;
const RE_IMPORT_ALL = /\*\s*as\s+[\w$]+\s+from\s*(['"])([^'"\n]{1,300})\1/g;
const RE_IMPORT_PY = /^[ \t]*(?:from[ \t]+([.\w]+)[ \t]+import[ \t]+([^\n#]*)|import[ \t]+([^\n#]+))/gm;

/** A file nothing imports is loaded by something else — a framework, a runner, a page: what it offers may be asked for by name. */
class Imports {
  private readonly some = new Set<string>();
  private readonly whole = new Set<string>();

  read(path: string, text: string): void {
    if (path.endsWith('.py')) {
      for (const m of text.matchAll(RE_IMPORT_PY)) for (const n of `${m[1] ?? ''},${m[2] ?? ''},${m[3] ?? ''}`.split(/[\s,.()]+/)) if (n !== '') this.some.add(n);
      return;
    }
    for (const m of text.matchAll(RE_IMPORT_JS)) this.some.add(tailOf(path, m[2] ?? ''));
    for (const m of text.matchAll(RE_IMPORT_ALL)) this.whole.add(tailOf(path, m[2] ?? ''));
  }

  /** Whether the file is imported, by names: `import * as` hands on every one. */
  wants(path: string, lang: Lang): boolean {
    const bare = path.replace(/(?:\.d)?\.\w+$/, '').replace(/\/(?:index|__init__)$/, '');
    if (lang === 'py') return this.some.has(bare.slice(bare.lastIndexOf('/') + 1));
    if (lang !== 'js') return true;
    const ends = bare.split('/').map((_, i, all) => all.slice(i).join('/'));
    return ends.some((e, i) => this.some.has(i === 0 ? `/${e}` : e)) && !ends.some((e, i) => this.whole.has(i === 0 ? `/${e}` : e));
  }
}

/** What an import names: from the project's root (`/src/a`) when it is relative, else its end (`lib/a` of `@/lib/a`). */
function tailOf(path: string, spec: string): string {
  const bare = spec.replace(/[?#].*$/, '').replace(/\.(?:[cm]?[jt]sx?|svelte|vue)$/, '');
  if (!bare.startsWith('.')) return bare.replace(/^[@~#$]?[\w-]*\//, '').replace(/\/index$/, '');
  const out = path.split('/').slice(0, -1);
  for (const p of bare.split('/')) if (p === '..') out.pop();
    else if (p !== '.' && p !== '') out.push(p);
  return `/${out.join('/').replace(/(?:^|\/)index$/, '')}`;
}

/** The folders whose code is a library: what they offer is for other projects. */
class Offers {
  private readonly folders: { lang: Lang; folder: string }[] = [];

  read(path: string, text: string): void {
    const name = path.slice(path.lastIndexOf('/') + 1);
    const lang = /^(?:package|deno|jsr)\.jsonc?$/.test(name) ? 'js' : name === 'composer.json' ? 'php' : /^(?:pyproject\.toml|setup\.(?:py|cfg))$/.test(name) ? 'py' : null;
    if (lang === null) return;
    const said = lang === 'py' ? null : parseJsonBounded(text);
    const json = said !== null && said.ok ? said.value : undefined;
    const has = (...keys: string[]): boolean => keys.some((k) => getProp(json, k) !== undefined);
    const offers =
      lang === 'js' ? getProp(json, 'private') !== true && has('main', 'module', 'exports', 'types', 'typings', 'browser', 'files')
      : lang === 'php' ? has('autoload') && (getProp(json, 'type') ?? 'library') === 'library'
      : name !== 'pyproject.toml' || /^\[build-system\]|^(?:classifiers|license)\s*=/m.test(text);
    if (offers) this.folders.push({ lang, folder: path.slice(0, -name.length) });
  }

  has(path: string, lang: Lang): boolean {
    return this.folders.some((f) => f.lang === lang && path.startsWith(f.folder));
  }
}

// ---- names ------------------------------------------------------------------

/** A definition at the start of a line: what makes it an offer in group 1, its name in group 2. */
const DEFINITIONS: Partial<Record<Lang, RegExp>> = {
  js: /^(export\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let)\s+([A-Za-z_$][\w$]*)/,
  py: /^()(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)/,
  php: /^()(?:(?:final|abstract|readonly)\s+)*(?:function|class|trait)\s+([A-Za-z_]\w*)/,
  go: /^()func\s+([a-z]\w*)\s*\(/, // an exported one may be another module's
};
/** Called by a runtime or a framework by its name alone. */
const RE_CALLED_BY_NAME =
  /^(?:main|init|setup|teardown|\w*[hH]andler|default|config|loader|action|middleware|proxy|application|app|register|activate|deactivate|upgrade|downgrade|onOpen|onEdit|onInstall|doGet|doPost|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|setUp|tearDown|__\w+|_+)$/;
/** Found by its name's ending, in the folder its framework looks in. */
const RE_FOUND_BY_KIND = /(?:Policy|Observer|Listener|Subscriber|Controller|Command|Provider|Factory|Seeder|Middleware|Job|Rule|Cast|Scope|Resource|Request|Event|Component|Widget|Module)$/;
/** … or in that folder. */
const RE_FOUND_IN = /(?:^|\/)(?:Console|Controllers?|Listeners?|Policies|Observers?|Providers?|Commands?|Jobs|Rules|Casts|Scopes|Middlewares?|Components|EventSubscribers?|(?:Message)?Handlers?|Livewire)\//;
/** `= listen(…)`, `= new X(…)`, `= a.b = …`: it runs, whoever reads the constant. */
const RE_VALUE_RUNS = /^\s*(?::[^=]{1,200})?=\s*(?:await\b|new\b|(?!async\b|function\b)[\w$.]+\s*(?:<[^()]{0,200}>)?\s*(?:\(|=[^=>]))/;

function definitions(r: Read): (Found & { offered: boolean })[] {
  const re = DEFINITIONS[r.lang];
  if (re === undefined) return [];
  const out: (Found & { offered: boolean })[] = [];
  let depth = 0;
  for (const [i, l] of r.lines.entries()) {
    const at = depth;
    for (const c of l.code) depth += c === '{' ? 1 : c === '}' ? -1 : 0;
    const m = l.literal || at !== 0 ? null : re.exec(l.code);
    const name = m?.[2];
    if (m === null || name === undefined || name.length < 3 || RE_CALLED_BY_NAME.test(name) || decorated(r, i)) continue;
    const rest = l.code.slice(m[0].length);
    if (/(?:let|const)\s+[\w$]+$/.test(m[0]) && (!/=/.test(rest) || RE_VALUE_RUNS.test(rest))) continue; // a declaration to come, a call
    const isClass = /\b(?:class|trait)\s+\w+$/.test(m[0]);
    if (isClass && r.lang === 'py' && /^\s*\(\s*(?!object\s*\)|\))/.test(rest)) continue;
    if (isClass && r.lang === 'php' && (RE_FOUND_BY_KIND.test(name) || RE_FOUND_IN.test(r.path) || /^\s*(?:extends|implements)\b/.test(rest) || /^\s*(?:extends|implements)\b/.test(r.lines[i + 1]?.code ?? ''))) continue;
    out.push({ rule: 'unused-name', line: i, what: name, offered: r.lang === 'js' ? (m[1] ?? '') !== '' : r.lang !== 'go' && !name.startsWith('_') });
  }
  return out;
}

/** Whether a decorator, an attribute or a tool's own mark is over line `i`, however many lines it takes. */
function decorated(r: Read, i: number): boolean {
  let open = 0;
  for (let k = i - 1; k >= 0 && i - k < 60; k--) {
    const raw = (r.raw[k] ?? '').trim();
    if (open === 0 && /^(?:@|#\[|\/\/export\s|\/\/go:)/.test(raw)) return true;
    for (const c of r.lines[k]?.code ?? '') open += ')]}'.includes(c) ? 1 : '([{'.includes(c) ? -1 : 0;
    if (open <= 0 && /^(?:@|#\[)/.test(raw)) return true;
    if (open < 0 || (open === 0 && (raw === '' || r.lines[k]?.substance === true))) return false;
  }
  return false;
}

// ---- comments ---------------------------------------------------------------

const RE_CODE: Partial<Record<Lang, RegExp>> = {
  py: /^\s*(?:def|class|if|for|while|elif|else|try|except|with)\b.*:\s*$|^\s*(?:return|import|from)\s+[\w.]+(?:\s+import\s.*)?$|^\s*[\w.]+\s*=\s*(?![A-Za-z]+(?:\s+[A-Za-z]+)+\s*$)\S|^\s*[\w.]+\(.*\)\s*$/,
  rb: /^\s*(?:def|if|unless|class|module|end|return)\b(?:\s+[\w.:@]+)?(?:\(.*\))?\s*$|^\s*@?\w+\s*=\s*\S|^\s*[\w.]+\(.*\)\s*$/,
};
/** Languages written without semicolons: a whole statement on the line. */
const RE_CODE_BARE = /^\s*(?:(?:const|let|var)\s+[\w${[][^=]*=\s*\S.*|(?:await\s+|go\s+|defer\s+)?[\w$]+(?:\.[\w$]+)*\(.*\)|[\w$.[\]]+(?:, ?\w+)*\s*(?:[-+*/|&]|:)?=(?!\s*[A-Za-z]+(?:\s+[A-Za-z]+)+\s*$)\s*[^=\s].*|return(?:\s+[\w$.]+(?:$|\s*[([.?&|+*/<>=!-].*)|\s*[({["'`!].*|))$/;
/** … of which one at least is more than a formula. */
const RE_NO_FORMULA = /^\s*(?:const|let|var|return|if|for|func|function|await|go|defer)\b|[\w\])]\(|:=|[{}]\s*$/;
const RE_CODE_ELSEWHERE = /(?:[\w)\]]\s*(?:[-+*/|&?]{0,2}=|=>)\s*\S|\w\(|\breturn\b|\bconst\b|\blet\b|\bimport\b|[$>]\w+|^\s*[})\]]).*(?:[;{}]|\)\s*,)\s*$|^\s*[})\]]+[;,)]*\s*$/;
/** A statement, where the rest may be the shape of some data. */
const RE_STATEMENT = /;\s*$|^\s*(?:const|let|var|return|if|for|while|function|import|export|await|class|public|private|def|with|try)\b|^\s*[\w.$>-]+\(.*\)\s*$|^\s*[\w.]+\s*=\s*\S/;
/** Words that say the code is there to be read: an example, what a tool writes, the formula the lines under it follow, a licence, C for Go. */
const RE_SHOWN = /@example|```|^\s*(?:\.{3}|…)\s*;?\s*$|\b(?:equivalent|equivalente|original|pseudo)\b|\be\.?g\.|\b(?:examples?|samples?)\b|\bexemplos?\b|\bejemplos?\b|\busage\b|\buso\b|\bcopyright\b|\blicen[sc]|\/\/\/|#include\b/im;
/** A file whose comments are the settings nobody turned on. */
const RE_SETTINGS = /\.config\.[cm]?[jt]s$|rc\.[cm]?js$|(?:^|\/)(?:[^/]*[-_])?(?:config|settings?|options?|conf)\.(?:py|php|rb)$|\.(?:example|sample|dist)\b[^/]*$/i;
const MAX_CODE_LINE = 400;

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

/** Go's comment over a declaration is its documentation. */
const isGoDoc = (r: Read, next: number): boolean => r.lang === 'go' && /^\s*(?:func|type|var|const|package|import)\b/.test(r.lines[next]?.code ?? '');

/** "if you want the old way back:" begins as Python does. */
const isSentence = (s: string): boolean => /^\s*(?:[A-Za-z',]+\s+){4,}[A-Za-z']+:\s*$/.test(s) && !/^\s*for\s+[\w, ]+\s+in\s/.test(s);

function commentedCode(r: Read): Found[] {
  if (RE_SETTINGS.test(r.path)) return [];
  const out: Found[] = [];
  const re = RE_CODE[r.lang] ?? RE_CODE_ELSEWHERE;
  for (let i = 0; i < r.lines.length; i++) {
    let block = blockComment(r, i);
    if (block === null) {
      block = [];
      for (let c = lineComment(r, i); c !== null; c = lineComment(r, i + block.length)) block.push(c);
    }
    if (block.length === 0) continue;
    const said = block.filter((s) => s.trim() !== '');
    const bare = (r.lang === 'js' || r.lang === 'go') && said.some((s) => RE_NO_FORMULA.test(s)) ? RE_CODE_BARE : null;
    const code = said.filter((s) => s.length <= MAX_CODE_LINE && (re.test(s) || bare?.test(s) === true));
    const before = r.raw[i - 1] ?? '';
    const first = said.findIndex((s) => re.test(s) && !isSentence(s));
    const shown = said.slice(0, Math.max(first, 0)).some((s) => /:\s*$/.test(s)) || // the words before it: "like this:"
      RE_SHOWN.test(before) || RE_SHOWN.test(block.join('\n')) || isGoDoc(r, i + block.length);
    if (code.length >= COMMENTED_MIN && code.length >= said.length * 0.6 && !shown && code.some((s) => RE_STATEMENT.test(s))) out.push({ rule: 'commented-out-code', line: i, what: String(said.length) });
    i += block.length - 1;
  }
  return out;
}

const RE_SMALL = /^(?:the|a|an|of|to|for|and|or|in|on|is|it|this|that|if|with|from|by|we|o|os|as|um|uma|de|do|da|dos|das|e|ou|em|no|na|para|se|com|por|el|la|los|las|un|una|y|en|con|del|al)$/;
/** An order, as a comment that says what the next line does begins. "Window events" is a title over a group of lines, and so may "Filter panel" or "Import types" be. */
const RE_ORDER = new RegExp(
  `^(?:${[
    'add|append|assign|build|calculate|call|check|clear|close|compute|convert|copy|create|declare|decrement|define|delete|execute|fetch|find|get|increment|init|initiali[sz]e|insert|instantiate|iterate|load|make|open|parse|pop|print|push|read|remove|render|reset|return|run|save|send|set|start|stop|update|validate|write'
      .split('|').map((v) => `${v}(?:e?s)?`).join('|'),
    'abr(?:e|ir)|adicionar?|apagar?|atualizar?|busca[r]?|calcular?|carregar?|chamar?|converter?|cria[r]?|defin(?:e|ir)|devolver?|envia[r]?|escrever?|fecha[r]?|guarda[r]?|incrementar?|iniciar?|inicializar?|ler?|limpar?|obt(?:er|[ée]m)|ordenar?|percorrer?|remover?|retornar?|valida[r]?|verificar?',
    'actualizar?|a[ñn]ad(?:e|ir)|borrar?|calcular?|cargar?|cerrar?|crea[r]?|enviar?|escrib(?:e|ir)|incrementar?|llamar?|lee[r]?|obtener|obtiene|recorrer?|eliminar?',
  ].join('|')})(?![\\p{L}\\d])`,
  'iu',
);
const VERBS = nameTable({ returns: 'return', sets: 'set', gets: 'get', creates: 'create', calls: 'call', adds: 'add', removes: 'remove', updates: 'update', checks: 'check', loops: 'for', iterates: 'for', increments: 'increment' });

/** An identifier or a sentence → its plain words: `userName` and "the user name" are both user, name. */
function plainWords(s: string): string[] {
  return (s.replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().match(/[\p{L}\d]+/gu) ?? []).map((w) => VERBS[w] ?? w);
}

function repeatingComments(r: Read): Found[] {
  const out: Found[] = [];
  for (let i = 0; i + 1 < r.lines.length; i++) {
    const said = lineComment(r, i);
    if (said === null || said.length > 100 || lineComment(r, i - 1) !== null || lineComment(r, i + 1) !== null) continue;
    const next = r.lines[i + 1];
    if (next === undefined || next.literal || next.code.trim() === '' || isGoDoc(r, i + 1)) continue;
    const all = plainWords(said);
    const words = all.filter((w) => !RE_SMALL.test(w));
    if (words.length < 2 || all.length > 8 || !RE_ORDER.test(said) || /[:=`"'?!]|\d|https?|todo|eslint|ts-|noqa|region/i.test(said)) continue;
    const code = new Set(plainWords(next.code));
    if (words.every((w) => code.has(w) || (w.endsWith('s') && code.has(w.slice(0, -1))))) out.push({ rule: 'comment-repeats-code', line: i, what: said.trim() });
  }
  return out;
}

const RE_RETHROW: Partial<Record<Lang, RegExp>> = {
  js: /\bcatch\s*\(\s*(\w+)[^)]{0,200}\)\s*\{\s*throw\s+\1\s*;?\s*\}(?!\s*finally)/g,
  php: /\bcatch\s*\([^)$]{0,300}(\$\w+)\s*\)\s*\{\s*throw\s+\1\s*;\s*\}(?!\s*(?:finally|catch))/g,
  jvm: /\bcatch\s*\([^)]{0,300}?\b(\w+)\s*\)\s*\{\s*throw\s+\1\s*;?\s*\}(?!\s*(?:finally|catch))/g,
  py: /^([ \t]*)except\b[^:\n]{0,200}?(?:\bas[ \t]+(\w+)[ \t]*)?:[ \t]*\n\1[ \t]+raise(?:[ \t]+\2)?[ \t]*$(?!\n(?:[ \t]*\n)*\1(?:except|else|finally)\b)/gm,
  cs: /\bcatch\s*(?:\([^)]{0,300}\)\s*)?\{\s*throw\s*;\s*\}(?!\s*(?:finally|catch))/g,
};
function uselessCatches(r: Read): Found[] {
  const re = RE_RETHROW[r.lang];
  if (re === undefined) return [];
  const code = codeOf(r, 0, r.lines.length);
  const at = lineCounter(code);
  return [...code.matchAll(re)]
    .map((m) => ({ rule: 'catch-only-rethrows' as const, line: at(m.index), what: '', last: at(m.index + m[0].length) }))
    .filter((f) => !r.lines.slice(f.line, f.last + 1).some((l) => l.comments.length > 0)) // a reason is written there
    .map(({ last: _, ...f }) => f);
}
