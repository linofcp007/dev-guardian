/**
 * Suppressions a change adds — the diff's second in-process pass, beside
 * `detect.ts` and under a name of its own ({@link SUPPRESSIONS_TOOL}), so a
 * reader of the verdict never takes one for a weakened test. A directive that
 * silences a linter, a type checker or one of the scanners dev-guardian runs
 * is read on the DIFF: one that was already there is the project's decision;
 * one this change adds, with no reason next to it, is a question for its
 * author — an agent copies the suppressions it finds, and one without a
 * reason teaches the next change to silence the same rule.
 *
 *   | rule                      | severity | an added directive, with no reason                 |
 *   | ------------------------- | -------- | -------------------------------------------------- |
 *   | scanner-suppression-added | medium   | a scanner's naming no rule: it hides every finding |
 *   |                           |          | of that scanner there, dev-guardian's gate's too   |
 *   | suppression-added         | medium   | a linter's for the whole file naming no rule       |
 *   |                           | low      | a linter's for the whole file naming its rules, or |
 *   |                           |          | for a line naming none                             |
 *
 * Every other added directive — one naming the rules it silences (which the
 * linters themselves ask for), or giving a reason — is counted on the pass's
 * reason line, never reported. Nothing is high: nothing here blocks at the
 * default `--fail-on high`.
 *
 * The directives are a closed table ({@link ROWS}), each read the way its
 * tool reads it: Semgrep honours a blank-led `nosem` anywhere on the line,
 * a string included, and — alone on the line above a finding, after
 * anything but a letter or a digit — `nosem` with no blank (`//nosemgrep`, a
 * block comment's, the word at a line's start), case-folded as Semgrep folds
 * it (by Unicode: U+017F reads as `s`; measured on 1.182 — a later Semgrep is
 * checked by the parity row); Bandit and gosec
 * read comments only, gosec one that STARTS with `#nosec` — and where the
 * lexer reads no Bandit directive on a line, `#`, Python's blanks and `nosec`
 * anywhere on it count too (3.22.0 review 1: Bandit's own pattern, its `\s`
 * Python's; a comment the lexer reads as string, a Python 3.12 f-string's
 * field's, too — louder only, never on a removed line) — and, where neither
 * finds one, the word anywhere on a line of a Python file whose first two
 * lines declare an encoding other than UTF-8 (3.23.0: Bandit decodes the file
 * by it, this pass reads UTF-8, {@link declaresOtherEncoding}); gitleaks reads
 * its allow directive anywhere on the line; ESLint reads its file-wide form in a
 * block comment only. A comment that ends at a lone CR, U+2028, U+2029 or NEL
 * ends there too: {@link inPieces} reads each piece after one as a line of its
 * own, a reading added to the line's own. A reason is three letters in a row: after the
 * directive and its arguments in the same comment (the tool's own field —
 * `-- why`, `reason = "why"`, `Justification = "why"` — or free text; for
 * Semgrep's and gitleaks' rows, where the lexer placed no comment around the
 * directive, the one a comment marker directly before it opens), or in
 * a whole-line comment directly above that is not itself a directive (nor
 * the file's shebang or a line-1/2 coding or magic comment). The
 * reason is never judged, and a doubt never is: a line inside a multi-line
 * string, template, raw string or heredoc an earlier line opened is not read
 * (but by Semgrep's and gitleaks' rows, whose tools read it too), a line
 * above that is one counts as a reason, and a directive naming nothing in a
 * block comment that runs on past its line (its arguments may be on the
 * next) is counted as naming its rules.
 *
 * A removed directive carries one added one with the same text (a moved
 * block, an edited line that kept its directive, a file moved without
 * `git mv`): that one is not new — nothing here reports it, but a Semgrep or
 * gitleaks one is handed on (3.22.0) with its file's new code: what it hides
 * counts there (`hiddenByDirective.ts`). Files under `NOT_TESTS` (fixtures,
 * `testdata`, snapshots) are not read; `@ts-expect-error` in a test file
 * asserts a compile error, and is not one.
 *
 * Pure: the change's files in, findings and counts out (`gitChanges.ts`
 * reads them). `PICKAXE_ERE` is the rows' tokens for `git diff -G`, which
 * lists the files whose added or removed lines hold one: every row's match
 * holds one of its tokens, and a token is a literal, a bracket class, an
 * optional `!` or a group of literal alternatives — read the same by git's
 * POSIX ERE and V8.
 */

import { makeFinding } from '../runners/scannerParsers/index.js';
import type { Finding, Severity } from '../types.js';
import { isTestFile, LINE_ENDS_BESIDES_LF, NOT_TESTS, type DiffLine } from './detect.js';
import { nameTable } from '../platform/nameTable.js';

/** The `tool` of every finding here, and the pass's `tools_run` name. */
export const SUPPRESSIONS_TOOL = 'guardian-suppressions';

/** The languages whose directives are read (`html`: a Vue or Svelte file, whose template has HTML comments). */
export type SuppressionLang = 'js' | 'html' | 'py' | 'go' | 'rs' | 'jvm' | 'cs' | 'php' | 'rb' | 'sh' | 'c' | 'tf' | 'yaml' | 'docker';

/** A file's suppression language by its name, or null (not read). */
export function suppressionLanguageOf(path: string): SuppressionLang | null {
  const name = path.slice(path.lastIndexOf('/') + 1);
  if (/^(?:Dockerfile|Containerfile)(?:\..+)?$/i.test(name) || /\.dockerfile$/i.test(name)) return 'docker';
  const ext = /\.([A-Za-z0-9+]+)$/.exec(name)?.[1]?.toLowerCase();
  switch (ext) {
    case 'js':
    case 'jsx':
    case 'mjs':
    case 'cjs':
    case 'ts':
    case 'tsx':
    case 'mts':
    case 'cts':
      return 'js';
    case 'vue':
    case 'svelte':
      return 'html';
    case 'py':
    case 'pyi':
      return 'py';
    case 'go':
      return 'go';
    case 'rs':
      return 'rs';
    case 'java':
    case 'kt':
    case 'kts':
    case 'groovy':
    case 'scala':
      return 'jvm';
    case 'cs':
      return 'cs';
    case 'php':
      return 'php';
    case 'rb':
      return 'rb';
    case 'sh':
    case 'bash':
    case 'zsh':
      return 'sh';
    case 'c':
    case 'cc':
    case 'cpp':
    case 'cxx':
    case 'c++':
    case 'h':
    case 'hh':
    case 'hpp':
    case 'hxx':
      return 'c';
    case 'tf':
    case 'hcl':
      return 'tf';
    case 'yml':
    case 'yaml':
      return 'yaml';
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// The lexer: what of each line is code, a comment or a string, with the state
// the lines above leave (a block comment, a string that runs on, a heredoc).
// ---------------------------------------------------------------------------

interface Lexer {
  /** Line comment markers. */
  line: readonly string[];
  /** Block comments: opener, closer. */
  block: ReadonlyArray<readonly [string, string]>;
  /** Quote characters. */
  quotes: string;
  /** Of those, the ones whose strings may run on past their line (a template, a Go raw string, a shell string). */
  spans: string;
  /** Of those, the ones with no backslash escape inside (Go's raw string, a shell or YAML single quote). */
  noEscape: string;
  /** Triple-quoted strings (Python's, Java's text blocks, C#'s raw strings): they run on. */
  triple: readonly string[];
  /** Where `#` starts a comment, when it is a marker: anywhere, only at the line's start or after a blank, only first on the line, or never as `#[` (PHP's attribute). */
  hash?: 'anywhere' | 'afterBlank' | 'lineStart' | 'notBracket';
  heredoc?: 'sh' | 'rb' | 'php' | 'tf';
  /** Rust: `r#"…"#` raw strings, `'x'` a character where a lone `'` is a lifetime. */
  rust?: true;
  /** C++'s `R"delim(…)delim"`. */
  cppRaw?: true;
  /** C#'s `@"…"` verbatim strings, which run on (`""` is a quote inside). */
  verbatim?: true;
  /** Ruby's `=begin` … `=end`. */
  rubyDoc?: true;
}

const C_BLOCK = [['/*', '*/']] as const;
const BACKTICK = String.fromCharCode(96);

const LEXERS: Readonly<Record<SuppressionLang, Lexer>> = {
  js: { line: ['//'], block: C_BLOCK, quotes: `'"${BACKTICK}`, spans: BACKTICK, noEscape: '', triple: [] },
  html: { line: ['//'], block: [['/*', '*/'], ['<!--', '-->']], quotes: `'"${BACKTICK}`, spans: BACKTICK, noEscape: '', triple: [] },
  py: { line: ['#'], block: [], quotes: `'"`, spans: '', noEscape: '', triple: ['"""', "'''"], hash: 'anywhere' },
  go: { line: ['//'], block: C_BLOCK, quotes: `'"${BACKTICK}`, spans: BACKTICK, noEscape: BACKTICK, triple: [] },
  rs: { line: ['//'], block: C_BLOCK, quotes: '"', spans: '"', noEscape: '', triple: [], rust: true },
  jvm: { line: ['//'], block: C_BLOCK, quotes: `'"`, spans: '', noEscape: '', triple: ['"""'] },
  cs: { line: ['//'], block: C_BLOCK, quotes: `'"`, spans: '', noEscape: '', triple: ['"""'], verbatim: true },
  php: { line: ['//', '#'], block: C_BLOCK, quotes: `'"`, spans: `'"`, noEscape: '', triple: [], hash: 'notBracket', heredoc: 'php' },
  rb: { line: ['#'], block: [], quotes: `'"`, spans: `'"`, noEscape: '', triple: [], hash: 'anywhere', heredoc: 'rb', rubyDoc: true },
  sh: { line: ['#'], block: [], quotes: `'"`, spans: `'"`, noEscape: "'", triple: [], hash: 'afterBlank', heredoc: 'sh' },
  c: { line: ['//'], block: C_BLOCK, quotes: `'"`, spans: '', noEscape: '', triple: [], cppRaw: true },
  tf: { line: ['#', '//'], block: C_BLOCK, quotes: '"', spans: '', noEscape: '', triple: [], hash: 'anywhere', heredoc: 'tf' },
  yaml: { line: ['#'], block: [], quotes: `'"`, spans: '', noEscape: "'", triple: [], hash: 'afterBlank' },
  docker: { line: ['#'], block: [], quotes: '', spans: '', noEscape: '', triple: [], hash: 'lineStart', heredoc: 'sh' },
};

type State =
  | { k: 'code' }
  | { k: 'block'; close: string }
  /** A string open past its line: `close` ends it (`"`, a backtick, `"""`). */
  | { k: 'quote'; close: string; esc: boolean }
  /** A raw string, no escapes: Rust's `"#…`, C++'s `)delim"`. */
  | { k: 'raw'; close: string }
  | { k: 'verbatim' }
  | { k: 'heredoc'; id: string; end: 'exact' | 'tabs' | 'indented' | 'php' }
  | { k: 'rubyDoc' };

const CODE: State = { k: 'code' };

/** Where a comment sits on its line. */
interface CommentPart {
  /** Where its text starts (just after the marker) and ends (before a closer on the line, else the line's end). */
  start: number;
  end: number;
  marker: string;
  /** The line continues a block comment an earlier line opened. */
  cont: boolean;
  /** A block comment that runs on past this line. */
  unclosed: boolean;
}

/** One line as the lexer read it. */
export interface LineRead {
  /** The line starts inside a string, a template or a heredoc an earlier line opened: nothing on it is code or a comment. */
  literal: boolean;
  comments: CommentPart[];
  /** The line, every comment and string blanked, at the same positions. */
  code: string;
  /** Code or a string on it — not only blanks and comments. */
  substance: boolean;
}

function literalLine(line: string): LineRead {
  return { literal: true, comments: [], code: ' '.repeat(line.length), substance: true };
}

const HEREDOC: Readonly<Record<NonNullable<Lexer['heredoc']>, RegExp>> = {
  // `<<EOF`, `<<-EOF`, `<<'EOF'` — never `<<<` (a here-string).
  sh: /<<(-?)[ \t]*(['"]?)([A-Za-z_][\w-]*)\2/y,
  rb: /<<([~-]?)(['"]?)([A-Za-z_]\w*)\2/y,
  php: /<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1/y,
  tf: /<<(-?)([A-Za-z_]\w*)/y,
};

/** A heredoc opening at `i`: its length and the state its body is read in. */
function heredocAt(line: string, i: number, kind: NonNullable<Lexer['heredoc']>): { length: number; state: State } | null {
  if (kind === 'sh' && line.startsWith('<<<', i)) return null;
  const re = HEREDOC[kind];
  re.lastIndex = i;
  const m = re.exec(line);
  if (m === null) return null;
  if (kind === 'php') return { length: m[0].length, state: { k: 'heredoc', id: m[2] ?? '', end: 'php' } };
  if (kind === 'rb') return { length: m[0].length, state: { k: 'heredoc', id: m[3] ?? '', end: m[1] === '' ? 'exact' : 'indented' } };
  if (kind === 'tf') return { length: m[0].length, state: { k: 'heredoc', id: m[2] ?? '', end: 'indented' } };
  return { length: m[0].length, state: { k: 'heredoc', id: m[3] ?? '', end: m[1] === '-' ? 'tabs' : 'exact' } };
}

function heredocEnds(line: string, st: { id: string; end: 'exact' | 'tabs' | 'indented' | 'php' }): boolean {
  switch (st.end) {
    case 'exact':
      return line === st.id;
    case 'tabs':
      return line.replace(/^\t+/, '') === st.id;
    case 'indented':
      return line.trim() === st.id;
    case 'php': {
      const t = line.trimStart();
      return t.startsWith(st.id) && !/^\w/.test(t.slice(st.id.length));
    }
  }
}

const RUST_RAW = /b?r(#*)"/y;
const RUST_CHAR = /'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'/y;
const CPP_RAW = /(?:u8|[uUL])?R"([^()\\\s]{0,16})\(/y;
const WORD_BEFORE = /\w/;

/** A string opening at `i`: how far its opener reaches and the state inside (a Rust character literal is skipped whole). */
function stringAt(line: string, i: number, lex: Lexer): { skip: number; state: State } | null {
  for (const t of lex.triple) if (line.startsWith(t, i)) return { skip: t.length, state: { k: 'quote', close: t, esc: true } };
  const free = i === 0 || !WORD_BEFORE.test(line.charAt(i - 1));
  if (lex.verbatim === true) {
    const v = line.startsWith('@"', i) ? 2 : line.startsWith('$@"', i) || line.startsWith('@$"', i) ? 3 : 0;
    if (v > 0) return { skip: v, state: { k: 'verbatim' } };
  }
  if (lex.rust === true && free) {
    RUST_RAW.lastIndex = i;
    const m = RUST_RAW.exec(line);
    if (m !== null) return { skip: m[0].length, state: { k: 'raw', close: `"${m[1] ?? ''}` } };
  }
  if (lex.cppRaw === true && free) {
    CPP_RAW.lastIndex = i;
    const m = CPP_RAW.exec(line);
    if (m !== null) return { skip: m[0].length, state: { k: 'raw', close: `)${m[1] ?? ''}"` } };
  }
  const ch = line.charAt(i);
  if (lex.rust === true && ch === "'") {
    RUST_CHAR.lastIndex = i;
    const m = RUST_CHAR.exec(line);
    // A character literal is skipped whole; a lone `'` is a lifetime, plain code.
    return m !== null ? { skip: m[0].length, state: CODE } : null;
  }
  if (lex.quotes.includes(ch)) return { skip: 1, state: { k: 'quote', close: ch, esc: !lex.noEscape.includes(ch) } };
  return null;
}

/** Where the string `st` ends on the line from `i`: the index just past its closer, or -1. */
function stringEnd(line: string, i: number, st: State): number {
  if (st.k === 'raw') {
    const at = line.indexOf(st.close, i);
    return at < 0 ? -1 : at + st.close.length;
  }
  if (st.k === 'verbatim') {
    for (let j = i; j < line.length; j += 1) {
      if (line.charAt(j) !== '"') continue;
      if (line.charAt(j + 1) === '"') {
        j += 1;
        continue;
      }
      return j + 1;
    }
    return -1;
  }
  if (st.k !== 'quote') return i;
  for (let j = i; j < line.length; j += 1) {
    if (st.esc && line.charAt(j) === '\\') {
      j += 1;
      continue;
    }
    if (line.startsWith(st.close, j)) return j + st.close.length;
  }
  return -1;
}

/** The line comment marker at `i`, if one starts there. */
function lineMarkerAt(line: string, i: number, lex: Lexer): string | null {
  for (const m of lex.line) {
    if (!line.startsWith(m, i)) continue;
    if (m !== '#') return m;
    switch (lex.hash) {
      case 'afterBlank':
        if (i === 0 || /\s/.test(line.charAt(i - 1))) return m;
        break;
      case 'lineStart':
        // (`trim` stops at the first non-blank from either end: linear however many `#` the line holds — timed.)
        if (line.slice(0, i).trim() === '') return m;
        break;
      case 'notBracket':
        if (line.charAt(i + 1) !== '[') return m;
        break;
      default:
        return m;
    }
  }
  return null;
}

/** Whether a string state runs on to the next line (a template, a raw or triple-quoted string, a multi-line string). */
function runsOn(st: State, lex: Lexer): boolean {
  if (st.k === 'raw' || st.k === 'verbatim' || st.k === 'block') return true;
  if (st.k !== 'quote') return false;
  return st.close.length > 1 || lex.spans.includes(st.close);
}

/** The characters that can start a marker, a string or a heredoc in `lex`'s language: code between them is copied whole. */
function specialOf(lex: Lexer): RegExp {
  const chars = new Set<string>([...lex.quotes]);
  for (const m of lex.line) chars.add(m.charAt(0));
  for (const [open] of lex.block) chars.add(open.charAt(0));
  for (const t of lex.triple) chars.add(t.charAt(0));
  if (lex.heredoc !== undefined) chars.add('<');
  if (lex.verbatim === true) for (const c of '@$') chars.add(c);
  if (lex.rust === true) for (const c of "br'") chars.add(c);
  if (lex.cppRaw === true) for (const c of 'uULR') chars.add(c);
  return new RegExp(`[${[...chars].map((c) => c.replace(/[^A-Za-z0-9]/, '\\$&')).join('')}]`, 'g');
}

const SPECIAL = new Map<Lexer, RegExp>(Object.values(LEXERS).map((lex) => [lex, specialOf(lex)]));
const NOT_BLANK = /\S/;

function readLine(line: string, lex: Lexer, start: State): { read: LineRead; next: State } {
  if (start.k === 'heredoc') return { read: literalLine(line), next: heredocEnds(line, start) ? CODE : start };
  if (start.k === 'rubyDoc') return { read: literalLine(line), next: /^=end(?!\w)/.test(line) ? CODE : start };
  if (lex.rubyDoc === true && start.k === 'code' && /^=begin(?!\w)/.test(line)) return { read: literalLine(line), next: { k: 'rubyDoc' } };
  const n = line.length;
  let code = '';
  const blank = (count: number): void => {
    code += ' '.repeat(count);
  };
  const special = SPECIAL.get(lex) ?? /[^]/g;
  const comments: CommentPart[] = [];
  const literal = start.k !== 'code' && start.k !== 'block';
  let substance = literal;
  let st: State = start;
  let doc: State | null = null;
  let i = 0;
  if (st.k === 'block') {
    const close = line.indexOf(st.close);
    comments.push({ start: 0, end: close < 0 ? n : close, marker: st.close, cont: true, unclosed: close < 0 });
    if (close < 0) return { read: { literal: false, comments, code: ' '.repeat(n), substance: false }, next: st };
    blank(close + st.close.length);
    i = close + st.close.length;
    st = CODE;
  }
  while (i < n) {
    if (st.k !== 'code') {
      const end = stringEnd(line, i, st);
      if (end < 0) {
        blank(n - i);
        i = n;
        break;
      }
      blank(end - i);
      i = end;
      st = CODE;
      continue;
    }
    // Plain code up to the next character that can start something: copied whole.
    special.lastIndex = i;
    const next = special.exec(line);
    const stop = next === null ? n : next.index;
    if (stop > i) {
      const run = line.slice(i, stop);
      code += run;
      if (!substance && NOT_BLANK.test(run)) substance = true;
      i = stop;
      continue;
    }
    const lc = lineMarkerAt(line, i, lex);
    if (lc !== null) {
      comments.push({ start: i + lc.length, end: n, marker: lc, cont: false, unclosed: false });
      blank(n - i);
      i = n;
      break;
    }
    const bc = lex.block.find(([open]) => line.startsWith(open, i));
    if (bc !== undefined) {
      const [open, close] = bc;
      const from = i + open.length;
      const at = line.indexOf(close, from);
      comments.push({ start: from, end: at < 0 ? n : at, marker: open, cont: false, unclosed: at < 0 });
      if (at < 0) {
        blank(n - i);
        st = { k: 'block', close };
        i = n;
        break;
      }
      blank(at + close.length - i);
      i = at + close.length;
      continue;
    }
    if (lex.heredoc !== undefined && doc === null) {
      const h = heredocAt(line, i, lex.heredoc);
      if (h !== null) {
        code += line.slice(i, i + h.length);
        doc = h.state;
        substance = true;
        i += h.length;
        continue;
      }
    }
    const s = stringAt(line, i, lex);
    if (s !== null) {
      blank(s.skip);
      substance = true;
      i += s.skip;
      st = s.state;
      continue;
    }
    // A special character that starts nothing here (a `/` that is no comment, a lifetime's `'`): code.
    code += line.charAt(i);
    substance = true;
    i += 1;
  }
  // A one-line string still open at the end closes with it (nothing after its quote was read); one that runs on carries.
  let next: State = runsOn(st, lex) ? st : CODE;
  if (doc !== null && next.k === 'code') next = doc;
  return { read: { literal, comments, code, substance }, next };
}

/** Every line of `text` as the lexer of `lang` reads it, in order. */
export function readLines(text: string, lang: SuppressionLang): LineRead[] {
  const lex = LEXERS[lang];
  const out: LineRead[] = [];
  let state: State = CODE;
  for (const raw of text.split('\n')) {
    const r = readLine(raw.endsWith('\r') ? raw.slice(0, -1) : raw, lex, state);
    out.push(r.read);
    state = r.next;
  }
  return out;
}

// ---------------------------------------------------------------------------
// The directives: a closed table, each row read the way its tool reads it.
// ---------------------------------------------------------------------------

/**
 * Where a row is read: `line` anywhere on the raw line, strings and literal
 * lines included (Semgrep, gitleaks); `start` at the start of a comment's
 * text; `segment` there or after any later `#` in the comment (Python's
 * `# type: ignore  # noqa`); `inside` anywhere in a comment; `code` in the
 * line's code, strings and comments blanked (an attribute, an annotation, a
 * pragma).
 */
type At = 'line' | 'start' | 'segment' | 'inside' | 'code';

/**
 * `leading`: the whole file before the file's first code, else the line; `leading-only`: nothing after code
 * (TypeScript reads `@ts-nocheck` only there). `leading-bare`: an own-line form whose region runs on (Pylint,
 * RuboCop, ShellCheck), the whole file when it names no rule before the file's first code, else the line;
 * `package-bare`: golangci-lint's, the whole file when it names no rule in the comment group the file's
 * `package` clause carries ({@link packageDocOf}), else the line. Anywhere else the region is not certain by
 * syntax, and a named form stays counted as every rule-naming line form is.
 */
type Scope = 'line' | 'file' | 'leading' | 'leading-only' | 'leading-bare' | 'package-bare';

interface Row {
  id: string;
  /** The tool that reads it, for the finding's text. */
  reader: string;
  cls: 'lint' | 'scanner';
  langs: readonly SuppressionLang[];
  at: At;
  /**
   * The directive and its arguments, never anchored (`start` / `segment`
   * rows are tried where the comment's text begins). Named groups: `names`
   * (the rules it names — no word, or only `all` for an `allNames` row, is
   * every rule), `file` / `line` (the scope it takes over `scope`).
   */
  re: RegExp;
  /**
   * A `line` row's second reading, anchored at the line's start with the directive after its `lead` group (Semgrep's
   * line above a finding): tried on a raw line where `re` makes no hit — a git line, never a piece of one
   * ({@link SuppressionLine.piece}) — so a line still gives one hit per row. Its match holds a token too.
   */
  above?: RegExp;
  /**
   * A comment row's second reading (Bandit's, 3.22.0 review 1): the directive after its `lead` group anywhere on the raw
   * line — strings and a line inside a multi-line literal too — tried where the row's comment reading makes no hit on
   * the line, so a line still gives one hit per row and every hit that reading makes stays as it is. Louder only: a
   * removed line is read without it ({@link countRemoved}), so it carries no added directive. Its match holds a token.
   */
  wide?: RegExp;
  /**
   * {@link wide}'s own second reading, in a file that declares an encoding other than UTF-8 (Bandit's, 3.23.0,
   * {@link declaresOtherEncoding}): tried where `wide` finds none on the line, so every hit of the two readings before
   * it stays as it is.
   */
  wideDeclared?: RegExp;
  scope: Scope;
  /** Its grammar always names what it silences (`#[allow(…)]`, `trivy:ignore:<id>`). */
  named?: true;
  /** `all` as its names is every rule (Pylint, golangci-lint, RuboCop, ShellCheck). */
  allNames?: true;
  /** Only in these comment markers (ESLint's file-wide form: a block comment). */
  markers?: readonly string[];
  /** A leading `*` or `/` before it in the comment is fine (TypeScript reads `/// @ts-ignore`, `/** @ts-ignore *\/`). */
  gutter?: true;
  /** Read on a line inside a block comment (a PHP docblock's tags). */
  inBlock?: true;
  /** The tool's own reason field, read from the directive to the next one on the line (`reason = "…"`). */
  field?: RegExp;
  /** More of the match: `skip` it (not this directive after all), or say it names what it silences. */
  check?: (g: Readonly<Record<string, string | undefined>>, rest: string) => { skip?: boolean; names?: boolean };
  /** The directive in the finding's text. */
  label: string | ((g: Readonly<Record<string, string | undefined>>) => string);
  /** The tool's own form with a reason, for the message. */
  form: string;
  /** A scanner row: what it hides. */
  hides?: string;
  /** The `git diff -G` tokens: every match of `re` holds one. */
  tokens: readonly string[];
}

const TAB = String.fromCharCode(9);
/** A token's blank: a space or a tab, any number — one bracket class git's ERE and V8 read alike. */
const SP = `[ ${TAB}]*`;

const ALL_LANGS: readonly SuppressionLang[] = ['js', 'html', 'py', 'go', 'rs', 'jvm', 'cs', 'php', 'rb', 'sh', 'c', 'tf', 'yaml', 'docker'];
const JS: readonly SuppressionLang[] = ['js', 'html'];
const IAC: readonly SuppressionLang[] = ['tf', 'yaml', 'docker'];

/** A rule list after a blank: `rule`, `@scope/rule`, `plugin/rule`, comma-separated (a `--` alone names no rule: no word). */
const RULE_LIST = String.raw`[ \t]+[@\w./-]+(?:[ \t]*,[ \t]*[@\w./-]+)*`;
/** flake8 / Ruff codes: `E501`, `W291,E402`. */
const CODES = String.raw`[a-z]+\d+(?:[\s,]+[a-z]+\d+)*`;

/**
 * The two directives their tools read anywhere on a line — this file's lines
 * too, so written literally they would be real ones on dev-guardian's own
 * branches (Semgrep's inline one needs the blank before it, its one on the
 * line above does not): built.
 */
const SEMGREP_SHORT = ['no', 'sem'].join('');
const GITLEAKS_ALLOW = ['gitleaks', 'allow'].join(':');

/** U+017F, LATIN SMALL LETTER LONG S — built, never written: Unicode's case fold reads it as `s`. */
const LONG_S = String.fromCharCode(0x17f);

/**
 * Semgrep's word as its own regexes read it (`semgrep-core` 1.182, PCRE2 with UTF and CASELESS; Python's `re.I` on a
 * `str` before it): `nosem` or `nosemgrep`, case-folded by Unicode — every regex built from it takes
 * {@link SEMGREP_FLAGS}, so U+017F reads as `s`, and U+017F or the Kelvin sign (U+212A) is a letter `[^a-zA-Z0-9]`
 * does not let through, as there.
 */
const SEMGREP_WORD = `${SEMGREP_SHORT}(?:grep)?`;
const SEMGREP_FLAGS = 'iu';
/** The rule ids a Semgrep directive names: `:` or `=`, then ids — read up to a `--`, so the reason after it stays one. */
const SEMGREP_NAMES = String.raw`(?<names>[:=]\s?[^,\s-][^,\s]*(?:[,\s]+[^,\s-][^,\s]*)*)?`;
/**
 * Semgrep's reading of the line ABOVE a finding (`semgrep-core` 1.182: `^[^a-zA-Z0-9]* *nosem(?:grep)?` and the ids):
 * no ASCII letter or digit — nor a character Unicode folds to one — before the word on its line, and no blank needed.
 * Its match runs from the line's start; the hit starts at the word, after `lead`.
 */
const SEMGREP_ABOVE = new RegExp(`^(?<lead>[^a-zA-Z0-9]*)${SEMGREP_WORD}${SEMGREP_NAMES}`, SEMGREP_FLAGS);
/**
 * The word's `git diff -G` token: each letter as Unicode folds it ({@link LONG_S} for `s`) — a group of literal
 * alternatives, as git's ERE reads bytes, and a bracket class holding U+017F matches one of its two (it lists no file).
 */
const SEMGREP_TOKEN = `[Nn][Oo]([Ss]|${LONG_S})[Ee][Mm]`;

/** Bandit's directive and its test ids or names (up to the next `#`), as the row reads it after a comment's blanks. */
const BANDIT_NOSEC = /nosec:?[ \t]*(?<names>(?:[Bb]\d+|[a-z\d]+(?:_[a-z\d]+)+)(?:[ \t,]+(?:[Bb]\d+|[a-z\d]+(?:_[a-z\d]+)+))*)?/;
/**
 * Python's blank, as Bandit's `NOSEC_COMMENT` (`#\s*nosec`, searched in each comment token) reads its `\s`: JavaScript's
 * `\s` (U+FEFF too, which Python's has not: louder) and U+001C to U+001F and NEL, which Python's has (measured on Bandit
 * 1.9.4: `#<NBSP>nosec`, `#<FF>nosec`, `#<U+3000>nosec`, `#<U+001C>nosec` hide the finding).
 */
const PY_BLANK = /[\s\x1c-\x1f\x85]/.source;
/** {@link BANDIT_NOSEC} after `#` and Python's blanks, anywhere on a line: the row's {@link Row.wide} reading. */
const BANDIT_WIDE = new RegExp(`(?<lead>#${PY_BLANK}*)${BANDIT_NOSEC.source}`);
/**
 * {@link BANDIT_NOSEC} anywhere on a line: the row's {@link Row.wideDeclared} reading — no decoder, as a file's text in
 * another encoding can hold a blank this pass does not read as one, and no table of encodings is Python's. Not after two
 * letters (`nanosecond`): no Python codec writes a blank that ends in two (measured on each one's).
 */
const BANDIT_WORD = new RegExp(`(?<![A-Za-z]{2})${BANDIT_NOSEC.source}`);

/**
 * The scanners whose directives dev-guardian can undo (3.21.0, `testintegrity/hiddenByDirective.ts`), by their row's
 * id: Semgrep's, gitleaks' and (3.22.0) Bandit's — each scanner has an off switch for its own (`--disable-nosem`,
 * `--ignore-gitleaks-allow`, `--ignore-nosec`). gosec's is not undone (its bare one stays this pass's medium).
 */
export type ScannerDirectiveKind = 'semgrep' | 'gitleaks' | 'bandit';
const RESTORABLE: Readonly<Record<string, ScannerDirectiveKind>> = nameTable({ ['nosemgrep']: 'semgrep', ['gitleaks-allow']: 'gitleaks', ['bandit-nosec']: 'bandit' });

const ROWS: readonly Row[] = [
  // ---- the scanners dev-guardian runs: hidden from its own scans and gate
  {
    id: 'nosemgrep',
    reader: 'Semgrep',
    cls: 'scanner',
    langs: ALL_LANGS,
    at: 'line',
    // Semgrep's own two readings: inline, a blank, then `nosem` or `nosemgrep` in any case; on the line above a finding,
    // the word after anything but a letter or a digit ({@link SEMGREP_ABOVE}). `:` or `=` and ids name the rules (read
    // here up to a `--`, so the reason after the documented `nosemgrep: <id> -- <reason>` stays one).
    re: new RegExp(` ${SEMGREP_WORD}${SEMGREP_NAMES}`, SEMGREP_FLAGS),
    above: SEMGREP_ABOVE,
    scope: 'line',
    label: 'nosemgrep',
    form: '`nosemgrep: <rule-id> -- <reason>`',
    hides: "Semgrep's findings on this line (and on the next one when no letter or digit comes before it on its line)",
    tokens: [SEMGREP_TOKEN],
  },
  {
    id: 'bandit-nosec',
    reader: 'Bandit',
    cls: 'scanner',
    langs: ['py'],
    at: 'segment',
    // Bandit's own reading (a real comment, `#` then blanks then nosec): its test ids or names up to the next `#`; where
    // that finds none on the line, `#`, Python's blanks and nosec anywhere on it (3.22.0 review 1, {@link BANDIT_WIDE});
    // and the word anywhere on it in a file that declares another encoding than UTF-8 (3.23.0, {@link BANDIT_WORD}).
    re: BANDIT_NOSEC,
    wide: BANDIT_WIDE,
    wideDeclared: BANDIT_WORD,
    scope: 'line',
    label: '# nosec',
    form: '`# nosec B602  # <reason>`',
    hides: "Bandit's findings on this line",
    tokens: ['nosec'],
  },
  {
    id: 'gosec-nosec',
    reader: 'gosec',
    cls: 'scanner',
    langs: ['go'],
    at: 'start',
    // gosec's own reading: a comment whose text starts with #nosec; its G-ids name the rules, `--` starts the justification.
    re: /#nosec(?<names>(?:[ \t,]*G\d{3})+)?/,
    scope: 'line',
    label: '#nosec',
    form: '`#nosec G304 -- <reason>`',
    hides: "gosec's findings on this line",
    tokens: ['nosec'],
  },
  {
    id: 'gitleaks-allow',
    reader: 'gitleaks',
    cls: 'scanner',
    langs: ALL_LANGS,
    at: 'line',
    // gitleaks reads its allow directive anywhere on the line: this is its name, with no secret.
    re: new RegExp(GITLEAKS_ALLOW),
    scope: 'line',
    label: GITLEAKS_ALLOW,
    form: `${BACKTICK}${GITLEAKS_ALLOW}${BACKTICK} and the reason after it`,
    hides: "gitleaks' findings on this line",
    tokens: [GITLEAKS_ALLOW],
  },
  {
    id: 'trivy-ignore',
    reader: 'Trivy',
    cls: 'scanner',
    langs: IAC,
    at: 'start',
    // Its expiry (`:exp:<date>`) and workspace (`:ws:<name>`) are the directive's own, never a reason.
    re: /(?:trivy|tfsec):ignore:(?<names>[\w*.-]+)(?::(?:exp:\d{4}-\d{2}-\d{2}|ws:[\w-]+))*/,
    scope: 'line',
    // `*` names no check: Trivy then reports none here.
    check: (g) => ({ names: g['names'] !== '*' }),
    label: 'trivy:ignore',
    form: '`trivy:ignore:<id>` and a comment saying why',
    hides: "Trivy's findings of every check here",
    tokens: ['trivy:ignore:', 'tfsec:ignore:'],
  },
  {
    id: 'zizmor-ignore',
    reader: 'zizmor',
    cls: 'scanner',
    langs: ['yaml'],
    at: 'start',
    re: /zizmor:[ \t]*ignore\[(?<names>[^\]\n]*)\]/,
    scope: 'line',
    named: true,
    label: 'zizmor: ignore',
    form: '`# zizmor: ignore[<rule>]` and a comment saying why',
    hides: "zizmor's finding of that rule here",
    tokens: ['zizmor:'],
  },
  {
    id: 'hadolint-ignore',
    reader: 'hadolint',
    cls: 'scanner',
    langs: ['docker'],
    at: 'start',
    re: /hadolint[ \t]+(?:global[ \t]+)?ignore=(?<names>[\w,]+)/,
    scope: 'line',
    named: true,
    label: 'hadolint ignore',
    form: '`# hadolint ignore=<rule>` and a comment saying why',
    hides: "hadolint's finding of that rule here",
    tokens: ['hadolint'],
  },
  {
    id: 'cppcheck-suppress',
    reader: 'cppcheck',
    cls: 'scanner',
    langs: ['c'],
    at: 'start',
    re: /cppcheck-suppress(?:-file|-begin|-macro)?(?:[ \t]+|\[)(?<names>[\w,-]+)/,
    scope: 'line',
    named: true,
    label: 'cppcheck-suppress',
    form: '`// cppcheck-suppress <id>` and a comment saying why',
    hides: "cppcheck's finding of that id here",
    tokens: ['cppcheck-suppress'],
  },
  {
    id: 'spotbugs',
    reader: 'SpotBugs',
    cls: 'scanner',
    langs: ['jvm'],
    at: 'code',
    re: /(?<![\w$.])@(?:edu\.umd\.cs\.findbugs\.annotations\.)?SuppressF[Bb]Warnings\b(?:[ \t]*\((?<names>[^)\n]*)(?<close>\))?)?/,
    scope: 'line',
    field: /\bjustification[ \t]*=[ \t]*"[^"\n]*\p{L}{3}/u,
    // An argument (a pattern, a justification) or one running on to the next line: not the bare form.
    check: (g) => ({ names: g['names'] !== undefined && (g['names'].trim() !== '' || g['close'] === undefined) }),
    label: '@SuppressFBWarnings',
    form: '`@SuppressFBWarnings(value = "<pattern>", justification = "<reason>")`',
    hides: "SpotBugs' (and FindSecBugs') findings on the element it annotates",
    tokens: ['Suppress'],
  },
  {
    id: 'cs-pragma-warning',
    reader: 'C# compiler',
    cls: 'scanner',
    langs: ['cs'],
    at: 'code',
    re: /^[ \t]*#[ \t]*pragma[ \t]+warning[ \t]+disable\b(?<names>[^/\n]*)/,
    scope: 'line',
    label: '#pragma warning disable',
    form: '`#pragma warning disable <id> // <reason>`',
    hides: "every compiler and analyzer warning up to the next `#pragma warning restore` (the .NET security analyzers' and security-code-scan's included)",
    tokens: ['pragma'],
  },

  // ---- linters and type checkers
  {
    id: 'eslint-disable',
    reader: 'ESLint',
    cls: 'lint',
    langs: JS,
    at: 'start',
    // The file-wide form: ESLint reads it in a block comment only (`// eslint-disable` disables nothing).
    re: new RegExp(String.raw`(?<tool>eslint|oxlint)-disable(?![\w-])(?<names>${RULE_LIST})?`),
    scope: 'file',
    markers: ['/*', '<!--'],
    label: (g) => `/* ${g['tool'] ?? 'eslint'}-disable */`,
    form: '`/* eslint-disable <rule> -- <reason> */`',
    tokens: ['eslint-disable', 'oxlint-disable'],
  },
  {
    id: 'eslint-disable-line',
    reader: 'ESLint',
    cls: 'lint',
    langs: JS,
    at: 'start',
    re: new RegExp(String.raw`(?<tool>eslint|oxlint)-disable-(?<line>next-line|line)(?![\w-])(?<names>${RULE_LIST})?`),
    scope: 'line',
    label: (g) => `${g['tool'] ?? 'eslint'}-disable-${g['line'] ?? 'line'}`,
    form: '`// eslint-disable-next-line <rule> -- <reason>`',
    tokens: ['eslint-disable', 'oxlint-disable'],
  },
  {
    id: 'ts-ignore',
    reader: 'TypeScript',
    cls: 'lint',
    langs: JS,
    at: 'start',
    gutter: true,
    re: /@ts-(?<kind>ignore|expect-error)(?![\w-])/,
    scope: 'line',
    label: (g) => `@ts-${g['kind'] ?? 'ignore'}`,
    form: '`// @ts-expect-error: <reason>`',
    tokens: ['@ts-ignore', '@ts-expect-error'],
  },
  {
    id: 'ts-nocheck',
    reader: 'TypeScript',
    cls: 'lint',
    langs: JS,
    at: 'start',
    gutter: true,
    re: /@ts-nocheck(?![\w-])/,
    scope: 'leading-only',
    label: '@ts-nocheck',
    form: '`// @ts-nocheck: <reason>`',
    tokens: ['@ts-nocheck'],
  },
  {
    id: 'noqa',
    reader: 'flake8 / Ruff',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    re: new RegExp(String.raw`noqa(?![\w-])(?::[ \t]?(?<names>${CODES}))?`, 'i'),
    scope: 'line',
    label: '# noqa',
    form: '`# noqa: <code>  # <reason>`',
    tokens: ['[Nn][Oo][Qq][Aa]'],
  },
  {
    id: 'noqa-file',
    reader: 'flake8 / Ruff',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    re: new RegExp(String.raw`(?:ruff|flake8)[ \t]*:[ \t]*noqa(?![\w-])(?::[ \t]?(?<names>${CODES}))?`, 'i'),
    scope: 'file',
    label: '# ruff: noqa',
    form: '`# ruff: noqa: <code>` and a comment saying why',
    tokens: ['[Nn][Oo][Qq][Aa]'],
  },
  {
    id: 'type-ignore',
    reader: 'mypy',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    // Before any code, mypy reads it as the whole module's.
    re: /type:[ \t]*ignore(?![\w-])(?<names>\[[^\]\n]*\])?/,
    scope: 'leading',
    label: '# type: ignore',
    form: '`# type: ignore[<code>]  # <reason>`',
    tokens: [`type:${SP}ignore`],
  },
  {
    id: 'pyright-ignore',
    reader: 'Pyright',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    re: /pyright:[ \t]*ignore(?![\w-])(?<names>\[[^\]\n]*\])?/,
    scope: 'line',
    label: '# pyright: ignore',
    form: '`# pyright: ignore[<rule>]  # <reason>`',
    tokens: ['pyright'],
  },
  {
    id: 'mypy-ignore-errors',
    reader: 'mypy',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    re: /mypy:[ \t]*ignore-errors(?![\w-])/,
    scope: 'file',
    label: '# mypy: ignore-errors',
    form: 'a comment above it saying why',
    tokens: ['mypy'],
  },
  {
    id: 'pylint',
    reader: 'Pylint',
    cls: 'lint',
    langs: ['py'],
    at: 'segment',
    re: /pylint:[ \t]*(?:(?<file>skip-file)|disable(?<line>-next)?[ \t]*=[ \t]*(?<names>[\w-]+(?:[ \t]*,[ \t]*[\w-]+)*))/,
    scope: 'leading-bare',
    allNames: true,
    label: (g) => (g['file'] !== undefined ? '# pylint: skip-file' : '# pylint: disable'),
    form: '`# pylint: disable=<check>  # <reason>`',
    tokens: ['pylint'],
  },
  {
    id: 'nolint',
    reader: 'golangci-lint',
    cls: 'lint',
    langs: ['go'],
    at: 'start',
    re: /nolint(?![\w-])(?::(?<names>[\w-]+(?:,[\w-]+)*))?/,
    scope: 'package-bare',
    allNames: true,
    label: '//nolint',
    form: '`//nolint:<linter> // <reason>`',
    tokens: ['nolint'],
  },
  {
    id: 'staticcheck',
    reader: 'staticcheck',
    cls: 'lint',
    langs: ['go'],
    at: 'start',
    re: /lint:(?<file>file-)?ignore[ \t]+(?<names>[\w,*-]+)/,
    scope: 'line',
    named: true,
    label: (g) => (g['file'] !== undefined ? '//lint:file-ignore' : '//lint:ignore'),
    form: '`//lint:ignore <check> <reason>`',
    tokens: ['lint:ignore', 'lint:file-ignore'],
  },
  {
    id: 'rust-allow',
    reader: 'rustc / Clippy',
    cls: 'lint',
    langs: ['rs'],
    at: 'code',
    re: /#(?<file>!)?\[[ \t]*(?:allow|expect)[ \t]*\(/,
    scope: 'line',
    named: true,
    field: /\breason[ \t]*=[ \t]*"[^"\n]*\p{L}{3}/u,
    label: (g) => (g['file'] !== undefined ? '#![allow(…)]' : '#[allow(…)]'),
    form: '`#[allow(<lint>, reason = "<reason>")]`',
    tokens: [`#!?\\[${SP}allow`, `#!?\\[${SP}expect`],
  },
  {
    id: 'rust-cfg-attr',
    reader: 'rustc / Clippy',
    cls: 'lint',
    langs: ['rs'],
    at: 'code',
    re: /#(?<file>!)?\[[ \t]*cfg_attr[ \t]*\(/,
    scope: 'line',
    named: true,
    field: /\breason[ \t]*=[ \t]*"[^"\n]*\p{L}{3}/u,
    check: (_g, rest) => ({ skip: !/\b(?:allow|expect)[ \t]*\(/.test(rest) }),
    label: '#[cfg_attr(…, allow(…))]',
    form: '`#[cfg_attr(<cfg>, allow(<lint>, reason = "<reason>"))]`',
    tokens: ['cfg_attr'],
  },
  {
    id: 'jvm-suppress',
    reader: 'javac / Kotlin',
    cls: 'lint',
    langs: ['jvm'],
    at: 'code',
    re: /(?<![\w$.])@(?<file>file:)?(?:SuppressWarnings|Suppress)[ \t]*\(/,
    scope: 'line',
    named: true,
    label: (g) => (g['file'] !== undefined ? '@file:Suppress' : '@SuppressWarnings'),
    form: 'a comment above it saying why',
    tokens: ['Suppress'],
  },
  {
    id: 'nosonar',
    reader: 'SonarQube',
    cls: 'lint',
    langs: ['jvm'],
    at: 'inside',
    re: /\bNOSONAR\b/,
    scope: 'line',
    label: 'NOSONAR',
    form: '`// NOSONAR <reason>`',
    tokens: ['NOSONAR'],
  },
  {
    id: 'cs-suppress-message',
    reader: 'the .NET analyzers',
    cls: 'lint',
    langs: ['cs'],
    at: 'code',
    re: /\[[ \t]*(?:(?<file>assembly|module)[ \t]*:[ \t]*)?(?:System\.Diagnostics\.CodeAnalysis\.)?SuppressMessage(?:Attribute)?[ \t]*\(/,
    scope: 'line',
    named: true,
    field: /\bJustification[ \t]*=[ \t]*"[^"\n]*\p{L}{3}/u,
    label: (g) => (g['file'] !== undefined ? `[${g['file']}: SuppressMessage]` : '[SuppressMessage]'),
    form: '`Justification = "<reason>"`',
    tokens: ['Suppress'],
  },
  {
    id: 'phpstan-ignore',
    reader: 'PHPStan',
    cls: 'lint',
    langs: ['php'],
    at: 'inside',
    inBlock: true,
    re: /@phpstan-ignore(?<line>-next-line|-line)?(?![\w-])(?<names>[ \t]+[\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)?/,
    scope: 'line',
    label: (g) => `@phpstan-ignore${g['line'] ?? ''}`,
    form: '`@phpstan-ignore <identifier> (<reason>)`',
    tokens: ['@phpstan-ignore'],
  },
  {
    id: 'psalm-suppress',
    reader: 'Psalm',
    cls: 'lint',
    langs: ['php'],
    at: 'inside',
    inBlock: true,
    re: /@psalm-suppress[ \t]+(?<names>[\w\\]+)/,
    scope: 'line',
    named: true,
    label: '@psalm-suppress',
    form: 'a comment saying why',
    tokens: ['@psalm-suppress'],
  },
  {
    id: 'phpcs',
    reader: 'PHP_CodeSniffer',
    cls: 'lint',
    langs: ['php'],
    at: 'start',
    re: /phpcs:(?:(?<file>ignoreFile)|(?<line>ignore)|disable)(?![\w-])(?<names>[ \t]+[\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)?/,
    scope: 'file',
    label: (g) => (g['file'] !== undefined ? 'phpcs:ignoreFile' : g['line'] !== undefined ? 'phpcs:ignore' : 'phpcs:disable'),
    form: '`// phpcs:ignore <sniff> -- <reason>`',
    tokens: ['phpcs:'],
  },
  {
    id: 'rubocop',
    reader: 'RuboCop',
    cls: 'lint',
    langs: ['rb'],
    at: 'start',
    re: /rubocop[ \t]*:[ \t]*(?:disable|todo)[ \t]+(?<names>[\w/]+(?:[ \t]*,[ \t]*[\w/]+)*)/,
    scope: 'leading-bare',
    allNames: true,
    label: '# rubocop:disable',
    form: '`# rubocop:disable <Cop> -- <reason>`',
    tokens: ['rubocop'],
  },
  {
    id: 'shellcheck',
    reader: 'ShellCheck',
    cls: 'lint',
    langs: ['sh'],
    at: 'start',
    re: /shellcheck[ \t]+disable=(?<names>[\w,-]+)/,
    scope: 'leading-bare',
    allNames: true,
    label: '# shellcheck disable',
    form: '`# shellcheck disable=<code>  # <reason>`',
    tokens: ['shellcheck'],
  },
  {
    id: 'nolint-c',
    reader: 'clang-tidy',
    cls: 'lint',
    langs: ['c'],
    at: 'inside',
    re: /\bNOLINT(?:NEXTLINE|BEGIN)?\b(?<names>\([^)\n]*\))?/,
    scope: 'line',
    label: 'NOLINT',
    form: '`// NOLINT(<check>): <reason>`',
    tokens: ['NOLINT'],
  },
  {
    id: 'c-pragma-diagnostic',
    reader: 'GCC / Clang',
    cls: 'lint',
    langs: ['c'],
    at: 'code',
    re: /^[ \t]*#[ \t]*pragma[ \t]+(?:GCC|clang)[ \t]+diagnostic[ \t]+ignored\b/,
    scope: 'line',
    named: true,
    label: '#pragma diagnostic ignored',
    form: 'a comment saying why',
    tokens: ['pragma'],
  },
  {
    id: 'checkov',
    reader: 'Checkov',
    cls: 'lint',
    langs: IAC,
    at: 'start',
    re: /checkov:skip=(?<names>[\w,]+)/,
    scope: 'line',
    named: true,
    label: 'checkov:skip',
    form: '`checkov:skip=<id>:<reason>`',
    tokens: ['checkov'],
  },
];

/** Each row's id, class, languages and tokens — what the tests hold the table to. */
export const SUPPRESSION_ROWS: ReadonlyArray<{ id: string; cls: 'lint' | 'scanner'; langs: readonly SuppressionLang[]; tokens: readonly string[] }> =
  ROWS.map((r) => ({ id: r.id, cls: r.cls, langs: r.langs, tokens: r.tokens }));

/** The rows' tokens for `git diff -G` (POSIX ERE): a file whose added or removed lines hold none holds no directive. */
export const PICKAXE_ERE: string = [...new Set(ROWS.flatMap((r) => r.tokens))].join('|');
const PICKAXE_JS = new RegExp(PICKAXE_ERE);

/** Whether `text` holds a token of {@link PICKAXE_ERE} — what `-G` asks of a file no diff lists (an untracked one). */
export function mayHoldSuppression(text: string): boolean {
  return PICKAXE_JS.test(text);
}

/** The tokens of the restorable scanner directives' rows ({@link ScannerDirectiveKind}): every one of their matches holds one. */
const RESTORABLE_JS = new RegExp(ROWS.filter((r) => RESTORABLE[r.id] !== undefined).flatMap((r) => r.tokens).join('|'));

/** Whether `text` may hold a restorable scanner directive (a Semgrep, gitleaks or Bandit token) — for a file this pass does not read. */
export function mayHoldRestorable(text: string): boolean {
  return RESTORABLE_JS.test(text);
}

interface Compiled {
  row: Row;
  /** Tried where it is read (`y`): start, segment. */
  sticky: RegExp;
  /** Searched (`g`): line, inside, code. */
  search: RegExp;
  /** Its tokens: a comment holding none is not tried (every match holds one). */
  token: RegExp;
}

const COMPILED: ReadonlyMap<SuppressionLang, readonly Compiled[]> = new Map(
  ALL_LANGS.map((lang) => [
    lang,
    ROWS.filter((row) => row.langs.includes(lang)).map((row) => {
      const flags = row.re.flags.replace(/[gy]/g, '');
      return {
        row,
        sticky: new RegExp(row.re.source, `${flags}y`),
        search: new RegExp(row.re.source, `${flags}g`),
        token: new RegExp(row.tokens.join('|')),
      };
    }),
  ]),
);

/** One directive on a line. */
interface Hit {
  row: Row;
  start: number;
  end: number;
  groups: Readonly<Record<string, string | undefined>>;
  /** The comment it is in; null for a `line` or `code` row. */
  part: CommentPart | null;
  /** Found by its row's {@link Row.above} reading alone: its scanner honours it for the next line only (3.22.0). */
  above?: true;
  /** Found by its row's {@link Row.wide} reading alone (3.22.0 review 1): louder only, never a carry. */
  wide?: true;
}

function groupsOf(m: RegExpExecArray): Readonly<Record<string, string | undefined>> {
  return m.groups ?? {};
}

/** Where a comment's text begins, blanks (and a gutter of `*` / `/`, where the row allows one) skipped. */
function textStart(text: string, from: number, gutter: boolean, cont: boolean): number {
  let i = from;
  const skip = (ch: string): boolean => ch === ' ' || ch === TAB || ((gutter || cont) && (ch === '*' || (gutter && ch === '/')));
  while (i < text.length && skip(text.charAt(i))) i += 1;
  return i;
}

/** `c` tried at `at` of `text`, its positions moved by `offset` (where `text` starts on the line). */
function tryAt(c: Compiled, text: string, at: number, offset: number, part: CommentPart | null): Hit | null {
  c.sticky.lastIndex = at;
  const m = c.sticky.exec(text);
  if (m === null) return null;
  return { row: c.row, start: offset + m.index, end: offset + m.index + m[0].length, groups: groupsOf(m), part };
}

/** `c`'s first match in `text`, its positions moved by `offset`. */
function searchIn(c: Compiled, text: string, offset: number, part: CommentPart | null): Hit | null {
  c.search.lastIndex = 0;
  const m = c.search.exec(text);
  if (m === null) return null;
  return { row: c.row, start: offset + m.index, end: offset + m.index + m[0].length, groups: groupsOf(m), part };
}

/** A comment row in one comment's own text — never past it: each regex reads one comment, however many the line has. */
function inComment(c: Compiled, part: CommentPart, text: string): Hit | null {
  const row = c.row;
  if (row.at === 'start') return tryAt(c, text, textStart(text, 0, row.gutter === true, part.cont), part.start, part);
  if (row.at === 'inside') return searchIn(c, text, part.start, part);
  // `segment`: Python's comment, its text and each `#` after it starts another (`# type: ignore  # noqa: E501`) —
  // every directive there starts with a letter, so a `#` before anything else starts none.
  const first = tryAt(c, text, textStart(text, 0, false, false), part.start, part);
  if (first !== null) return first;
  const next = /#[ \t]*(?=[A-Za-z])/g;
  for (let m = next.exec(text); m !== null; m = next.exec(text)) {
    const h = tryAt(c, text, m.index + m[0].length, part.start, part);
    if (h !== null) return h;
  }
  return null;
}

/** `row`'s second reading ({@link Row.above}) on `line`: a hit from the directive on (after `lead`), or null. */
function aboveHit(row: Row, line: string): Hit | null {
  const m = row.above?.exec(line) ?? null;
  if (m === null) return null;
  return { row, start: m.index + (m.groups?.['lead']?.length ?? 0), end: m.index + m[0].length, groups: groupsOf(m), part: null, above: true };
}

/** A coding declaration (PEP 263) anywhere on a line: the encoding it names. */
const CODING = /coding[:=][ \t]*([-\w.]+)/;
/** The names Python takes as UTF-8, whatever follows them. */
const UTF8_NAME = /^utf[-_]?8/i;

/**
 * Whether a Python file's first two lines (`raw`, its lines) declare an encoding other than UTF-8, the one its text is
 * read in here. A superset of Python's own reading (anywhere on either line, in a comment or not): louder where they differ.
 */
function declaresOtherEncoding(raw: readonly string[]): boolean {
  return raw.slice(0, 2).some((line) => {
    const name = CODING.exec(line)?.[1];
    return name !== undefined && !UTF8_NAME.test(name);
  });
}

/**
 * `row`'s line-wide reading ({@link Row.wide}) on `line` — and, where it finds none in a file that declares another
 * encoding (`otherEncoding`), its {@link Row.wideDeclared} one: a hit from the directive on (after `lead`), or null.
 */
function wideHit(row: Row, line: string, otherEncoding: boolean): Hit | null {
  const m = row.wide?.exec(line) ?? (otherEncoding ? row.wideDeclared?.exec(line) : null) ?? null;
  if (m === null) return null;
  return { row, start: m.index + (m.groups?.['lead']?.length ?? 0), end: m.index + m[0].length, groups: groupsOf(m), part: null, wide: true };
}

/**
 * Every directive on one line, in order: one per row at most. `wholeLine`: the line is a git line, not a piece of one
 * ({@link SuppressionLine.piece}) — a row's {@link Row.above} reading is tried there only. A row's {@link Row.wide}
 * reading is tried where its own reading found nothing on the line, a line inside a multi-line literal included.
 * `otherEncoding`: the line is one of a file that declares another encoding than UTF-8 ({@link declaresOtherEncoding}).
 */
function hitsOn(line: string, read: LineRead, lang: SuppressionLang, wholeLine = true, otherEncoding = false): Hit[] {
  const hits: Hit[] = [];
  const rows = COMPILED.get(lang) ?? [];
  for (const c of rows) {
    if (c.row.at === 'line') {
      const h = searchIn(c, line, 0, null) ?? (wholeLine ? aboveHit(c.row, line) : null);
      if (h !== null) hits.push(h);
    } else if (c.row.at === 'code' && !read.literal) {
      c.search.lastIndex = 0;
      // Found in the code, strings and comments blanked; its arguments read on the raw line.
      const m = c.search.exec(read.code);
      const h = m === null ? null : tryAt(c, line, m.index, 0, null);
      if (h !== null) hits.push(h);
    }
  }
  const found = new Set<Compiled>();
  for (const part of read.literal ? [] : read.comments) {
    const text = line.slice(part.start, part.end);
    for (const c of rows) {
      const row = c.row;
      if (row.at === 'line' || row.at === 'code' || found.has(c)) continue;
      if (part.cont && row.inBlock !== true) continue;
      if (row.markers !== undefined && (part.cont || !row.markers.includes(part.marker))) continue;
      if (!c.token.test(text)) continue;
      const h = inComment(c, part, text);
      if (h === null) continue;
      hits.push(h);
      found.add(c);
    }
  }
  for (const c of rows) {
    if (c.row.wide === undefined || found.has(c)) continue;
    const h = wideHit(c.row, line, otherEncoding);
    if (h !== null) hits.push(h);
  }
  return hits.sort((a, b) => a.start - b.start);
}

/** Three letters in a row: a reason, never judged. */
const LETTERS = /\p{L}{3}/u;

/**
 * Where a comment the lexer did not place ends, when one of `lang`'s comment markers comes directly before the directive
 * that starts at `at` (blanks between): a line comment's at the line's end, a block comment's at its first closer from
 * the directive on (a closer inside what reads as its rule list ends it too), else the line's end — null when no marker
 * does (a string, code). The lexer reads no regular expression literal nor JSX text, so a quote there opens a string (a
 * template's runs on past the line), and a Dockerfile's `#` after a command is the shell's comment, not Docker's (3.21.0,
 * review 3).
 */
function missedCommentEnd(line: string, at: number, lang: SuppressionLang): number | null {
  let i = at;
  while (i > 0 && (line.charAt(i - 1) === ' ' || line.charAt(i - 1) === TAB)) i -= 1;
  const ends = (marker: string): boolean => i >= marker.length && line.startsWith(marker, i - marker.length);
  const lex = LEXERS[lang];
  if (lex.line.some(ends)) return line.length;
  const block = lex.block.find(([open]) => ends(open));
  if (block === undefined) return null;
  const close = line.indexOf(block[1], at);
  return close < 0 ? line.length : close;
}

/** Whether the line itself gives `h` a reason (see the module comment). */
function sameLineReason(line: string, read: LineRead, hits: readonly Hit[], h: Hit, lang: SuppressionLang): boolean {
  let next = line.length;
  let prev = h.part?.start ?? 0;
  for (const o of hits) {
    if (o === h) continue;
    if (o.start >= h.end && o.start < next) next = o.start;
    if (o.end <= h.start && o.end > prev) prev = o.end;
  }
  if (h.row.at === 'code') {
    if (h.row.field !== undefined && h.row.field.test(line.slice(h.start, next))) return true;
    return read.comments.some((p) => p.start >= h.end && LETTERS.test(line.slice(p.start, Math.min(p.end, next))));
  }
  if (h.part === null) {
    // A row read anywhere on the line (Semgrep's, gitleaks'): its reason is the rest of the comment that holds it — never
    // the code after a closed block comment holding the directive (3.21.0). Where no comment the lexer placed holds it,
    // the rest of the comment a marker directly before it opens ({@link missedCommentEnd}); none after no marker (a
    // string, code, a line the lexer reads as inside a string).
    const own = read.comments.find((p) => p.start <= h.start && h.start < p.end);
    const until = own !== undefined ? own.end : missedCommentEnd(line, h.start, lang);
    return until !== null && LETTERS.test(line.slice(h.end, Math.min(until, next)));
  }
  if (LETTERS.test(line.slice(h.end, Math.min(h.part.end, next)))) return true;
  return h.row.at === 'inside' && LETTERS.test(line.slice(Math.max(prev, h.part.start), h.start));
}

/**
 * The file's own comments on line 1 or 2, never a reason: Python's and Ruby's
 * coding declaration (PEP 263's own pattern), Ruby's `frozen_string_literal`
 * magic comment, Go's generated-code header.
 */
const MAGIC_COMMENTS: readonly RegExp[] = [
  /^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+/,
  /^#[ \t]*(?:-\*-[ \t]*)?frozen_string_literal[ \t]*:[ \t]*\w+/,
  /^\/\/ Code generated .* DO NOT EDIT\.$/,
];

/**
 * Whether the line above gives a reason: a whole-line comment with words that
 * is not itself a directive, nor the file's shebang or a line-1/2 magic
 * comment ({@link MAGIC_COMMENTS}) — or, where `doubt` says so, a doubt: a
 * line inside a string an earlier line opened. The pass's own medium is quiet
 * on a doubt; what a directive hides is judged on comment text alone (3.21.0).
 * `wholeAbove`: the line above is a git line, not a piece of one ({@link hitsOn}).
 */
function aboveReason(lines: readonly LineRead[], raw: readonly string[], idx: number, lang: SuppressionLang, doubt: boolean, wholeAbove: boolean): boolean {
  const r = lines[idx - 1];
  const text = raw[idx - 1];
  if (r === undefined || text === undefined) return false;
  if (r.literal) return doubt;
  if (r.substance || r.comments.length === 0) return false;
  if (idx === 1 && text.startsWith('#!')) return false;
  if (idx <= 2 && MAGIC_COMMENTS.some((m) => m.test(text))) return false;
  if (hitsOn(text, r, lang, wholeAbove).length > 0) return false;
  return r.comments.some((p) => LETTERS.test(text.slice(p.start, p.end)));
}

/**
 * What a directive silences: whether it names its rules, whether it covers
 * the whole file, and whether that is a doubt (its arguments may be on the
 * next line: counted, never judged); or skip it.
 */
function readHit(
  h: Hit,
  line: string,
  where: { leading: boolean; packageDoc: boolean },
  testFile: boolean,
): { names: boolean; file: boolean; doubt: boolean } | null {
  const row = h.row;
  const { leading } = where;
  const extra = row.check?.(h.groups, line.slice(h.end)) ?? {};
  if (extra.skip === true) return null;
  if (row.id === 'ts-ignore' && h.groups['kind'] === 'expect-error' && testFile) return null;
  if (row.scope === 'leading-only' && !leading) return null;
  let names: boolean;
  if (row.named === true) names = true;
  else if (extra.names !== undefined) names = extra.names;
  else {
    // A rule named: a word in the list (`NOLINT(*)`, `# type: ignore[]` name none) — never `all` where that means every rule.
    const listed = (h.groups['names'] ?? '').trim();
    names = /\w/.test(listed) && !(row.allNames === true && /^all$/i.test(listed));
  }
  const file =
    h.groups['line'] !== undefined
      ? false
      : h.groups['file'] !== undefined ||
        row.scope === 'file' ||
        row.scope === 'leading-only' ||
        (row.scope === 'leading' && leading) ||
        (row.scope === 'leading-bare' && leading && !names) ||
        // golangci-lint widens a `//nolint` only: one in a block comment reads as its line's.
        (row.scope === 'package-bare' && where.packageDoc && !names && h.part !== null && h.part.marker === '//');
  // A block comment running on past the line: its arguments may be on the next one.
  return { names, file, doubt: !names && h.part !== null && h.part.unclosed };
}

/** The text a removed directive carries an added one by: its row and its words, from the directive to its comment's end. */
function keyOf(h: Hit, line: string): string {
  const end = h.part !== null ? h.part.end : line.length;
  return `${h.row.id}:${line.slice(h.start, end).trim().replace(/\s+/g, ' ')}`;
}

/** A changed line as the pass reads it. */
interface SuppressionLine extends DiffLine {
  /**
   * A piece of a git line that holds a line end git does not split on ({@link inPieces}), not the whole line: Semgrep
   * reads `\n` lines, so its reading of the line above a finding ({@link Row.above}) is not tried on it.
   */
  piece?: true;
}

/** A changed file as the pass reads it. */
export interface SuppressionFile {
  /** Project-relative, `/`-separated: the new path (the old one for a deletion). */
  path: string;
  added: SuppressionLine[];
  removed: SuppressionLine[];
  /**
   * Removed lines that carry only this file's own added ones: the lines a reading beyond git's own `-G` listing
   * brought in (a file git judges binary; the bytes of a file git converts on its way in). Change-wide, a directive
   * such a reading finds removed would make one added in ANY file read as moved — quieter than before the reading
   * existed; within its own file it still tells a directive edited in place from a new one.
   */
  removedOwn?: SuppressionLine[];
  /** The file after the change; null when it was not read (its added lines are not judged). */
  after: string | null;
  /** The lines of `after` (1-based) that are pieces of a git line ({@link SuppressionLine.piece}), the pieces reading's. */
  pieces?: ReadonlySet<number>;
}

/** What the pass counted (see the module comment). */
export interface SuppressionCounts {
  /** Files read: with a token in an added or removed line. */
  files: number;
  /** New directives: reported + named + reasoned. */
  added: number;
  reported: number;
  /** Naming the rules they silence, with no reason. */
  named: number;
  reasoned: number;
  /** Carried by a removed directive of the same text: not new. */
  carried: number;
  /** Files with added lines whose text was not read (the bound, or unreadable): not judged. */
  unread: number;
}

type Outcome = 'medium' | 'low' | 'named' | 'reasoned';

function outcomeOf(cls: Row['cls'], names: boolean, file: boolean, reasoned: boolean): Outcome {
  if (reasoned) return 'reasoned';
  if (cls === 'scanner') return names ? 'named' : 'medium';
  if (file) return names ? 'low' : 'medium';
  return names ? 'named' : 'low';
}

/**
 * A finding's `subcategory`: `suppression:` and its row's id — the directive's
 * kind, part of its identity (`fingerprint/findingIdentity.ts`), which holds
 * nothing of its line: identities never move from one kind to another.
 */
function kindOf(row: Row): string {
  return `suppression:${row.id}`;
}

function finding(h: Hit, path: string, line: number, severity: Severity, names: boolean, file: boolean): Finding {
  const row = h.row;
  const label = `\`${typeof row.label === 'string' ? row.label : row.label(h.groups)}\``;
  if (row.cls === 'scanner') {
    return makeFinding({
      tool: SUPPRESSIONS_TOOL,
      rule_id: 'scanner-suppression-added',
      severity,
      category: 'quality',
      subcategory: kindOf(row),
      title: `${path}:${line} adds a ${row.reader} suppression with no reason and no rule named (${label})`,
      message:
        `This change hides ${row.hides ?? `${row.reader}'s findings here`} from every scan, dev-guardian's gate included, and ` +
        `does not say why. If it is a false positive, say so in the scanner's own form (${row.form}); if not, fix the code.`,
      file_path: path,
      line_start: line,
      line_end: line,
    });
  }
  const scope = file ? (names ? ', for the whole file' : ', for the whole file and every rule') : ', for every rule on its line';
  return makeFinding({
    tool: SUPPRESSIONS_TOOL,
    rule_id: 'suppression-added',
    severity,
    category: 'quality',
    subcategory: kindOf(row),
    title: `${path}:${line} silences ${row.reader} with no reason (${label}${scope})`,
    message:
      `This change silences ${row.reader} here (${label}${scope}) and does not say why. A suppression is sometimes right — a ` +
      `false positive, a deliberate exception — so say which next to it (${row.form}), or fix what the rule found: an agent ` +
      'copies the suppressions it finds, and one without a reason teaches the next change to silence the same rule.',
    file_path: path,
    line_start: line,
    line_end: line,
  });
}

export function splitLines(text: string): string[] {
  return text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
}

/** U+FEFF, built (never written literally in a source). */
const BOM = String.fromCharCode(0xfeff);

/** `text` without the byte-order mark it starts with, if any. */
export function withoutBom(text: string): string {
  return text.startsWith(BOM) ? text.slice(BOM.length) : text;
}

/** The index of the first line with code on it — a shebang first line aside; the lines before it are the file's leading ones. */
function firstSubstance(lines: readonly LineRead[], raw: readonly string[]): number {
  for (let i = 0; i < lines.length; i += 1) {
    if (i === 0 && (raw[0] ?? '').startsWith('#!')) continue;
    if (lines[i]?.substance === true) return i;
  }
  return lines.length;
}

/**
 * The lines of the comment group a Go file's `package` clause carries — the
 * group golangci-lint widens a `//nolint` in to the whole file: the lines
 * directly above the first code (no blank line between), when that code is
 * `package` at column 1 and the group's first comment opens at column 1 too
 * (its column must be the clause's). `[from, to)`, or null. A blank line
 * inside a block comment there ends the group early: it reads as smaller,
 * never larger.
 */
function packageDocOf(lines: readonly LineRead[], raw: readonly string[], firstCode: number): { from: number; to: number } | null {
  if (!/^package\b/.test(raw[firstCode] ?? '')) return null;
  let from = firstCode;
  while (from > 0 && NOT_BLANK.test(raw[from - 1] ?? '')) from -= 1;
  const first = lines[from]?.comments[0];
  if (first === undefined || first.start !== first.marker.length) return null;
  return { from, to: firstCode };
}

/**
 * Each directive `removed` holds, by its text ({@link keyOf}), counted into `into`: each carries one added directive. A
 * hit of a row's {@link Row.wide} reading carries none (3.22.0 review 1): that reading only ever adds directives.
 */
function countRemoved(removed: readonly SuppressionLine[], lang: SuppressionLang, into: Map<string, number>): void {
  for (const r of removed) {
    const crlf = r.text.endsWith('\r') ? r.text.slice(0, -1) : r.text;
    // As on the added side: git's diff keeps a byte-order mark on line 1, and it is no part of the line.
    const text = r.line === 1 ? withoutBom(crlf) : crlf;
    const lexed = readLine(text, LEXERS[lang], CODE).read;
    for (const h of hitsOn(text, lexed, lang, r.piece !== true)) if (h.wide !== true) into.set(keyOf(h, text), (into.get(keyOf(h, text)) ?? 0) + 1);
  }
}

/** How one reading judged one directive, from the quietest to the loudest. */
const DIRECTIVE_OUTCOMES = ['carried', 'reasoned', 'named', 'reported'] as const;
export type DirectiveOutcome = (typeof DIRECTIVE_OUTCOMES)[number];

/** The louder of two judgements of one directive ({@link DIRECTIVE_OUTCOMES}' order); `was` undefined: `now`. */
export function louderOutcome(was: DirectiveOutcome | undefined, now: DirectiveOutcome): DirectiveOutcome {
  return was === undefined || DIRECTIVE_OUTCOMES.indexOf(now) > DIRECTIVE_OUTCOMES.indexOf(was) ? now : was;
}

/**
 * A directive's key across readings of one change: its kind, file and line — a finding's own identity (one hit per row
 * on a line, the kind its row). Two readings of one file count the directive they place on the same line once.
 */
const directiveKey = (kind: string, path: string, line: number): string => `${kind}\0${path}\0${String(line)}`;

/** An added line's text as the pass compares and reads it: one trailing CR dropped (a CRLF file's), and line 1's mark. */
export function addedTextOf(a: DiffLine): string {
  const crlf = a.text.endsWith('\r') ? a.text.slice(0, -1) : a.text;
  // A byte-order mark is no part of line 1: git's diff keeps it, a read of the working tree drops it.
  return a.line === 1 ? withoutBom(crlf) : crlf;
}

/**
 * Whether the text after the change holds the added line at its line — `raw`, that text's lines ({@link splitLines}
 * of it without its mark). When it does not, git read a conversion of the file (a Latin-1 one, say) or the file
 * changed between the two reads: the diff's line is then judged by itself.
 */
export function agreesWith(raw: readonly string[], a: DiffLine): boolean {
  return raw[a.line - 1] === addedTextOf(a);
}

/** One directive a read file's added lines hold, as the pass judges it ({@link directivesOf}). */
interface Judged {
  h: Hit;
  what: NonNullable<ReturnType<typeof readHit>>;
  /** What a removed directive carries it by ({@link keyOf}). */
  key: string;
  gitLine: number;
  /** A reason on its line or above it: asked only of a directive no removed one carries. */
  reasoned: () => boolean;
  /** {@link reasoned} on comment text alone — a doubt (a string's line above) is none: what a directive hides is judged so. */
  reasonedInComments: () => boolean;
  /** It covers the next line too ({@link coversNextLine}). */
  coversNext: boolean;
  /** It covers the next line only ({@link Hit.above}). */
  nextOnly: boolean;
}

/**
 * Whether a restorable directive on `line` covers the next line too, as its scanner reads it: Semgrep's reading of the
 * line above a finding ({@link SEMGREP_ABOVE}, measured on 1.182: a directive there covers the next line when no ASCII
 * letter or digit — nor a character Unicode folds to one — comes before its word on its line: closing punctuation, a
 * block comment before code, an indent; a letter or digit before it leaves the next line reported), with the shipped
 * one — nothing but comments and blanks on the line — beside it (a union: never fewer lines than 3.21.0's first
 * reading). gitleaks honours its directive on the lines of its match only ({@link AddedScannerDirective.line} against
 * the finding's span, `hiddenByDirective.ts`): the shipped reading alone. Bandit honours its own on the lines of the
 * statement only, never on the line above (3.22.0, measured on 1.9.4): never the next line.
 */
function coversNextLine(kind: ScannerDirectiveKind, line: string, read: LineRead): boolean {
  if (kind === 'bandit') return false;
  return !read.substance || (kind === 'semgrep' && SEMGREP_ABOVE.test(line));
}

/**
 * One restorable scanner directive the change adds — one a removed directive carries too, marked (3.22.0). Never its
 * text, nor any of its line's (gitleaks' allow line, or the comment above one, can hold the secret): a finding built
 * from it names the rule, the file and the line only (3.21.0).
 */
export interface AddedScannerDirective {
  /** Project-relative, `/`-separated. */
  file: string;
  /** Its git line in the file after the change. */
  line: number;
  /** The scanner it silences. */
  kind: ScannerDirectiveKind;
  /** The directive as its row names it in a finding's text. */
  label: string;
  /** It covers the next line too, as its scanner reads the line above a finding ({@link coversNextLine}). */
  coversNext: boolean;
  /**
   * It covers the next line only, never its own (3.22.0): found on its line by Semgrep's reading of the line above a
   * finding alone — a block comment's directive with code after it, a lone CR between the directive and code; Semgrep's
   * inline reading needs a blank before its word (measured on 1.182). Absent: its own line too.
   */
  nextOnly?: true;
  /** It gives a reason, read in comment text alone: in its own comment after it, or a whole-line comment above. */
  reasoned: boolean;
  /**
   * A removed directive of the same text carries it (3.22.0: a moved block, an edited line that kept its directive): what
   * it hides counts only where the change writes new code ({@link newCode}) — the pass reports nothing of its own for it.
   */
  carried?: true;
  /**
   * A carried directive's: the git lines of its file the change adds whose text, blanks collapsed, no removed line of the
   * files the pass read holds ({@link collapsedText}) — sorted. A line whose text a removed line held reads as moved.
   */
  newCode?: readonly number[];
}

/** A line's text as the carry of code compares it: every run of whitespace one blank, none at either end (3.22.0). */
function collapsedText(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * What the suppressions pass hands on for the scanners' second runs (3.21.0, `hiddenByDirective.ts`): the restorable
 * directives the change adds in the files it read, and the paths whose added lines it did not judge
 * (`gitChanges.ts#readTokenChanges`' `notJudged`) — no known line there.
 */
export interface DirectiveHandOff {
  directives: AddedScannerDirective[];
  notJudged: string[];
}

/**
 * The directives of several readings of one change, once each (kind, file, line) — with no reason when any reading gave
 * it none, covering the next line when any reading says so, and its own line when any reading says so; carried only
 * when every reading carries it, its new code then every reading's.
 */
export function mergedDirectives(readings: ReadonlyArray<readonly AddedScannerDirective[]>): AddedScannerDirective[] {
  const byKey = new Map<string, AddedScannerDirective>();
  for (const r of readings) {
    for (const d of r) {
      const key = `${d.kind}\0${d.file}\0${String(d.line)}`;
      const was = byKey.get(key);
      if (was === undefined) {
        byKey.set(key, d);
        continue;
      }
      const carried = was.carried === true && d.carried === true;
      byKey.set(key, {
        file: was.file,
        line: was.line,
        kind: was.kind,
        label: was.label,
        coversNext: was.coversNext || d.coversNext,
        ...(was.nextOnly === true && d.nextOnly === true ? { nextOnly: true as const } : {}),
        reasoned: was.reasoned && d.reasoned,
        ...(carried ? { carried: true as const, newCode: [...new Set([...(was.newCode ?? []), ...(d.newCode ?? [])])].sort((a, b) => a - b) } : {}),
      });
    }
  }
  return [...byKey.values()];
}

/** Every directive the added lines of `f` (read with its text, `after`) hold, in order — the hits `readHit` keeps. */
function directivesOf(f: SuppressionFile, after: string, lang: SuppressionLang, lineOf: (file: SuppressionFile, line: number) => number): Judged[] {
  const raw = splitLines(after);
  const lines = readLines(after, lang);
  const leadingUntil = firstSubstance(lines, raw);
  const doc = packageDocOf(lines, raw, leadingUntil);
  const testFile = isTestFile(f.path);
  const otherEncoding = lang === 'py' && declaresOtherEncoding(raw);
  const out: Judged[] = [];
  for (const a of f.added) {
    const idx = a.line - 1;
    const lexed = lines[idx];
    const gitLine = lineOf(f, a.line);
    // The diff and the text disagree on this line (git read a conversion of the file — a Latin-1 one, say — or it
    // changed between the two reads): the diff's line is judged by itself, lexed from code as a removed line is,
    // with no leading scope and no reason from the lines above. Never skipped: the line is what the change adds.
    // When they agree, the added text IS the text's line.
    const lineText = addedTextOf(a);
    const agree = lexed !== undefined && agreesWith(raw, a);
    const lineLexed = agree ? lexed : readLine(lineText, LEXERS[lang], CODE).read;
    const hits = hitsOn(lineText, lineLexed, lang, a.piece !== true, otherEncoding);
    for (const h of hits) {
      const what = readHit(h, lineText, { leading: agree && idx < leadingUntil, packageDoc: agree && doc !== null && idx >= doc.from && idx < doc.to }, testFile);
      if (what === null) continue;
      const onLine = (): boolean => sameLineReason(lineText, lineLexed, hits, h, lang);
      // The line above is `after`'s line idx (1-based).
      const above = (doubt: boolean): boolean => agree && aboveReason(lines, raw, idx, lang, doubt, f.pieces?.has(idx) !== true);
      const restorable = RESTORABLE[h.row.id];
      out.push({
        h,
        what,
        key: keyOf(h, lineText),
        gitLine,
        reasoned: () => onLine() || above(true),
        reasonedInComments: () => onLine() || above(false),
        coversNext: restorable !== undefined && coversNextLine(restorable, lineText, lineLexed),
        nextOnly: h.above === true,
      });
    }
  }
  return out;
}

/** Takes one carry of `key` from `pool` when it holds one. */
export function take(pool: Map<string, number> | undefined, key: string): boolean {
  const left = pool?.get(key) ?? 0;
  if (left <= 0) return false;
  pool?.set(key, left - 1);
  return true;
}

/**
 * Every finding and count of one change's files (see the module comment), and how each directive was judged — the
 * loudest judgement when a reading meets one directive twice (two pieces of one git line, {@link inPieces}).
 * `lineOf`: the git line a file's line is ({@link inPieces}' numbering), mapped before a finding or a key is built, so
 * both are the git line's; the identity when absent. `ownFirst` (the pieces reading's, {@link inPieces}): per file,
 * the carries of its `removed` lines that the file's own added directives spend first — taken out of the change-wide
 * pool before any file draws on it; absent, every removed line carries change-wide in path order (the line reading).
 */
export function detectSuppressions(
  files: readonly SuppressionFile[],
  opts: { lineOf?: (file: SuppressionFile, line: number) => number; ownFirst?: (file: SuppressionFile) => ReadonlyMap<string, number> | undefined } = {},
): {
  findings: Finding[];
  counts: SuppressionCounts;
  outcomes: Map<string, DirectiveOutcome>;
  /** The restorable scanner directives the change adds (3.21.0), reasoned or not, in order. */
  scannerDirectives: AddedScannerDirective[];
} {
  const lineOf = opts.lineOf ?? ((_file: SuppressionFile, line: number): number => line);
  const counts: SuppressionCounts = { files: 0, added: 0, reported: 0, named: 0, reasoned: 0, carried: 0, unread: 0 };
  const findings: Finding[] = [];
  const outcomes = new Map<string, DirectiveOutcome>();
  const scannerDirectives: AddedScannerDirective[] = [];
  const read = files.filter((f) => !NOT_TESTS.test(f.path));
  // A carried directive's file's new code (3.22.0): its added lines whose text, blanks collapsed, no removed line of the
  // files read holds — built at the first carried directive, once a file.
  let removedTexts: ReadonlySet<string> | null = null;
  const newCodeOf = new Map<SuppressionFile, readonly number[]>();
  const newCode = (f: SuppressionFile): readonly number[] => {
    const known = newCodeOf.get(f);
    if (known !== undefined) return known;
    const gone = (removedTexts ??= new Set(read.flatMap((r) => r.removed.map((l) => collapsedText(l.text)))));
    const lines = new Set<number>();
    for (const a of f.added) {
      const text = collapsedText(addedTextOf(a));
      if (text !== '' && !gone.has(text)) lines.add(lineOf(f, a.line));
    }
    const sorted = [...lines].sort((x, y) => x - y);
    newCodeOf.set(f, sorted);
    return sorted;
  };
  // Every removed directive of the change, by its text: each carries one added directive.
  const carried = new Map<string, number>();
  for (const f of read) {
    const lang = suppressionLanguageOf(f.path);
    if (lang !== null) countRemoved(f.removed, lang, carried);
  }
  // The carries a file's own added directives spend first: at most `ownFirst`'s, at most what they need once its
  // `removedOwn` is spent, out of the change-wide pool before any file draws on it.
  const judged = new Map<SuppressionFile, Judged[]>();
  const reserved = new Map<SuppressionFile, Map<string, number>>();
  for (const f of opts.ownFirst === undefined ? [] : read) {
    const first = opts.ownFirst?.(f);
    const lang = suppressionLanguageOf(f.path);
    if (first === undefined || first.size === 0 || lang === null || f.added.length === 0 || f.after === null) continue;
    const ds = directivesOf(f, withoutBom(f.after), lang, lineOf);
    judged.set(f, ds);
    const own = new Map<string, number>();
    countRemoved(f.removedOwn ?? [], lang, own);
    const mine = new Map<string, number>();
    for (const d of ds) if (!take(own, d.key) && (mine.get(d.key) ?? 0) < (first.get(d.key) ?? 0)) mine.set(d.key, (mine.get(d.key) ?? 0) + 1);
    for (const [k, n] of mine) carried.set(k, (carried.get(k) ?? 0) - n);
    reserved.set(f, mine);
  }
  for (const f of read) {
    const lang = suppressionLanguageOf(f.path);
    if (lang === null) continue;
    counts.files += 1;
    if (f.added.length === 0) continue;
    if (f.after === null) {
      counts.unread += 1;
      continue;
    }
    // The removed directives that carry this file's own added ones only (`removedOwn`), spent before the change's.
    const own = new Map<string, number>();
    countRemoved(f.removedOwn ?? [], lang, own);
    const mine = reserved.get(f);
    for (const d of judged.get(f) ?? directivesOf(f, withoutBom(f.after), lang, lineOf)) {
      const { h, what } = d;
      const directive = directiveKey(kindOf(h.row), f.path, d.gitLine);
      const restorable = RESTORABLE[h.row.id];
      const handOn = (more: Pick<AddedScannerDirective, 'carried' | 'newCode'>): void => {
        if (restorable === undefined) return;
        const label = typeof h.row.label === 'string' ? h.row.label : h.row.label(h.groups);
        scannerDirectives.push({
          file: f.path,
          line: d.gitLine,
          kind: restorable,
          label,
          coversNext: d.coversNext,
          ...(d.nextOnly ? { nextOnly: true as const } : {}),
          reasoned: d.reasonedInComments(),
          ...more,
        });
      };
      if (take(own, d.key) || take(mine, d.key) || take(carried, d.key)) {
        counts.carried += 1;
        outcomes.set(directive, louderOutcome(outcomes.get(directive), 'carried'));
        // Handed on too (3.22.0): what it hides counts where the change writes new code under it.
        handOn({ carried: true, newCode: newCode(f) });
        continue;
      }
      const reasoned = d.reasoned();
      handOn({});
      const outcome = what.doubt && !reasoned ? 'named' : outcomeOf(h.row.cls, what.names, what.file, reasoned);
      counts.added += 1;
      if (outcome === 'named') counts.named += 1;
      else if (outcome === 'reasoned') counts.reasoned += 1;
      else {
        counts.reported += 1;
        findings.push(finding(h, f.path, d.gitLine, outcome, what.names, what.file));
      }
      outcomes.set(directive, louderOutcome(outcomes.get(directive), outcome === 'named' || outcome === 'reasoned' ? outcome : 'reported'));
    }
  }
  return { findings, counts, outcomes, scannerDirectives };
}

const LF = '\n';

/**
 * A line end git does not split on, in a TEXT: a lone CR — one LF does not follow (a CRLF is one line end in every
 * language read) — and U+2028, U+2029, NEL. `detect.ts`'s set ({@link LINE_ENDS_BESIDES_LF}), the one definition,
 * built into a pattern, never written literally.
 */
const PIECE_BREAK = new RegExp([...LINE_ENDS_BESIDES_LF].map((c) => (c === '\r' ? '\\r(?!\\n)' : c)).join('|'));

/**
 * The change's files read with each piece after a line end git does not split on ({@link PIECE_BREAK}) as a line of
 * its own — what tsc, Roslyn, ESLint and CPython do with a lone CR in a comment (`// x<CR>// @ts-expect-error` is
 * obeyed) — and `lineOf`, the git line each of their lines is. Null when no file whose text after the change was read
 * holds one, in that text, a removed line or a `removedOwn` line: the test runs on the text and on the lines exactly
 * as `parseUnifiedZero` gives them, which drops one trailing CR from every diff line, so a CRLF file holds none (an
 * added line the text holds at its line is in that text; one it does not hold is judged whole either way). Never
 * mutates its input; a file with no break passes as it is, its lines its git lines.
 *
 * For a file with one: its text with every break turned into an LF, and its git line L starting on line `startOf[L]`
 * of that text (prefix sums of the breaks, one pass). An added line the text holds at its line ({@link agreesWith}) is
 * split into its pieces, numbered from there; one it does not hold (git read a conversion: a Latin-1 0x85 is NEL in
 * git's text and U+FFFD on disk) is passed whole — split, its pieces would take the text's numbering, one of them a
 * later git line's — and judged by itself, as the line's own reading judges it. Removed lines are split too, each
 * piece keeping its line: a removed line's pieces carry the added pieces they equal (a classic-Mac file, one git line,
 * edited around a directive it keeps).
 *
 * `ownFirst`: of a file's removed pieces, the carries the split makes — a directive key its pieces hold more often than
 * its unsplit lines do, so one the line's own reading could not carry by — spent by that file's own added pieces before
 * any file draws on the change's (3.20.0 review 1, R1-DGX-01). A kept directive after a lone CR was otherwise taken by
 * a new one of the same text in an earlier-sorted file, and the merge showed both: the line reading reported the new
 * one, this reading the kept one. A carry the unsplit lines already make stays change-wide, in path order, as the
 * line's own reading spends it (a kept block comment is the same key whole and split): the two readings then
 * attribute it alike. Beyond its own added pieces' need a split carry stays change-wide too (a directive moved out
 * of a classic-Mac file, or out of a deleted one, still carries).
 *
 * A reading ADDED to the line's own (`gitChanges.ts#runSuppressionCheck`), never in its place: so it is louder where
 * the language's own line ends do not include the character (Go, a shell, a lone CR in YAML), and a piece that starts
 * inside a string is read as code — a one-line string closes at its line's end (`"a<U+2028>// …"`, legal JavaScript
 * since ES2019).
 */
export function inPieces(files: readonly SuppressionFile[]): {
  files: SuppressionFile[];
  lineOf: (file: SuppressionFile, line: number) => number;
  ownFirst: (file: SuppressionFile) => ReadonlyMap<string, number> | undefined;
} | null {
  const holds = (l: DiffLine): boolean => PIECE_BREAK.test(l.text);
  /** `text`'s pieces, each numbered by `lineOfPiece`; marked {@link SuppressionLine.piece} when there are two or more. */
  const piecesOf = (text: string, lineOfPiece: (j: number) => number): SuppressionLine[] => {
    const parts = text.split(PIECE_BREAK);
    return parts.map((t, j) => (parts.length > 1 ? { line: lineOfPiece(j), text: t, piece: true } : { line: lineOfPiece(j), text: t }));
  };
  const split = (ls: readonly DiffLine[]): SuppressionLine[] => ls.flatMap((l) => piecesOf(l.text, () => l.line));
  const maps = new Map<SuppressionFile, (line: number) => number>();
  const born = new Map<SuppressionFile, Map<string, number>>();
  /** The keys `pieces` holds more often than `whole` does (both read as the change-wide pool reads removed lines). */
  const splitBorn = (whole: readonly DiffLine[], pieces: readonly DiffLine[], lang: SuppressionLang): Map<string, number> => {
    const before = new Map<string, number>();
    const after = new Map<string, number>();
    countRemoved(whole, lang, before);
    countRemoved(pieces, lang, after);
    return new Map([...after].flatMap(([k, n]) => (n > (before.get(k) ?? 0) ? [[k, n - (before.get(k) ?? 0)] as const] : [])));
  };
  const out = files.map((f): SuppressionFile => {
    if (!(f.after !== null && PIECE_BREAK.test(f.after)) && !f.removed.some(holds) && !(f.removedOwn ?? []).some(holds)) return f;
    const removed = { removed: split(f.removed), ...(f.removedOwn !== undefined ? { removedOwn: split(f.removedOwn) } : {}) };
    // Its added lines are not judged (its text was not read, a deletion's say): its removed pieces count, as carries.
    if (f.after === null) return { path: f.path, added: f.added, ...removed, after: null };
    const gitLines = f.after.split(LF);
    const startOf: number[] = [];
    const gitOf: number[] = [];
    const pieces = new Set<number>();
    for (let i = 0; i < gitLines.length; i += 1) {
      const g = gitLines[i] ?? '';
      // The CR a CRLF line ends with is no break: an LF follows it in the text, not in its git line.
      const breaks = g.split(PIECE_BREAK).length - 1 - (i < gitLines.length - 1 && g.endsWith('\r') ? 1 : 0);
      startOf.push(gitOf.length + 1);
      for (let k = 0; k <= breaks; k += 1) {
        gitOf.push(i + 1);
        if (breaks > 0) pieces.add(gitOf.length);
      }
    }
    // A line past the text's end (it changed between the two reads) keeps its distance from the end.
    const pieceLineOf = (line: number): number => startOf[line - 1] ?? gitOf.length + line - gitLines.length;
    const raw = splitLines(withoutBom(f.after));
    // A line the text does not hold is passed whole: git's line, as the line's own reading reads it.
    const added = f.added.flatMap((a): SuppressionLine[] =>
      agreesWith(raw, a) ? piecesOf(addedTextOf(a), (j) => pieceLineOf(a.line) + j) : [{ line: pieceLineOf(a.line), text: a.text }],
    );
    const p: SuppressionFile = { path: f.path, added, ...removed, after: f.after.split(PIECE_BREAK).join(LF), pieces };
    maps.set(p, (line) => gitOf[line - 1] ?? gitLines.length + line - gitOf.length);
    const lang = suppressionLanguageOf(f.path);
    const mine = lang === null ? new Map<string, number>() : splitBorn(f.removed, removed.removed, lang);
    if (mine.size > 0) born.set(p, mine);
    return p;
  });
  if (maps.size === 0) return null;
  return { files: out, lineOf: (file, line) => maps.get(file)?.(line) ?? line, ownFirst: (file) => born.get(file) };
}
