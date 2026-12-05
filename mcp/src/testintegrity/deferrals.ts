/**
 * Deferral markers a change adds (3.21.0) — the diff's third in-process pass,
 * beside `detect.ts` and `suppressions.ts`, under a name of its own
 * ({@link DEFERRALS_TOOL}), so no reader of the verdict takes one for a
 * weakened test or a suppression. A comment the change adds whose text STARTS
 * with one of the four marker words is work left for later: an agent
 * misjudges how long deferred work takes, and the next change copies the habit.
 *
 *   | rule           | severity | an added comment that starts with                          |
 *   | -------------- | -------- | ---------------------------------------------------------- |
 *   | deferral-added | medium   | the word in capitals (then its end, a blank or `: ( [ ! , . ;`), |
 *   |                |          | or in any case directly followed by `:` or `(`,             |
 *   |                |          | or the doc tag `@todo` / `\todo` in any case (3.22.0: PHPDoc, |
 *   |                |          | JSDoc, Doxygen), followed as the word in capitals is          |
 *
 * The comment's text is read after its gutter (blanks and `* / ! #`: JSDoc's
 * ` * `, Rust's `///` / `//!`, `##`), so `TODOS`, `XXXL` and a phone mask
 * `XXX-XXX-XXXX` are no markers, nor `// Todo list item` or `// Hack around …`.
 * The way out is to name what tracks the work right after the word — one
 * optional blank, then `(` or `[` around an id that carries a number:
 * `#123`, `PROJ-123`, a dev-spec-driven test ID `T-7`, `b/123456`, `org/repo#4`
 * ({@link REF}). Such a marker is counted on the pass's reason line, never
 * reported. The id is not looked up: any number in that shape passes.
 *
 * Read with the suppressions pass's lexer (`suppressions.ts#readLines`), in
 * the file's context after the change: only its comments, never a string, a
 * template, a heredoc or a line inside one an earlier line opened; only the
 * languages it lexes ({@link DEFERRAL_PASS}'s `reads`), never a fixture,
 * `testdata` or a snapshot (`NOT_TESTS`). One finding a line at most: the first
 * comment part holding a marker.
 *
 * A removed marker carries one added marker with the same text (the word in
 * capitals and the comment from it to its end, blanks collapsed), change-wide
 * in path order, a file's own `removedOwn` lines first — a moved block, a file
 * moved without `git mv`. A removed line is lexed alone, as the suppressions
 * pass lexes one, and read whole as a comment when its first non-blank
 * character is `*`: a block comment's continuation (a moved JSDoc), which reads
 * as code alone.
 *
 * Pure: the change's files in, findings and counts out (`gitChanges.ts`
 * reads them). `DEFERRAL_ERE` is the tokens for `git diff -G` — every marker
 * either reading finds holds one — never the words in any case alone
 * (Portuguese and Spanish `todo` / `todos` would list most files of a change).
 */

import { makeFinding } from '../runners/scannerParsers/index.js';
import type { Finding } from '../types.js';
import { NOT_TESTS, type DiffLine } from './detect.js';
import {
  addedTextOf,
  agreesWith,
  readLines,
  splitLines,
  suppressionLanguageOf,
  take,
  withoutBom,
  type LineRead,
  type SuppressionFile,
  type SuppressionLang,
} from './suppressions.js';

/** The `tool` of every finding here, and the pass's `tools_run` name. */
export const DEFERRALS_TOOL = 'guardian-deferrals';

/** Its one rule: dev-spec-driven's finish reads it by this id alone (its deferral-markers blocker). */
export const DEFERRAL_RULE = 'deferral-added';

/** A comment's gutter: blanks and `* / ! #`. */
const GUTTER = /[\s*/!#]*/y;
/** A marker word in capitals, then the comment's end, a blank or one of `: ( [ ! , . ;`. */
const UPPER = /(TODO|FIXME|XXX|HACK)(?=$|[\s:([!,.;])/y;
/** The same words in any case, directly followed by `:` or `(`. */
const ANY = /(todo|fixme|xxx|hack)(?=[:(])/iy;
/**
 * The doc tag PHPDoc, JSDoc and Doxygen spell the first word with (3.22.0): `@todo` or `\todo`, in any case, then the
 * comment's end, a blank or one of `: ( [ ! , . ;` — as a word in capitals is followed.
 */
const TAG = /[@\\](todo)(?=$|[\s:([!,.;])/iy;
/** What tracks it, right after the word: one optional blank, `(` or `[` around an id that carries a number, `)` or `]`. */
const REF = /[ \t]?[([][ \t]*(?:#\d+|[A-Za-z][A-Za-z0-9_]*-\d+|[A-Za-z][\w.-]*\/\d+|[\w.-]+\/[\w.-]+#\d+)[ \t]*[)\]]/y;

/** The tokens for `git diff -G` (POSIX ERE: literals and bracket classes, `|`-joined — V8 reads them alike). */
export const DEFERRAL_ERE: string = [
  'TODO',
  'FIXME',
  'XXX',
  'HACK',
  '[Tt][Oo][Dd][Oo][(:]',
  '[Ff][Ii][Xx][Mm][Ee][(:]',
  '[Xx][Xx][Xx][(:]',
  '[Hh][Aa][Cc][Kk][(:]',
  // The doc tags (3.22.0): `@todo`, and `\todo` — a backslash escaped for the ERE, V8 reading it alike.
  '@[Tt][Oo][Dd][Oo]',
  '\\\\[Tt][Oo][Dd][Oo]',
].join('|');
const DEFERRAL_JS = new RegExp(DEFERRAL_ERE);

/** Whether `text` holds one of {@link DEFERRAL_ERE}'s tokens. */
export function mayHoldDeferral(text: string): boolean {
  return DEFERRAL_JS.test(text);
}

/** The language a file is read in, or null: the lexed languages, never a fixture's file. */
function lexedLanguage(path: string): SuppressionLang | null {
  return NOT_TESTS.test(path) ? null : suppressionLanguageOf(path);
}

/** What the pass reads with the change reader (`gitChanges.ts#readTokenChanges`): its own inputs, its own notes' words. */
export const DEFERRAL_PASS = {
  ere: DEFERRAL_ERE,
  holds: mayHoldDeferral,
  reads: (path: string): boolean => lexedLanguage(path) !== null,
  forPass: ' for deferral markers',
  tokenName: 'a deferral marker',
};

/**
 * A marker one comment's text starts with: its word in capitals (a doc tag as found, lower-cased), its carry key (the
 * word in capitals: a tag carries the word's text), whether it names what tracks it.
 */
interface Marker {
  word: string;
  key: string;
  referenced: boolean;
}

/** The marker `text` (a comment's text, from just after its opener) starts with, after its gutter — or null. */
function markerIn(text: string): Marker | null {
  GUTTER.lastIndex = 0;
  GUTTER.exec(text);
  const at = GUTTER.lastIndex;
  UPPER.lastIndex = at;
  let m = UPPER.exec(text);
  if (m === null) {
    ANY.lastIndex = at;
    m = ANY.exec(text);
  }
  let tag = false;
  if (m === null) {
    TAG.lastIndex = at;
    m = TAG.exec(text);
    tag = m !== null;
  }
  // The whole match (a tag with its `@` / `\`), and the word in it.
  const found = m?.[0];
  const name = m?.[1];
  if (found === undefined || name === undefined) return null;
  const upper = name.toUpperCase();
  const after = at + found.length;
  REF.lastIndex = after;
  return { word: tag ? found.toLowerCase() : upper, key: `${upper}${text.slice(after)}`.replace(/\s+/g, ' ').trim(), referenced: REF.test(text) };
}

/** The marker a line's first comment part holding one starts with, as `read` lexed it; a literal line holds none. */
function markerOn(line: string, read: LineRead): Marker | null {
  if (read.literal) return null;
  for (const part of read.comments) {
    const m = markerIn(line.slice(part.start, part.end));
    if (m !== null) return m;
  }
  return null;
}

/** A removed line led by `*` (blanks first): a block comment's continuation, read whole as its comment. */
const STAR_LED = /^\s*\*/;

/** Each marker `removed` holds, by its key, counted into `into`: each carries one added marker. */
function countRemoved(removed: readonly DiffLine[], lang: SuppressionLang, into: Map<string, number>): void {
  for (const r of removed) {
    const text = addedTextOf(r);
    const read = readLines(text, lang)[0];
    const m = STAR_LED.test(text) ? markerIn(text) : read === undefined ? null : markerOn(text, read);
    if (m !== null) into.set(m.key, (into.get(m.key) ?? 0) + 1);
  }
}

/** What the pass counted (see the module comment). */
export interface DeferralCounts {
  /** Files read: a lexed language's, with a token on an added or removed line. */
  files: number;
  /** New markers: reported + referenced. */
  added: number;
  reported: number;
  /** Naming what tracks them, right after the word. */
  referenced: number;
  /** Carried by a removed marker of the same text: not new. */
  carried: number;
  /** Files with added lines whose text was not read (the bound, or unreadable): not judged. */
  unread: number;
}

function finding(path: string, line: number, word: string): Finding {
  return makeFinding({
    tool: DEFERRALS_TOOL,
    rule_id: DEFERRAL_RULE,
    severity: 'medium',
    category: 'quality',
    subcategory: 'deferral',
    title: `${path}:${line} adds a ${word} comment that names no issue or task`,
    message:
      `This change leaves work for later in a comment (${word}). Do it now, delete the comment if nothing is left to do, or ` +
      `name what tracks it right after the word: ${word}(#<issue>), ${word}(<KEY>-<n>) or ${word}(T-<n>) — the id is not ` +
      'looked up. An agent misjudges how long deferred work takes, and the next change copies the habit.',
    file_path: path,
    line_start: line,
    line_end: line,
  });
}

/** Every finding and count of one change's files (see the module comment). */
export function detectDeferrals(files: readonly SuppressionFile[]): { findings: Finding[]; counts: DeferralCounts } {
  const counts: DeferralCounts = { files: 0, added: 0, reported: 0, referenced: 0, carried: 0, unread: 0 };
  const findings: Finding[] = [];
  // Every removed marker of the change, by its key: each carries one added marker.
  const carried = new Map<string, number>();
  for (const f of files) {
    const lang = lexedLanguage(f.path);
    if (lang !== null) countRemoved(f.removed, lang, carried);
  }
  for (const f of files) {
    const lang = lexedLanguage(f.path);
    if (lang === null) continue;
    counts.files += 1;
    if (f.added.length === 0) continue;
    if (f.after === null) {
      counts.unread += 1;
      continue;
    }
    // The removed markers that carry this file's own added ones only (`removedOwn`), spent before the change's.
    const own = new Map<string, number>();
    countRemoved(f.removedOwn ?? [], lang, own);
    const after = withoutBom(f.after);
    const raw = splitLines(after);
    const lines = readLines(after, lang);
    for (const a of f.added) {
      const text = addedTextOf(a);
      // The diff and the text disagree on this line (a conversion, or a change between the two reads): lexed alone.
      const inText = lines[a.line - 1];
      const read = inText !== undefined && agreesWith(raw, a) ? inText : readLines(text, lang)[0];
      const m = read === undefined ? null : markerOn(text, read);
      if (m === null) continue;
      if (take(own, m.key) || take(carried, m.key)) {
        counts.carried += 1;
        continue;
      }
      counts.added += 1;
      if (m.referenced) {
        counts.referenced += 1;
        continue;
      }
      counts.reported += 1;
      findings.push(finding(f.path, a.line, m.word));
    }
  }
  return { findings, counts };
}
