/**
 * This machine's personal data a change adds (3.21.0) — the diff's fourth
 * in-process pass, under a name of its own ({@link PERSONAL_DATA_TOOL}). A
 * repository's visibility is not asked (that takes the network and a forge's
 * credentials, and a remote says where a repository is, not who can read it):
 * the rule keys on this machine's own values, personal in any repository — a
 * home path is also a path no other machine has.
 *
 *   | rule               | severity | an added line holding                                         |
 *   | ------------------ | -------- | ------------------------------------------------------------- |
 *   | home-path-added    | medium   | the home's account as a path segment after `Users` / `home`   |
 *   | private-term-added | medium   | a term of the user's private list (`personal-terms.txt`)      |
 *   | git-email-added    | low      | the address git commits under here, as a whole address        |
 *
 * The values ({@link personalValues}): the home's last segment when its parent
 * folder is named `Users` or `home` (any case), and the 8.3 short name the
 * temporary folder holds at that place when it differs (Windows); git's own
 * author and committer addresses, configured ones only (`user.useConfigOnly`:
 * never the address git makes up from the account and the host), none for a
 * domain with a `noreply.` label; the terms of the private list in
 * dev-guardian's data directory, four characters or more, each matched as a
 * word, a camel hump an edge too ({@link termTest}). Kept in memory: no
 * finding, reason or note holds one ({@link withoutValues}), and a finding is
 * keyed with nothing of its line (`fingerprint/findingIdentity.ts`).
 *
 * Every added line of every changed file is read whole — any format,
 * fixtures, snapshots, notebooks, lockfiles and generated bundles included: a
 * bundle holding the build machine's home path is the leak this pass is for —,
 * unless `.guardianignore` lists them: a path that list leaves out is not read
 * here, as by every step but the deferral-marker one (stated, 3.22.0; the
 * `personal-data` command reads it).
 * A removed line of the same text holding the same kind of value carries one
 * added one (a moved line, a file moved without `git mv`). Pure: the change's
 * files and the values in, findings and counts out (`gitChanges.ts` reads
 * them, and the machine's values).
 */

import { makeFinding } from '../runners/scannerParsers/index.js';
import type { Finding, Severity } from '../types.js';
import type { DiffLine } from './detect.js';
import { addedTextOf, take, type SuppressionFile } from './suppressions.js';

/** The `tool` of every finding here, and the pass's `tools_run` name. */
export const PERSONAL_DATA_TOOL = 'guardian-personal-data';

/** The values the pass looks for, and what the private list left out. */
export interface PersonalValues {
  /** The home's account, and its 8.3 short name: path segments after `Users` / `home`. */
  accounts: string[];
  emails: string[];
  /** The private list's terms, each with its line in the file. */
  terms: Array<{ term: string; line: number }>;
}

/** A term shorter than this is not looked for (its note never repeats it). */
const TERM_FLOOR = 4;

/** The pickaxe's longest length: room left for a listing's paths on Windows' 32,767-character command line. */
export const ERE_MAX = 8000;

const SEGMENTS = /[\\/]+/;

/**
 * The home's account and the 8.3 short name `tmp` holds in its place: the home's last segment when the segment above
 * it is `Users` or `home` (any case) — none for a home elsewhere (`/root`, `/srv/app`, a test's temporary home). The
 * short name has the 8.3 shape, a `~` and a digit: a TEMP under `C:\Users\Public` or `/Users/Shared` names no account.
 */
export function homeAccounts(home: string, tmp: string): string[] {
  const parts = home.split(SEGMENTS).filter((s) => s !== '');
  const account = parts[parts.length - 1];
  const parent = parts[parts.length - 2];
  if (account === undefined || parent === undefined || !/^(?:users|home)$/i.test(parent)) return [];
  const out = [account];
  const above = parts.slice(0, -1).map((s) => s.toLowerCase());
  const t = tmp.split(SEGMENTS).filter((s) => s !== '');
  const short = t[above.length];
  if (short !== undefined && /~\d/.test(short) && above.every((s, i) => t[i]?.toLowerCase() === s) && short.toLowerCase() !== account.toLowerCase()) out.push(short);
  return out;
}

/** The address of a `git var GIT_AUTHOR_IDENT` / `GIT_COMMITTER_IDENT` line (`Name <address> time zone`) — none for a `noreply.` domain. */
export function identEmail(ident: string): string | null {
  const email = /<([^<>\s]+@[^<>\s]+)>/.exec(ident)?.[1];
  if (email === undefined) return null;
  return /(?:^|\.)noreply\./i.test(email.slice(email.lastIndexOf('@') + 1)) ? null : email;
}

/** The note for a line of the private list shorter than {@link TERM_FLOOR} characters: its line number, never the term. */
export function shortNote(line: number): string {
  return `line ${String(line)} of your private list is shorter than ${String(TERM_FLOOR)} characters: not looked for`;
}

/**
 * The private list's terms (one a line, trimmed; blank and `#` lines skipped) and the lines shorter than
 * {@link TERM_FLOOR} characters, with a note for each ({@link shortNote}). `first`: the list's line `text` starts on — a tail
 * another tool appended starts after the file's own lines (3.22.0).
 */
export function privateTerms(text: string, first = 1): { terms: Array<{ term: string; line: number }>; notes: string[]; short: number[] } {
  const terms: Array<{ term: string; line: number }> = [];
  const short: number[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const term = raw.trim();
    if (term === '' || term.startsWith('#')) return;
    if ([...term].length < TERM_FLOOR) short.push(first + i);
    else terms.push({ term, line: first + i });
  });
  return { terms, notes: short.map(shortNote), short };
}

/** Every value, as written. */
export function everyValue(v: PersonalValues): string[] {
  return [...v.accounts, ...v.emails, ...v.terms.map((t) => t.term)];
}

/**
 * `value` for POSIX ERE and V8 alike: each ASCII letter as `[Xx]`, another letter with a case as the alternation of
 * its case forms (`(å|Å)`, `(ß|SS|ss)`: never a bracket, which a byte-wise regex reads byte by byte; a superset — the
 * JS rule decides), every other special ASCII character in a bracket of its own.
 */
export function folded(value: string): string {
  return [...value]
    .map((c) => {
      if (/[A-Za-z]/.test(c)) return `[${c.toUpperCase()}${c.toLowerCase()}]`;
      const forms = [...new Set([c, c.toUpperCase(), c.toLowerCase(), c.toUpperCase().toLowerCase(), c.toLowerCase().toUpperCase()])];
      if (forms.length > 1) return `(${forms.join('|')})`;
      if (c === '^') return '[\\^]';
      if (c === ']') return '[]]';
      return /[.$*+?()[{}|\\-]/.test(c) ? `[${c}]` : c;
    })
    .join('');
}

/** `v` as a literal of a regular expression, Unicode mode included (where `\-` outside a class is an error). */
const escaped = (v: string): string => v.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

/** What `git diff -G` lists by (the home and the addresses first, then the terms while it fits), and the terms left out. */
export function personalPickaxe(v: PersonalValues): { ere: string; terms: Array<{ term: string; line: number }>; leftOut: number } {
  const homes = v.accounts.length > 0 ? [`${folded('users')}[\\\\/]+(${v.accounts.map(folded).join('|')})`, `${folded('home')}[\\\\/]+(${v.accounts.map(folded).join('|')})`] : [];
  const parts = [...homes, ...v.emails.map(folded)];
  const terms: Array<{ term: string; line: number }> = [];
  let length = parts.join('|').length;
  for (const t of v.terms) {
    const f = folded(t.term);
    if (length + f.length + 1 > ERE_MAX) continue;
    parts.push(f);
    terms.push(t);
    length += f.length + 1;
  }
  return { ere: parts.join('|'), terms, leftOut: v.terms.length - terms.length };
}

/** One kind of value, as an added line is judged for it. */
interface PersonalRule {
  rule: 'home-path-added' | 'git-email-added' | 'private-term-added';
  /** The term's line in the private list (a term rule), else null. */
  at: number | null;
  test: { test: (text: string) => boolean };
}

/** A value's end: no character that continues a name (a letter, a digit, `_`, `-`, or `.` before one of them). */
const NAME_ENDS = '(?![\\p{L}\\p{N}_-]|\\.[\\p{L}\\p{N}_-])';

/** A letter or a digit: what a term's word continues with. */
const WORD = /[\p{L}\p{N}]/u;
const UPPER = /\p{Lu}/u;
const LOWER = /\p{Ll}/u;

/** The character of `text` that ends at `i` (a surrogate pair whole), or undefined at its start. */
function charBefore(text: string, i: number): string | undefined {
  if (i <= 0) return undefined;
  const pair = i >= 2 ? text.slice(i - 2, i) : '';
  return [...pair].length === 1 ? pair : text.slice(i - 1, i);
}

/** The character of `text` that starts at `i`, or undefined at its end. */
function charAt(text: string, i: number): string | undefined {
  const cp = text.codePointAt(i);
  return cp === undefined ? undefined : String.fromCodePoint(cp);
}

/**
 * Whether a text's two adjacent characters `a` `b` (`c` the one after `b`) meet at a word's edge: no letter or digit
 * on one side, or a camel / Pascal hump — lower case then upper case (`acme|Client`, `fetch|Acme`), or an upper case
 * letter that starts a lower case run after another upper case one (`ACME|Client`); never inside a run of one case
 * (`mark|down`, `MARK|DOWN`), nor beside a digit (`acme|2`, `v2|acme`).
 */
function edge(a: string | undefined, b: string | undefined, c: string | undefined): boolean {
  if (a === undefined || b === undefined || !WORD.test(a) || !WORD.test(b)) return true;
  return (LOWER.test(a) && UPPER.test(b)) || (UPPER.test(a) && UPPER.test(b) && c !== undefined && LOWER.test(c));
}

/**
 * A term as a word, in any case: at an end that is a letter or a digit, a word's edge there ({@link edge}) — no letter
 * or digit beside it, or a camel / Pascal hump (review 2 of 3.21.0: `AcmeClient`, `acmeApiKey`, `fetchAcmeOrders` hold
 * the term `acme`) — the part the home's and the address's ends share besides (`_`, `-` and `.` continue an account or
 * an address, never a term: `acme-prod`, `ACME_KEY` and `acme.corp` hold it; `pacmen`, `acmeclient`, and `Mark` in
 * `markdown`, do not). An end that is neither (`@acme.corp`, `C:\Clients\`) takes any neighbour. {@link withoutValues}
 * cleans a term by it too.
 */
function termTest(term: string): { test: (text: string) => boolean } {
  const chars = [...term];
  const left = WORD.test(chars[0] ?? '');
  const right = WORD.test(chars[chars.length - 1] ?? '');
  const re = new RegExp(escaped(term), 'giu');
  return {
    test: (text) => {
      re.lastIndex = 0;
      for (let m = re.exec(text); m !== null; m = re.exec(text)) {
        const inner = [...m[0]];
        const end = m.index + m[0].length;
        const next = charAt(text, end);
        const atLeft = !left || edge(charBefore(text, m.index), inner[0], inner[1]);
        if (atLeft && (!right || edge(inner[inner.length - 1], next, next === undefined ? undefined : charAt(text, end + next.length)))) return true;
        // A match inside this one may start at an edge (`xla|LALA` for `lala`): look again one character on.
        re.lastIndex = m.index + 1;
      }
      return false;
    },
  };
}

/** The rules of `v`, in the order a line is judged: the home, the addresses, then each term. */
export function personalRules(v: PersonalValues): PersonalRule[] {
  const out: PersonalRule[] = [];
  if (v.accounts.length > 0) {
    out.push({ rule: 'home-path-added', at: null, test: new RegExp(`(?:users|home)[\\\\/]+(?:${v.accounts.map(escaped).join('|')})${NAME_ENDS}`, 'iu') });
  }
  for (const e of v.emails) {
    out.push({ rule: 'git-email-added', at: null, test: new RegExp(`(?<![A-Za-z0-9._+-])${escaped(e)}(?![A-Za-z0-9_+-]|\\.[A-Za-z0-9])`, 'i') });
  }
  for (const t of v.terms) out.push({ rule: 'private-term-added', at: t.line, test: termTest(t.term) });
  return out;
}

/** Whether `text` (a line, or an untracked file's whole text) holds one of `rules`' values. */
export function holdsPersonal(rules: readonly PersonalRule[], text: string): boolean {
  return rules.some((r) => r.test.test(text));
}

/** The sentence a text holding one of the values is replaced by, whole. */
export const VALUE_LEFT_OUT = 'a git message that held one of your values was left out';

/**
 * `text`, or {@link VALUE_LEFT_OUT} when it holds a value: as a token (no letter or digit on either side, any case) or
 * in its folded form (what git's trace prints of the pickaxe), and a term wherever the rule finds one ({@link termTest}:
 * at a camel hump too — a path `src/AcmeClient.ts`). Every reason and note of the pass goes through it: a project path
 * under the home is in git's own messages, and `git var`'s error holds the address git made up.
 */
export function withoutValues(text: string, v: PersonalValues): string {
  for (const value of everyValue(v)) {
    if (new RegExp(`(?<![A-Za-z0-9])${escaped(value)}(?![A-Za-z0-9])`, 'i').test(text) || text.includes(folded(value))) return VALUE_LEFT_OUT;
  }
  return v.terms.some((t) => termTest(t.term).test(text)) ? VALUE_LEFT_OUT : text;
}

/** What the pass counted. */
export interface PersonalCounts {
  /** Files read: listed (a value on an added or removed line) or untracked and holding one. */
  files: number;
  reported: number;
  /** Carried by a removed line of the same text holding the same kind of value: not new. */
  carried: number;
}

const SEVERITY: Readonly<Record<PersonalRule['rule'], Severity>> = { 'home-path-added': 'medium', 'private-term-added': 'medium', 'git-email-added': 'low' };

function finding(r: PersonalRule, path: string, line: number): Finding {
  const common = { tool: PERSONAL_DATA_TOOL, rule_id: r.rule, severity: SEVERITY[r.rule], category: 'compliance' as const, subcategory: 'personal-data', file_path: path, line_start: line, line_end: line };
  if (r.rule === 'home-path-added') {
    return makeFinding({
      ...common,
      title: `${path}:${line} adds a path into your home directory`,
      message:
        'A tracked file would show where your files live on this machine, your account name with it — public once pushed to a ' +
        'public repository, and a path no other machine has. Use a path relative to the project, ~ / $HOME / %USERPROFILE%, or an ' +
        'invented one (C:\\Users\\fixture-user, /home/fixture-user). The value is not repeated here.',
    });
  }
  if (r.rule === 'git-email-added') {
    return makeFinding({
      ...common,
      title: `${path}:${line} adds the email address git commits under here`,
      message:
        'It is the address git signs your commits with (user.email, author.email, GIT_AUTHOR_EMAIL). If it is meant to be ' +
        'published — an author field, a security contact — keep it; otherwise use an invented one (dev@example.com) or your ' +
        "forge's no-reply address. The value is not repeated here.",
    });
  }
  // Which term of the list it is (3.22.0): its line, after the `:` — the identity's key, so accepting one term never
  // hides another in the same file (`fingerprint/findingIdentity.ts`). A home path and an address keep `personal-data`.
  return makeFinding({
    ...common,
    subcategory: `personal-data:term-${String(r.at ?? 0)}`,
    title: `${path}:${line} adds the term on line ${String(r.at ?? 0)} of your private list`,
    message:
      "A term you listed in your private list (personal-terms.txt in dev-guardian's data directory) as never to be committed. " +
      'Remove it, or take it off the list. The term is not repeated here.',
  });
}

/** A line's carry key: its kind and its text, blanks collapsed. */
const keyOf = (rule: string, text: string): string => `${rule}\0${text.replace(/\s+/g, ' ').trim()}`;

/** Each value `removed` holds, by its kind and its line's text, counted into `into`: each carries one added one. */
function countRemoved(removed: readonly DiffLine[], rules: readonly PersonalRule[], into: Map<string, number>): void {
  for (const r of removed) {
    const text = addedTextOf(r);
    for (const rule of firstOfEachKind(rules, text)) into.set(keyOf(rule.rule, text), (into.get(keyOf(rule.rule, text)) ?? 0) + 1);
  }
}

/** The rules a line holds a value of, one of each kind (the first term of the list it holds). */
function firstOfEachKind(rules: readonly PersonalRule[], text: string): PersonalRule[] {
  const seen = new Set<string>();
  const out: PersonalRule[] = [];
  for (const r of rules) {
    if (seen.has(r.rule) || !r.test.test(text)) continue;
    seen.add(r.rule);
    out.push(r);
  }
  return out;
}

/** Every finding and count of one change's files: each added line read whole, one finding of each kind a line at most. */
export function detectPersonalData(files: readonly SuppressionFile[], rules: readonly PersonalRule[]): { findings: Finding[]; counts: PersonalCounts } {
  const counts: PersonalCounts = { files: files.length, reported: 0, carried: 0 };
  const findings: Finding[] = [];
  const carried = new Map<string, number>();
  for (const f of files) countRemoved(f.removed, rules, carried);
  for (const f of files) {
    const own = new Map<string, number>();
    countRemoved(f.removedOwn ?? [], rules, own);
    for (const a of f.added) {
      const text = addedTextOf(a);
      for (const r of firstOfEachKind(rules, text)) {
        if (take(own, keyOf(r.rule, text)) || take(carried, keyOf(r.rule, text))) {
          counts.carried += 1;
          continue;
        }
        counts.reported += 1;
        findings.push(finding(r, f.path, a.line));
      }
    }
  }
  return { findings, counts };
}
