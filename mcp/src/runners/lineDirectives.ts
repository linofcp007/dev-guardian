/**
 * Where a defect is, when the code itself says it is somewhere else (3.28.1).
 *
 * Go, C, C++, C#, F# and Visual Basic have an instruction that tells the
 * compiler "the next line is line N of file F" (`//line F:N`, `#line N "F"`),
 * written by code generators so an error names the source a person edits.
 * cppcheck, the .NET analyzers and gosec (its line always, its file since
 * 2.31.0) report a defect at F:N. F is whatever the code says: another file of
 * the project, one nobody reviews, `/etc/passwd`. Measured on cppcheck 2.22.0,
 * gosec 2.30.0 and 2.31.0 and the .NET 10 SDK: one such line above a defect
 * and
 *
 *   - cppcheck's was dropped as "outside the project", in every scan;
 *   - a scan of a few files, or a review, dropped it as not theirs;
 *   - one placed on the line of a finding already accepted became that one.
 *
 * So the files a scanner was given are read for the instruction. A finding
 * placed at a name one of them gives is reported at the file that holds the
 * instruction, with no line, and says where the code places it. Where that
 * name is also a file of the scan, both are reported: which of the two holds
 * the defect cannot be told. Louder on purpose; a project whose files hold
 * none reads as it always did.
 *
 * Read loosely: an instruction in a string or a comment counts too, one that
 * cannot be read whole counts as one that names every file, and names are
 * compared without case.
 */

import { posix } from 'node:path';
import { computeFingerprint } from '../fingerprint/findingFingerprint.js';
import { readProjectText } from '../platform/projectFs.js';
import type { Finding } from '../types.js';
import { toPosixPath, toRelativeIfPossible, type ParserContext, type ParserOutput, type ScannerParser } from './scannerParsers/index.js';

/** The compilers' families: which files hold an instruction, and how it is written. */
export type DirectiveFamily = 'go' | 'c' | 'dotnet';

const SOURCES: Readonly<Record<DirectiveFamily, RegExp>> = {
  go: /\.go$/i,
  c: /\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|h\+\+|inc|inl|ipp|tpp|tcc|def)$/i,
  dotnet: /\.(?:cs|csx|vb|fs|fsi|fsx)$/i,
};

/** The largest source read for an instruction; a larger one counts as one that names every file. */
const MAX_SOURCE_BYTES = 32 * 1024 * 1024;

/** What follows the `#` of an instruction: `line 3 "f"`, `3 "f"`, `file "f"`, `ExternalSource("f", 3)`. */
const HASH_WORD = /^(?:line\b|file\b|ExternalSource\b|\d)/i;
/** How much of a line is read after a `#`; an instruction that goes on past it counts as one that names every file. */
const MAX_AFTER_HASH = 4096;
/** How many `#` of one line are tried (each after a comment that ends there); a line with more counts as one that names every file. */
const MAX_HASHES = 32;

/** The lines one name's instructions start from: `any` where a number was not read, or there are too many. */
type Starts = number[] | 'any';
const MAX_STARTS = 2000;

/** One file's instructions: the names they give; empty when they give none but a line of the same file. */
interface Directives {
  file: string;
  names: ReadonlyMap<string, Starts>;
  /** The file's own lines: an instruction reaches no further than that many below the line it gives. */
  lines: number;
  /** Not read, or not whole: it may name any file. */
  unread: boolean;
}

/** An instruction's name, and the line it gives; null where that is not a plain number. */
interface Name {
  name: string;
  line: number | null;
}

type Said = Pick<Directives, 'unread'> & { names: Name[] };

/** A line as an instruction writes it: a plain number of up to nine digits (cppcheck reads a longer one as another number). */
function plainLine(text: string): number | null {
  return /^\d{1,9}$/.test(text) ? Number(text) : null;
}

/** A name as an instruction or a report writes it, comparable: `/` separated, no drive, no `.` or `..` left, lower case. */
function key(name: string): string {
  const slashed = toPosixPath(name).replace(/\/{2,}/g, '/');
  return posix.normalize(slashed).toLowerCase();
}

/** Go's: `//line f:3` at a line's start, and the block-comment form anywhere; null when there is none. */
function goSaid(text: string): Said | null {
  const said: string[] = [];
  for (const m of text.matchAll(/^\/\/line ([^\r\n]*)/gm)) said.push(m[1] ?? '');
  const open = '/*line ';
  for (let at = text.indexOf(open); at >= 0; ) {
    const close = text.indexOf('*/', at);
    // Every opener up to the close: the first may be a string's.
    for (const one of text.slice(at + open.length, close < 0 ? undefined : close).split(open)) said.push(one);
    at = close < 0 ? -1 : text.indexOf(open, close);
  }
  if (said.length === 0) return null;
  const names = said.map((s): Name => {
    const m = /^([^]*?):(\d+)(?::\d+)?$/.exec(s.trim().slice(-MAX_AFTER_HASH));
    return m === null ? { name: s.trim(), line: null } : { name: m[1] ?? '', line: plainLine(m[2] ?? '') };
  });
  return { unread: false, names: names.filter((n) => n.name !== '') };
}

/**
 * The `#line` family's. A `#` counts where only blanks come before it on its
 * line, or a comment that ends there; the comments after it are passed over,
 * and one that does not end on the line leaves the instruction unread.
 */
function hashSaid(text: string): Said | null {
  if (!text.includes('#')) return null;
  const names: Name[] = [];
  let found = false;
  let unread = false;
  for (const line of text.replace(/\\[ \t]*\r?\n/g, '').split(/\r\n|\r|\n/)) {
    let tried = 0;
    for (let at = line.indexOf('#'); at >= 0; at = line.indexOf('#', at + 1)) {
      let before = at;
      while (before > 0 && /\s/.test(line.charAt(before - 1))) before -= 1;
      if (before > 0 && !line.startsWith('*/', before - 2)) continue;
      tried += 1;
      if (tried > MAX_HASHES) {
        found = unread = true;
        break;
      }
      const rest = line.slice(at + 1, at + 1 + MAX_AFTER_HASH).replace(/\/\*.*?\*\//g, ' ').trimStart();
      const cut = line.length > at + 1 + MAX_AFTER_HASH;
      if (rest.startsWith('/*') || (rest === '' && cut)) {
        found = unread = true;
      } else if (HASH_WORD.test(rest)) {
        found = true;
        if (cut) unread = true;
        const line = plainLine(/^(?:line\s*)?(\d+)\s*(?="|$)/i.exec(rest)?.[1] ?? '');
        for (const m of rest.matchAll(/"([^"]*)"/g)) names.push({ name: m[1] ?? '', line });
      }
    }
  }
  return found ? { names, unread } : null;
}

/** Where the instructions of a scan's files place findings. */
class LineDirectives {
  private readonly scanned: ReadonlySet<string>;

  constructor(
    private readonly projectPath: string,
    private readonly holders: readonly Directives[],
    scanned: readonly string[],
  ) {
    this.scanned = new Set(scanned.map(key));
  }

  /**
   * The file whose instruction may have placed a finding at `line` of `file`
   * (as the scanner wrote it), or null. A path outside the project is one no
   * scanned file has: where it is no name read here (an escape, a macro), the
   * first file holding an instruction stands for it.
   */
  holderOf(file: string, line: number | undefined): string | null {
    const k = key(toRelativeIfPossible(file, this.projectPath));
    const reaches = (h: Directives): boolean => {
      const starts = h.names.get(k);
      if (starts === undefined) return false;
      return starts === 'any' || line === undefined || starts.some((from) => line >= from - 1 && line <= from + h.lines);
    };
    const named = this.holders.find(reaches) ?? this.holders.find((h) => h.unread);
    if (named !== undefined) return named.file;
    return k.startsWith('/') || k.startsWith('../') ? (this.holders[0]?.file ?? null) : null;
  }

  private holds(file: string): boolean {
    const k = key(toRelativeIfPossible(file, this.projectPath));
    return this.holders.some((h) => key(h.file) === k);
  }

  /** `findings`, each one an instruction may have placed reported where the instruction is (see the module comment). */
  place(findings: readonly Finding[]): Finding[] {
    const out: Finding[] = [];
    const seen = new Map<string, number>();
    const nth = (what: string): string => {
      const n = (seen.get(what) ?? 0) + 1;
      seen.set(what, n);
      return n === 1 ? '' : ` (${String(n)})`;
    };
    for (const f of findings) {
      const file = f.file_path;
      if (file === undefined || file === '') {
        out.push(f);
        continue;
      }
      const at = `${file}${f.line_start === undefined ? '' : `:${String(f.line_start)}`}`;
      const holder = this.holderOf(file, f.line_start);
      const own = this.holds(file);
      if (holder !== null && !(own && key(holder) === key(toRelativeIfPossible(file, this.projectPath)))) {
        // Its own place too, where that is a file of the scan: the defect may well be there.
        if (this.scanned.has(key(toRelativeIfPossible(file, this.projectPath)))) out.push(f);
        const said = `${at}${nth(`${f.rule_id ?? ''}|${holder}|${at}`)}`;
        const { line_start: _start, line_end: _end, ...rest } = f;
        const moved: Finding = {
          ...rest,
          file_path: holder,
          snippet: said,
          message: `${f.message ?? f.title} — the scanner places it at ${at}, a name a line directive gives (\`//line\`, \`#line\`): the defect may be in ${holder}, below that directive`,
        };
        out.push(refingerprinted(moved));
      } else if (own) {
        // The right file; its line is what a directive in it says, so two defects may claim one line.
        const again = nth(`${f.rule_id ?? ''}|${at}`);
        out.push(again === '' ? f : refingerprinted({ ...f, snippet: `${f.snippet ?? at}${again}` }));
      } else {
        out.push(f);
      }
    }
    return out;
  }
}

function refingerprinted(f: Finding): Finding {
  return { ...f, fingerprint: computeFingerprint(f) };
}

/** The directives of `files` (project-relative) of `family`, or null when none holds one. */
export function lineDirectivesOf(projectPath: string, files: readonly string[], family: DirectiveFamily): LineDirectives | null {
  const sources = files.map((f) => f.replace(/\\/g, '/')).filter((f) => SOURCES[family].test(f)).sort();
  const holders: Directives[] = [];
  for (const file of sources) {
    const read = readProjectText(projectPath, file, MAX_SOURCE_BYTES);
    if (read.status === 'absent') continue;
    const said: Said | null = read.status !== 'ok' ? { names: [], unread: true } : family === 'go' ? goSaid(read.text) : hashSaid(read.text);
    if (said === null) continue;
    // A relative name is the scanner's own choice of base: the file's folder (gosec), or as written (cppcheck, .NET).
    const dir = posix.dirname(file);
    const names = new Map<string, Starts>();
    const add = (k: string, line: number | null): void => {
      const known = names.get(k);
      if (known === 'any') return;
      if (line === null || (known !== undefined && known.length >= MAX_STARTS)) names.set(k, 'any');
      else if (known === undefined) names.set(k, [line]);
      else known.push(line);
    };
    for (const { name, line } of said.names) {
      const asWritten = key(toRelativeIfPossible(name, projectPath));
      add(asWritten, line);
      if (!asWritten.startsWith('/')) add(key(posix.join(dir, toPosixPath(name))), line);
    }
    holders.push({ file, names, lines: read.status === 'ok' ? read.text.split('\n').length : 0, unread: said.unread });
  }
  return holders.length === 0 ? null : new LineDirectives(projectPath, holders, sources);
}

/**
 * `parser`, its findings placed by `directives` ({@link LineDirectives.place})
 * — before the parser drops one that lies outside the project
 * ({@link ParserContext.keep_outside}): with a directive in the scan, that
 * place is a word of the code's.
 */
export function placedBy(parser: ScannerParser, directives: LineDirectives | null): ScannerParser {
  if (directives === null) return parser;
  return {
    name: parser.name,
    parse(input: unknown, ctx: ParserContext = {}): ParserOutput {
      const out = parser.parse(input, { ...ctx, keep_outside: true });
      return { ...out, findings: directives.place(out.findings) };
    },
  };
}
