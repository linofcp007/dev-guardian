/**
 * Which pip requirements files are safe to hand to an installer the user did
 * not ask for — create_fix_pr's pip step and its `deps_audit` re-scan, whose
 * `pip-audit` installs every requirement into a temporary virtualenv (and
 * builds any sdist it fetches). An ALLOWLIST, failing closed (review of 3.0,
 * W2E): the first version matched pip's grammar with regular expressions and
 * was bypassed a dozen ways, each confirmed against pip 26's own parser —
 * `--index` (optparse takes any unique prefix of `--index-url`), `-egit+…`
 * glued, `-e "git+…"` quoted, a `\r`, `\f` or U+2028 that pip's
 * `str.splitlines` breaks a line on, `--ind\` + `ex-url` (pip joins
 * continuations with nothing between), a UTF-16 or `coding: utf-7` file, an
 * include in quotes, `\\host\share\pkg.tar.gz` (on Windows, `pip` reaches
 * the share and sends the user's credentials to it), `file://host/share/…`.
 *
 * So nothing is recognised as bad. A requirements file is installable only
 * when every logical line — decoded, split and joined exactly as
 * `pip/_internal/req/req_file.py` does — is:
 *
 *   - blank, or a comment;
 *   - a plain PEP 508 requirement with no URL: a name, optional extras,
 *     optional version specifiers, optional markers — and, on the same line,
 *     only `--hash=<algorithm>:<hex>` (hash-pinned files are what
 *     `pip-compile --generate-hashes` writes);
 *   - an include, `-r` / `--requirement` / `-c` / `--constraint` spelled out
 *     in full, of a relative path that stays inside the checkout — which is
 *     then checked the same way;
 *   - `--require-hashes`, `--pre`, `--prefer-binary`, `--only-binary <v>` or
 *     `--no-binary <v>` spelled out in full: they choose no source.
 *
 * Anything else — every other option or any abbreviation, a glued short
 * option, a quote or a backslash among the options, an `@`, a URL or a VCS
 * prefix, a local, UNC or `file:` path, `${VAR}` (pip substitutes the
 * environment), a character pip and this reader might split differently, an
 * encoding other than UTF-8 or ASCII, an include past the bound or out of the
 * checkout, a file that cannot be read — is refused, and named: the file,
 * the line, what it is, and for a URL only `scheme://host` (userinfo, path
 * and query never shown: `deploy:pa@ss-S3CRET@evil.invalid` used to leak
 * `ss-S3CRET`). `test/unit/fixpr/pipAllowlist.test.ts` holds this to pip's
 * own parser on a corpus of bypasses: every input where pip sees an index,
 * find-links, trusted host, URL, VCS or editable requirement is refused.
 */

import { dirname, join, relative, resolve, sep } from 'node:path';
import { strayAt, withCommentAt } from '../pkgvet/strayAt.js';
import { describeReadRefusal, isWithinDir, listProjectDir, projectPathKind, readProjectBytes } from '../platform/projectFs.js';
import { nameTable } from '../platform/nameTable.js';

/** What made a requirements file not installable. */
type PipRefusalKind =
  | 'index option'
  | 'find-links option'
  | 'trusted-host option'
  | 'editable requirement'
  | 'direct reference'
  | 'URL requirement'
  | 'VCS requirement'
  | 'network path'
  | 'local path'
  | 'environment variable'
  | 'option'
  | 'quoted or escaped option'
  | 'not a plain requirement'
  | 'include out of the checkout'
  | 'include of a URL'
  | 'unreadable'
  | 'encoding'
  | 'unusual character'
  | 'too many files'
  /** pyproject.toml / setup.cfg: a tool's own package source or index (uv, Poetry, PDM, Hatch, `dependency_links`). */
  | 'source table'
  /** pyproject.toml: dependencies the build backend decides (`dynamic`, or no `[project]` table). */
  | 'dynamic dependencies'
  /** pyproject.toml: a construct this reader does not parse, where dependencies are declared. */
  | 'unparsed manifest';

export interface PipRefusal {
  /** The requirements file, relative to the project directory, `/`-separated. */
  file: string;
  /** 1-based, the logical line's first physical line (as pip numbers it); 0 for the whole file. */
  line: number;
  kind: PipRefusalKind;
  /** `scheme://host` or `\\host` for a URL or a network path — never userinfo, path or query. */
  host?: string;
  /** A short, fixed explanation (the option's name, why a file was not read); never file content. */
  detail?: string;
}

/** Files one check follows, includes included. */
const MAX_REQUIREMENT_FILES = 200;
/** One requirements file is read up to this size; a real one is a few KB. */
const MAX_REQUIREMENTS_BYTES = 4 * 1024 * 1024;

/** `<file>:<line>: <kind> (<host>)` — the one wording every refusal and note uses. */
export function describePipRefusal(r: PipRefusal): string {
  const where = r.line > 0 ? `${r.file}:${r.line}` : r.file;
  const extra = [r.detail, r.host].filter((x): x is string => x !== undefined && x !== '');
  return `${where}: ${r.kind}${extra.length > 0 ? ` (${extra.join(', ')})` : ''}`;
}

// ------------------------------------------------------------------ decoding, as pip does

/**
 * The text pip would parse, or why this reader will not parse it. pip:
 * a BOM wins (UTF-8, UTF-32, UTF-16, in that order — `BOM_UTF16_LE` is a
 * prefix of `BOM_UTF32_LE`); else a PEP 263 `coding:` comment in one of the
 * first two lines; else UTF-8, falling back to the LOCALE's encoding. Only
 * UTF-8 (with or without a BOM), UTF-16 with a BOM and ASCII are decoded
 * here; anything else would be read differently by pip, and is refused.
 */
function decodeRequirements(bytes: Buffer): { ok: true; text: string } | { ok: false; detail: string } {
  const starts = (sig: number[]): boolean => sig.every((b, i) => bytes[i] === b);
  const strict = (enc: 'utf-8' | 'utf-16le' | 'utf-16be', data: Buffer): { ok: true; text: string } | { ok: false; detail: string } => {
    try {
      return { ok: true, text: new TextDecoder(enc, { fatal: true, ignoreBOM: true }).decode(data) };
    } catch {
      return { ok: false, detail: `not valid ${enc.toUpperCase()}` };
    }
  };
  if (starts([0xef, 0xbb, 0xbf])) return strict('utf-8', bytes.subarray(3));
  if (starts([0xff, 0xfe, 0x00, 0x00]) || starts([0x00, 0x00, 0xfe, 0xff])) return { ok: false, detail: 'UTF-32' };
  if (starts([0xff, 0xfe])) return strict('utf-16le', bytes.subarray(2));
  if (starts([0xfe, 0xff])) return strict('utf-16be', bytes.subarray(2));
  // A PEP 263 declaration in the first two lines (split on b"\n", as pip does).
  let lineStart = 0;
  for (let n = 0; n < 2 && lineStart <= bytes.length; n++) {
    const nl = bytes.indexOf(0x0a, lineStart);
    const line = bytes.subarray(lineStart, nl < 0 ? bytes.length : nl);
    if (line[0] === 0x23) {
      const m = /coding[:=]\s*([-\w.]+)/.exec(line.toString('latin1'));
      if (m?.[1] !== undefined) {
        const codec = m[1].toLowerCase().replace(/[-\s]/g, '_');
        if (!['utf_8', 'utf8', 'u8', 'utf', 'ascii', 'us_ascii', '646'].includes(codec)) {
          return { ok: false, detail: `declared coding ${m[1].slice(0, 20)}` };
        }
        break;
      }
    }
    if (nl < 0) break;
    lineStart = nl + 1;
  }
  // pip falls back to the locale's encoding when UTF-8 fails: unknowable here.
  return strict('utf-8', bytes);
}

/**
 * Characters this reader refuses rather than risk splitting or trimming a
 * line differently from pip: control characters but tab and the line breaks
 * `\n` and `\r`; C1 controls (U+0085 is a line break to `str.splitlines`);
 * every other Unicode space or separator (Python's `\s` and JavaScript's
 * disagree on U+001C–U+001F and U+FEFF); zero-width and bidirectional
 * formatting characters.
 */
const UNUSUAL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00a0\u1680\u2000-\u200f\u2028-\u202f\u205f-\u2064\u2066-\u206f\u3000\ufeff]/;

// ------------------------------------------------------------------ lines, as pip does

/** pip's `COMMENT_RE.match`: the line starts with `#`, or whitespace then `#`. */
const COMMENT_START = /^(?:[ \t]*)#/;
/** pip's `COMMENT_RE.sub('', …)`: from the first `#` at the start or after whitespace, to the end. */
const COMMENT = /(^|[ \t]+)#.*$/;

/**
 * The logical lines pip parses, with the number of each one's first physical
 * line: `str.splitlines` (here only `\n`, `\r\n` and `\r` remain — the rest
 * were refused as unusual), `join_lines` — a line ending in `\` is joined to
 * the next with NOTHING between (`--ind\` + `ex-url` is `--index-url`), every
 * `\` at either end of a joined line stripped, and a comment line never
 * joined — then `ignore_comments`.
 */
function* logicalLines(text: string): Generator<{ line: number; text: string; commentAt: boolean }> {
  const physical = text.split(/\r\n|\r|\n/);
  if (physical.length > 0 && physical[physical.length - 1] === '' && /[\r\n]$/.test(text)) physical.pop();
  let joined: string[] = [];
  let first = 0;
  const finish = function* (n: number, raw: string): Generator<{ line: number; text: string; commentAt: boolean }> {
    const comment = COMMENT.exec(raw);
    const stripped = (comment === null ? raw : raw.slice(0, comment.index)).trim();
    // The comment is cut off, but an `@` in it may be the rest of a credential written before it: said with the line.
    if (stripped !== '') yield { line: n, text: stripped, commentAt: comment?.[0].includes('@') === true };
  };
  for (let i = 0; i < physical.length; i++) {
    let line = physical[i] ?? '';
    const isComment = COMMENT_START.test(line);
    if (!line.endsWith('\\') || isComment) {
      if (isComment) line = ` ${line}`;
      if (joined.length > 0) {
        joined.push(line);
        yield* finish(first, joined.join(''));
        joined = [];
      } else {
        yield* finish(i + 1, line);
      }
    } else {
      if (joined.length === 0) first = i + 1;
      joined.push(line.replace(/^\\+|\\+$/g, ''));
    }
  }
  if (joined.length > 0) yield* finish(first, joined.join(''));
}

// ------------------------------------------------------------------ one logical line

/** A PEP 508 name. */
const NAME = '[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?';
const VERSION_CLAUSE = '(?:~=|===|==|!=|<=|>=|<|>)[ \\t]*[A-Za-z0-9_.*+!-]+';
const VERSIONS = `${VERSION_CLAUSE}(?:[ \\t]*,[ \\t]*${VERSION_CLAUSE})*`;
/** Markers: comparisons of environment names and quoted literals — nothing that names a place. */
const MARKER = `[A-Za-z0-9_ \\t.<>=!~"'(),*+-]*`;
/** A plain requirement with no URL: name, extras, versions (bare or in parentheses), markers. */
const PLAIN_REQUIREMENT = new RegExp(
  `^${NAME}[ \\t]*(?:\\[[ \\t]*(?:${NAME}(?:[ \\t]*,[ \\t]*${NAME})*)?[ \\t]*\\])?[ \\t]*` +
    `(?:${VERSIONS}|\\([ \\t]*${VERSIONS}[ \\t]*\\))?[ \\t]*(?:;${MARKER})?$`,
);
/** A name pip takes for an archive on disk, whatever PEP 508 says. */
const ARCHIVE = /\.(zip|whl|tar|tar\.gz|tgz|tar\.bz2|tbz|tar\.xz|txz|tar\.lz|tlz)$/i;
/** A hash option on a requirement line, as `pip-compile --generate-hashes` writes it. */
const HASH_VALUE = /^[a-z0-9]+:[0-9a-fA-F]+$/;
/** A `--only-binary` / `--no-binary` value: `:all:`, `:none:` or package names. */
const BINARY_VALUE = /^[A-Za-z0-9_.,:-]+$/;
/** VCS schemes pip knows, and the `git+…` / `hg+…` / `svn+…` / `bzr+…` forms. */
const VCS = /^(?:git|hg|svn|bzr)(?:\+[a-z0-9.+-]*)?:/i;

/** pip's long options in a requirements file, for naming an abbreviation by what it would mean. */
const LONG_OPTIONS: ReadonlyArray<readonly [string, PipRefusalKind]> = [
  ['--index-url', 'index option'],
  ['--extra-index-url', 'index option'],
  ['--no-index', 'index option'],
  ['--find-links', 'find-links option'],
  ['--trusted-host', 'trusted-host option'],
  ['--editable', 'editable requirement'],
  ['--requirement', 'option'],
  ['--constraint', 'option'],
  ['--hash', 'option'],
  ['--config-settings', 'option'],
  ['--use-feature', 'option'],
];
const SHORT_OPTIONS: Readonly<Record<string, PipRefusalKind>> = nameTable({
  i: 'index option',
  f: 'find-links option',
  e: 'editable requirement',
});

/** What a refused option token means to pip. */
function optionKind(token: string): PipRefusalKind {
  if (token.startsWith('--')) {
    const name = token.split('=')[0] ?? token;
    const matches = LONG_OPTIONS.filter(([full]) => full.startsWith(name));
    return matches.length === 1 ? (matches[0]?.[1] ?? 'option') : 'option';
  }
  return SHORT_OPTIONS[token.charAt(1)] ?? 'option';
}

/** What a reason says in place of the host of a URL whose host cannot be told from a piece of its credentials ({@link strayAt}). */
const HOST_NOT_SHOWN = '(host not shown)';

/**
 * `scheme://host` of a URL, parsed properly — userinfo, port, path and query never shown. A URL with an `@` outside
 * its credentials (`https://TOKEN/rest@host/…`: the parser reads the start of the credential as the host) is said
 * with no host: `scheme://(host not shown)`.
 */
export function urlHost(url: string): string {
  const unc = /^(?:\\\\|\/\/)([^\\/]+)/.exec(url);
  if (unc?.[1] !== undefined && url.includes('@')) return `\\\\${HOST_NOT_SHOWN}`;
  if (unc?.[1] !== undefined) return /^[A-Za-z0-9._:[\]-]{1,253}$/.test(unc[1]) ? `\\\\${unc[1]}` : '\\\\(unparseable host)';
  try {
    const u = new URL(url);
    const scheme = u.protocol.replace(/:$/, '');
    if (!/^[a-z][a-z0-9+.-]{0,30}$/i.test(scheme)) return '(unparseable URL)';
    const host = u.hostname;
    // No host: only a file: URL means something here — any other `scheme:` may be a user name (`deploy:S3CRET@…`).
    if (host === '') return scheme.toLowerCase() === 'file' ? 'file:' : '(no host)';
    if (strayAt(u)) return `${scheme}://${HOST_NOT_SHOWN}`;
    return /^[A-Za-z0-9._:[\]-]{1,253}$/.test(host) ? `${scheme}://${host}` : `${scheme}://(unparseable host)`;
  } catch {
    return '(unparseable URL)';
  }
}

/** pip's `--trusted-host host[:port]`: the host alone, through the URL parser so a `user:pw@` never survives. */
function bareHost(value: string): string {
  try {
    const u = new URL(`http://${value}`);
    if (strayAt(u)) return HOST_NOT_SHOWN;
    const host = u.hostname;
    return /^[A-Za-z0-9._:[\]-]{1,253}$/.test(host) ? host : '(unparseable host)';
  } catch {
    return '(unparseable host)';
  }
}

/** A `file:` URL: a local path, or — with a host other than `localhost` — a network path (Windows opens `\\host\…`). */
function fileUrl(url: string, cut: string): Pick<PipRefusal, 'kind' | 'host'> {
  const host = urlHost(withCommentAt(url, cut));
  return host === 'file:' || /^file:\/\/localhost$/i.test(host) ? { kind: 'local path', host: 'file:' } : { kind: 'network path', host };
}

/**
 * Why a requirement string is not a plain one, or null when it is. Exported for manifests (`pythonProject.ts`).
 * `cutOff`: what the reader cut off the requirement before this (a `setup.cfg` comment).
 */
export function judgeRequirement(req: string, cutOff = ''): Pick<PipRefusal, 'kind' | 'host'> | null {
  const beforeMarker = req.split(';', 1)[0] ?? req;
  // What was cut off the text a host is read from: what the reader cut (`cutOff`), the marker after the first `;`, and a
  // comment inside the string. An `@` in it may be the rest of a credential written before it: no host is said then.
  const hash = beforeMarker.search(/[ \t]#/);
  const cut = `${cutOff}${req.slice(beforeMarker.length)}${hash >= 0 ? beforeMarker.slice(hash) : ''}`;
  // A host is read from the text before the comment (`https://T #K@H/x` is `https://T`), with the sign of what was cut.
  const beforeComment = (text: string): string => {
    const h = text.search(/[ \t]#/);
    return h >= 0 ? text.slice(0, h) : text;
  };
  const hostOf = (text: string): string => urlHost(withCommentAt(beforeComment(text), cut));
  const at = beforeMarker.indexOf('@');
  // A URL first (its userinfo holds `@` too); a direct reference is `name @ url`, and a name has no `:`.
  const startsWithScheme = /^\s*[a-z][a-z0-9+.-]*:/i.test(beforeMarker);
  if (at >= 0 && !startsWithScheme) {
    const url = beforeMarker.slice(at + 1).trim();
    if (/^file:/i.test(url)) return fileUrl(beforeComment(url), cut);
    const kind: PipRefusalKind = VCS.test(url) ? 'VCS requirement' : /^(?:\\\\|\/\/)/.test(url) ? 'network path' : 'direct reference';
    return { kind, host: hostOf(url) };
  }
  const s = beforeMarker.trim();
  if (/^(?:\\\\|\/\/)/.test(s)) return { kind: 'network path', host: hostOf(s) };
  if (VCS.test(s)) return { kind: 'VCS requirement', host: hostOf(s) };
  if (/^[a-z][a-z0-9+.-]*:/i.test(s)) {
    if (/^file:/i.test(s)) return fileUrl(beforeComment(s), cut);
    return /^[A-Za-z]:[\\/]/.test(s) ? { kind: 'local path' } : { kind: 'URL requirement', host: hostOf(s) };
  }
  if (/[\\/]/.test(s) || s.startsWith('.') || s.startsWith('~') || ARCHIVE.test(s)) return { kind: 'local path' };
  return PLAIN_REQUIREMENT.test(req.trim()) ? null : { kind: 'not a plain requirement' };
}

/** An include a line names, with whether an `@` stands after it on the line (in what follows it, or in the comment cut off). */
interface IncludeTarget {
  target: string;
  cut: boolean;
}

/** What one logical line asks for: nothing more to read, an include to follow, or a refusal. */
type LineVerdict = { ok: true; includes: IncludeTarget[] } | { ok: false; refusal: Pick<PipRefusal, 'kind' | 'host' | 'detail'> };

/**
 * pip's `break_args_options`: tokens split on single spaces; the args are those before the first `-…` token.
 * `commentAt`: the comment {@link logicalLines} cut off held an `@`. A host is said only when no `@` stands after the
 * value it is read from, on the line or in that comment (one reading per line, never one per word).
 */
function judgeLine(text: string, commentAt: boolean): LineVerdict {
  if (text.includes('${')) return { ok: false, refusal: { kind: 'environment variable', detail: 'pip substitutes ${…} from the environment' } };
  const tokens = text.split(' ');
  const firstOption = tokens.findIndex((t) => t.startsWith('-'));
  const args = (firstOption < 0 ? tokens : tokens.slice(0, firstOption)).join(' ');
  const optionText = firstOption < 0 ? '' : tokens.slice(firstOption).join(' ');
  // A network path among the options (`-r \\host\share\x.txt`) is named by its host before the escape rule refuses it.
  const words = optionText.split(/[ \t=]+/).map((t) => t.replace(/^["']+/, ''));
  const uncAt = words.findIndex((t) => /^(?:\\\\|\/\/)[^\\/]/.test(t));
  if (uncAt >= 0) {
    const rest = commentAt || words.slice(uncAt + 1).some((w) => w.includes('@'));
    return { ok: false, refusal: { kind: 'network path', host: hostOf(words[uncAt] ?? '', rest) } };
  }
  if (/["']/.test(optionText)) return { ok: false, refusal: { kind: 'quoted or escaped option' } };
  if (optionText.includes('\\')) {
    // Measured with pip 26.2.1: `-r reqs\base.txt` opens `reqsbase.txt` — its shlex takes the backslash as an escape.
    return {
      ok: false,
      refusal: { kind: 'quoted or escaped option', detail: 'pip reads a backslash here as an escape, so the file it opens is not the one written' },
    };
  }
  const opts = optionText.split(/[ \t]+/).filter((t) => t !== '');
  // `restAt[j]`: an `@` stands in opts[j..] or in the comment cut off.
  const restAt: boolean[] = new Array<boolean>(opts.length + 2).fill(commentAt);
  for (let j = opts.length - 1; j >= 0; j--) restAt[j] = restAt[j + 1] === true || (opts[j] ?? '').includes('@');

  if (args.trim() !== '') {
    const bad = judgeRequirement(args, `${commentAt ? '@' : ''}${optionText}`);
    if (bad !== null) return { ok: false, refusal: bad };
    // On a requirement line, only its hashes.
    for (let i = 0; i < opts.length; i++) {
      const t = opts[i] ?? '';
      if (t.startsWith('--hash=') && HASH_VALUE.test(t.slice('--hash='.length))) continue;
      if (t === '--hash' && HASH_VALUE.test(opts[i + 1] ?? '')) {
        i += 1;
        continue;
      }
      return { ok: false, refusal: refusedOption(opts, i, restAt) };
    }
    return { ok: true, includes: [] };
  }

  const includes: IncludeTarget[] = [];
  for (let i = 0; i < opts.length; i++) {
    const t = opts[i] ?? '';
    if (t === '--require-hashes' || t === '--pre' || t === '--prefer-binary') continue;
    // `-rreqs/base.txt`: pip's optparse takes a value glued to a short option (measured: it opens reqs/base.txt).
    const valued = /^(--only-binary|--no-binary|--requirement|--constraint)=(.*)$/.exec(t) ?? /^(-r|-c)(.+)$/.exec(t);
    const name = valued?.[1] ?? t;
    if (['--only-binary', '--no-binary', '--requirement', '--constraint', '-r', '-c'].includes(name)) {
      const value = valued?.[2] ?? opts[i + 1];
      // The comment, and what follows the value on the line.
      const cut = restAt[valued === null ? i + 2 : i + 1] === true;
      if (valued === null) i += 1;
      if (value === undefined || value === '') return { ok: false, refusal: { kind: 'option', detail: `${name} with no value` } };
      if (name === '--only-binary' || name === '--no-binary') {
        if (!BINARY_VALUE.test(value)) return { ok: false, refusal: { kind: 'option', detail: name } };
        continue;
      }
      includes.push({ target: value, cut });
      continue;
    }
    return { ok: false, refusal: refusedOption(opts, i, restAt) };
  }
  return { ok: true, includes };
}

/** A host or network path as {@link urlHost} says it; `cut`: an `@` stands after it, so no host is said (`withCommentAt`). */
function hostOf(value: string, cut: boolean): string {
  return urlHost(withCommentAt(value, cut ? '@' : ''));
}

/** The option's own name, for a refusal — never its value. */
function optionName(token: string): string {
  if (token.startsWith('--')) return (token.split('=')[0] ?? token).slice(0, 40);
  return token.slice(0, 2);
}

/**
 * A refused option, with the host its value names when it names one: the
 * value after `=`, glued to a short option, or the next token. Only
 * `scheme://host` (or a bare host, sanitised) is ever shown — and no host when an `@` stands after the value
 * (`restAt`, see {@link judgeLine}).
 */
function refusedOption(opts: readonly string[], i: number, restAt: readonly boolean[]): Pick<PipRefusal, 'kind' | 'host' | 'detail'> {
  const t = opts[i] ?? '';
  const kind = optionKind(t);
  const glued = t.startsWith('--') ? t.includes('=') : t.length > 2;
  const value = t.startsWith('--') ? (t.includes('=') ? t.slice(t.indexOf('=') + 1) : opts[i + 1]) : t.length > 2 ? t.slice(2) : opts[i + 1];
  const cut = restAt[glued ? i + 1 : i + 2] === true;
  let host: string | undefined;
  if (value !== undefined && kind === 'trusted-host option' && !value.includes('://')) host = bareHost(value);
  else if (value !== undefined && /^(?:[a-z][a-z0-9+.-]*:|\\\\|\/\/)/i.test(value)) host = hostOf(value, cut);
  return { kind, detail: optionName(t), ...(host !== undefined ? { host } : {}) };
}

// ------------------------------------------------------------------ files and includes

/** Why an include cannot be followed inside the checkout, or null. `cut`: an `@` stands after it on its line. */
function judgeInclude(target: string, cut: boolean): Pick<PipRefusal, 'kind' | 'host'> | null {
  if (/^(?:\\\\|\/\/)/.test(target)) return { kind: 'network path', host: hostOf(target, cut) };
  if (/^[a-z][a-z0-9+.-]*:/i.test(target) && !/^[A-Za-z]:[\\/]/.test(target)) return { kind: 'include of a URL', host: hostOf(target, cut) };
  // An absolute path is opened as written (measured: `-r C:/…/reqs/base.txt` reads that file) — followed, and
  // held to the checkout like any other include. A drive-relative `C:x`, a rooted `/x` on Windows (on whichever
  // drive is current) and `~` are paths this check cannot place.
  if (/^[A-Za-z]:(?![\\/])/.test(target) || target.startsWith('~')) return { kind: 'include out of the checkout' };
  if (process.platform === 'win32' && /^[\\/](?![\\/])/.test(target)) return { kind: 'include out of the checkout' };
  return null;
}

interface PipCheck {
  /** Every refusal found, in the order met (bounded). Empty: installable. */
  refusals: PipRefusal[];
  /** The files read, relative to the project directory, `/`-separated. */
  read: string[];
}

/** Refusals reported at most, per check. */
const MAX_REFUSALS = 50;

/**
 * Every requirements file pip would read from `starts` (paths relative to
 * `projectDir`), includes followed as pip resolves them (relative to the
 * including file) and read within `checkoutRoot` through
 * `platform/projectFs.ts` — and every line of them this allowlist does not
 * admit. `stopAtFirst`: stop at the first refusal (create_fix_pr only needs
 * to know whether to refuse).
 */
export function checkRequirements(
  projectDir: string,
  starts: readonly string[],
  checkoutRoot: string = projectDir,
  opts: { stopAtFirst?: boolean } = {},
): PipCheck {
  const refusals: PipRefusal[] = [];
  const read: string[] = [];
  const shown = (abs: string): string => relative(projectDir, abs).split(sep).join('/');
  /** A file to read, and — for an include — the line that included it, which a refusal of the file is charged to. */
  interface Item {
    abs: string;
    from?: { file: string; line: number; target: string };
  }
  const queue: Item[] = [...new Set(starts)].map((f) => ({ abs: resolve(projectDir, f) }));
  const seen = new Set<string>();
  const refuse = (r: PipRefusal): boolean => {
    if (refusals.length < MAX_REFUSALS) refusals.push(r);
    return opts.stopAtFirst === true || refusals.length >= MAX_REFUSALS;
  };
  /** A refusal of the file itself: charged to the including line when there is one. */
  const refuseFile = (item: Item, kind: PipRefusalKind, detail?: string): boolean => {
    if (item.from === undefined) return refuse({ file: shown(item.abs), line: 0, kind, ...(detail !== undefined ? { detail } : {}) });
    const target = /^[\w./-]{1,120}$/.test(item.from.target) ? item.from.target : '(an include)';
    return refuse({ file: item.from.file, line: item.from.line, kind, detail: detail !== undefined ? `${target}: ${detail}` : target });
  };
  for (let item = queue.shift(); item !== undefined; item = queue.shift()) {
    const abs = item.abs;
    const key = process.platform === 'win32' ? abs.toLowerCase() : abs;
    if (seen.has(key)) continue;
    if (seen.size >= MAX_REQUIREMENT_FILES) {
      if (refuseFile(item, 'too many files', `more than ${MAX_REQUIREMENT_FILES} requirements files`)) break;
      continue;
    }
    seen.add(key);
    if (!isWithinDir(checkoutRoot, abs)) {
      if (refuseFile(item, 'include out of the checkout')) break;
      continue;
    }
    const got = readProjectBytes(checkoutRoot, abs, MAX_REQUIREMENTS_BYTES);
    // Not there: pip fails on it, and installs nothing from it.
    if (got.status === 'absent') continue;
    if (got.status === 'refused') {
      if (refuseFile(item, 'unreadable', describeReadRefusal(got.reason))) break;
      continue;
    }
    const decoded = decodeRequirements(got.bytes);
    if (!decoded.ok) {
      if (refuseFile(item, 'encoding', decoded.detail)) break;
      continue;
    }
    const file = shown(abs);
    read.push(file);
    const unusual = UNUSUAL.exec(decoded.text);
    if (unusual !== null) {
      const line = decoded.text.slice(0, unusual.index).split(/\r\n|\r|\n/).length;
      const code = unusual[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0');
      if (refuse({ file, line, kind: 'unusual character', detail: `U+${code}` })) break;
      continue;
    }
    let stop = false;
    for (const { line, text, commentAt } of logicalLines(decoded.text)) {
      const verdict = judgeLine(text, commentAt);
      if (!verdict.ok) {
        if (refuse({ file, line, ...verdict.refusal })) {
          stop = true;
          break;
        }
        continue;
      }
      for (const { target, cut } of verdict.includes) {
        const bad = judgeInclude(target, cut);
        if (bad !== null) {
          if (refuse({ file, line, ...bad })) {
            stop = true;
            break;
          }
          continue;
        }
        queue.push({ abs: resolve(dirname(abs), target), from: { file, line, target } });
      }
      if (stop) break;
    }
    if (stop) break;
  }
  return { refusals, read };
}

/** The kinds that name where pip installs from — what `deps_audit` names as honoured. */
export const INDEX_KINDS: ReadonlySet<PipRefusalKind> = new Set(['index option', 'find-links option', 'trusted-host option']);
export const SOURCE_KINDS: ReadonlySet<PipRefusalKind> = new Set([
  'editable requirement',
  'direct reference',
  'URL requirement',
  'VCS requirement',
  'network path',
  'local path',
  'source table',
  'dynamic dependencies',
]);

// ------------------------------------------------------------------ what a project's requirements name

/**
 * The requirements files dev-guardian reads for a project (review 8, finding
 * 5: three finders, kept in step by a comment) — `requirements*.txt` at its
 * root and every `*.txt` one level into `requirements/` (the
 * `requirements/base.txt` + `dev.txt` split), never a recursive walk — as
 * project-relative paths with `/`, sorted by where each leads
 * (`platform/projectFs.ts#projectPathKind`): `files`, regular files inside the
 * project; `outside`, a candidate that leads out of it through a link (a
 * `requirements/` directory itself with its trailing `/`), never read;
 * `other`, a candidate that is neither (a FIFO, a link loop). `deps_audit`
 * hands `files` to pip-audit and names `outside` as not audited,
 * `deps_update_plan` plans from `files`, and `create_fix_pr` judges every
 * candidate a pip install would read.
 */
export function findRequirementFiles(projectPath: string): { files: string[]; outside: string[]; other: string[] } {
  const files: string[] = [];
  const outside: string[] = [];
  const other: string[] = [];
  const sort = (rel: string): void => {
    const kind = projectPathKind(projectPath, join(projectPath, ...rel.split('/')));
    if (kind === 'file') files.push(rel);
    else if (kind === 'outside') outside.push(rel);
    else if (kind === 'other') other.push(rel);
  };
  for (const { name } of listProjectDir(projectPath, projectPath)) {
    if (/^requirements.*\.txt$/i.test(name)) sort(name);
  }
  const reqDir = join(projectPath, 'requirements');
  if (projectPathKind(projectPath, reqDir) === 'outside') outside.push('requirements/');
  for (const { name } of listProjectDir(projectPath, reqDir)) {
    if (name.toLowerCase().endsWith('.txt')) sort(`requirements/${name}`);
  }
  return { files, outside, other };
}

/** A requirement as written: `name[extras] specifier`, its marker dropped. */
export interface RequirementSpec {
  name: string;
  /** `[redis]`, as written; absent without extras. */
  extras?: string;
  /** `==1.2.3`, `>=1,<2`, `~=1.4`; `''` for a bare name. */
  specifier: string;
}

/** `name`, optional `[extras]`, then the rest of the requirement. */
const SPEC = new RegExp(`^(${NAME})[ \\t]*(\\[[^\\]]*\\])?[ \\t]*(.*)$`);
/** A whole specifier set: PEP 440 clauses, comma-separated. */
const SPECIFIER = new RegExp(`^${VERSIONS}$`);

/**
 * One PEP 508 requirement — the text of a requirements line with its options
 * gone, or an element of a pyproject `dependencies` array: its environment
 * marker (from a top-level `;`) dropped, its extras split off. `null` when it
 * names no registry package: a direct reference (`name @ url`), a URL, a path,
 * `-e .`.
 */
export function parseRequirementSpec(specRaw: string): RequirementSpec | null {
  const semi = specRaw.indexOf(';');
  const spec = (semi >= 0 ? specRaw.slice(0, semi) : specRaw).trim();
  if (spec === '' || spec.startsWith('-') || /:\/\/|^[./\~]/.test(spec)) return null;
  const m = SPEC.exec(spec);
  if (m === null || m[1] === undefined) return null;
  const specifier = (m[3] ?? '').trim().replace(/^\((.*)\)$/, '$1').trim();
  // A direct reference (`@ url`) or anything that is not a specifier set — `==1.0#egg` — names nothing to look up.
  if (specifier !== '' && !SPECIFIER.test(specifier)) return null;
  return { name: m[1], ...(m[2] !== undefined ? { extras: m[2] } : {}), specifier };
}

/** The version of an exact pin — `==1.2.3` or `===1.2.3`, one clause, no wildcard — or undefined. */
export function exactPin(specifier: string): string | undefined {
  return /^===?[ \t]*([A-Za-z0-9._+!-]+)$/.exec(specifier)?.[1];
}

/** One requirement a requirements file names, with the line it starts on. */
interface RequirementMention extends RequirementSpec {
  line: number;
}

/**
 * Every requirement a requirements file names, its lines read as pip reads
 * them ({@link logicalLines}: continuations joined with nothing between, a `#`
 * a comment only at the start or after whitespace): an option line (`-r`,
 * `--index-url`, `-e …`) is none, the options after a requirement on its line
 * (`--hash=…`, which `pip-compile --generate-hashes` writes on continuation
 * lines) are dropped, and the rest is {@link parseRequirementSpec}. The one
 * reading `deps_update_plan`, `validate_finding`'s PyPI pins and `scan_skill`
 * share (review 8, finding 5: three cut at any `#`, one joined continuations
 * with a space, one did not join them at all).
 */
export function requirementMentions(text: string): RequirementMention[] {
  const out: RequirementMention[] = [];
  for (const { line, text: logical } of logicalLines(text)) {
    if (logical.startsWith('-')) continue;
    const spec = parseRequirementSpec(logical.replace(/[ \t]+-.*$/, ''));
    if (spec !== null) out.push({ line, ...spec });
  }
  return out;
}
