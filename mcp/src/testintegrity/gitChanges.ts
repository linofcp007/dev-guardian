/**
 * The change set `detect.ts` judges, read from git: the files a change
 * touches between a base commit and a target — another commit (a branch
 * reviewed without checking it out), the index (what is staged) or the
 * working tree (a branch with its uncommitted work, untracked files
 * included when asked) — and, for the files that matter (test files,
 * package.json, Rust sources), each one's added and removed lines and its
 * text before and after.
 *
 * Every listing is `-z` and `--relative` (paths relative to the project,
 * which may be a subdirectory of its repository), with renames detected
 * (`-M`, so a moved test file is not a deleted one), no external diff driver
 * and no textconv: a repository's own drivers never run here. One `-U0` diff
 * per file, so a path git would quote in a header is never parsed out of one.
 * Bounded: at most {@link MAX_FILES} files are read, each at most
 * {@link MAX_TEXT_BYTES}; past either the run says what it left out.
 *
 * Whatever git's attributes make it judge a file (3.19.0): every content read
 * is `--text`; a text is decoded ({@link decoded}: UTF-16 by its byte-order
 * mark only); on the working tree a file git converts with `ident` or a
 * `filter` — or re-encodes (`working-tree-encoding`, whatever its bytes,
 * 3.20.0) — is read as its bytes as well, merged by count
 * into git's lines ({@link worktreeBytes}), and so is a file an index flag
 * hides from git's diff (`assume-unchanged`, `skip-worktree`, 3.20.0) whose
 * bytes are not the index's blob. git's own diff is set aside for one pair only: one
 * with a UTF-16 side, whose lines git gives as its bytes — the decoded texts'
 * comparison stands in for them. A file decoded by its mark is judged a second
 * time as 3.18.0 read it — its bytes in UTF-8 on both sides, git's lines (no
 * `--text` where the decoded comparison replaces them) — and, when its after
 * side carries the mark, a third time: its two UTF-8 sides compared line by
 * line, the code after a mark and a UTF-16 lead line (PHP, a shell) that git's
 * diff of a binary pair does not show. Its findings are every reading's
 * ({@link beyond}): whatever the file's own tools read, never fewer than
 * 3.18.0's.
 *
 * The same change is read again, its own way, by the suppressions pass
 * ({@link runSuppressionCheck}, `suppressions.ts`): one `git diff -G`
 * listing of the files whose added or removed lines hold a directive's
 * token, one `--numstat` listing for the files git judges binary
 * ({@link binaryJudged}), then a `-U0` diff and the text of each one listed.
 * Its bounds and a failed listing are notes, never a gap: nothing it adds
 * gates a scan. Two more passes (3.21.0) read the change through the same
 * reader ({@link readTokenChanges}), each with its own {@link TokenPass}, its
 * own listing, bound and notes: the deferral markers it adds
 * ({@link runDeferralCheck}, `deferrals.ts`) and this machine's personal data
 * it adds ({@link runPersonalDataCheck}, `personalData.ts`).
 */

import { createHash } from 'node:crypto';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { readAtRef } from '../ci/refConfig.js';
import { readBoundedBytes, textOf } from '../hooks/configFile.js';
import { appendedTail, decodeMarked, decodeUtf16 } from '../hooks/textEncoding.js';
import { userDataDir } from '../hooks/userDataDir.js';
import { storedAs } from '../platform/gitBlob.js';
import { compileIgnore, GUARDIAN_IGNORE_FILE, MAX_GUARDIAN_IGNORE_BYTES } from '../platform/guardianIgnore.js';
import { execGitBuffer } from '../platform/gitSafety.js';
import { readProjectBytes, readProjectText } from '../platform/projectFs.js';
import {
  git,
  hiddenTracked,
  mergeBase,
  parseNameStatus,
  parseStageEntry,
  resolveCommit,
  splitNul,
  type GitResult,
  type GitRunner,
  type NameStatusEntry,
} from '../runners/git.js';
import type { Finding, ToolRun } from '../types.js';
import { DEFERRAL_PASS, DEFERRALS_TOOL, detectDeferrals, type DeferralCounts } from './deferrals.js';
import { detectTestWeakening, isRelevantPath, NOT_TESTS, TEST_INTEGRITY_TOOL, type ChangedFile, type DiffLine } from './detect.js';
import {
  detectPersonalData,
  everyValue,
  holdsPersonal,
  homeAccounts,
  identEmail,
  PERSONAL_DATA_TOOL,
  personalPickaxe,
  personalRules,
  privateTerms,
  shortNote,
  withoutValues,
  type PersonalCounts,
  type PersonalValues,
} from './personalData.js';
import {
  detectSuppressions,
  inPieces,
  louderOutcome,
  mayHoldRestorable,
  mayHoldSuppression,
  PICKAXE_ERE,
  SUPPRESSIONS_TOOL,
  suppressionLanguageOf,
  mergedDirectives,
  type DirectiveHandOff,
  type DirectiveOutcome,
  type SuppressionCounts,
  type SuppressionFile,
} from './suppressions.js';

/** What the base is compared with. */
type ChangeTarget =
  | { kind: 'worktree'; untracked: boolean }
  | { kind: 'index' }
  | { kind: 'commit'; sha: string };

/** The most relevant files whose diff and texts are read. */
const MAX_FILES = 500;
/** A file over this is judged on its diff alone (no assertion count). */
const MAX_TEXT_BYTES = 2 * 1024 * 1024;

/** `git diff`'s arguments for `base` against `target`, before `--`. */
function diffRange(base: string, target: ChangeTarget): string[] {
  if (target.kind === 'index') return ['--cached', base];
  if (target.kind === 'commit') return [base, target.sha];
  return [base];
}

/** A listed change (`runners/git.ts#parseNameStatus`), or an untracked file. */
interface Listed extends NameStatusEntry {
  /** Listed by `ls-files --others`: in no diff, every line of it is new. */
  untracked?: boolean;
  /** In no diff although its bytes changed (an edit inside an `ident` span): read as its bytes alone. */
  unlisted?: true;
}

/**
 * The added lines (new numbers) and removed lines (the new-file line their hunk lands on) of a `-U0` diff. A
 * context line still counts a line, so a diff with context reads the same: `GIT_DIFF_OPTS` overrides `-U`, and
 * `diff.interHunkContext` fuses hunks across kept lines.
 */
export function parseUnifiedZero(diff: string): { added: DiffLine[]; removed: DiffLine[] } {
  const added: DiffLine[] = [];
  const removed: DiffLine[] = [];
  let newLine = 0;
  let inHunk = false;
  for (const raw of diff.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (hunk !== null) {
      const start = Number(hunk[1]);
      // `+n,0`: nothing added — the removed lines sat after line n.
      newLine = hunk[2] === '0' ? start + 1 : start;
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('+')) {
      added.push({ line: newLine, text: line.slice(1) });
      newLine += 1;
    } else if (line.startsWith('-')) {
      removed.push({ line: Math.max(1, newLine), text: line.slice(1) });
    } else if (line.startsWith('diff --git')) {
      inHunk = false;
    } else if (line.startsWith(' ') || line === '') {
      // A kept line (`diff.suppressBlankEmpty` prints a blank one empty).
      newLine += 1;
    }
  }
  return { added, removed };
}

/** U+FFFD, what a UTF-8 reading makes of a byte it has no character for: a UTF-16 byte-order mark's two. */
const NO_CHARACTER = String.fromCharCode(0xfffd);

/**
 * Whether a diff shows line 1 changed — removed from the old file, added to the new one — with a byte UTF-8 has no
 * character for. A pair with one side in UTF-16 always does (its byte-order mark is on line 1, which the other side
 * cannot share), so the suppressions pass reads a pair's texts only then, not for every candidate.
 */
function lineOneUnreadable(diff: string): boolean {
  let oldLine = 0;
  let newLine = 0;
  let inHunk = false;
  for (const raw of diff.split('\n')) {
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk !== null) {
      oldLine = Number(hunk[1]);
      newLine = Number(hunk[2]);
      inHunk = true;
    } else if (!inHunk) {
      continue;
    } else if (raw.startsWith('-')) {
      if (oldLine === 1 && raw.includes(NO_CHARACTER)) return true;
      oldLine += 1;
    } else if (raw.startsWith('+')) {
      if (newLine === 1 && raw.includes(NO_CHARACTER)) return true;
      newLine += 1;
    } else if (raw.startsWith('diff --git')) {
      inHunk = false;
    } else if (raw.startsWith(' ') || raw === '') {
      oldLine += 1;
      newLine += 1;
    }
  }
  return false;
}

/** A file's text at a revision (`<rev>:./<path>`), or null. */
async function showAt(cwd: string, rev: string, path: string, run: GitRunner = git): Promise<string | null> {
  const r = await run(cwd, ['show', '--no-textconv', `${rev}:./${path}`]);
  if (r.exitCode !== 0 || r.stdout.length > MAX_TEXT_BYTES) return null;
  return r.stdout;
}

/** A git run whose stdout is wanted as bytes: a blob as git stores it (decoded as UTF-8, a UTF-16 file loses its byte-order mark). */
type GitBytesRunner = (cwd: string, args: readonly string[]) => Promise<{ exitCode: number; stdout: Buffer; stderr: string }>;

/** `runners/git.ts#git`'s run, its exit codes too (126 refused, 127 no git, 124 stopped), with stdout as bytes. */
const gitBytes: GitBytesRunner = async (cwd, args) => {
  const r = await execGitBuffer(cwd, args);
  if (r.failure?.code === 'refused') return { exitCode: 126, stdout: Buffer.alloc(0), stderr: r.stderr };
  if (r.status === null) return { exitCode: r.failure?.code === 'not-found' ? 127 : 124, stdout: Buffer.alloc(0), stderr: r.failure?.message ?? 'git could not be run' };
  return { exitCode: r.status, stdout: r.stdout, stderr: r.stderr };
};

/** How a pass runs git: as text, and as bytes for a blob. */
interface PassGit {
  run: GitRunner;
  bytes: GitBytesRunner;
}

/** A caller's runner (a test's counting or failing one) runs every call, blobs too (read as UTF-8 through it); else git's own. */
function passGit(opts: { git?: GitRunner; gitBytes?: GitBytesRunner }): PassGit {
  const run = opts.git;
  if (run === undefined) return { run: git, bytes: opts.gitBytes ?? gitBytes };
  const through: GitBytesRunner = async (cwd, args) => {
    const r = await run(cwd, args);
    return { exitCode: r.exitCode, stdout: Buffer.from(r.stdout, 'utf8'), stderr: r.stderr };
  };
  return { run, bytes: opts.gitBytes ?? through };
}

/** A text the passes read, whether it was decoded as UTF-16, and 3.18.0's reading of the same bytes. */
interface Decoded {
  text: string;
  utf16: boolean;
  /** The bytes as UTF-8, a UTF-8 byte-order mark dropped: 3.18.0's reading — `text` itself unless decoded as UTF-16. */
  utf8: string;
}

/**
 * A text read, or why not: over {@link MAX_TEXT_BYTES} (`over`, named in the run's reason — lesson 4), or not there to
 * read (null: git could not show it, the disk refused it).
 */
type TextRead = Decoded | 'over' | null;

const textOfRead = (r: TextRead): string | null => (r === null || r === 'over' ? null : r.text);
const utf8OfRead = (r: TextRead): string | null => (r === null || r === 'over' ? null : r.utf8);
const isUtf16 = (r: TextRead): boolean => r !== null && r !== 'over' && r.utf16;

/** The byte order a UTF-16 byte-order mark at the start of `bytes` names, or null. */
function utf16Mark(bytes: Buffer): 'le' | 'be' | null {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return 'le';
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return 'be';
  return null;
}

/**
 * `bytes` as the passes read them: UTF-16 when they start with its byte-order mark, else UTF-8, a UTF-8 byte-order
 * mark dropped — 3.18.0's reading, which `utf8` holds either way. Never a guess from NUL bytes: a JavaScript line
 * comment of NUL-interleaved text made a whole UTF-8 test file read as UTF-16 (its assertions' count then the
 * comment's). The mark is no proof of what the file's tools read either — C# and `tsc` decode it, PHP prints the bytes
 * before its open tag and runs the UTF-8 code after them, a shell runs on after a failed first line —, so a file decoded
 * by it is judged in both readings (and, its after side marked, as its UTF-8 sides line by line), never fewer findings
 * than 3.18.0's in any language (`readChangeSet`'s `asUtf8` / `asUtf8Lines`, `readTokenChanges`'s). A file in
 * UTF-16 with no mark reads as 3.18.0 read it, and so does a
 * `working-tree-encoding` one on the working tree (a change can declare one for a UTF-8 file that its runner still
 * reads as UTF-8). UTF-32LE's mark starts with UTF-16LE's: decoded so, it reads as NUL-interleaved text, as 3.18.0's
 * UTF-8 reading of it did.
 */
function decoded(bytes: Buffer, utf8?: string): Decoded {
  const read = utf8 ?? bytes.toString('utf8');
  const asUtf8 = read.charCodeAt(0) === 0xfeff ? read.slice(1) : read;
  const order = utf16Mark(bytes);
  return order !== null ? { text: decodeUtf16(bytes.subarray(2), order), utf16: true, utf8: asUtf8 } : { text: asUtf8, utf16: false, utf8: asUtf8 };
}

/**
 * A file at a revision (`<rev>:./<path>`), decoded. Bounded in 3.18.0's unit, the text's length as UTF-8 decodes it
 * (UTF-16 code units): a 2.9 MB test file of CJK fixture text (960,000 of them) is read, as it was.
 */
async function showDecoded(cwd: string, rev: string, path: string, bytes: GitBytesRunner): Promise<TextRead> {
  const r = await bytes(cwd, ['show', '--no-textconv', `${rev}:./${path}`]);
  if (r.exitCode !== 0) return null;
  const utf8 = r.stdout.toString('utf8');
  return utf8.length > MAX_TEXT_BYTES ? 'over' : decoded(r.stdout, utf8);
}

/** A file after the change, decoded: the target's blob, or the working tree's bytes (bounded in bytes, as 3.18.0 read them). */
async function afterDecoded(cwd: string, target: ChangeTarget, path: string, bytes: GitBytesRunner): Promise<TextRead> {
  if (target.kind === 'commit') return showDecoded(cwd, target.sha, path, bytes);
  if (target.kind === 'index') return showDecoded(cwd, '', path, bytes);
  const r = readProjectBytes(cwd, path, MAX_TEXT_BYTES);
  if (r.status === 'refused' && r.reason === 'too-large') return 'over';
  return r.status === 'ok' ? decoded(r.bytes) : null;
}

/**
 * git's lines with a reading of the bytes merged in: a line's (trimmed) text is added once more only where the bytes
 * hold more copies of it than git's diff shows. For a file git does not convert this adds nothing (any diff adds at
 * least as many copies of a text as the bytes gained), and a line git shows moved stays git's.
 */
function mergeByCount(gitLines: readonly DiffLine[], bytesLines: readonly DiffLine[]): DiffLine[] {
  const shown = new Map<string, number>();
  for (const l of gitLines) shown.set(l.text.trim(), (shown.get(l.text.trim()) ?? 0) + 1);
  const out = [...gitLines];
  for (const l of bytesLines) {
    const k = l.text.trim();
    const n = shown.get(k) ?? 0;
    if (n > 0) shown.set(k, n - 1);
    else out.push(l);
  }
  return out;
}

/**
 * The attributes whose conversion on the way into git loses what the working tree's bytes hold: `ident` collapses
 * any `$Id:…$` to `$Id$`, a `filter` (Git LFS, git-crypt) stores what its clean command writes. On the working tree
 * such a file's bytes can hold a line git's diff of it never shows, so it is read as its bytes too. Its own rule, not
 * `ci/changedSince.ts#CONTENT_ATTRIBUTES` (which asks whether a file is what git stores, where any conversion counts):
 * `working-tree-encoding` is left out on purpose. A file under it is read as its bytes too, by its own rule
 * ({@link worktreeBytes}, 3.20.0): the lines its bytes add, never a line only they remove carrying a directive in the
 * suppressions pass — a stateful label (ISO-2022-JP's redundant escape, UTF-7's `+ACo-`) makes git's line a directive
 * its bytes are not. Read whatever the bytes are (louder only: a Latin-1 file's non-ASCII line reads as added, a skip
 * already on it reported), since what git stores of such a file can be another text than what a checkout writes back.
 */
const LOSSY_ATTRIBUTES: readonly string[] = ['ident', 'filter'];

/** A `$Id:…$` span — git's clean collapses it, up to the line's next `$` — and git's own smudge of one. */
const IDENT_SPAN = /\$Id:([^$\n]*)\$/g;
const SMUDGED = /^ [0-9a-f]{40}(?:[0-9a-f]{24})? $/;

/** Whether `bytes` hold a span git's clean collapses that is not git's own smudge (`$Id: <object id> $`). */
function holdsIdentEdit(bytes: Buffer): boolean {
  for (const m of bytes.toString('latin1').matchAll(IDENT_SPAN)) if (!SMUDGED.test(m[1] ?? '')) return true;
  return false;
}

/**
 * A `ls-files -s -z` listing's paths and the ids git stores for them (`runners/git.ts#parseStageEntry`, the one reader
 * of its lines); an unmerged path, once per stage, keeps its last.
 */
function stagedIds(stdout: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const entry of splitNul(stdout)) {
    const e = parseStageEntry(entry);
    if (e !== null) out.set(e.path, e.id);
  }
  return out;
}

/** What the working tree's bytes add to git's view of a change. */
interface WorktreeBytes {
  /** The files to read as their bytes. */
  read: Set<string>;
  /** Of those, the ones git's diff does not list at all (an edit inside a `$Id:…$` span only). */
  unlisted: string[];
  /**
   * The changed files git re-encodes on their way in (`working-tree-encoding`): its diff of them is the conversion's
   * text, never their bytes — a UTF-16 one keeps git's lines. Asked in the same `check-attr`. Each one read is in
   * `read` too, whatever its bytes are (3.20.0).
   */
  encoded: Set<string>;
  /**
   * Of `encoded`, the ones over {@link MAX_TEXT_BYTES}: not read as their bytes, so git's lines of them — which can be
   * another text than what a checkout writes — are all that was read. A note in both passes, as their other 2 MiB bound.
   */
  encodedOver: string[];
  notes: string[];
  /** git could not list them (its first line): none was read as its bytes. */
  error: string | null;
  /**
   * The files an index flag hides could not be listed (`runners/git.ts#hiddenTracked`'s message, 3.20.0), or their
   * attributes read (their own `check-attr` batches): each was read as git shows it. Its own field, never `error`:
   * every other reading above is still made.
   */
  flagsError: string | null;
  /** Flagged files the pass reads past {@link hiddenTracked}'s bound: not read — a note in both passes, never a gap. */
  flagsUnread: number;
}

/** The two passes' sentence for {@link WorktreeBytes.flagsError} (`pass`: '' or ' for suppressions'). */
const flagsErrorLine = (error: string, pass: string): string => `${error}: a file git is told to assume unchanged or to skip was read as git shows it${pass}`;

/**
 * The two passes' note for {@link WorktreeBytes.flagsUnread}: a note, never a gap (the bound would gate every
 * `core.ignoreStat` repository's scans). Its remedy names `core.ignoreStat` first: under it git flags again every file it
 * next adds, commits or checks out, so a flag cleared alone comes back.
 */
const flagsUnreadNote = (n: number, cap: number, pass: string): string =>
  `${n} more file(s) git is told to assume unchanged or to skip (assume-unchanged, skip-worktree, core.ignoreStat) past the first ${cap} were not read${pass}: clear the flags to have them read (git config core.ignoreStat false where it is set — git flags every file again otherwise —, then git update-index --no-assume-unchanged / --no-skip-worktree)`;

/**
 * On the working tree, the files whose bytes can hold a line git's diff of them does not show: of `changed` (the
 * pass's changed files), those a {@link LOSSY_ATTRIBUTES} conversion applies to (one `check-attr -z` per
 * {@link BATCH}, which says the `working-tree-encoding` ones too); and of the tracked files git applies `ident` to (one
 * `ls-files -s -- ':(attr:ident)'`: git's own lookup, every attributes file, macros expanded, with the id git stores)
 * that `inPass` reads and git shows unchanged, those whose bytes hold an edited span and are not what git stores
 * ({@link storedAs}) — at most `cap` of them read, past which a note says how many were not; one over
 * {@link MAX_TEXT_BYTES} is named. These are their own bound: never counted in a pass's 500 changed files. And every
 * changed `working-tree-encoding` one (3.20.0), whatever its bytes are: what its runner reads, which git's conversion
 * can make another text — a `.only` in it was read by no pass, while a checkout writes those bytes back. One over
 * {@link MAX_TEXT_BYTES} is `encodedOver`.
 *
 * And the files an index flag hides from git's diff (3.20.0, `runners/git.ts#hiddenTracked`: `assume-unchanged`,
 * `skip-worktree`, every file under `core.ignoreStat`) that `inPass` reads and whose bytes are not the blob the index
 * holds — at most `cap` read, past which `flagsUnread` counts them: one git lists goes to `read` (merged by count, as
 * a converted file's), any other to `unlisted` (read as its bytes alone). Asked of git's attributes (`check-attr`,
 * their own batches after the changed files'): one git converts on its way in (`filter`, Git LFS,
 * `working-tree-encoding` — never its blob) is read as git shows it, 3.19.0's answer. Its own step: a failure of its
 * listing or of its batches is `flagsError`, never `error`, and cuts no other reading short.
 */
async function worktreeBytes(cwd: string, changed: readonly string[], inPass: (p: string) => boolean, run: GitRunner, cap: number): Promise<WorktreeBytes> {
  const out: WorktreeBytes = { read: new Set(), unlisted: [], encoded: new Set(), encodedOver: [], notes: [], error: null, flagsError: null, flagsUnread: 0 };
  const idents = await run(cwd, ['ls-files', '-s', '-z', '--', ':(attr:ident)']);
  if (idents.exitCode !== 0) return { ...out, error: firstLineOf(idents) };
  const listed = new Set(changed);
  const unchanged = [...stagedIds(idents.stdout)].filter(([p]) => !listed.has(p) && inPass(p));
  const over: string[] = [];
  for (const [p, id] of unchanged.slice(0, cap)) {
    const b = readProjectBytes(cwd, p, MAX_TEXT_BYTES);
    if (b.status === 'refused' && b.reason === 'too-large') over.push(p);
    else if (b.status === 'ok' && holdsIdentEdit(b.bytes) && !storedAs(b.bytes, id)) out.unlisted.push(p);
  }
  out.notes.push(...named(over, (p) => `${p} has the ident attribute and is over 2 MiB: it was not read as its bytes`, (n) => `${n} more file(s) with the ident attribute over 2 MiB were not read as their bytes`));
  if (unchanged.length > cap) {
    out.notes.push(`${unchanged.length - cap} more file(s) with the ident attribute past the first ${cap} were not read as their bytes`);
  }
  for (const p of out.unlisted) out.read.add(p);
  // The flagged files whose bytes are not the index's blob: their own step, after the `ident` lookup, before the attributes.
  let hidden: string[] = [];
  try {
    const h = await hiddenTracked(cwd, { run, inPass, cap });
    hidden = h.changed;
    out.flagsUnread = h.unread;
  } catch (e) {
    out.flagsError = e instanceof Error ? e.message : String(e);
  }
  // The changed files' attributes, then — their own batches — those of the flagged files git does not list (an
  // `ident` one the lookup above reads is not asked again): a failure there is the flags step's, and only they are left
  // as git shows them.
  const extra = hidden.filter((p) => !listed.has(p) && !out.read.has(p));
  const converted = new Set<string>();
  for (const [paths, flagged] of [
    [changed, false],
    [extra, true],
  ] as const) {
    for (let i = 0; i < paths.length; i += BATCH) {
      const r = await run(cwd, ['check-attr', '-z', ...LOSSY_ATTRIBUTES, 'working-tree-encoding', '--', ...paths.slice(i, i + BATCH)]);
      if (r.exitCode !== 0 && !flagged) return { ...out, error: firstLineOf(r) };
      if (r.exitCode !== 0) {
        out.flagsError = `git could not read the attributes of the files the index's flags hide (${firstLineOf(r)})`;
        for (const p of paths.slice(i)) converted.add(p);
        break;
      }
      // `<path> NUL <attribute> NUL <value> NUL`, one per attribute asked.
      const f = r.stdout.split('\0');
      for (let j = 0; j + 2 < f.length; j += 3) {
        if (f[j + 2] === 'unspecified' || f[j + 2] === 'unset') continue;
        const p = f[j] ?? '';
        if (f[j + 1] !== 'ident') converted.add(p);
        if (listed.has(p)) (f[j + 1] === 'working-tree-encoding' ? out.encoded : out.read).add(p);
      }
    }
  }
  // A flagged file git converts on its way in is never its blob (LFS: every one, unedited): read as git shows it.
  for (const p of hidden) {
    if (converted.has(p)) continue;
    if (!listed.has(p) && !out.read.has(p)) out.unlisted.push(p);
    out.read.add(p);
  }
  for (const p of out.encoded) {
    const b = readProjectBytes(cwd, p, MAX_TEXT_BYTES);
    if (b.status === 'refused' && b.reason === 'too-large') out.encodedOver.push(p);
    else if (b.status === 'ok') out.read.add(p);
  }
  return out;
}

interface ChangeSetRead {
  changes: ChangedFile[];
  /**
   * Each of `changes` decoded by its UTF-16 byte-order mark, read as 3.18.0 read it: its bytes in UTF-8 on both sides,
   * git's lines of the pair — 3.18.0's diff (no `--text`: none for a pair git judges binary) where the decoded comparison
   * replaces them, else the `--text` diff every file gets (a `working-tree-encoding` file's conversion, a file whose base
   * was not read). Judged beside `changes`, never in their place — a PHP file's mark is no code PHP runs, a C# file's is
   * what Roslyn decodes.
   */
  asUtf8: ChangedFile[];
  /**
   * Each of `changes` whose after side carries the mark, its base read (or new to git): the two sides' UTF-8 readings
   * compared line by line (`lineChanges`, no git call) — the code a tool runs past a mark and a UTF-16 lead (PHP, a
   * shell), which neither reading above holds when git judges the pair binary. Lines only (no texts, so no assertion
   * count: the two texts are `asUtf8`'s, counted there). Never for a mark on the base alone: a file re-saved from UTF-16
   * to UTF-8 would read every line of its UTF-8 side as added.
   */
  asUtf8Lines: ChangedFile[];
  /** Relevant files past {@link MAX_FILES}, not read. */
  skipped: number;
  /** What the read left out, said in the run's reason. */
  notes: string[];
  /** Relevant files whose diff git could not give (a timeout, a refusal): their lines were not read — a gap. */
  unread: string[];
  /** What else git could not answer, a gap too: the files it converts could not be listed. */
  gaps: string[];
  /** Test files an index flag hides left unread past the bound (in `notes`): the run is said even with no change read. */
  flagsUnread: number;
}

/** How many of the files whose diff git could not give the reason names; the rest are counted. */
const UNREAD_NAMED = 3;

/** The first {@link UNREAD_NAMED} of `paths`, each said by `one`, then the rest counted by `more`. */
function named(paths: readonly string[], one: (p: string) => string, more: (n: number) => string): string[] {
  const rest = paths.length - UNREAD_NAMED;
  return [...paths.slice(0, UNREAD_NAMED).map(one), ...(rest > 0 ? [more(rest)] : [])];
}

/**
 * The change set from `base` (a commit id) to `target`, its relevant files
 * read. `member`, when given, keeps only the paths a scope covers. Throws
 * with git's message when the listing fails. Every file's diff is read as
 * text (`--text`), whatever git's attributes or a NUL byte make it judge the
 * file: a test file marked `binary` or `-diff` from any attributes file was
 * "Binary files differ", no line of it read. A file whose diff git cannot
 * give is counted (`unread`), its texts still compared. The texts are
 * decoded ({@link decoded}: UTF-16 by its byte-order mark only); for a file
 * with a UTF-16 side the decoded texts' comparison replaces git's lines,
 * which are its bytes there, and the file is read as 3.18.0 read it too
 * (`asUtf8`). On the working tree a file git converts on its
 * way in ({@link worktreeBytes}) is compared as its bytes too, merged into
 * git's lines. A file over {@link MAX_TEXT_BYTES} is named in a note. `pg`,
 * `cap`: a test's runners and a smaller bound.
 */
export async function readChangeSet(
  cwd: string,
  base: string,
  target: ChangeTarget,
  member?: (path: string) => boolean,
  pg: PassGit = passGit({}),
  cap: number = MAX_FILES,
): Promise<ChangeSetRead> {
  const run = pg.run;
  const r = await run(cwd, ['diff', '-z', '--name-status', '-M', '--relative', '--no-ext-diff', ...diffRange(base, target), '--']);
  if (r.exitCode !== 0) {
    throw new Error(`git diff could not list the changes: ${firstLineOf(r)}`);
  }
  const listed: Listed[] = parseNameStatus(r.stdout);
  if (target.kind === 'worktree' && target.untracked) {
    const u = await run(cwd, ['ls-files', '-z', '--others', '--exclude-standard']);
    if (u.exitCode === 0) for (const path of splitNul(u.stdout)) listed.push({ status: 'added', path, untracked: true });
  }
  const notes: string[] = [];
  if (target.kind === 'worktree' && target.untracked) {
    const cut = await pairUntrackedMoves(cwd, base, listed, run);
    if (cut !== null) notes.push(cut);
  }
  const relevant: Listed[] = listed.filter(
    (l) => (isRelevantPath(l.path) || (l.oldPath !== undefined && isRelevantPath(l.oldPath))) && (member === undefined || member(l.path) || (l.oldPath !== undefined && member(l.oldPath))),
  );
  const unread: string[] = [];
  const gaps: string[] = [];
  // On the working tree, the files whose bytes can hold a line git's diff does not show (`ident`, a `filter`): an
  // index or a commit is compared blob to blob, which git never converts.
  let asBytes = new Set<string>();
  let encoded = new Set<string>();
  // The `ident` files git shows unchanged although their bytes changed: their own bound (worktreeBytes'), never one of
  // the `cap` changed files — an imported history's spans read as edits filled it and made the pass a gap.
  const unlisted: Listed[] = [];
  let flagsUnread = 0;
  if (target.kind === 'worktree') {
    const changed = relevant.filter((l) => l.status !== 'deleted' && l.untracked !== true).map((l) => l.path);
    const wb = await worktreeBytes(cwd, changed, (p) => isRelevantPath(p) && (member === undefined || member(p)), run, cap);
    if (wb.error !== null) gaps.push(`git could not list the files it converts on their way in (${wb.error}): none was read as its bytes`);
    // The index's flags could not be listed: a failure, a gap. Past the bound: a note, never a gap (3.20.0).
    if (wb.flagsError !== null) gaps.push(flagsErrorLine(wb.flagsError, ''));
    if (wb.flagsUnread > 0) notes.push(flagsUnreadNote(wb.flagsUnread, cap, ''));
    flagsUnread = wb.flagsUnread;
    notes.push(...wb.notes);
    // Not read as its bytes, git's lines of it may be another text: a note, as the pass's other 2 MiB bound (3.20.0).
    notes.push(...named(wb.encodedOver, (p) => `${p} has a working-tree-encoding and is over 2 MiB: it was not read as its bytes, and git's lines of it may be another text`, (n) => `${n} more file(s) with a working-tree-encoding over 2 MiB were not read as their bytes`));
    for (const path of wb.unlisted) unlisted.push({ status: 'modified', path, unlisted: true });
    asBytes = wb.read;
    encoded = wb.encoded;
  }
  const changes: ChangedFile[] = [];
  const asUtf8: ChangedFile[] = [];
  const asUtf8Lines: ChangedFile[] = [];
  const over: string[] = [];
  for (const l of [...relevant.slice(0, cap), ...unlisted]) {
    const b = l.status === 'added' ? null : await showDecoded(cwd, base, l.oldPath ?? l.path, pg.bytes);
    const before = textOfRead(b);
    if (l.status === 'deleted') {
      changes.push({ status: 'deleted', path: l.path, added: [], removed: [], before, after: null });
      continue;
    }
    const a = await afterDecoded(cwd, target, l.path, pg.bytes);
    const after = textOfRead(a);
    if (a === 'over' || b === 'over') over.push(l.path);
    // A UTF-16 side git does not convert: git's lines of the pair are its bytes (NUL-interleaved), never a line it
    // holds — the decoded texts' comparison replaces them (a file re-saved from UTF-16 to UTF-8 read every skip it
    // held as added). A `working-tree-encoding` one on the working tree is git's conversion: git's lines are kept.
    const replaced = (isUtf16(b) || (isUtf16(a) && !encoded.has(l.path))) && (before !== null || l.status === 'added');
    let byGit: { added: DiffLine[]; removed: DiffLine[] } = { added: [], removed: [] };
    let lines = byGit;
    if (l.untracked === true && after !== null) {
      // Untracked: in no diff. Every line is new — or, for a file moved from a
      // deleted one (`pairUntrackedMoves`), every line its old text lacks.
      lines = l.oldPath !== undefined && before !== null ? lineChanges(before, after) : { added: numbered(after), removed: [] };
    } else if (l.unlisted !== true) {
      const paths = l.oldPath !== undefined ? [l.oldPath, l.path] : [l.path];
      // Without `--text` where the decoded comparison replaces git's lines: 3.18.0's own diff, which 3.18.0's reading of
      // the pair (`asUtf8`) is judged on — nothing for a pair git judges binary, never its bytes as lines.
      const d = await run(cwd, ['diff', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', ...(replaced ? [] : ['--text']), '-M', '--relative', ...diffRange(base, target), '--', ...paths]);
      // A diff git could not give is no empty change: counted, a gap — the texts are still compared below.
      if (d.exitCode !== 0) unread.push(`git diff could not read ${l.path}: ${firstLineOf(d)}`);
      if (d.exitCode === 0) byGit = parseUnifiedZero(d.stdout);
      lines = byGit;
    }
    if (l.untracked !== true && after !== null) {
      const raw = before !== null ? lineChanges(before, after) : { added: numbered(after), removed: [] };
      if (replaced) lines = raw;
      // A file git converts on its way in, read as its bytes too: git's lines kept, the bytes' merged in by count.
      else if (asBytes.has(l.path) || isUtf16(a)) lines = { added: mergeByCount(byGit.added, raw.added), removed: mergeByCount(byGit.removed, raw.removed) };
    }
    if (l.unlisted === true && lines.added.length === 0 && lines.removed.length === 0) continue;
    const kept = { status: l.status, path: l.path, ...(l.oldPath !== undefined ? { oldPath: l.oldPath } : {}) };
    changes.push({ ...kept, ...lines, before, after });
    // Decoded by its mark: read as 3.18.0 read it too — the bytes in UTF-8 on both sides (each reading's assertions
    // counted against its own), git's lines (`asUtf8`); an untracked file numbered from its UTF-8 text. Never for a
    // file git does not list (3.18.0 read none).
    const before18 = utf8OfRead(b);
    const after18 = utf8OfRead(a);
    if ((isUtf16(b) || isUtf16(a)) && l.unlisted !== true) {
      const lines18 =
        l.untracked !== true || after18 === null
          ? byGit
          : l.oldPath !== undefined && before18 !== null
            ? lineChanges(before18, after18)
            : { added: numbered(after18), removed: [] };
      asUtf8.push({ ...kept, ...lines18, before: before18, after: after18 });
    }
    // The after side carries the mark: its two UTF-8 readings compared line by line, lines only (`asUtf8Lines`).
    if (isUtf16(a) && after18 !== null && (before18 !== null || l.status === 'added')) {
      const js = before18 !== null ? lineChanges(before18, after18) : { added: numbered(after18), removed: [] };
      asUtf8Lines.push({ ...kept, ...js, before: null, after: null });
    }
  }
  notes.push(...named(over, (p) => `${p} is over 2 MiB: its texts were not compared (no assertion count)`, (n) => `${n} more changed test file(s) over 2 MiB were not compared`));
  return { changes, asUtf8, asUtf8Lines, skipped: Math.max(0, relevant.length - cap), notes, unread, gaps, flagsUnread };
}

/**
 * The findings of `second` that `first` does not already hold: two readings of the same files, the same finding —
 * rule, kind, file and line — reported once. A shipped reading holds each such finding once (a line's one marker in
 * test integrity, a row's one hit on a line in suppressions); the suppressions pass's pieces reading can hold one
 * twice (two pieces of one git line, each with the row's directive), so `second` keeps each key once too — the first
 * it holds. `first` is never filtered.
 */
function beyond(first: readonly Finding[], second: readonly Finding[]): Finding[] {
  const key = (f: Finding): string => [f.rule_id, f.subcategory, f.file_path, f.line_start].map((v) => String(v)).join('\0');
  const held = new Set(first.map(key));
  return second.filter((f) => {
    const k = key(f);
    if (held.has(k)) return false;
    held.add(k);
    return true;
  });
}

/** Every line of `text`, numbered from 1. */
function numbered(text: string): DiffLine[] {
  return text.split(/\r?\n/).map((line, i) => ({ line: i + 1, text: line }));
}

/**
 * The lines `after` adds to `before` and the ones it drops, compared as a
 * multiset of trimmed lines (a moved block is not new): what a move with
 * edits changed, without git's own diff of an untracked file.
 */
function lineChanges(before: string, after: string): { added: DiffLine[]; removed: DiffLine[] } {
  const left = new Map<string, number>();
  for (const l of before.split(/\r?\n/)) left.set(l.trim(), (left.get(l.trim()) ?? 0) + 1);
  const right = new Map<string, number>();
  const added: DiffLine[] = [];
  for (const l of numbered(after)) {
    const key = l.text.trim();
    right.set(key, (right.get(key) ?? 0) + 1);
    const n = left.get(key) ?? 0;
    if (n > 0) left.set(key, n - 1);
    else added.push(l);
  }
  const removed: DiffLine[] = [];
  for (const l of numbered(before)) {
    const key = l.text.trim();
    const n = right.get(key) ?? 0;
    if (n > 0) right.set(key, n - 1);
    else removed.push({ line: 1, text: l.text });
  }
  return { added, removed };
}

/** The most line-by-line comparisons one change set makes to find its moves; past it, a note. */
export const MAX_PAIR_COMPARISONS = 20_000;

/** A file's non-blank lines, trimmed, counted once: what a pair compares. */
interface LineCounts {
  counts: Map<string, number>;
  total: number;
  /** The hash of those lines in order: two files with the same one are the same file, moved. */
  hash: string;
}

function lineCounts(text: string): LineCounts {
  const counts = new Map<string, number>();
  const digest = createHash('sha256');
  let total = 0;
  for (const raw of text.split(/\r?\n/)) {
    const l = raw.trim();
    if (l === '') continue;
    counts.set(l, (counts.get(l) ?? 0) + 1);
    digest.update(l).update('\n');
    total += 1;
  }
  return { counts, total, hash: digest.digest('hex') };
}

/** How much the two share, 0 to 1: shared lines over the longer one's. */
function similarity(a: LineCounts, b: LineCounts): number {
  const [small, large] = a.counts.size <= b.counts.size ? [a, b] : [b, a];
  let shared = 0;
  for (const [line, n] of small.counts) shared += Math.min(n, large.counts.get(line) ?? 0);
  return shared / Math.max(1, a.total, b.total);
}

const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1);

/**
 * Which untracked file is a move of which deleted one, in three passes over
 * every file:
 *
 *   1. the same text (its lines, trimmed, in order — a hash, no comparison):
 *      a file moved whole is paired wherever it went and whatever its name,
 *      same-name copies first — never a blank file, which is no one's copy;
 *   2. the deleted files with the same base name (a moved directory) whose
 *      text it shares at least half its lines with (git's own rename
 *      threshold), the best;
 *   3. the same over the deleted files of other names.
 *
 * Passes 2 and 3 share one budget of {@link MAX_PAIR_COMPARISONS}
 * comparisons; a pair the line counts alone rule out costs none. `capped`
 * counts every file whose search the budget cut — midway or before it began.
 * Each text is counted once. Pure: texts in, pairs out.
 */
export function pairMoves(
  oldTexts: ReadonlyMap<string, string>,
  fresh: ReadonlyArray<{ path: string; text: string }>,
): { pairs: Map<string, string>; capped: number } {
  const old = [...oldTexts].map(([path, text]) => ({ path, name: baseName(path), lines: lineCounts(text) }));
  const news = fresh.map((f) => ({ path: f.path, name: baseName(f.path), lines: lineCounts(f.text) }));
  const taken = new Set<string>();
  const pairs = new Map<string, string>();
  const pair = (f: (typeof news)[number], o: (typeof old)[number]): void => {
    taken.add(o.path);
    pairs.set(f.path, o.path);
  };

  // 1. The same text, under the same name first, then under any. Never a
  // blank one: every empty file has that hash, and none is a move of another
  // (an empty test file deleted stays deleted). Passes 2 and 3 never pair one
  // either: it shares no line.
  const byHash = new Map<string, typeof old>();
  for (const o of old) if (o.lines.total > 0) byHash.set(o.lines.hash, [...(byHash.get(o.lines.hash) ?? []), o]);
  for (const sameName of [true, false]) {
    for (const f of news) {
      if (pairs.has(f.path) || f.lines.total === 0) continue;
      const o = (byHash.get(f.lines.hash) ?? []).find((c) => !taken.has(c.path) && (!sameName || c.name === f.name));
      if (o !== undefined) pair(f, o);
    }
  }

  // 2 and 3. By the lines they share, under one budget.
  const byName = new Map<string, typeof old>();
  for (const o of old) byName.set(o.name, [...(byName.get(o.name) ?? []), o]);
  let budget = MAX_PAIR_COMPARISONS;
  const cut = new Set<string>();
  const search = (f: (typeof news)[number], candidates: Iterable<(typeof old)[number]>, skipName: string | null): void => {
    let best: { o: (typeof old)[number]; score: number } | null = null;
    for (const o of candidates) {
      if (taken.has(o.path) || o.name === skipName) continue;
      // At most min/max of the lines can be shared: under half, no look.
      if (Math.min(o.lines.total, f.lines.total) * 2 < Math.max(o.lines.total, f.lines.total)) continue;
      if (budget <= 0) {
        cut.add(f.path);
        break;
      }
      budget -= 1;
      const score = similarity(o.lines, f.lines);
      if (score >= 0.5 && (best === null || score > best.score)) best = { o, score };
      if (best !== null && best.score >= 1) break;
    }
    if (best !== null) pair(f, best.o);
  };
  for (const f of news) if (!pairs.has(f.path)) search(f, byName.get(f.name) ?? [], null);
  for (const f of news) if (!pairs.has(f.path)) search(f, old, f.name);
  return { pairs, capped: cut.size };
}

/**
 * An unstaged move — the file deleted from the index's view, its new path
 * untracked — is in no diff as a rename: it read as a deleted test file plus
 * an untracked file whose every line, an old `it.skip` included, was new.
 * Each untracked relevant file paired with a deleted one ({@link pairMoves})
 * becomes one `renamed` entry, in place of both. At most {@link MAX_FILES}
 * of each side are read. Returns the note to give when the pairing was cut.
 */
async function pairUntrackedMoves(cwd: string, base: string, listed: Listed[], run: GitRunner): Promise<string | null> {
  const deleted = listed.filter((l) => l.status === 'deleted' && isRelevantPath(l.path)).slice(0, MAX_FILES);
  const fresh = listed.filter((l) => l.untracked === true && isRelevantPath(l.path)).slice(0, MAX_FILES);
  if (deleted.length === 0 || fresh.length === 0) return null;
  const oldTexts = new Map<string, string>();
  for (const d of deleted) {
    const text = await showAt(cwd, base, d.path, run);
    if (text !== null) oldTexts.set(d.path, text);
  }
  const freshTexts: Array<{ path: string; text: string }> = [];
  for (const f of fresh) {
    const r = readProjectText(cwd, f.path, MAX_TEXT_BYTES);
    if (r.status === 'ok') freshTexts.push({ path: f.path, text: r.text });
  }
  const { pairs, capped } = pairMoves(oldTexts, freshTexts);
  const taken = new Set(pairs.values());
  for (const f of fresh) {
    const from = pairs.get(f.path);
    if (from === undefined) continue;
    f.status = 'renamed';
    f.oldPath = from;
  }
  for (let i = listed.length - 1; i >= 0; i -= 1) {
    const l = listed[i];
    if (l !== undefined && l.status === 'deleted' && taken.has(l.path)) listed.splice(i, 1);
  }
  return capped > 0
    ? `the search for moved test files stopped after ${MAX_PAIR_COMPARISONS} comparisons: ${capped} untracked file(s) were not compared with every deleted one (a file moved unchanged is still paired)`
    : null;
}

interface TestIntegrityResult {
  toolRun: ToolRun;
  /** The pass's gap (the change set could not be read) as its `missing_tools` name; empty without one. */
  missing: string[];
  findings: Finding[];
  /**
   * Every note of the reason (3.21.0) — what a bound or a read left unread that is no gap (`ChangeSetRead.notes`:
   * the flagged files past the bound, the `ident` bounds, a file over 2 MiB, one under a working-tree-encoding over
   * 2 MiB, a cut move search) — also in the reason: the CLI's `coverage_notes` (`ci/runScans.ts#testIntegrityStep`),
   * which print where no reason is. The gaps are not notes (`missing`). Absent without one.
   */
  notes?: string[];
}

/**
 * The check over the change from `base` (a ref or commit; its merge base
 * with `head` is what is compared, as `base...head`) to `target`: null when
 * the change touches no test file, package.json or Rust source — the check
 * does not apply. When the two share no history git can see (a shallow clone
 * that fetched the base alone) the run is `skipped` with the reason, never
 * judged against the base's tip, and no gap. A base that names no commit, or
 * a change set git cannot list, is a failed run, never a clean one. A file
 * whose diff git cannot give is counted as the {@link MAX_FILES} bound counts
 * the files past it: the run stays `ok` with every finding, its reason names
 * the file, and the pass is a gap. `git` / `gitBytes`, `maxFiles`: a test's runners and a smaller bound.
 */
export async function runTestIntegrityCheck(
  cwd: string,
  opts: { base: string; head?: string; target: ChangeTarget; member?: (path: string) => boolean; label?: string; git?: GitRunner; gitBytes?: GitBytesRunner; maxFiles?: number },
): Promise<TestIntegrityResult | null> {
  const pg = passGit(opts);
  const cap = opts.maxFiles ?? MAX_FILES;
  const fail = (reason: string): TestIntegrityResult => ({
    toolRun: { name: TEST_INTEGRITY_TOOL, status: 'failed', reason },
    missing: [TEST_INTEGRITY_TOOL],
    findings: [],
  });
  const label = opts.label ?? opts.base;
  const from = await mergeBase(cwd, opts.base, opts.head ?? 'HEAD', pg.run);
  if (from === null) {
    if ((await resolveCommit(cwd, opts.base)) === null) return fail(`${label} names no commit: the change could not be read`);
    // A shallow clone that fetched the base alone: compared with the base's
    // tip, every change the base made since the fork would read reversed (a
    // test it added as deleted, a skip it removed as added). Not judged, and
    // said — no history to read is no gap of the change.
    return {
      toolRun: {
        name: TEST_INTEGRITY_TOOL,
        status: 'skipped',
        reason: `no merge base of ${label} and ${opts.head ?? 'HEAD'} in this clone: the change cannot be told from the base's own, so it was not read — fetch the history between them, or base the change on ${label}`,
      },
      missing: [],
      findings: [],
    };
  }
  let read: ChangeSetRead;
  try {
    read = await readChangeSet(cwd, from, opts.target, opts.member, pg, cap);
  } catch (e) {
    return fail(e instanceof Error ? e.message : String(e));
  }
  // Test files an index flag hides left unread: whether the change touches one is not known, so the run is said.
  if (read.changes.length === 0 && read.gaps.length === 0 && read.flagsUnread === 0) return null;
  // A file decoded by its UTF-16 mark: the decoded reading's findings, 3.18.0's reading's and, when its after side
  // carries the mark, its UTF-8 sides' line by line — the same one once. Once within the first reading too (3.20.0): a
  // working-tree-encoding file's bytes and git's lines can both hold the marker of one line (a Latin-1 file's
  // non-ASCII line, its two texts apart).
  const decodedFindings = beyond([], detectTestWeakening(read.changes));
  const both = [...decodedFindings, ...beyond(decodedFindings, detectTestWeakening(read.asUtf8))];
  const findings = [...both, ...beyond(both, detectTestWeakening(read.asUtf8Lines))];
  const where =
    opts.target.kind === 'index' ? 'the staged changes' : opts.target.kind === 'commit' ? opts.target.sha.slice(0, 12) : 'the working tree';
  const unreadMore = read.unread.length - UNREAD_NAMED;
  const notes = [
    ...read.notes,
    ...(read.skipped > 0 ? [`${read.skipped} more changed test file(s) past the first ${cap} were not read`] : []),
    ...read.unread.slice(0, UNREAD_NAMED),
    ...(unreadMore > 0 ? [`git diff could not read ${unreadMore} more changed test file(s)`] : []),
    ...read.gaps,
  ];
  return {
    toolRun: {
      name: TEST_INTEGRITY_TOOL,
      status: 'ok',
      reason: [`compared ${read.changes.length} changed test file(s) and manifest(s) from ${from.slice(0, 12)} to ${where}`, ...notes].join('; '),
    },
    missing: read.skipped > 0 || read.unread.length > 0 || read.gaps.length > 0 ? [TEST_INTEGRITY_TOOL] : [],
    findings,
    // Every clause of the reason that is no gap, by its type (the gaps are `skipped`, `unread` and `gaps`, which turn
    // `missing` on): a note a later reader pushes reaches coverage_notes with no list to update (3.21.0).
    ...(read.notes.length > 0 ? { notes: [...read.notes] } : {}),
  };
}

// ---------------------------------------------------------------------------
// The suppressions pass (`suppressions.ts`): its own listing, its own name.
// ---------------------------------------------------------------------------

/** What the suppressions pass read of a change. */
interface SuppressionRead {
  files: SuppressionFile[];
  /**
   * When a file was decoded by its UTF-16 byte-order mark: the same files with each such one read as 3.18.0 read it —
   * git's lines and its text in UTF-8, or left out when 3.18.0 never listed it (a pair git judges binary, a file git
   * does not list) — judged beside `files`, never in their place. Null when no file was so decoded.
   */
  asUtf8: SuppressionFile[] | null;
  /**
   * When a file whose after side carries the mark had its base read (the early read: line 1 changed with a U+FFFD):
   * the same files with each such one swapped for its two sides' UTF-8 readings compared line by line (no git call),
   * the lines it removes carrying only its own added ones — the code after a mark and a UTF-16 lead, which neither
   * reading above holds when git judges the pair binary. Never for a mark on the base alone. Null when none was.
   */
  asUtf8Lines: SuppressionFile[] | null;
  /** No file to read: none listed by `-G` (after the language, `NOT_TESTS` and scope filters), none untracked, nothing left out. */
  empty: boolean;
  /** Files it could not read (a failed diff, an untracked file over the bound): their lines were not judged. */
  unread: number;
  /** What a bound or a failed listing left out. */
  notes: string[];
  /**
   * A pass with {@link TokenPass.handOff} (the suppressions pass, 3.21.0): every changed path the `-G` listing holds,
   * or untracked one that may hold a restorable scanner directive, whose added lines this read did not judge — past
   * the {@link MAX_FILES} bound, over 2 MiB or unreadable, outside `reads` (`NOT_TESTS`, a language not lexed) —
   * the scope's member filter applied, no count bound. `hiddenByDirective.ts` takes every finding the scanner's off
   * switch adds in one (no known line: louder only). Empty for the other passes.
   */
  notJudged: string[];
}

function firstLineOf(r: Pick<GitResult, 'exitCode' | 'stderr'>): string {
  return r.stderr.split(/\r?\n/).find((l) => l.trim() !== '') ?? `exit ${r.exitCode}`;
}

/** One entry of a `--numstat -z` listing ({@link parseNumstat}). */
interface NumstatEntry {
  /** `-\t-`: git judged the file binary (an attribute from any attributes file, a diff driver's `binary`, a NUL byte). */
  binary: boolean;
  path: string;
  /** A rename's old path. */
  oldPath?: string;
}

/**
 * `--numstat -z` output: `<added>\t<removed>\t<path>\0`, a rename `<added>\t<removed>\t\0<old>\0<new>\0` — the
 * entries a `--name-status -z` listing of the same range gives (`runners/git.ts#parseNameStatus`), in its order.
 */
export function parseNumstat(stdout: string): NumstatEntry[] {
  const parts = stdout.split('\0');
  const out: NumstatEntry[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const m = /^(-|\d+)\t(-|\d+)\t(.*)$/s.exec(parts[i] ?? '');
    if (m === null) continue;
    const binary = m[1] === '-' && m[2] === '-';
    if (m[3] === '') {
      out.push({ binary, oldPath: parts[i + 1] ?? '', path: parts[i + 2] ?? '' });
      i += 2;
    } else {
      out.push({ binary, path: m[3] ?? '' });
    }
  }
  return out;
}

/** How many entries one `check-attr` or one listing restricted to named paths takes: a bounded command line. */
const BATCH = 100;

/**
 * What one {@link binaryJudged} listing may spend on its pattern and its paths: Windows refuses a command line over
 * 32,767 characters, and a pass's pattern takes up to 8,000 of them (`personalData.ts#ERE_MAX`).
 */
const COMMAND_ROOM = 30_000;

/** What one of the diff's token passes reads — {@link readTokenChanges}' only pass-specific inputs. */
interface TokenPass {
  /** `git diff -G` (POSIX ERE: literals, bracket classes, groups, `|`): a file whose added or removed lines hold none is not read. */
  ere: string;
  /** The same tokens in JS: asked of an added line (is the file's text read?) and of an untracked file. */
  holds: (text: string) => boolean;
  /** The paths the pass reads, before `member` (.guardianignore / the scope). */
  reads: (path: string) => boolean;
  /** Appended to every note that names the pass: ' for suppressions'. */
  forPass: string;
  /** The bound's note: 'a suppression token'. */
  tokenName: string;
  /**
   * The suppressions pass alone (3.21.0): whether an untracked file this read does not judge may hold a restorable
   * scanner directive — the files {@link SuppressionRead.notJudged} hands on are collected only for a pass with it.
   */
  handOff?: (text: string) => boolean;
}

/** The suppressions pass's inputs (`suppressions.ts`): its languages' files, never a fixture's. */
const SUPPRESSIONS_PASS: TokenPass = {
  ere: PICKAXE_ERE,
  holds: mayHoldSuppression,
  reads: (p) => suppressionLanguageOf(p) !== null && !NOT_TESTS.test(p),
  forPass: ' for suppressions',
  tokenName: 'a suppression token',
  handOff: mayHoldRestorable,
};

/** A suppressions-pass candidate: a listed change, and whether only a reading beyond git's own listing brought it in. */
interface SuppressionCandidate extends NameStatusEntry {
  /** Its removed lines carry only its own added ones ({@link SuppressionFile.removedOwn}). */
  ownCarry?: true;
  /** In no `-G` listing (git's conversion hides its token, or it shows no change at all): read as its bytes alone. */
  unlisted?: true;
}

/**
 * The changed files of the pass's languages git judges binary — a `binary` or `-diff` attribute from any
 * attributes file, a diff driver's `binary`, a NUL byte — which the `-G` listing never searches. One `--numstat`
 * listing of the range (no `-G`, no `--text`: nothing is diffed as text to find them) picks the entries git reports
 * `-\t-`; only when it found any, a `-G --text` listing restricted to those paths (`:(literal)`, at most {@link BATCH}
 * entries a call, within {@link COMMAND_ROOM} characters with the pattern) gives the ones whose diff holds a token. Never a deletion, never a path the first listing holds.
 * Each comes back with `ownCarry`: its removed lines carry only its own added lines, never a directive added in
 * another file. `changed`: every changed entry of a read language the `--numstat` listing names, a rename with its old
 * path (null when it failed).
 */
async function binaryJudged(
  cwd: string,
  range: readonly string[],
  wanted: (p: string) => boolean,
  run: GitRunner,
  notes: string[],
  pass: TokenPass,
): Promise<{ candidates: SuppressionCandidate[]; changed: NumstatEntry[] | null }> {
  const failed = (r: GitResult, left: string): void => {
    notes.push(`the files git reads as binary could not be listed (${firstLineOf(r)}): ${left}${pass.forPass}`);
  };
  const numstat = await run(cwd, ['diff', '-z', '--numstat', '-M', '--relative', '--no-ext-diff', '--no-textconv', ...range, '--']);
  if (numstat.exitCode !== 0) {
    failed(numstat, 'none of them was read');
    return { candidates: [], changed: null };
  }
  const entries = parseNumstat(numstat.stdout).filter((e) => wanted(e.path));
  // Never a path the `-G` listing holds: git's pickaxe skips a pair either side of which it judges binary — exactly
  // the pairs `--numstat` reports `-\t-` — so the two listings never share one.
  const picked = entries.filter((e) => e.binary);
  const out: SuppressionCandidate[] = [];
  for (let i = 0; i < picked.length; ) {
    // At most BATCH entries a call, and within COMMAND_ROOM with the pattern (one entry at least): each path costs its
    // characters, a blank and a quote pair.
    const specs: string[] = [];
    let room = COMMAND_ROOM - pass.ere.length;
    let n = 0;
    for (const e of picked.slice(i, i + BATCH)) {
      const own = (e.oldPath !== undefined ? [e.oldPath, e.path] : [e.path]).map((p) => `:(literal)${p}`);
      const cost = own.reduce((sum, s) => sum + s.length + 3, 0);
      if (n > 0 && cost > room) break;
      specs.push(...own);
      room -= cost;
      n += 1;
    }
    const asText = await run(cwd, ['diff', '-z', '--name-status', '-M', '--relative', '--no-ext-diff', '--no-textconv', '--text', '-G', pass.ere, ...range, '--', ...specs]);
    if (asText.exitCode !== 0) {
      failed(asText, i === 0 ? 'none of them was read' : `${picked.length - i} of them were not read`);
      break;
    }
    // Only the picked paths are listed: never one the first listing holds. A deletion adds nothing to judge, and its
    // removed lines would carry nothing (they are its own): not diffed.
    for (const e of parseNameStatus(asText.stdout)) if (e.status !== 'deleted') out.push({ ...e, ownCarry: true });
    i += n;
  }
  return { candidates: out, changed: entries };
}

/**
 * The change's files that may add one of `pass`'s tokens (the suppressions
 * pass: {@link SUPPRESSIONS_PASS}): one `git diff -G` listing of the files
 * whose added or removed lines hold a token (`pass.ere` —
 * the same work as one `-U0` diff of the range: git diffs every pair once),
 * a deletion included (its removed directives carry the added ones), and the
 * files git judges binary, which `-G` never searches ({@link binaryJudged}),
 * then one `-U0 --text` diff per candidate and its text after the change —
 * read only when an added line holds a token. Untracked files (a worktree
 * target that asks for them) are read from disk and kept when they hold one.
 * At most `cap` of each are read; past that, a note.
 */
async function readTokenChanges(
  cwd: string,
  from: string,
  target: ChangeTarget,
  member: ((path: string) => boolean) | undefined,
  pg: PassGit,
  cap: number,
  pass: TokenPass,
): Promise<SuppressionRead | { error: string }> {
  const run = pg.run;
  const range = diffRange(from, target);
  const listing = await run(cwd, ['diff', '-z', '--name-status', '-M', '--relative', '--no-ext-diff', '--no-textconv', '-G', pass.ere, ...range, '--']);
  if (listing.exitCode !== 0) return { error: firstLineOf(listing) };
  const wanted = (p: string): boolean => pass.reads(p) && (member === undefined || member(p));
  const inScope = (p: string): boolean => member === undefined || member(p);
  const everyListed = parseNameStatus(listing.stdout);
  const listed: SuppressionCandidate[] = everyListed.filter((l) => wanted(l.path) || (l.oldPath !== undefined && wanted(l.oldPath)));
  // The hand-off (3.21.0): what the `-G` listing holds, before `reads` and the bounds; what this read judges leaves it.
  const handed = new Set(pass.handOff === undefined ? [] : everyListed.filter((l) => l.status !== 'deleted' && inScope(l.path)).map((l) => l.path));
  const judgedPaths = new Set<string>();
  const notes: string[] = [];
  const judgedBinary = await binaryJudged(cwd, range, wanted, run, notes, pass);
  listed.push(...judgedBinary.candidates);
  // On the working tree, the changed files git converts on their way in and the `ident` files git shows unchanged
  // although their bytes changed: read as their bytes too (a token git's conversion hides is never in a `-G` listing).
  let asBytes = new Set<string>();
  let encoded = new Set<string>();
  const unlisted: SuppressionCandidate[] = [];
  if (target.kind === 'worktree') {
    const changed = judgedBinary.changed ?? [];
    const wb = await worktreeBytes(cwd, changed.map((e) => e.path), wanted, run, cap);
    encoded = wb.encoded;
    if (judgedBinary.changed === null) {
      notes.push(`the changed files git converts on their way in could not be listed either (--numstat failed): none was read as its bytes${pass.forPass}`);
    }
    if (wb.error !== null) notes.push(`the files git converts on their way in could not be listed (${wb.error}): none was read as its bytes${pass.forPass}`);
    if (wb.flagsError !== null) notes.push(flagsErrorLine(wb.flagsError, pass.forPass));
    if (wb.flagsUnread > 0) notes.push(flagsUnreadNote(wb.flagsUnread, cap, pass.forPass));
    notes.push(...wb.notes);
    notes.push(...named(wb.encodedOver, (p) => `${p} has a working-tree-encoding and is over 2 MiB: it was not read as its bytes${pass.forPass}`, (n) => `${n} more file(s) with a working-tree-encoding over 2 MiB were not read as their bytes${pass.forPass}`));
    asBytes = wb.read;
    const inListing = new Set(listed.map((l) => l.path));
    const bytesOnly = new Set(wb.unlisted);
    // A rename the `--numstat` listing holds keeps its old path wherever it is pushed: its base is read there, never at
    // the new path (absent in the base: every line of its disk copy read as added — a directive it kept reported).
    const moved = new Map(changed.flatMap((e) => (e.oldPath !== undefined ? [[e.path, e.oldPath] as const] : [])));
    const asRead = (path: string): SuppressionCandidate => {
      const oldPath = moved.get(path);
      return oldPath !== undefined ? { status: 'renamed', path, oldPath, unlisted: true } : { status: 'modified', path, unlisted: true };
    };
    for (const path of asBytes) if (!inListing.has(path) && !bytesOnly.has(path)) listed.push(asRead(path));
    // The `ident` files git shows unchanged although their bytes changed, and the files an index flag hides: their own
    // bounds (worktreeBytes'), never one of the `cap` files with a token — an imported history's spans read as edits
    // filled it with a false note.
    for (const path of bytesOnly) unlisted.push(asRead(path));
  }
  const files: SuppressionFile[] = [];
  const asUtf8: SuppressionFile[] = [];
  const asUtf8Lines: SuppressionFile[] = [];
  let decodedAny = false;
  let swapped = false;
  let unread = 0;
  let kept = 0;
  for (const l of [...listed.slice(0, cap), ...unlisted]) {
    let lines: { added: DiffLine[]; removed: DiffLine[] } = { added: [], removed: [] };
    let markOnLineOne = false;
    if (l.unlisted !== true) {
      const paths = l.oldPath !== undefined ? [l.oldPath, l.path] : [l.path];
      const d = await run(cwd, ['diff', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--text', '-M', '--relative', ...range, '--', ...paths]);
      if (d.exitCode !== 0) {
        unread += 1;
        continue;
      }
      lines = parseUnifiedZero(d.stdout);
      markOnLineOne = lineOneUnreadable(d.stdout);
    }
    const byGit = lines;
    // A binary-judged file's removed lines carry only its own added ones; so do the lines only its bytes remove.
    let removed = l.ownCarry === true ? [] : lines.removed;
    let own = l.ownCarry === true ? lines.removed : [];
    // Read decoded before judging: a file git converts on its way in (its bytes), and a pair whose line 1 git shows
    // changed with a byte UTF-8 has no character for — where a UTF-16 byte-order mark is, on either side.
    let afterRead: TextRead | undefined;
    let b: TextRead = null;
    if (l.status !== 'deleted' && (asBytes.has(l.path) || markOnLineOne)) {
      afterRead = await afterDecoded(cwd, target, l.path, pg.bytes);
      const afterText = textOfRead(afterRead);
      b = l.status === 'added' || afterText === null ? null : await showDecoded(cwd, from, l.oldPath ?? l.path, pg.bytes);
      const before = textOfRead(b);
      if (afterText !== null) {
        const raw = before !== null ? lineChanges(before, afterText) : { added: numbered(afterText), removed: [] };
        if ((isUtf16(b) || (isUtf16(afterRead) && !encoded.has(l.path))) && (before !== null || l.status === 'added')) {
          // A UTF-16 side git does not convert: git's lines of the pair are its bytes — the decoded texts' comparison
          // replaces them, and the lines it removes carry only this file's own added ones (a reading beyond git's: N2b).
          lines = { added: raw.added, removed: [] };
          removed = [];
          own = raw.removed;
        } else if (asBytes.has(l.path)) {
          // A `working-tree-encoding` file's bytes add lines only, its bytes-only removals carry nothing (3.20.0): a
          // stateful label (ISO-2022-JP's redundant escape, UTF-7's `+ACo-`) makes git's line a directive its bytes are
          // not, and such a removal carried a real directive the change added.
          if (!encoded.has(l.path)) own = [...own, ...mergeByCount(lines.removed, raw.removed).slice(lines.removed.length)];
          lines = { added: mergeByCount(lines.added, raw.added), removed: lines.removed };
        }
      }
    }
    // A file whose added lines hold no token adds nothing to judge: its text is not read (its removals still carry).
    const judged = l.status !== 'deleted' && lines.added.some((a) => pass.holds(a.text));
    if (l.unlisted === true && !judged) {
      judgedPaths.add(l.path);
      continue;
    }
    if (l.unlisted === true) kept += 1;
    if (judged && afterRead === undefined) afterRead = await afterDecoded(cwd, target, l.path, pg.bytes);
    const file: SuppressionFile = { path: l.path, added: judged ? lines.added : [], removed, ...(own.length > 0 ? { removedOwn: own } : {}), after: judged ? textOfRead(afterRead ?? null) : null };
    files.push(file);
    // Its added lines judged — none holds a token, or its text was read — when the pass reads its path at all (a rename
    // into a fixture or a language not lexed is listed by its old path, and never judged).
    if ((!judged || file.after !== null) && pass.reads(l.path)) judgedPaths.add(l.path);
    // The after side carries the mark, its base read early (or new to git): its two UTF-8 readings compared line by
    // line, the lines that removes own-only (`asUtf8Lines`); every other file as the decoded set reads it.
    const after18 = isUtf16(afterRead ?? null) ? utf8OfRead(afterRead ?? null) : null;
    const before18 = utf8OfRead(b);
    if (after18 !== null && (before18 !== null || l.status === 'added')) {
      const js = before18 !== null ? lineChanges(before18, after18) : { added: numbered(after18), removed: [] };
      const judgedJs = js.added.some((a) => pass.holds(a.text));
      asUtf8Lines.push({ path: l.path, added: judgedJs ? js.added : [], removed: [], ...(js.removed.length > 0 ? { removedOwn: js.removed } : {}), after: judgedJs ? after18 : null });
      swapped = true;
    } else {
      asUtf8Lines.push(file);
    }
    if (!isUtf16(b) && !isUtf16(afterRead ?? null)) {
      asUtf8.push(file);
      continue;
    }
    // Decoded by its mark: read as 3.18.0 read it too — git's lines, its text in UTF-8 — when 3.18.0's own listing
    // (`-G`, no `--text`) held it; a pair git judges binary or a file git does not list it never read.
    decodedAny = true;
    if (l.ownCarry === true || l.unlisted === true) continue;
    const judged18 = l.status !== 'deleted' && byGit.added.some((a) => pass.holds(a.text));
    asUtf8.push({ path: l.path, added: judged18 ? byGit.added : [], removed: byGit.removed, after: judged18 ? utf8OfRead(afterRead ?? null) : null });
  }
  if (listed.length > cap) notes.push(`${listed.length - cap} more changed file(s) with ${pass.tokenName} past the first ${cap} were not read`);
  let fresh = 0;
  if (target.kind === 'worktree' && target.untracked) {
    const u = await run(cwd, ['ls-files', '-z', '--others', '--exclude-standard']);
    if (u.exitCode !== 0) {
      notes.push(`the untracked files could not be listed (${firstLineOf(u)}): none was read${pass.forPass}`);
    } else {
      const every = splitNul(u.stdout);
      const untracked = every.filter(wanted);
      for (const path of untracked.slice(0, cap)) {
        const t = readProjectText(cwd, path, MAX_TEXT_BYTES);
        if (t.status !== 'ok') {
          unread += 1;
          continue;
        }
        judgedPaths.add(path);
        if (!pass.holds(t.text)) continue;
        fresh += 1;
        // Read from disk as UTF-8, as 3.18.0 read it: one reading.
        const file: SuppressionFile = { path, added: numbered(t.text), removed: [], after: t.text };
        files.push(file);
        asUtf8.push(file);
        asUtf8Lines.push(file);
      }
      if (untracked.length > cap) notes.push(`${untracked.length - cap} more untracked file(s) past the first ${cap} were not read${pass.forPass}`);
      // The hand-off's untracked files: each one this read did not judge (past the bound, outside `reads`, unreadable)
      // that may hold a restorable directive — every directive of an untracked file is the change's. No count bound.
      const mayHold = pass.handOff;
      if (mayHold !== undefined) {
        for (const path of every) {
          if (judgedPaths.has(path) || !inScope(path)) continue;
          const t = readProjectText(cwd, path, MAX_TEXT_BYTES);
          if (t.status === 'absent') continue;
          if (t.status !== 'ok' || mayHold(t.text)) handed.add(path);
        }
      }
    }
  }
  const listedByGit = listed.filter((l) => l.unlisted !== true).length;
  if (pass.handOff !== undefined) for (const l of [...listed, ...unlisted]) if (l.status !== 'deleted' && inScope(l.path)) handed.add(l.path);
  const notJudged = [...handed].filter((p) => !judgedPaths.has(p)).sort();
  return {
    files,
    asUtf8: decodedAny ? asUtf8 : null,
    asUtf8Lines: swapped ? asUtf8Lines : null,
    empty: listedByGit === 0 && kept === 0 && fresh === 0 && unread === 0 && notes.length === 0 && notJudged.length === 0,
    unread,
    notes,
    notJudged,
  };
}

/** What the suppressions pass gives its caller: its `tools_run` entry, its findings, and its notes (never a gap). */
interface SuppressionResult {
  toolRun: ToolRun;
  findings: Finding[];
  /** What a bound or a failed listing left out: the CLI's `coverage_notes`, never `missing_tools` (nothing new gates). */
  notes: string[];
  /**
   * The suppressions pass alone (3.21.0): what it hands on for the scanners' second runs
   * (`hiddenByDirective.ts`) — the restorable directives it read, the paths it did not judge. Absent for the others.
   */
  handOff?: DirectiveHandOff;
}

type Detected = ReturnType<typeof detectSuppressions>;

/**
 * The counts of several readings of one change, the decoded one first: each directive once — its key a finding's own
 * identity (kind, file, line) — as the loudest reading judged it: reported (no reason, no rule named) over a rule named
 * over a reason over kept or moved. A directive one reading reports is never also counted with a reason (a
 * `working-tree-encoding=UTF-16` file's reason above it, which 3.18.0's reading does not read), and none is counted
 * both as kept or moved and as new; `reported` is the findings the readings report together. `files` and `unread` are the decoded reading's: every other
 * reading reads a subset of its files, each one's text read alike.
 */
function mergedCounts(first: Detected, others: readonly Detected[]): SuppressionCounts {
  const loudest = new Map<string, DirectiveOutcome>();
  for (const r of [first, ...others]) {
    for (const [key, o] of r.outcomes) loudest.set(key, louderOutcome(loudest.get(key), o));
  }
  const count = (o: DirectiveOutcome): number => [...loudest.values()].filter((v) => v === o).length;
  const reported = count('reported');
  const named = count('named');
  const reasoned = count('reasoned');
  return { files: first.counts.files, added: reported + named + reasoned, reported, named, reasoned, carried: count('carried'), unread: first.counts.unread };
}

function suppressionSummary(c: SuppressionCounts, from: string, where: string): string {
  const head = `read ${c.files} changed file(s) with a suppression token from ${from.slice(0, 12)} to ${where}`;
  const carried = c.carried > 0 ? `; ${c.carried} kept or moved from a removed line (not new)` : '';
  if (c.added === 0) return `${head}: no suppression added${carried}`;
  const parts = [
    `${c.reported} with no reason reported`,
    `${c.named} naming the rule(s) they silence`,
    `${c.reasoned} with a reason`,
  ].filter((p) => !p.startsWith('0 '));
  return `${head}: ${c.added} suppression(s) added — ${parts.join(', ')}${carried}`;
}

/** What the three token passes take ({@link runSuppressionCheck}, {@link runDeferralCheck}, {@link runPersonalDataCheck}). */
export interface TokenPassOptions {
  base: string;
  head?: string;
  /**
   * Where the change starts, instead of the merge base of `base` and `head` (3.22.0, PUB-6a): a tree or a commit —
   * the empty tree reads every tracked line of the target as added (`oneShotOptions`).
   */
  from?: string;
  target: ChangeTarget;
  /** The paths a pass reads: what the caller's `.guardianignore` keeps, within its scope. Absent: every path. */
  member?: (path: string) => boolean;
  /**
   * The deferral pass alone (3.22.0, DG-IGN): the paths `member` leaves out only because the `.guardianignore` it
   * applies lists them (the tree's, or the `--rules-ref` copy's) — a scope's other limits still hold. Such a path is
   * read when the merge base's own `.guardianignore` keeps it ({@link baseListKeeps}): a line the change adds hides
   * none of the markers it adds. The other passes keep `member` alone.
   */
  ignored?: (path: string) => boolean;
  label?: string;
  git?: GitRunner;
  gitBytes?: GitBytesRunner;
  maxFiles?: number;
}

/**
 * The suppressions pass over the change from `base` (its merge base with
 * `head`) to `target` — see `suppressions.ts`. Null when the change has no
 * file to read (none whose diff holds a token, no untracked one): the pass
 * does not apply. It never gates: a base with no merge base, or a change git
 * cannot list, is `skipped` with the reason; a bound that leaves files
 * unread is a note. `git` / `gitBytes` and `maxFiles`: a test's runners and a
 * smaller bound.
 */
export async function runSuppressionCheck(cwd: string, opts: TokenPassOptions): Promise<SuppressionResult | null> {
  const pg = passGit(opts);
  const run = pg.run;
  const label = opts.label ?? opts.base;
  const head = opts.head ?? 'HEAD';
  const skipped = (reason: string, notes: string[]): SuppressionResult => ({
    toolRun: { name: SUPPRESSIONS_TOOL, status: 'skipped', reason },
    findings: [],
    notes,
  });
  const from = await mergeBase(cwd, opts.base, head, run);
  if (from === null) {
    // The test-integrity pass says the same, as a gap or a skip: this one adds neither a gap nor a note.
    const why = (await resolveCommit(cwd, opts.base)) === null ? `${label} names no commit` : `no merge base of ${label} and ${head} in this clone`;
    return skipped(`${why}: the change was not read for suppressions`, []);
  }
  const read = await readTokenChanges(cwd, from, opts.target, opts.member, pg, opts.maxFiles ?? MAX_FILES, SUPPRESSIONS_PASS);
  if ('error' in read) {
    const note = `the change could not be listed for suppressions (${read.error}): no file was read for them`;
    return skipped(note, [note]);
  }
  if (read.empty) return null;
  const decodedRead = detectSuppressions(read.files);
  // A file decoded by its UTF-16 mark is judged as 3.18.0 read it too, and one whose after side carries the mark as its
  // two UTF-8 sides line by line: a finding only such a reading makes is reported, each directive counted once.
  const others = [read.asUtf8, read.asUtf8Lines].flatMap((set) => (set === null ? [] : [detectSuppressions(set)]));
  // A file holding a line end git does not split on (a lone CR, U+2028, U+2029, NEL): each piece after one read as a
  // line of its own too, mapped to git's lines. A SEPARATE reading, merged like the others: folded into the first
  // reading's own loop, a removed piece would carry a directive the first reading reports — quieter. A file's carries
  // the split makes go to its own added pieces first (`ownFirst`): spent in path order, an earlier file's new directive
  // took the piece a kept one needed, and the merge reported both.
  const pieces = inPieces(read.files);
  if (pieces !== null) others.push(detectSuppressions(pieces.files, { lineOf: pieces.lineOf, ownFirst: pieces.ownFirst }));
  // Once within the first reading too (3.20.0): a working-tree-encoding file's bytes and git's lines can both hold the
  // directive of one line (a Latin-1 file's non-ASCII line, its two texts apart), counted once as well.
  let findings = beyond([], decodedRead.findings);
  for (const o of others) findings = [...findings, ...beyond(findings, o.findings)];
  const counts = mergedCounts(decodedRead, others);
  const unread = counts.unread + read.unread;
  const notes = [...read.notes, ...(unread > 0 ? [`${unread} changed file(s) over ${MAX_TEXT_BYTES / (1024 * 1024)} MiB or unreadable were not read for suppressions`] : [])];
  const where =
    opts.target.kind === 'index' ? 'the staged changes' : opts.target.kind === 'commit' ? opts.target.sha.slice(0, 12) : 'the working tree';
  // Every reading's restorable directives, once each (3.21.0): what the scanners' second runs restore.
  const handOff: DirectiveHandOff = {
    directives: mergedDirectives([decodedRead.scannerDirectives, ...others.map((o) => o.scannerDirectives)]),
    notJudged: read.notJudged,
  };
  return {
    toolRun: { name: SUPPRESSIONS_TOOL, status: 'ok', reason: [suppressionSummary(counts, from, where), ...notes].join('; ') },
    findings,
    notes,
    handOff,
  };
}

// ---------------------------------------------------------------------------
// The deferral-marker and personal-data passes (3.21.0): the same reader, their own TokenPass and name.
// ---------------------------------------------------------------------------

/**
 * The merge base a token pass reads its change from, or the result it returns without one: `skipped` (no gap, no note),
 * `${label} names no commit` / `no merge base …`, `: the change was not read${forPass}`.
 */
async function tokenPassFrom(cwd: string, opts: TokenPassOptions, run: GitRunner, tool: string, forPass: string): Promise<string | SuppressionResult> {
  if (opts.from !== undefined) return opts.from;
  const head = opts.head ?? 'HEAD';
  const from = await mergeBase(cwd, opts.base, head, run);
  if (from !== null) return from;
  const label = opts.label ?? opts.base;
  const why = (await resolveCommit(cwd, opts.base)) === null ? `${label} names no commit` : `no merge base of ${label} and ${head} in this clone`;
  return { toolRun: { name: tool, status: 'skipped', reason: `${why}: the change was not read${forPass}` }, findings: [], notes: [] };
}

/** Where a token pass's change ends, in its reason: the staged changes, head's commit, the working tree. */
function targetWhere(target: ChangeTarget): string {
  return target.kind === 'index' ? 'the staged changes' : target.kind === 'commit' ? target.sha.slice(0, 12) : 'the working tree';
}

/**
 * Of `paths` (relative to `cwd`), the ones the BASE marks generated or vendored: `linguist-generated` /
 * `linguist-vendored` `set` or `true`, asked of the merge base's own attributes (`check-attr --source=<from>`, git 2.40
 * and later; `$GIT_DIR/info/attributes` and `core.attributesFile` still apply — the user's own, never a change's) in
 * batches of {@link BATCH}. Never the working tree's or head's: a change that marks its own file generated would hide
 * the markers it adds there. A failed call — an older git among them — leaves every file read (louder), with no note.
 */
async function generatedInBase(cwd: string, from: string, paths: readonly string[], run: GitRunner): Promise<Set<string>> {
  const out = new Set<string>();
  for (let i = 0; i < paths.length; i += BATCH) {
    const r = await run(cwd, ['check-attr', '-z', `--source=${from}`, 'linguist-generated', 'linguist-vendored', '--', ...paths.slice(i, i + BATCH)]);
    if (r.exitCode !== 0) return new Set();
    // `<path> NUL <attribute> NUL <value> NUL`, one per attribute asked.
    const f = r.stdout.split('\0');
    for (let j = 0; j + 2 < f.length; j += 3) if (f[j + 2] === 'set' || f[j + 2] === 'true') out.add(f[j] ?? '');
  }
  return out;
}

/**
 * DG-IGN (3.22.0): whether the merge base's own `.guardianignore` keeps a path — the file at `from` read with git
 * (`ci/refConfig.ts#readAtRef`: the project's prefix, a link followed once inside the repository, at most
 * {@link MAX_GUARDIAN_IGNORE_BYTES}) and compiled by the one parser (`compileIgnore`). Any outcome but a matcher that
 * answered every path of `paths` within its budget — no file there, the prefix or the read refused, too big, a link out,
 * the matcher refused, a path past its step budget — keeps every path (louder), with no note: a note of this pass means
 * "part of the change was left unread", and nothing is left unread here. Called only when the tree's list left a
 * changed path out: no git call otherwise.
 */
async function baseListKeeps(cwd: string, from: string, label: string, run: GitRunner, paths: readonly string[]): Promise<(path: string) => boolean> {
  const everything = (): boolean => true;
  const prefix = await run(cwd, ['rev-parse', '--show-prefix']);
  if (prefix.exitCode !== 0) return everything;
  let bytes: Buffer | null;
  try {
    bytes = await readAtRef(cwd, { ref: `the merge base of ${label}`, commit: from, prefix: prefix.stdout.trim() }, GUARDIAN_IGNORE_FILE, MAX_GUARDIAN_IGNORE_BYTES);
  } catch {
    return everything;
  }
  if (bytes === null) return everything;
  const matcher = compileIgnore(textOf(bytes));
  if (matcher.refused !== undefined) return everything;
  for (const p of paths) matcher.ignores(p);
  if (matcher.overBudget > 0) return everything;
  return (path) => !matcher.ignores(path);
}

function deferralSummary(c: DeferralCounts, generated: number, anyway: number, from: string, where: string): string {
  const head = `read ${c.files} changed file(s) with a deferral marker from ${from.slice(0, 12)} to ${where}`;
  const carried = c.carried > 0 ? `; ${c.carried} kept or moved from a removed line (not new)` : '';
  const left = generated > 0 ? `; ${generated} file(s) the base marks generated or vendored (linguist-generated, linguist-vendored) not read` : '';
  const listed = anyway > 0 ? `; ${anyway} file(s) the change's own .guardianignore lists read anyway` : '';
  if (c.added === 0) return `${head}: no deferral marker added${carried}${left}${listed}`;
  const parts = [`${c.reported} naming no issue or task reported`, `${c.referenced} naming one`].filter((p) => !p.startsWith('0 '));
  return `${head}: ${c.added} added — ${parts.join(', ')}${carried}${left}${listed}`;
}

/**
 * The deferral-marker pass over the change from `base` (its merge base with `head`) to `target` — see `deferrals.ts`.
 * Null when no changed file of a lexed language holds a marker's token on an added or removed line (none untracked
 * either): the pass does not apply. A file the merge base marks generated or vendored is not read
 * ({@link generatedInBase}). It never gates by itself: a base with no merge base, or a change git cannot list, is
 * `skipped`; a bound that leaves files unread is a note. Its findings are medium: they block at `--fail-on medium`.
 * Every skip is a note too (a shallow clone's missing merge base among them): dev-spec-driven's finish blocks on this
 * pass's findings, and reads a `guardian-deferrals: ` coverage note as the pass's partial coverage.
 *
 * A path the caller's `.guardianignore` lists (`opts.ignored`) is read unless the merge base's list leaves it out too
 * (3.22.0, DG-IGN — the property `generatedInBase` holds for an attribute): a line the change adds hides none of its
 * markers, whichever caller runs the pass (the CLI's `--diff-base`, `review_pr`, a diff-scoped `scan_sast`). The base's
 * list is read only when the tree's left a changed path out ({@link baseListKeeps}), and the change is read again with
 * the union only when the base keeps one of them; the reason counts the files read that way. The pass applies that same
 * rule to its findings (a file renamed into a folder both lists leave out is not reported), so the callers' result
 * filters leave its findings alone.
 */
export async function runDeferralCheck(cwd: string, opts: TokenPassOptions): Promise<SuppressionResult | null> {
  const pg = passGit(opts);
  const from = await tokenPassFrom(cwd, opts, pg.run, DEFERRALS_TOOL, DEFERRAL_PASS.forPass);
  if (typeof from !== 'string') return { ...from, notes: [from.toolRun.reason ?? ''] };
  const cap = opts.maxFiles ?? MAX_FILES;
  const listingFailed = (error: string): SuppressionResult => {
    const note = `the change could not be listed${DEFERRAL_PASS.forPass} (${error}): no file was read for them`;
    return { toolRun: { name: DEFERRALS_TOOL, status: 'skipped', reason: note }, findings: [], notes: [note] };
  };
  const { member, ignored } = opts;
  // The paths the tree's list left out, as the read met them: the base's list is read for them alone.
  const left = new Set<string>();
  const byTree =
    member === undefined || ignored === undefined
      ? member
      : (p: string): boolean => {
          if (member(p)) return true;
          if (ignored(p)) left.add(p);
          return false;
        };
  let read = await readTokenChanges(cwd, from, opts.target, byTree, pg, cap, DEFERRAL_PASS);
  if ('error' in read) return listingFailed(read.error);
  let baseKeeps: ((path: string) => boolean) | null = null;
  const loadBase = async (paths: readonly string[]): Promise<(path: string) => boolean> =>
    (baseKeeps ??= await baseListKeeps(cwd, from, opts.label ?? opts.base, pg.run, paths));
  let anyway = 0;
  if (member !== undefined && ignored !== undefined && left.size > 0) {
    const keeps = await loadBase([...left]);
    if ([...left].some(keeps)) {
      const readByTree = new Set(read.files.map((f) => f.path));
      read = await readTokenChanges(cwd, from, opts.target, (p) => member(p) || (ignored(p) && keeps(p)), pg, cap, DEFERRAL_PASS);
      if ('error' in read) return listingFailed(read.error);
      anyway = read.files.filter((f) => !readByTree.has(f.path)).length;
    }
  }
  if (read.empty) return null;
  const marked = read.files.filter((f) => f.added.length > 0 && f.after !== null).map((f) => f.path);
  const generated = await generatedInBase(cwd, from, marked, pg.run);
  const detected = detectDeferrals(read.files.filter((f) => !generated.has(f.path)));
  let findings = detected.findings;
  if (ignored !== undefined) {
    // A finding where the tree's list leaves its file out stays only when the base's keeps it (a rename read by its
    // old path into a folder both lists leave out does not).
    const listedPaths = findings.flatMap((f) => (f.file_path !== undefined && ignored(f.file_path) ? [f.file_path] : []));
    if (listedPaths.length > 0) {
      const keeps = await loadBase(listedPaths);
      findings = findings.filter((f) => f.file_path === undefined || !ignored(f.file_path) || keeps(f.file_path));
    }
  }
  const unread = detected.counts.unread + read.unread;
  const notes = [...read.notes, ...(unread > 0 ? [`${unread} changed file(s) over ${MAX_TEXT_BYTES / (1024 * 1024)} MiB or unreadable were not read${DEFERRAL_PASS.forPass}`] : [])];
  return {
    toolRun: { name: DEFERRALS_TOOL, status: 'ok', reason: [deferralSummary(detected.counts, generated.size, anyway, from, targetWhere(opts.target)), ...notes].join('; ') },
    findings,
    notes,
  };
}

/** Where the personal-data pass's values come from; each defaults to this machine's (a test's seams). */
interface MachineSeams {
  home?: string;
  tmp?: string;
  /** The private list's path; null: none. Default: `personal-terms.txt` in dev-guardian's data directory. */
  termsFile?: string | null;
}

/** The private list's name, in dev-guardian's per-user data directory (never in a repository). */
const PRIVATE_LIST = 'personal-terms.txt';
/** The private list's bounded read. */
const PRIVATE_LIST_MAX_BYTES = 64 * 1024;
/** What a term its encoding gave never holds: a control character but the tab, or U+FFFD (a byte that decoded to none). */
const NOT_DECODED = /[\u0000-\u0008\u000a-\u001f\ufffd]/u;

/**
 * This machine's personal values ({@link personalValues}'s inputs read): the home and the temporary folder, git's
 * configured author and committer addresses in the project (`-c user.useConfigOnly=true var`: exit 128 when none is
 * set — never the address git makes up, whose error line holds the account and the host; no output of it reaches a
 * note), and the private list, read bounded and decoded by its byte-order mark (`decodeMarked`: UTF-16 by its mark —
 * what PowerShell 5.1's `>` writes —, else UTF-8; never the hooks' NUL-interleaving guess, which read a UTF-8 list a
 * PowerShell 5.1 `>>` extended in UTF-16 as one garbage term). A list that still holds a NUL is not text, and not read:
 * a NUL in git's argv makes Node refuse the call with the argument quoted; nor is one whose term holds another control
 * character or U+FFFD — a term its encoding did not give (an ANSI list's `ü`, a list another encoding extended), never
 * looked for as garbage. A tab is text. A list read adds the terms of what another tool appended to it in UTF-16
 * (`appendedTail`, 3.22.0: UTF-8 from Git Bash or PowerShell 7, the other byte order from Windows PowerShell 5.1),
 * never a note. Its notes: the list's short lines, or why it was not read.
 */
async function machineValues(cwd: string, run: GitRunner, seams: MachineSeams): Promise<{ values: PersonalValues; notes: string[] }> {
  let home = seams.home;
  if (home === undefined) {
    try {
      home = homedir();
    } catch {
      home = '';
    }
  }
  const emails = new Set<string>();
  for (const ident of ['GIT_AUTHOR_IDENT', 'GIT_COMMITTER_IDENT']) {
    const r = await run(cwd, ['-c', 'user.useConfigOnly=true', 'var', ident]);
    const email = r.exitCode === 0 ? identEmail(r.stdout) : null;
    if (email !== null) emails.add(email);
  }
  let file = seams.termsFile;
  if (file === undefined) {
    try {
      file = join(userDataDir(), PRIVATE_LIST);
    } catch {
      file = null;
    }
  }
  const notes: string[] = [];
  let terms: PersonalValues['terms'] = [];
  const list = file === null ? ({ status: 'absent' } as const) : readBoundedBytes(file, PRIVATE_LIST_MAX_BYTES);
  const text = list.status === 'ok' ? decodeMarked(list.bytes) : '';
  if (list.status === 'ok' && text.includes('\0')) {
    notes.push(`your private list (${PRIVATE_LIST}) was not read (not text: it holds a NUL character): none of its terms was looked for`);
  } else if (list.status === 'ok') {
    const read = privateTerms(text);
    const garbled = read.terms.find((t) => NOT_DECODED.test(t.term));
    if (garbled !== undefined) {
      notes.push(`your private list (${PRIVATE_LIST}) was not read (line ${String(garbled.line)} holds a control character, or one its encoding could not decode): none of its terms was looked for`);
    } else {
      // A list in UTF-16 another tool extended (3.22.0): what it appended after the file's last line break, read the way
      // that tool wrote it, adds its terms to the shipped reading's — terms only, never a note (a legit last line can
      // read as such a tail) —, a term the list already holds not again. A short line's note goes where the tail
      // looks for a term on that line: it was the shipped reading of the tail's bytes.
      const tail = appendedTail(list.bytes);
      const added = tail === null ? [] : privateTerms(tail.text, tail.line).terms.filter((t) => !NOT_DECODED.test(t.term));
      const lookedOn = new Set(added.map((t) => t.line));
      terms = [...read.terms];
      for (const t of added) if (!terms.some((u) => u.term === t.term)) terms.push(t);
      notes.push(...read.short.filter((line) => !lookedOn.has(line)).map(shortNote));
    }
  } else if (list.status === 'refused') {
    notes.push(`your private list (${PRIVATE_LIST}) was not read (${list.reason === 'too-large' ? 'over 64 KiB' : 'not a regular file, or unreadable'}): none of its terms was looked for`);
  }
  return { values: { accounts: homeAccounts(home, seams.tmp ?? tmpdir()), emails: [...emails], terms }, notes };
}

function personalSummary(c: PersonalCounts, looked: string, from: string, where: string): string {
  const head = `read ${c.files} changed file(s) that may hold your personal data from ${from.slice(0, 12)} to ${where} (looked for: ${looked})`;
  const carried = c.carried > 0 ? `; ${c.carried} kept or moved from a removed line (not new)` : '';
  return c.reported === 0 ? `${head}: none added${carried}` : `${head}: ${c.reported} added value(s) reported${carried}`;
}

/** The personal-data pass's note when it stopped on an error of its own: a fixed sentence, the error never in it. */
export const PERSONAL_DATA_FAILED =
  'the change could not be read for personal data (the pass failed; its error is not shown, as it may hold your values): no file was read for it';

/**
 * The personal-data pass over the change from `base` (its merge base with `head`) to `target` — see `personalData.ts`.
 * Null when this machine has no value to look for (no home under `Users` / `home`, no configured address, no private
 * list), or when no changed file holds one on an added or removed line, none untracked either: the pass does not apply
 * (with `from` set — the one-shot command — that is an `ok` result with no finding: null is "no value" alone)
 * — unless the private list has a note (not read, a short line, terms past the pattern's bound): said on every run.
 * Every path is read — fixtures, generated and vendored files included —, `member` aside. Its reason and notes never
 * hold a value ({@link withoutValues}); its listing holds them, folded, on git's command line for the run. It never
 * gates by itself: a skip or a bound is a note, and so is an error of its own ({@link PERSONAL_DATA_FAILED}) — never
 * thrown, never shown: Node's refusal of an argument quotes it, the folded values with it. `machine`: a test's home,
 * temporary folder and private list.
 */
export async function runPersonalDataCheck(cwd: string, opts: TokenPassOptions & { machine?: MachineSeams }): Promise<SuppressionResult | null> {
  try {
    return await personalDataCheck(cwd, opts);
  } catch {
    return { toolRun: { name: PERSONAL_DATA_TOOL, status: 'skipped', reason: PERSONAL_DATA_FAILED }, findings: [], notes: [PERSONAL_DATA_FAILED] };
  }
}

/**
 * The one-shot `personal-data` command's options (3.22.0, PUB-6a): every tracked line of the commit `sha`, read as
 * added from `emptyTree` (the repository's empty tree: `git hash-object -t tree --stdin`). No file-count bound — the
 * files read are the ones git lists as holding a value; a file over 2 MiB is still a note — and no `.guardianignore`
 * member: a path the list leaves out is published with the repository all the same. The listing is relative to the
 * folder the pass runs in, so the command runs it at the repository's top level (review 1 of 3.22.0).
 */
export function oneShotOptions(sha: string, emptyTree: string): TokenPassOptions {
  return { base: sha, head: sha, from: emptyTree, label: 'HEAD', target: { kind: 'commit', sha }, maxFiles: Infinity };
}

/** {@link runPersonalDataCheck}'s body, which may throw. */
async function personalDataCheck(cwd: string, opts: TokenPassOptions & { machine?: MachineSeams }): Promise<SuppressionResult | null> {
  const pg = passGit(opts);
  const forPass = ' for personal data';
  const found = await machineValues(cwd, pg.run, opts.machine ?? {});
  const values = found.values;
  const pick = personalPickaxe(values);
  // What of the private list was not looked for is said on every run, whatever the change holds (review 2 of 3.21.0):
  // a run the pass would otherwise not apply to carries these notes.
  const listNotes = [...found.notes, ...(pick.leftOut > 0 ? [`${pick.leftOut} term(s) of your private list were not looked for: the list is longer than one git call holds`] : [])];
  if (everyValue(values).length === 0) {
    return listNotes.length === 0 ? null : { toolRun: { name: PERSONAL_DATA_TOOL, status: 'skipped', reason: listNotes.join('; ') }, findings: [], notes: listNotes };
  }
  const clean = (text: string): string => withoutValues(text, values);
  const from = await tokenPassFrom(cwd, opts, pg.run, PERSONAL_DATA_TOOL, forPass);
  if (typeof from !== 'string') return { ...from, toolRun: { ...from.toolRun, reason: [clean(from.toolRun.reason ?? ''), ...listNotes].join('; ') }, notes: listNotes };
  const rules = personalRules({ ...values, terms: pick.terms });
  const pass: TokenPass = { ere: pick.ere, holds: (text) => holdsPersonal(rules, text), reads: () => true, forPass, tokenName: 'a value of your personal data' };
  const read = await readTokenChanges(cwd, from, opts.target, opts.member, pg, opts.maxFiles ?? MAX_FILES, pass);
  if ('error' in read) {
    const notes = [clean(`the change could not be listed${forPass} (${read.error}): no file was read for it`), ...listNotes];
    return { toolRun: { name: PERSONAL_DATA_TOOL, status: 'skipped', reason: notes.join('; ') }, findings: [], notes };
  }
  // From a given start (the one-shot command), nothing listed is a result of its own: no file holds a value. Null
  // stays "nothing to look for" there.
  if (read.empty && listNotes.length === 0 && opts.from === undefined) return null;
  const detected = detectPersonalData(read.files, rules);
  const unread = read.unread > 0 ? [`${read.unread} changed file(s) over ${MAX_TEXT_BYTES / (1024 * 1024)} MiB or unreadable were not read${forPass}`] : [];
  // The reader's notes may quote git or a path: cleaned. The pass's own sentences hold counts and line numbers only,
  // so a value that is one of their words (an account `git`, `read`, `data`) never replaces them.
  const notes = [...read.notes.map(clean), ...unread, ...listNotes];
  const looked = [
    ...(values.accounts.length > 0 ? ['your home path'] : []),
    ...(values.emails.length > 0 ? ['your git email'] : []),
    ...(pick.terms.length > 0 ? [`${pick.terms.length} term(s) of your private list`] : []),
  ].join(', ');
  return {
    toolRun: { name: PERSONAL_DATA_TOOL, status: 'ok', reason: [personalSummary(detected.counts, looked, from, targetWhere(opts.target)), ...notes].join('; ') },
    findings: detected.findings,
    notes,
  };
}
