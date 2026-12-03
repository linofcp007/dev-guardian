/**
 * Read, write, and diff `.guardian/baseline.json` against a finding set.
 *
 * Pure: every function takes its inputs as arguments — no filesystem access
 * and no `Date.now()`. A future `runScans.ts`/CLI task owns reading the file
 * and supplying `now`; this module only ever sees text and plain objects, so
 * it can be tested from fixtures with no I/O.
 *
 * The rule this module exists to enforce: an ABSENT baseline file is not an
 * EMPTY one, and neither of those is the same failure as a well-shaped
 * DOCUMENT that contains one malformed ENTRY. `parseBaseline` therefore
 * returns one of three states, not two:
 *
 *   - `null` — no file, unparseable JSON, or a document whose top-level
 *     shape is wrong (bad `version`, missing `generated_at`, `entries` not
 *     an array). There is nothing here to salvage.
 *   - `{ file: { entries: [], ... }, dropped: 0 }` — a file that parses
 *     cleanly and genuinely lists nothing.
 *   - `{ file, dropped: N }` — a file that parsed, whose `entries` array
 *     contained N item(s) this build could not validate — typically a
 *     `severity` value newer than this build's `SEVERITIES` (see
 *     `isSeverity`). Those N are excluded from `file.entries`; every other
 *     entry survives.
 *
 * The third state exists because the naive fix for "one bad entry" —
 * rejecting the whole array, exactly like a wrong-shaped document — silently
 * reintroduces the very failure this module exists to prevent, through a
 * different door: a baseline written by a NEWER version of this tool and
 * read by an OLDER one would contain exactly one entry the older build
 * doesn't recognise, `parseBaseline` would return `null` for the entire
 * file, and `null` is indistinguishable from "no baseline exists" to every
 * caller — un-baselining a repository's whole suppression history over one
 * unrecognised token. Filtering keeps the blast radius to the one entry that
 * could not be read, and `dropped` makes that loss visible rather than
 * silent: a finding that resurfaces because its entry was dropped is a
 * different fact from one that resurfaced because someone reintroduced the
 * underlying bug, and a caller must be able to tell them apart (`gate.ts`
 * folding it into coverage gaps, the report naming it).
 *
 * An absent/unparseable/wrong-shaped-document baseline stays `null` rather
 * than thrown, and a corrupted-but-present one stays a present result rather
 * than `null`: either would crash a CI run, or misreport a corrupted commit
 * as if nothing had ever been baselined, over a file humans hand-edit to
 * suppress findings.
 *
 * ---- Identity, and why the version is still 1 -------------------------------
 *
 * 2.0.x named each finding by `fingerprint` alone. The fingerprint hashes the
 * line range, so inserting one line above a baselined finding made the gate
 * report it as new (reproduced: `newFindings after 1-line shift: 1`). Entries
 * now also carry the finding's line-independent `identity`, and are matched
 * identity-first with the fingerprint as the fallback
 * (`fingerprint/findingIdentity.ts#indexFindings`). A file without
 * identities — every file 2.0.x wrote — therefore keeps gating exactly as it
 * did: the fingerprint algorithm is frozen. One input is not: a credential
 * finding's snippet is redacted before it is hashed (3.6.1 — hashed raw, a
 * committed fingerprint was an oracle for the value), so in such a file only
 * those entries stop matching, and show once as new.
 *
 * `identity` is an ADDITIVE field and the file stays `version: 1`, on
 * purpose. A baseline is committed and read by every teammate's and every CI
 * image's build, and those upgrade at different times. 2.0.x's reader ignores
 * entry keys it does not know but rejects any version other than 1 by
 * returning `null` — "no baseline" — so a version bump would make a 2.0.x
 * `scan` report every finding as new, and a 2.0.x `baseline update` rebuild
 * the file from nothing, resetting every `added` date. Written as version 1,
 * a 2.0.x build reads the file as it always did; if it regenerates it, the
 * identities are dropped but the dates survive, and the next `baseline
 * update` from this build puts them back (tested against 2.0.0's own shipped
 * reader). A `version: 2` file, which development builds of this change wrote
 * briefly, is still read.
 */

import { gateMatchKeys, indexFindings, interchangeableGroupOf, type GateKeys } from '../fingerprint/findingIdentity.js';
import { credentialSafeFingerprint } from '../redaction/secretFindingRedaction.js';
import { SEVERITIES, type Finding, type Severity } from '../types.js';
import { posix } from 'node:path';
import { relativePathProblem } from '../platform/scanSettings.js';
import { secretIntroducedAt, secretValueOf, secretValuesRead } from './secretValues.js';
import type { BaselineEntry, BaselineFile, BaselineParseResult, BaselineVersion, TaintIncompleteRecord } from './types.js';

/** Where the committed baseline lives, relative to the project root. */
export const BASELINE_RELATIVE_PATH = '.guardian/baseline.json';

/** The version `buildBaseline` writes — still 1; see "Identity, and why the version is still 1". */
export const BASELINE_VERSION: BaselineVersion = 1;

function isBaselineVersion(value: unknown): value is BaselineVersion {
  return value === 1 || value === 2;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && (SEVERITIES as readonly string[]).includes(value);
}

/** A git object id as `git hash-object` prints it: SHA-1 (40 hex) or SHA-256 (64 hex), lower case. */
const BLOB_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * Whether `file` is a taint-incomplete record's path: project-relative,
 * `/`-separated and in its one spelling (no `./`, no `..`, no `//`, no drive,
 * no leading `/`) — what `ci/taintIncomplete.ts` records, and all the reader
 * keeps.
 */
export function isTaintIncompleteFile(file: string): boolean {
  return file !== '' && !file.includes('\\') && posix.normalize(file) === file && !file.endsWith('/') && relativePathProblem(file) === null;
}

function isTaintIncompleteRecord(value: unknown): value is TaintIncompleteRecord {
  if (!isPlainObject(value)) return false;
  if (value.tool !== 'semgrep') return false;
  if (typeof value.file !== 'string' || !isTaintIncompleteFile(value.file)) return false;
  if (typeof value.blob !== 'string' || !BLOB_ID.test(value.blob)) return false;
  if (value.pack_only !== undefined && value.pack_only !== true) return false;
  return true;
}

/**
 * The `taint_incomplete` records of a baseline document (3.18.0;
 * `ci/taintIncomplete.ts`), strictly: a record that is not exactly one —
 * another tool, a path that is not one project file in its one spelling, a
 * blob that is not 40 or 64 lower-case hex, a `pack_only` other than `true` —
 * is left out, and a second record of the same file too. Leaving one out only
 * takes a relaxation away, never adds one: an absent record relaxes nothing.
 * Not counted in `dropped`, which counts entries no longer suppressed. Keys
 * this build does not know are ignored, as an entry's are.
 */
export function taintIncompleteRecordsOf(value: unknown): TaintIncompleteRecord[] {
  if (!Array.isArray(value)) return [];
  const out: TaintIncompleteRecord[] = [];
  const seen = new Set<string>();
  for (const record of value as unknown[]) {
    if (!isTaintIncompleteRecord(record) || seen.has(record.file)) continue;
    seen.add(record.file);
    out.push({ tool: 'semgrep', file: record.file, blob: record.blob, ...(record.pack_only === true ? { pack_only: true as const } : {}) });
  }
  return out;
}

function isBaselineEntry(value: unknown): value is BaselineEntry {
  if (!isPlainObject(value)) return false;
  if (typeof value.fingerprint !== 'string') return false;
  if (value.identity !== undefined && typeof value.identity !== 'string') return false;
  if (value.match_id !== undefined && typeof value.match_id !== 'string') return false;
  if (!isSeverity(value.severity)) return false;
  if (typeof value.title !== 'string') return false;
  if (value.file_path !== undefined && typeof value.file_path !== 'string') return false;
  if (typeof value.added !== 'string') return false;
  return true;
}

/**
 * See the module doc for the three return states in full. In short: `null`
 * means there is no file to salvage (absent, unparseable, or the wrong shape
 * at the DOCUMENT level — a `version` other than 1 or 2, missing
 * `generated_at`, `entries` not an array). Otherwise every entry that fails
 * validation is dropped individually rather than failing the whole document,
 * and `dropped` reports how many were — a wrong-shaped ENTRY must never read
 * as either a wrong-shaped document or as "no baseline exists". The file's
 * own version is kept on the result.
 */
export function parseBaseline(text: string | null): BaselineParseResult | null {
  const read = readBaselineText(text);
  return read.status === 'ok' ? read.parsed : null;
}

/**
 * What the CI gate reads a baseline file's text as: `absent` (no file),
 * `ok`, or `invalid` with why — a document that does not parse or has the
 * wrong shape. The CLI exits 3 on `invalid`, naming the error (review 8,
 * finding 9): read as "no baseline", merge-conflict markers in the file made
 * every finding new, and the advice printed with it — run `baseline update`
 * — rebuilt the file and reset every `added` date. A wrong ENTRY is still
 * dropped and counted, never the document's failure (module doc).
 */
export type BaselineRead =
  | { status: 'absent' }
  | { status: 'ok'; parsed: BaselineParseResult }
  | { status: 'invalid'; error: string };

export function readBaselineText(text: string | null): BaselineRead {
  if (text === null) return { status: 'absent' };

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    const conflict = /^(<{7}|={7}|>{7})( |$)/m.test(text) ? ' (it holds merge-conflict markers)' : '';
    return { status: 'invalid', error: `not valid JSON${conflict}: ${e instanceof Error ? e.message : String(e)}` };
  }
  if (!isPlainObject(parsed)) return { status: 'invalid', error: 'the document is not a JSON object' };

  const { version, generated_at, entries, taint_incomplete } = parsed;
  if (!isBaselineVersion(version)) {
    return { status: 'invalid', error: `"version" is ${JSON.stringify(version)}; this build reads 1 and 2` };
  }
  if (typeof generated_at !== 'string') return { status: 'invalid', error: '"generated_at" is missing or not a string' };
  if (!Array.isArray(entries)) return { status: 'invalid', error: '"entries" is missing or not an array' };

  const validEntries = entries.filter(isBaselineEntry);
  const dropped = entries.length - validEntries.length;
  const records = taintIncompleteRecordsOf(taint_incomplete);

  return {
    status: 'ok',
    parsed: {
      file: { version, generated_at, entries: validEntries, ...(records.length > 0 ? { taint_incomplete: records } : {}) },
      dropped,
    },
  };
}

/** Pretty-printed so the committed file is reviewable in a pull-request diff. */
export function serialiseBaseline(file: BaselineFile): string {
  return `${JSON.stringify(file, null, 2)}\n`;
}

/**
 * Regenerate the baseline from the current findings; entries carry each
 * finding's identity when it has one.
 *
 * A finding already recorded in `previous` — matched the way the gate
 * matches (identity first, fingerprint as the fallback, so an entry without
 * an identity is found by its fingerprint) — keeps its original `added`
 * date: a regeneration must not reset the clock on a suppression a reviewer
 * is already tracking the age of, and neither may adding identities to a
 * 2.0.x file or a line shift that gave the finding a new fingerprint. Only a finding with no prior entry is
 * stamped with `now`. A finding that no longer appears in `findings` is
 * dropped: the loop below is driven by `findings`, so `previous` is consulted
 * only as a date lookup, never copied wholesale.
 *
 * Entries are accumulated in a `Map` keyed by identity (fingerprint when
 * there is none) and only then turned into an array, so two findings that
 * are the same finding can never produce two entries — the later write
 * replaces the earlier. A fingerprint seen twice is likewise one entry.
 *
 * The array is sorted by that key before being returned so the file's line
 * order is a function of the findings alone, not of scan order — and, since
 * the identity survives a line shift, not of where in its file each finding
 * sits either. A file whose order moved on every regeneration would produce
 * a diff nobody could review, which is the same as not reviewing it.
 *
 * `taintIncomplete` (3.18.0): this run's records (`ci/taintIncomplete.ts`),
 * written sorted by file when there are any — and never `previous`'s: each
 * update records its own run, so a file whose analysis finished this time
 * loses its record.
 */
export function buildBaseline(
  findings: readonly Finding[],
  previous: BaselineFile | null,
  now: string,
  renamedFrom?: ReadonlyMap<string, string>,
  taintIncomplete: readonly TaintIncompleteRecord[] = [],
): BaselineFile {
  const match = baselineMatcher(previous, findings, renamedFrom);

  const byKey = new Map<string, BaselineEntry>();
  const keyOfFingerprint = new Map<string, string>();
  findings.forEach((finding, index) => {
    const added = match.entryFor(finding, index)?.added ?? now;
    const matchKey = match.keys[index]?.matchKey;
    const entry: BaselineEntry = {
      ...(finding.identity !== undefined ? { identity: finding.identity } : {}),
      ...(matchKey !== undefined ? { match_id: matchKey } : {}),
      // A credential's, over its redacted snippet: a row stored before that
      // holds one hashed over the plaintext, which this file is committed with.
      fingerprint: credentialSafeFingerprint(finding),
      severity: finding.severity,
      title: finding.title,
      file_path: finding.file_path,
      added,
    };
    const key = keyOfFingerprint.get(finding.fingerprint) ?? entryKey(entry);
    keyOfFingerprint.set(finding.fingerprint, key);
    byKey.set(key, entry);
  });

  const entries = [...byKey.values()].sort(
    (a, b) => entryKey(a).localeCompare(entryKey(b)) || a.fingerprint.localeCompare(b.fingerprint),
  );
  const records = taintIncompleteRecordsOf(taintIncomplete).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));

  return { version: BASELINE_VERSION, generated_at: now, entries, ...(records.length > 0 ? { taint_incomplete: records } : {}) };
}

function entryKey(entry: BaselineEntry): string {
  return entry.identity ?? entry.fingerprint;
}

/**
 * Findings not already recorded in the baseline.
 *
 * Matches on the finding's identity first and its fingerprint as the
 * fallback (see the module doc's "Identity") — never on severity, title, or
 * any other field — because a scanner re-wording a message or a rule pack
 * changing a severity must not resurface a finding someone already reviewed
 * and suppressed, and neither may a line inserted above it. A `null`
 * baseline (file absent, see module doc) means nothing is known yet, so
 * everything is new.
 */
export function newFindings(
  findings: readonly Finding[],
  baseline: BaselineFile | null,
  renamedFrom?: ReadonlyMap<string, string>,
): Finding[] {
  if (baseline === null) return [...findings];
  const match = baselineMatcher(baseline, findings, renamedFrom);
  return findings.filter((finding, index) => match.entryFor(finding, index) === undefined);
}

/**
 * The findings new against TWO readings of the baseline (3.21.0) — the scanned tree's `.guardian/baseline.json` and
 * the one at the merge base of `scan --diff-base <ref>` with HEAD — each reading's new findings given (`tree`, `base`,
 * subsets of `findings`): a finding is new when either reading says so, so an entry the change itself adds accepts
 * nothing the merge base would not.
 *
 * Counted per group of findings the identity tells apart by their order alone
 * (`fingerprint/findingIdentity.ts#interchangeableGroupOf`): of two identical lines, which one is "the one more" cannot
 * be told, so the two readings can name different members of one group, and a union of the named ones made two new
 * where each reading says one. Each group has the LARGER of the two counts: every one the tree's reading names — never
 * fewer than the shipped reading, by construction — then as many of the base's others as the base names more. A finding
 * of no such group (a credential, a suppressions-pass finding, one with no content key) is a group of its own: new when
 * either reading says so. `notApplied`: the ones only the base's reading made new, in `findings`' order.
 */
export function newAgainstBoth(
  findings: readonly Finding[],
  tree: readonly Finding[],
  base: readonly Finding[],
): { newFindings: Finding[]; notApplied: Finding[] } {
  const inTree = new Set(tree);
  const inBase = new Set(base);
  const groups = new Map<string, Finding[]>();
  findings.forEach((finding, index) => {
    const key = interchangeableGroupOf(finding) ?? `#${index}`;
    const members = groups.get(key);
    if (members === undefined) groups.set(key, [finding]);
    else members.push(finding);
  });
  const more = new Set<Finding>();
  for (const members of groups.values()) {
    const treeCount = members.filter((f) => inTree.has(f)).length;
    const baseCount = members.filter((f) => inBase.has(f)).length;
    const baseOnly = members.filter((f) => inBase.has(f) && !inTree.has(f));
    // Never a negative end: `slice(0, -k)` would take all but the last k.
    for (const f of baseOnly.slice(0, Math.max(0, baseCount - treeCount))) more.add(f);
  }
  return {
    newFindings: findings.filter((f) => inTree.has(f) || more.has(f)),
    notApplied: findings.filter((f) => more.has(f)),
  };
}

/**
 * The baseline entry a finding of `findings` is — matched on, in order: its
 * identity (fingerprint as the fallback, `indexFindings`); the identity it had
 * before its file was renamed; the baseline's `match_id` (see
 * {@link BaselineEntry.match_id}). The keys are computed over the whole set,
 * since occurrences are counted within it — and, when the scan read the
 * secrets' values (`ci/secretValues.ts`), a secret is keyed by its value's
 * place among its file's values (review 10 finding 5, review 11 finding 2).
 *
 * **One to one** (review 11, finding 2). The exact matches are made first,
 * for every finding, and each entry they reach is taken — by the finding's
 * slot, its `match_id` (the same secret in every commit and pass that saw it
 * is one slot). Only then may a finding with no exact match claim an entry by
 * `match_id`, and only one no other slot took. Before, a `match_id` match
 * took nothing: a new secret placed above a baselined one took its
 * occurrence, matched its entry by `match_id`, and passed — while the
 * baselined secret, unchanged in history, matched the same entry exactly.
 */
function baselineMatcher(
  baseline: BaselineFile | null,
  findings: readonly Finding[],
  renamedFrom: ReadonlyMap<string, string> | undefined,
): { keys: GateKeys[]; entryFor: (finding: Finding, index: number) => BaselineEntry | undefined } {
  const entries = baseline?.entries ?? [];
  const known = indexFindings(entries);
  const byMatchKey = new Map<string, BaselineEntry[]>();
  for (const entry of entries) {
    if (entry.match_id === undefined) continue;
    const same = byMatchKey.get(entry.match_id);
    if (same === undefined) byMatchKey.set(entry.match_id, [entry]);
    else same.push(entry);
  }
  const read = secretValuesRead(findings);
  const keys = gateMatchKeys(findings, {
    ...(renamedFrom !== undefined ? { renamedFrom } : {}),
    ...(read ? { secretValue: secretValueOf, introducedAt: secretIntroducedAt } : {}),
  });

  // Who took each entry: a slot's match_id, or `#<index>` for a finding with none.
  const takenBy = new Map<BaselineEntry, string>();
  const slotOf = (index: number): string => keys[index]?.matchKey ?? `#${index}`;
  const exact = findings.map((finding, index) => {
    const direct = known.find(finding);
    if (direct !== undefined) return direct;
    const renamedIdentity = keys[index]?.renamedIdentity;
    return renamedIdentity !== undefined ? known.find({ fingerprint: finding.fingerprint, identity: renamedIdentity }) : undefined;
  });
  exact.forEach((entry, index) => {
    if (entry !== undefined && !takenBy.has(entry)) takenBy.set(entry, slotOf(index));
  });
  const matched = exact.map((entry, index) => {
    if (entry !== undefined) return entry;
    const key = keys[index]?.matchKey;
    if (key === undefined) return undefined;
    const claimable = (byMatchKey.get(key) ?? []).find((e) => {
      const owner = takenBy.get(e);
      return owner === undefined || owner === key;
    });
    if (claimable !== undefined && !takenBy.has(claimable)) takenBy.set(claimable, key);
    return claimable;
  });
  return { keys, entryFor: (_finding, index) => matched[index] };
}
