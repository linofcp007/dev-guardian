/**
 * What ran last on a project, for the readers that cannot open its database:
 * the session briefing, `dev-guardian status` / `dashboard`, `health_status`.
 *
 * Two kinds of run, one small file each, in `<data directory>/last-scan/`:
 *
 *   - `p<project>.gate.json` — the last `dev-guardian scan` (the gate a
 *     pipeline, a pre-push hook or dev-spec-driven's finish runs). It keeps
 *     no history in the project's database, so until 3.26.0 nothing showed
 *     it: a project scanned an hour ago was "last scanned 70 days ago", and
 *     `status` answered "No scan yet — run `dev-guardian scan`" after one;
 *   - `p<project>.tools.json` — the last scan an MCP tool completed. The
 *     briefing used to read the database file's date instead, which in WAL
 *     mode is the last checkpoint's: weeks old after a scan, or new with none.
 *
 * Never in the project: a file a clone could bring would say the clone was
 * scanned — so a data directory inside the project is neither written nor
 * read. They inform and nothing decides by them. No path and no finding is
 * stored: a key of the project, counts, the commit and the date. What is read
 * back is validated by shape and date, and anything else is NO record.
 *
 * Node built-ins and the hooks' own readers only: it is bundled into
 * `hooksSession.js`.
 */

import { randomBytes } from 'node:crypto';
import { lstatSync, mkdirSync, readdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isNetworkPath, readSmallJsonFile } from './configFile.js';
import { isInside, leavesForTheNetwork, projectKey } from './heartbeat.js';

export const LAST_SCAN_DIR = 'last-scan';
const MAX_BYTES = 4096;
/** A record nobody renewed for this long is removed by the next one written: a scan of a temporary clone leaves one too. */
const KEEP_MS = 365 * 24 * 60 * 60 * 1000;
const PRUNE_MAX = 256;
const RECORD_NAME = /^p[0-9a-f]{16}\.(?:gate|tools)\.json(?:\.\d+\.[0-9a-f]{8}\.tmp)?$/;
/** A clock a little ahead of this one is a clock, not a forged date. */
const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;

const COVERAGES = ['full', 'partial', 'none'] as const;
const FAIL_ON = ['info', 'low', 'medium', 'high', 'critical'] as const;

/** The last `dev-guardian scan` of a project. */
export interface LastGate {
  v: 1;
  /** UTC, ISO 8601: when the verdict was reached. */
  at: string;
  plugin_version: string;
  /** The gate's own verdict: 0 passed, 1 new findings at or above `fail_on`, 2 a scanner did not run in full. */
  exit_code: 0 | 1 | 2;
  fail_on: (typeof FAIL_ON)[number];
  coverage: (typeof COVERAGES)[number];
  /** Findings the committed baseline does not know, any severity. */
  new_findings: number;
  /** Those at or above `fail_on`. */
  blocking: number;
  /** Entries of the baseline it was judged against; null when there was none. */
  baseline_entries: number | null;
  /** HEAD when it ran; absent outside a repository. Uncommitted changes were scanned too, so it names the start, not the tree. */
  head?: string;
}

/** The last scan an MCP tool completed on a project. */
export interface LastToolScan {
  v: 1;
  at: string;
  scan_type: string;
}

type Kind = 'gate' | 'tools';

const fileOf = (dataDir: string, project: string, kind: Kind): string => join(dataDir, LAST_SCAN_DIR, `p${projectKey(project)}.${kind}.json`);

/** A data directory the records may be in: on this machine, and not one the project could ship. */
const usable = (dataDir: string, project: string): boolean =>
  !isNetworkPath(dataDir) && !leavesForTheNetwork(dataDir) && !isInside(dataDir, project, process.platform);

const count = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 0;

/** A UTC date as written here, and not in the future. */
const dated = (at: unknown, now: number): at is string =>
  typeof at === 'string' && /^\d{4}-\d{2}-\d{2}T[\d:.]{8,16}Z$/.test(at) && Date.parse(at) <= now + FUTURE_TOLERANCE_MS;

function parseGate(raw: unknown, now: number): LastGate | null {
  if (raw === null || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const { at, plugin_version: version, exit_code: exit, new_findings: fresh, blocking, baseline_entries: entries, head } = r;
  const failOn = FAIL_ON.find((s) => s === r['fail_on']);
  const coverage = COVERAGES.find((s) => s === r['coverage']);
  if (r['v'] !== 1 || !dated(at, now) || failOn === undefined || coverage === undefined) return null;
  if (typeof version !== 'string' || !/^[\w.+-]{1,40}$/.test(version)) return null;
  if (exit !== 0 && exit !== 1 && exit !== 2) return null;
  if (!count(fresh) || !count(blocking) || !(entries === null || count(entries))) return null;
  if (head !== undefined && (typeof head !== 'string' || !/^[0-9a-f]{40,64}$/.test(head))) return null;
  return {
    v: 1, at, plugin_version: version, exit_code: exit, fail_on: failOn, coverage, new_findings: fresh, blocking, baseline_entries: entries,
    ...(head !== undefined ? { head } : {}),
  };
}

function parseTools(raw: unknown, now: number): LastToolScan | null {
  if (raw === null || typeof raw !== 'object') return null;
  const { v, at, scan_type: type } = raw as Record<string, unknown>;
  if (v !== 1 || !dated(at, now) || typeof type !== 'string' || !/^[a-z0-9_-]{1,40}$/.test(type)) return null;
  return { v: 1, at, scan_type: type };
}

/** Removes this module's own files past {@link KEEP_MS}, of the first {@link PRUNE_MAX} listed. Never throws. */
function prune(dir: string): void {
  try {
    for (const name of readdirSync(dir).filter((n) => RECORD_NAME.test(n)).slice(0, PRUNE_MAX)) {
      const path = join(dir, name);
      const st = lstatSync(path);
      if (st.isFile() && Date.now() - st.mtimeMs > KEEP_MS) unlinkSync(path);
    }
  } catch {
    /* the next one written tries again */
  }
}

/** Never throws: a record is a courtesy, and the scan it is about has its own result. Says whether it was written. */
function write(dataDir: string, project: string, kind: Kind, record: LastGate | LastToolScan): boolean {
  let temp: string | undefined;
  try {
    if (!usable(dataDir, project)) return false;
    const file = fileOf(dataDir, project, kind);
    mkdirSync(join(dataDir, LAST_SCAN_DIR), { recursive: true, mode: 0o700 });
    temp = `${file}.${String(process.pid)}.${randomBytes(4).toString('hex')}.tmp`;
    writeFileSync(temp, `${JSON.stringify(record)}\n`, { flag: 'wx', mode: 0o600 });
    renameSync(temp, file);
    prune(join(dataDir, LAST_SCAN_DIR));
    return true;
  } catch {
    try {
      if (temp !== undefined) unlinkSync(temp);
    } catch {
      /* never created, or already renamed */
    }
    return false;
  }
}

export const writeLastGate = (dataDir: string, project: string, record: LastGate): boolean => write(dataDir, project, 'gate', record);
export const writeLastToolScan = (dataDir: string, project: string, record: LastToolScan): boolean => write(dataDir, project, 'tools', record);

function read<T>(dataDir: string, project: string, kind: Kind, parse: (raw: unknown, now: number) => T | null, now: number): T | null {
  try {
    if (!usable(dataDir, project)) return null;
    const r = readSmallJsonFile(fileOf(dataDir, project, kind), MAX_BYTES, dataDir);
    return r.status === 'ok' ? parse(r.value, now) : null;
  } catch {
    return null;
  }
}

export const readLastGate = (dataDir: string, project: string, now: number = Date.now()): LastGate | null => read(dataDir, project, 'gate', parseGate, now);
export const readLastToolScan = (dataDir: string, project: string, now: number = Date.now()): LastToolScan | null => read(dataDir, project, 'tools', parseTools, now);

const plural = (n: number, one: string): string => `${String(n)} ${one}${n === 1 ? '' : 's'}`;

/** How long ago `at` was, as the briefing says it. */
export function agoOf(at: string, now: number = Date.now()): string {
  const m = Math.max(0, Math.floor((now - Date.parse(at)) / 60_000));
  if (m < 1) return 'just now';
  if (m < 60) return `${String(m)}m ago`;
  if (m < 24 * 60) return `${String(Math.floor(m / 60))}h ago`;
  return `${String(Math.floor(m / (24 * 60)))}d ago`;
}

/**
 * One line on the last gate: its verdict, when, on which commit, and what the
 * baseline holds. `head` is the commit checked out now, when the reader knows
 * it: a gate that ran on another says so — its verdict is not this code's.
 */
export function describeLastGate(gate: LastGate, opts: { now?: number; head?: string } = {}): string {
  const verdict =
    gate.exit_code === 0
      ? 'passed'
      : gate.exit_code === 1
        ? `FAILED — ${plural(gate.blocking, 'new finding')} at or above ${gate.fail_on}`
        : 'INCOMPLETE — a scanner did not run in full, so it proves nothing for what that one looks for';
  const where =
    gate.head === undefined
      ? ''
      : opts.head === undefined || opts.head === gate.head
        ? ` at ${gate.head.slice(0, 8)}`
        : ` at ${gate.head.slice(0, 8)}, not the commit checked out now`;
  const known = gate.baseline_entries === null ? 'no baseline' : `${String(gate.baseline_entries)} accepted in .guardian/baseline.json`;
  return `${verdict} · ${agoOf(gate.at, opts.now)}${where} · ${plural(gate.new_findings, 'new finding')}, ${known}`;
}
