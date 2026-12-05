/**
 * Bandit's second run over the `.py` files holding a `# nosec` the change adds (3.22.0, HD-3 —
 * `testintegrity/hiddenByDirective.ts` says what it restores): the normal run's configuration — its `--ini` (the
 * project's root `.bandit`, its `--rules-ref` copy, or the neutral one; none where the normal run read none) and its
 * `-x` — and its working directory, with `--ignore-nosec` added and the files as explicit targets
 * (`fileBatchScan.ts#banditOnFiles`).
 * Only files the normal run analysed (its reports' `metrics`): one it left out — an exclusion, `.guardianignore` — is
 * not the change's to restore, and a configuration the second run did not share would make a finding the normal run
 * never reports (a test the project's `.bandit` skips) read as hidden. No count bound: one more process per batch.
 *
 * A run that fails, is cancelled, or analyses the files only in part is a gap of the step that asked for it, never
 * "nothing hidden" — a change must not decide whether the restoration happens.
 */

import { isAbsolute, relative } from 'node:path';
import type { DirectiveHandOff } from '../testintegrity/suppressions.js';
import { filesToRerun, hiddenFindings } from '../testintegrity/hiddenByDirective.js';
import type { Finding, ToolRun } from '../types.js';
import { banditOnFiles } from './fileBatchScan.js';
import { banditParser } from './scannerParsers/bandit.js';
import { getProp, parseInputAsJson } from './scannerParsers/index.js';

/** Bandit's own off switch for its directives. */
const BANDIT_IGNORE_NOSEC = '--ignore-nosec';

/** A Bandit run as its caller made it — what the second run repeats. */
export interface BanditRunTrace {
  /** The `--ini` it read; absent, none (`banditOnFiles`' own exclusion). */
  ini?: string;
  /** A whole-project run's `-x` arguments (`.guardianignore`'s entries), which replace the ini's `exclude`. */
  exclude?: readonly string[];
  /** Where it ran. */
  cwd: string;
  /** Its reports (JSON text): the findings it made and the files it analysed. */
  reports: readonly string[];
}

/** A path as the hand-off names it: project-relative from `cwd`, `/`-separated, no `./`. */
function projectRelative(p: string, cwd: string): string {
  const rel = isAbsolute(p) ? relative(cwd, p) : p;
  return rel.replace(/\\/g, '/').replace(/^(\.\/)+/, '');
}

/** The files the reports say Bandit analysed (`metrics`, `_totals` aside), as {@link projectRelative} names them. */
function analysedByReports(reports: readonly string[], cwd: string): Set<string> {
  const out = new Set<string>();
  for (const raw of reports) {
    const metrics = getProp(parseInputAsJson(raw), 'metrics');
    if (metrics === null || typeof metrics !== 'object' || Array.isArray(metrics)) continue;
    for (const k of Object.keys(metrics)) if (k !== '_totals') out.add(projectRelative(k, cwd));
  }
  return out;
}

/** What the second run gave: its `tools_run` entry (null: no run — nothing to restore), and what it restored. */
interface BanditRestore {
  toolRun: ToolRun | null;
  /** The entry is a gap: failed, cancelled, skipped, or only part of its files analysed. */
  gap: boolean;
  restored: Finding[];
  reasoned: Finding[];
  cancelled: boolean;
}

/** The second run, over what `handOff` holds for Bandit that `trace`'s run analysed; no run when that is nothing. */
export async function restoreBandit(
  trace: BanditRunTrace,
  handOff: DirectiveHandOff,
  io: { reportDir: string; env: NodeJS.ProcessEnv; signal: AbortSignal; onLog?: (line: string) => void },
): Promise<BanditRestore> {
  const analysed = analysedByReports(trace.reports, trace.cwd);
  const files = filesToRerun(handOff, 'bandit', (p) => analysed.has(p));
  if (files.length === 0) return { toolRun: null, gap: false, restored: [], reasoned: [], cancelled: false };
  const run = await banditOnFiles({
    files,
    ...(trace.ini !== undefined ? { ini: trace.ini } : {}),
    ...(trace.exclude !== undefined && trace.exclude.length > 0 ? { exclude: trace.exclude } : {}),
    ignoreNosec: true,
    cwd: trace.cwd,
    reportDir: io.reportDir,
    env: io.env,
    signal: io.signal,
    ...(io.onLog !== undefined ? { onLog: io.onLog } : {}),
    reportPrefix: 'bandit-restore',
  });
  const kept = new Set(files);
  const parse = (raw: string): Finding[] =>
    banditParser
      .parse(raw, { project_path: trace.cwd })
      .findings.map((f) => ({ ...f, file_path: projectRelative(f.file_path ?? '', trace.cwd) }))
      .filter((f) => kept.has(f.file_path));
  const normal = trace.reports.flatMap(parse);
  const again = run.reports.flatMap(parse);
  const { restored, reasoned } = hiddenFindings(handOff, 'bandit', normal, again);
  const gap = run.toolRun.status !== 'ok' || run.partial.length > 0 || run.cancelled;
  const toolRun: ToolRun = {
    ...run.toolRun,
    reason: `again with ${BANDIT_IGNORE_NOSEC}, over the file(s) holding a directive this change adds: ${run.toolRun.reason ?? run.toolRun.status}`,
  };
  return { toolRun, gap, restored, reasoned, cancelled: run.cancelled };
}
