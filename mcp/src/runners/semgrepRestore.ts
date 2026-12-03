/**
 * Semgrep's second run over the files holding a directive the change adds (3.21.0, HD-3 —
 * `testintegrity/hiddenByDirective.ts` says what it restores): the normal run's exact arguments — its rules (under
 * `--rules-ref` the ref's copies, never a fresh plan), its settings' flags, its exclusions — and its working
 * directory, with `--disable-nosem` added and the files as project-relative explicit targets in batches
 * (`fileBatchScan.ts`). Only files the normal run scanned (its reports' `paths.scanned`): an explicit target bypasses
 * `.semgrepignore` (measured on 1.182), and a vendored tree the project ignores is not the change's to restore. No
 * count bound: one more process per batch.
 *
 * A run that fails, is cancelled, or scans the files only in part is a gap of the step that asked for it, never "nothing
 * hidden" — a change must not decide whether the restoration happens; its per-file timeouts are the normal run's kind
 * of gap, judged the same way (`ci/gate.ts`: `semgrep.accept_timeouts`).
 */

import { isAbsolute, relative } from 'node:path';
import type { DirectiveHandOff } from '../testintegrity/suppressions.js';
import { filesToRerun, hiddenFindings } from '../testintegrity/hiddenByDirective.js';
import type { Finding, ToolRun } from '../types.js';
import { semgrepOnFiles } from './fileBatchScan.js';
import { getProp, parseInputAsJson } from './scannerParsers/index.js';
import { semgrepParserFor } from './scannerParsers/semgrep.js';
import type { RuleIdContext } from './semgrepRuleIds.js';

/** Semgrep's own off switch for its directives. */
const SEMGREP_DISABLE_NOSEM = '--disable-nosem';

/** A Semgrep run as its caller made it — what the second run repeats. */
export interface SemgrepRunTrace {
  /** Every argument before the targets, the report and `--json` / `--quiet`: the rules, the settings' flags, the exclusions. */
  configArgs: readonly string[];
  /** Where it ran. */
  cwd: string;
  /** `semgrepOnFiles`' `rules`: the configs and how their rule ids are stored. */
  rules: { configs: readonly string[]; ctx: RuleIdContext; loadedFrom?: readonly string[]; packCheckIds?: ReadonlySet<string>; nonPackTaintRules?: boolean };
  /** Its reports (JSON text): the findings it made and the files it scanned. */
  reports: readonly string[];
}

/** The project-relative, `/`-separated files the reports say Semgrep scanned (`paths.scanned`), from `cwd`. */
function scannedByReports(reports: readonly string[], cwd: string): Set<string> {
  const out = new Set<string>();
  for (const raw of reports) {
    const listed = getProp(getProp(parseInputAsJson(raw), 'paths'), 'scanned');
    if (!Array.isArray(listed)) continue;
    for (const p of listed) {
      if (typeof p !== 'string') continue;
      const rel = isAbsolute(p) ? relative(cwd, p) : p;
      out.add(rel.replace(/\\/g, '/').replace(/^(\.\/)+/, ''));
    }
  }
  return out;
}

/** What the second run gave: its `tools_run` entry (null: no run — nothing to restore), and what it restored. */
interface SemgrepRestore {
  toolRun: ToolRun | null;
  /** The entry is a gap: failed, cancelled, skipped, or only part of its files analysed. */
  gap: boolean;
  restored: Finding[];
  reasoned: Finding[];
  cancelled: boolean;
}

/** The second run, over what `handOff` holds for Semgrep that `trace`'s run scanned; no run when that is nothing. */
export async function restoreSemgrep(
  trace: SemgrepRunTrace,
  handOff: DirectiveHandOff,
  io: { reportDir: string; env: NodeJS.ProcessEnv; signal: AbortSignal; onLog?: (line: string) => void },
): Promise<SemgrepRestore> {
  const scanned = scannedByReports(trace.reports, trace.cwd);
  const files = filesToRerun(handOff, 'semgrep', (p) => scanned.has(p));
  if (files.length === 0) return { toolRun: null, gap: false, restored: [], reasoned: [], cancelled: false };
  const run = await semgrepOnFiles({
    configArgs: [...trace.configArgs, SEMGREP_DISABLE_NOSEM],
    files,
    cwd: trace.cwd,
    reportDir: io.reportDir,
    env: io.env,
    signal: io.signal,
    ...(io.onLog !== undefined ? { onLog: io.onLog } : {}),
    reportPrefix: 'sast-restore',
    rules: trace.rules,
  });
  const parser = semgrepParserFor(trace.rules.configs, trace.rules.ctx);
  const parse = (raw: string): Finding[] => parser.parse(raw, { project_path: trace.cwd }).findings;
  const kept = new Set(files);
  const inFiles = (f: Finding): boolean => kept.has((f.file_path ?? '').replace(/\\/g, '/'));
  const normal = trace.reports.flatMap(parse).filter(inFiles);
  const again = run.reports.flatMap(parse).filter(inFiles);
  const { restored, reasoned } = hiddenFindings(handOff, 'semgrep', normal, again);
  const gap = run.toolRun.status !== 'ok' || run.partial.length > 0 || run.failedRules.length > 0 || run.cancelled;
  const toolRun: ToolRun = {
    ...run.toolRun,
    reason: `again with ${SEMGREP_DISABLE_NOSEM}, over the file(s) holding a directive this change adds: ${run.toolRun.reason ?? run.toolRun.status}`,
  };
  return { toolRun, gap, restored, reasoned, cancelled: run.cancelled };
}
