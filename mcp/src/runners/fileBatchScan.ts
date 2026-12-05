/**
 * Running a scanner over an explicit list of files: split below the command-
 * line budget (`argBatches.ts`), one report file per batch, every batch
 * checked on its own, results merged.
 *
 * The files always follow `--`, so a file named `-x.py` is a file — without
 * it Semgrep 1.176.1 answers `unknown option '-s'` (measured) and scans
 * nothing. They are passed as separate arguments with no shell in between, so
 * spaces and non-ASCII characters arrive intact.
 *
 * A batch whose check fails makes the whole tool `failed` with the batch's
 * reason; the results it did write are still kept, because they are real.
 * Nothing about one batch is ever inferred from another. A batch the check
 * calls partial (Semgrep: some files only partly parsed —
 * `semgrepReport.ts`) is not a failure: the run is `ok`, its reason and
 * `partially_parsed` name those files, and the result carries them in
 * `partial` for the caller to list the scanner missing as well. So is a
 * Semgrep batch whose only errors are rules that did not load (the judge's
 * `rules_not_loaded`): the rules go to `failed_rules` and `failedRules`,
 * once each however many batches reported them.
 */

import { rmSync } from 'node:fs';
import { join, win32 } from 'node:path';
import type { FailedRule, PartialParse, ToolRun } from '../types.js';
import { readJsonSafe } from '../tools/scanHelpers.js';
import { batchArgs } from './argBatches.js';
import { runProcess, type ProcessOutcome } from './processRunner.js';
import { semgrepSpawn } from './semgrepRun.js';
import { asArray, getProp, getString, parseInputAsJson } from './scannerParsers/index.js';
import {
  checkSemgrepReport,
  describeNoRuleLoaded,
  describePartialParse,
  describeRulesNotLoaded,
  nameAFew,
  pythonUtf8Env,
  withPluginPackFixpoint,
  type PluginPackFixpoint,
} from './semgrepReport.js';
import { localRuleIdNormalizer, noRuleLoaded, type RuleIdContext } from './semgrepRuleIds.js';
import { extendedLengthPath, rewriteReportPaths, tooLongForWindows, windowsBase, windowsPathKey } from './semgrepLongDirs.js';
import { toRelativeIfPossible } from './scannerParsers/index.js';
import { PATH_TOO_LONG_TYPE } from './semgrepCoverageGaps.js';

interface BatchCheck {
  ok: boolean;
  reason?: string;
  /** Files the batch's report says were analysed, when the scanner reports it. */
  scanned?: number;
  /**
   * Files this batch could only partly analyse, as the report names them —
   * the batch is then partial, not failed (`ok` is false only for a failure).
   */
  partial?: PartialParse[];
  /** Rules this batch did not load while its others ran — partial, not failed. */
  failedRules?: FailedRule[];
  /** A failure because the rule configuration was refused (`ToolRun.rule_config_error`). */
  ruleConfigError?: boolean;
  /** Semgrep: the plugin's pack's own fixpoint timeouts — its gap, never this batch's partial. */
  packFixpoint?: PluginPackFixpoint;
}

interface FileBatchScanOptions {
  /** Name in `tools_run`. */
  name: string;
  command: string;
  /** Arguments before the report path and the files, e.g. `['--config=auto', '--json']`. */
  args: readonly string[];
  /** Arguments that name the report file, e.g. `(f) => ['--output', f]`. */
  reportArgs: (reportFile: string) => string[];
  files: readonly string[];
  cwd: string;
  reportDir: string;
  /** Report file name prefix: `<prefix>-<n>.json`. */
  reportPrefix: string;
  env: NodeJS.ProcessEnv;
  signal: AbortSignal;
  onLog?: (line: string) => void;
  /** Did this batch's run count? `files`: the batch, as handed to the scanner. */
  check: (args: {
    raw: string | null;
    exitCode: number | null;
    outcome: ProcessOutcome;
    targets: number;
    files: readonly string[];
  }) => BatchCheck;
  /**
   * Judge "scanned something" over the whole run rather than per batch: a
   * batch of files no rule applies to scans 0 on its own, which proves
   * nothing when another batch of the same run scanned files. A run that
   * scanned nothing at all is `skipped`, with `nothingScanned` set.
   */
  requireScanned?: boolean;
  /**
   * Whether the rules the batches did not load are ALL the run had (no
   * registry pack, every local rule): the run is then `failed` — nothing was
   * scanned for — never `ok` with a gap (fix round 3, M-1).
   */
  noRuleLoaded?: (failedRules: readonly FailedRule[]) => boolean;
  /**
   * A batch's report text with its files named as the caller named them —
   * semgrepOnFiles: an extended-length target (`\\?\C:\…`, a path too long
   * for Windows) back to its project path. Absent: as written.
   */
  mapReport?: (raw: string) => string;
}

interface FileBatchScanResult {
  toolRun: ToolRun;
  /** Every report that parsed, including those of failed batches. */
  reports: string[];
  reportFiles: string[];
  cancelled: boolean;
  /** `requireScanned`, and no batch scanned a single file (`toolRun` is `skipped`). */
  nothingScanned: boolean;
  /**
   * Files some batch could only partly analyse (relative to `cwd`). Non-empty
   * on an `ok` run means partial coverage: the caller lists the scanner in
   * `missing_tools` too.
   */
  partial: PartialParse[];
  /** Rules some batch did not load, once each. Non-empty on an `ok` run: partial coverage, as `partial`. */
  failedRules: FailedRule[];
}

/** What every batch of one {@link scanFileBatches} run said, gathered ({@link runBatches}). */
interface BatchTally {
  reports: string[];
  reportFiles: string[];
  failures: string[];
  /** Failed batches whose rules were the problem. */
  configFailures: number;
  partial: PartialParse[];
  failedRules: FailedRule[];
  packFiles: PartialParse[];
  packFunctions: number;
  cancelled: boolean;
  scanned: number;
}

/** Runs each batch in turn — stopping at a cancel — and gathers what each one's check said. */
async function runBatches(opts: FileBatchScanOptions, batches: readonly string[][]): Promise<BatchTally> {
  const t: BatchTally = {
    reports: [],
    reportFiles: [],
    failures: [],
    configFailures: 0,
    partial: [],
    failedRules: [],
    packFiles: [],
    packFunctions: 0,
    cancelled: false,
    scanned: 0,
  };
  for (const [i, batch] of batches.entries()) {
    if (opts.signal.aborted) {
      t.cancelled = true;
      break;
    }
    const reportFile = join(opts.reportDir, `${opts.reportPrefix}-${String(i + 1).padStart(3, '0')}.json`);
    rmSync(reportFile, { force: true });
    const run = await runProcess({
      command: opts.command,
      args: [...opts.args, ...opts.reportArgs(reportFile), '--', ...batch],
      cwd: opts.cwd,
      env: opts.env,
      signal: opts.signal,
      onLog: opts.onLog,
    });
    if (run.outcome === 'cancelled') t.cancelled = true;
    const written = readJsonSafe(reportFile);
    const raw = written !== null && opts.mapReport !== undefined ? opts.mapReport(written) : written;
    if (raw !== null && parseInputAsJson(raw) !== null) {
      t.reports.push(raw);
      t.reportFiles.push(reportFile);
    }
    const verdict = opts.check({
      raw,
      exitCode: run.exitCode,
      outcome: run.outcome,
      // With requireScanned the count is judged below, over every batch.
      targets: opts.requireScanned === true ? 0 : batch.length,
      files: batch,
    });
    t.scanned += verdict.scanned ?? 0;
    for (const p of verdict.partial ?? []) {
      const file = toRelativeIfPossible(p.file, opts.cwd);
      if (!t.partial.some((q) => q.file === file && q.type === p.type)) t.partial.push({ ...p, file });
    }
    // The plugin's pack's own gap: one file is in one batch, so no two batches name it.
    if (verdict.packFixpoint !== undefined) {
      t.packFunctions += verdict.packFixpoint.functions;
      for (const p of verdict.packFixpoint.files) t.packFiles.push({ ...p, file: toRelativeIfPossible(p.file, opts.cwd) });
    }
    for (const r of verdict.failedRules ?? []) if (!t.failedRules.some((q) => q.rule_id === r.rule_id)) t.failedRules.push(r);
    if (!verdict.ok) {
      const label = batches.length > 1 ? `batch ${i + 1}/${batches.length}: ` : '';
      t.failures.push(`${label}${verdict.reason ?? 'failed'}`);
      if (verdict.ruleConfigError === true) t.configFailures += 1;
    }
    if (t.cancelled) break;
  }
  return t;
}

export async function scanFileBatches(opts: FileBatchScanOptions): Promise<FileBatchScanResult> {
  const probeReport = join(opts.reportDir, `${opts.reportPrefix}-000.json`);
  const batches = batchArgs(opts.files, {
    command: opts.command,
    fixedArgs: [...opts.args, ...opts.reportArgs(probeReport), '--'],
  });
  const { reports, reportFiles, failures, configFailures, partial, failedRules, packFiles, packFunctions, cancelled, scanned } =
    await runBatches(opts, batches);

  const described = `${opts.files.length} file(s)${batches.length > 1 ? ` in ${batches.length} batches` : ''}`;
  if (failures.length === 0 && !cancelled && failedRules.length > 0 && opts.noRuleLoaded?.(failedRules) === true) {
    return {
      toolRun: {
        name: opts.name,
        status: 'failed',
        reason: `${described}: ${describeNoRuleLoaded(failedRules)}`,
        failed_rules: failedRules,
        rule_config_error: true,
      },
      reports,
      reportFiles,
      cancelled,
      nothingScanned: false,
      partial,
      failedRules,
    };
  }
  if (opts.requireScanned === true && !cancelled && failures.length === 0 && batches.length > 0 && scanned === 0) {
    return {
      toolRun: {
        name: opts.name,
        status: 'skipped',
        reason:
          `${described}: ${opts.name} scanned none of them — no rule applies to these files, ` +
          'or the rules loaded nothing',
      },
      reports,
      reportFiles,
      cancelled,
      nothingScanned: true,
      partial,
      failedRules,
    };
  }
  let toolRun: ToolRun;
  if (failures.length === 0 && !cancelled) {
    toolRun = {
      name: opts.name,
      status: 'ok',
      reason: [
        `${described} scanned`,
        ...(failedRules.length > 0 ? [describeRulesNotLoaded(failedRules, scanned)] : []),
        ...(partial.length > 0 ? [describePartialParse(partial, 'findings in the unparsed spans may be missing')] : []),
      ].join('; '),
    };
    if (partial.length > 0) toolRun.partially_parsed = partial;
    if (failedRules.length > 0) toolRun.failed_rules = failedRules;
    // Not in `partial`: the plugin's pack's gap is never the caller's missing tool.
    if (packFunctions > 0) toolRun = withPluginPackFixpoint(toolRun, { files: packFiles, functions: packFunctions });
  } else {
    toolRun = {
      name: opts.name,
      status: 'failed',
      reason: cancelled && failures.length === 0 ? 'cancelled' : `${described}: ${failures.join('; ')}`,
    };
    // Every batch failed on its rule configuration: installed, the rules are the problem.
    if (!cancelled && failures.length > 0 && configFailures === failures.length) toolRun.rule_config_error = true;
  }
  return { toolRun, reports, reportFiles, cancelled, nothingScanned: false, partial, failedRules };
}

/** `scanFileBatches` for Semgrep: `--json --quiet --output <f> -- files`, UTF-8 mode, GC3 check. */
export function semgrepOnFiles(args: {
  configArgs: readonly string[];
  files: readonly string[];
  cwd: string;
  reportDir: string;
  env: NodeJS.ProcessEnv;
  signal: AbortSignal;
  onLog?: (line: string) => void;
  /** Its report files' prefix in `reportDir` (default `sast`): a second run beside the first keeps its own. */
  reportPrefix?: string;
  /**
   * The configs the run passed, and how its rule ids are stored
   * (`runners/semgrepRuleIds.ts`): a rule that did not load is named as its
   * findings are, and a run in which none loaded is failed. `loadedFrom`
   * narrows "none loaded" to the configs that make the scan (scan_sast's
   * project and registered rules — not the plugin's LLM pack); default: all.
   * `packCheckIds`: the plugin's packs' rules as Semgrep spells them in this
   * run (`semgrepRuleIds.ts#pluginPackCheckIds`), whose own fixpoint
   * timeouts are the pack's gap (`semgrepReport.ts`);
   * `nonPackTaintRules`: whether any other config may hold a taint rule.
   */
  rules?: {
    configs: readonly string[];
    ctx: RuleIdContext;
    loadedFrom?: readonly string[];
    packCheckIds?: ReadonlySet<string>;
    nonPackTaintRules?: boolean;
  };
}): Promise<FileBatchScanResult> {
  const rules = args.rules;
  const ruleIdOf = rules === undefined ? undefined : localRuleIdNormalizer(rules.configs, rules.ctx);
  const pack = {
    ...(rules?.packCheckIds !== undefined ? { pluginPackCheckIds: rules.packCheckIds } : {}),
    ...(rules?.nonPackTaintRules !== undefined ? { nonPackTaintRules: rules.nonPackTaintRules } : {}),
  };
  // Semgrep runs in the project: a YAML file under it is a target, one
  // outside it a rule file (`semgrepReport.ts`, the module comment).
  const projectPath = args.cwd;
  // Windows: a file too long for Semgrep to open by path is handed as an
  // extended-length one, and named back (runners/semgrepLongDirs.ts).
  const long = extendedTargets(args.files, args.cwd, rewriteReportPaths);
  return scanFileBatches({
    name: 'semgrep',
    // The command and its UTF-8 environment, from the one helper (runners/semgrepRun.ts).
    ...semgrepSpawn(args.env),
    args: [...args.configArgs, '--json', '--quiet'],
    reportArgs: (f) => ['--output', f],
    files: long.files,
    ...(long.mapReport !== undefined ? { mapReport: long.mapReport } : {}),
    cwd: args.cwd,
    reportDir: args.reportDir,
    reportPrefix: args.reportPrefix ?? 'sast',
    signal: args.signal,
    ...(args.onLog ? { onLog: args.onLog } : {}),
    // The shared judge's `partial` verdict is no failure of the batch, and
    // neither are rules that did not load while the others ran.
    check: (args) => {
      const c = checkSemgrepReport({ ...args, projectPath, ...(ruleIdOf !== undefined ? { ruleIdOf } : {}), ...pack });
      const packFixpoint = c.plugin_pack_fixpoint !== undefined ? { packFixpoint: c.plugin_pack_fixpoint } : {};
      if (c.verdict === 'partial' && c.partial !== undefined) {
        return { ok: true, scanned: c.scanned, partial: c.partial, ...packFixpoint };
      }
      if (c.rules_not_loaded !== undefined && c.rules_not_loaded.length > 0) {
        return { ok: true, scanned: c.scanned, partial: c.partial ?? [], failedRules: c.rules_not_loaded, ...packFixpoint };
      }
      return {
        ok: c.ok,
        scanned: c.scanned,
        ...packFixpoint,
        ...(c.rule_config_error !== undefined
          ? { reason: `the rule configuration did not load — ${c.rule_config_error} (semgrep exit ${String(args.exitCode)})` }
          : c.reason !== undefined
            ? { reason: c.reason }
            : {}),
        ...(c.rule_config_error !== undefined ? { ruleConfigError: true } : {}),
      };
    },
    requireScanned: true,
    ...(rules !== undefined
      ? { noRuleLoaded: (failed: readonly FailedRule[]) => noRuleLoaded(rules.loadedFrom ?? rules.configs, failed, rules.ctx) }
      : {}),
  });
}

/**
 * `files` (relative to `cwd`) with each one too long for Windows replaced by
 * its extended-length form, and the report rewrite that names it back —
 * `rewrite` is the scanner's own report shape (Semgrep's
 * `rewriteReportPaths`, {@link rewriteBanditReportPaths}); on another system,
 * or with none too long, `files` as they are.
 */
function extendedTargets(
  files: readonly string[],
  cwd: string,
  rewrite: (raw: unknown, map: (path: string) => string | null) => unknown,
  platform: NodeJS.Platform = process.platform,
): { files: readonly string[]; mapReport?: (raw: string) => string } {
  if (platform !== 'win32') return { files };
  const base = windowsBase(cwd);
  const back = new Map<string, string>();
  const out = files.map((f) => {
    const rel = f.split('\\').join('/');
    if (!tooLongForWindows(base, rel)) return f;
    const abs = win32.join(base, ...rel.split('/'));
    back.set(windowsPathKey(abs), f);
    return extendedLengthPath(abs);
  });
  if (back.size === 0) return { files };
  return {
    files: out,
    mapReport: (raw) => {
      try {
        return JSON.stringify(rewrite(JSON.parse(raw), (p) => back.get(windowsPathKey(p)) ?? null));
      } catch {
        return raw;
      }
    },
  };
}

/**
 * A Bandit JSON report with each path `rewrite` maps replaced — the
 * results' and the errors' `filename`, and the `metrics` keys (the files it
 * analysed). A path `rewrite` returns null for is kept.
 */
export function rewriteBanditReportPaths(raw: unknown, rewrite: (path: string) => string | null): unknown {
  if (raw === null || typeof raw !== 'object') return raw;
  const map = (p: string): string => rewrite(p) ?? p;
  const withFilename = (o: unknown): unknown => {
    if (o === null || typeof o !== 'object') return o;
    const rec = o as Record<string, unknown>;
    const file = rec['filename'];
    return typeof file === 'string' ? { ...rec, filename: map(file) } : o;
  };
  const report = { ...(raw as Record<string, unknown>) };
  if (Array.isArray(report['results'])) report['results'] = report['results'].map(withFilename);
  if (Array.isArray(report['errors'])) report['errors'] = report['errors'].map(withFilename);
  const metrics = report['metrics'];
  if (metrics !== null && typeof metrics === 'object' && !Array.isArray(metrics)) {
    report['metrics'] = Object.fromEntries(
      Object.entries(metrics as Record<string, unknown>).map(([k, v]) => [k === '_totals' ? k : map(k), v]),
    );
  }
  return report;
}

/**
 * `scanFileBatches` for Bandit: `-f json -o <f> -q [--ini <ini>] -- files`.
 *
 * Bandit handed explicit files looks for no `.bandit` at all — its search
 * walks directory targets only — so a configuration reaches it here only as
 * `ini`, and the caller that passes one names it (scan_sast passes the one
 * its whole-project run uses; review_pr passes none).
 *
 * On Windows a file at a path too long to open is handed as an
 * extended-length path and named back, as for Semgrep — measured on Bandit
 * 1.9.4 (Python 3.12, `LongPathsEnabled=0`): a `deep.py` at 301 characters
 * was missing from a `-r` walk's `metrics`, with no error, and read when
 * given as `\\?\C:\…`.
 *
 * Bandit tests its exclusion list as a SUBSTRING of every path, a file
 * handed by name included — measured on 1.9.4 (review 3.6.1, finding 4): its
 * built-in `.svn,CVS,.bzr,.hg,.git,__pycache__,.tox,.eggs,*.egg` left out
 * `src/CVSImport.py`, `lib/x.tox_util.py`, `pkg/my.eggs_helper.py` and, with
 * no `.git` in the working directory, `.github/…` and `.gitlab/…`, in
 * silence. With no ini, `-x` replaces that list with {@link NO_BANDIT_EXCLUSION},
 * which no path holds; an ini's `exclude` (or, without one, the built-in list
 * again — a command-line `-x` would override what the project's file says)
 * is left to Bandit, and every file handed that the report neither analysed
 * nor named is a `Not analysed` gap ({@link checkBanditReport}).
 */
export function banditOnFiles(args: {
  files: readonly string[];
  cwd: string;
  reportDir: string;
  env: NodeJS.ProcessEnv;
  signal: AbortSignal;
  onLog?: (line: string) => void;
  /** The `--ini` to read; absent, Bandit reads no configuration file. */
  ini?: string;
  /** Report file name prefix (default `bandit`): `<prefix>-<n>.json`. */
  reportPrefix?: string;
  /** Bandit's off switch for its own `# nosec` (3.22.0, `runners/banditRestore.ts`). */
  ignoreNosec?: boolean;
  /** A whole-project run's own `-x` arguments, repeated after the `--ini` (3.22.0, `runners/banditRestore.ts`). */
  exclude?: readonly string[];
}): Promise<FileBatchScanResult> {
  const long = extendedTargets(args.files, args.cwd, rewriteBanditReportPaths);
  // The report names a file as the caller did (`mapReport`): so is each handed one judged.
  const asGiven = new Map(long.files.map((handed, i) => [handed, args.files[i] ?? handed]));
  const extended = new Set(args.files.filter((f, i) => long.files[i] !== f));
  return scanFileBatches({
    name: 'bandit',
    command: 'bandit',
    args: [
      '-f',
      'json',
      '-q',
      ...(args.ini !== undefined ? ['--ini', args.ini, ...(args.exclude ?? [])] : ['-x', NO_BANDIT_EXCLUSION]),
      ...(args.ignoreNosec === true ? ['--ignore-nosec'] : []),
    ],
    reportArgs: (f) => ['-o', f],
    files: long.files,
    ...(long.mapReport !== undefined ? { mapReport: long.mapReport } : {}),
    cwd: args.cwd,
    reportDir: args.reportDir,
    reportPrefix: args.reportPrefix ?? 'bandit',
    env: pythonUtf8Env(args.env),
    signal: args.signal,
    ...(args.onLog ? { onLog: args.onLog } : {}),
    check: (c) => checkBanditReport({ ...c, handed: c.files.map((f) => asGiven.get(f) ?? f), longPaths: extended }),
  });
}

/**
 * An exclusion no path holds, for Bandit's `-x`: a relative or absolute path
 * never has `//` in it, and its glob reading has no wildcard. An empty `-x`
 * would exclude every file (`'' in path`).
 */
const NO_BANDIT_EXCLUSION = '//guardian-no-exclusion//';

/** `./a/b.py`, `a\b.py` and `a/b.py` alike. */
const banditKey = (p: string): string => p.split('\\').join('/').replace(/^(\.\/)+/, '');

/** What a `Not analysed` entry says. */
const NOT_ANALYSED =
  'Bandit left it out: its exclusion list (by default .svn, CVS, .bzr, .hg, .git, __pycache__, .tox, .eggs, *.egg) ' +
  'is tested as a substring of every path, a file handed by name included';

/**
 * Bandit exits 0 (clean) or 1 (issues); its report lists files it could not
 * analyse under `errors`. Judged as Semgrep's per-file errors are
 * (`semgrepReport.ts`): on a clean exit whose report analysed files, an error
 * that names its file is a PARTIAL gap — `ok`, the file in `partial`, type
 * `Syntax error` for Bandit's "syntax error while parsing AST from file"
 * (what the CI gate's `--accept-partial-parse` accepts) and `Bandit error`
 * for any other reason. Measured on OWASP Juice Shop: two Python test
 * fixtures with syntax errors made the whole run `failed`, and scan_sast
 * reported coverage `none`. An error naming no file, a run that analysed
 * nothing, an unclean exit or no report stays a failure.
 *
 * With `handed` (the files the batch was given, as the report names them),
 * each one the report neither analysed (`metrics`) nor named under `errors`
 * is a partial gap of type `Not analysed` — Bandit's exclusion list left it
 * out ({@link banditOnFiles}) — or, one of `longPaths` (handed as an
 * extended-length path), `Path too long`, as the long-path gap names it; and
 * a batch that analysed none of them failed.
 */
export function checkBanditReport(args: {
  raw: string | null;
  exitCode: number | null;
  outcome: ProcessOutcome;
  handed?: readonly string[];
  longPaths?: ReadonlySet<string>;
}): BatchCheck {
  if (args.outcome === 'cancelled' || args.outcome === 'timed_out' || args.outcome === 'output_too_large') {
    return { ok: false, reason: `bandit did not finish (${args.outcome})` };
  }
  if (args.exitCode !== 0 && args.exitCode !== 1) return { ok: false, reason: `exit ${String(args.exitCode)}` };
  const root = args.raw === null ? null : parseInputAsJson(args.raw);
  if (root === null || typeof root !== 'object') return { ok: false, reason: 'bandit wrote no JSON report' };
  const metrics = getProp(root, 'metrics');
  const analysed = metrics !== null && typeof metrics === 'object' ? Object.keys(metrics).filter((k) => k !== '_totals') : [];
  const scanned = analysed.length;
  const entries = asArray(getProp(root, 'errors'));
  const seen = new Set([...analysed, ...entries.map((e) => getString(e, 'filename') ?? '')].map(banditKey));
  const left = (args.handed ?? []).filter((f) => !seen.has(banditKey(f)));
  if (left.length > 0 && left.length === args.handed?.length && entries.length === 0) {
    return { ok: false, scanned, reason: `bandit analysed none of the ${String(left.length)} file(s) it was handed: ${nameAFew(left)}` };
  }
  const notAnalysed: PartialParse[] = left.map((file) =>
    args.longPaths?.has(file) === true
      ? { file, type: PATH_TOO_LONG_TYPE, message: 'the path is 260 characters or longer, and Bandit did not analyse the file, even as an extended-length path' }
      : { file, type: 'Not analysed', message: NOT_ANALYSED },
  );
  if (entries.length === 0) return notAnalysed.length > 0 ? { ok: true, scanned, partial: notAnalysed } : { ok: true, scanned };
  const everyErrorNamesAFile = entries.every((e) => (getString(e, 'filename') ?? '').length > 0);
  if (scanned === 0 || !everyErrorNamesAFile) {
    const errors = entries.map((e) => `${getString(e, 'filename') ?? '?'}: ${getString(e, 'reason') ?? 'error'}`);
    return { ok: false, scanned, reason: `${errors.length} file(s) not analysed: ${errors.join('; ')}` };
  }
  const partial: PartialParse[] = [];
  for (const e of entries) {
    const file = getString(e, 'filename') ?? '';
    const reason = getString(e, 'reason') ?? 'error';
    const type = /syntax error/i.test(reason) ? 'Syntax error' : 'Bandit error';
    if (!partial.some((p) => p.file === file && p.type === type)) partial.push({ file, type, message: reason });
  }
  return { ok: true, scanned, partial: [...partial, ...notAnalysed] };
}
