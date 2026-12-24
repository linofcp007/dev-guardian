/**
 * Psalm's taint analysis over a project's PHP — `scan_sast` and
 * `scan_wordpress`. Measured on Psalm 6.20.1 (its release PHAR) with PHP 8.2
 * to 8.5 on Linux and 8.4.4 on Windows, 2026-10-24; what decides every
 * argument below:
 *
 *   - The configuration is dev-guardian's, written for the run, never the
 *     project's `psalm.xml` (its issue handlers could switch a taint type
 *     off): the files to analyse listed one by one (`.guardianignore`
 *     applied, `.php`, `.phtml` and `.inc` — Psalm skips the last two
 *     otherwise), `vendor/` and `node_modules/` left out (named: a call into
 *     them ends a flow, as one into any code Psalm cannot see), `pdo` and
 *     `mysqli` enabled (without them `PDO::query` is no sink), and every
 *     function and constant global (`allFunctionsGlobal`: one defined behind
 *     an include Psalm cannot resolve is unknown otherwise, and ends a flow).
 *   - `--root` is an empty directory of dev-guardian's own: Psalm runs
 *     `<root>/vendor/autoload.php` and `dirname(<root>, 2)/autoload.php` —
 *     with the project as its root, the PROJECT's autoloader would run.
 *   - The exit code is not trusted (0 with findings when `GITHUB_WORKFLOW` is
 *     set, 0 for no file): the JSON report is read, and it must hold as many
 *     issues as the per-type counts stdout prints (`--output-format=count`).
 *     Any exit code but 0 and 2, a report missing or not a JSON array, or
 *     counts that disagree, is a failure — never a clean run.
 *   - A file Psalm cannot parse is NOT reported in taint mode: the flows after
 *     the error are lost without a word. scan_sast's Semgrep pass reads the
 *     same files and names each one it could not parse; that is the gap.
 *   - One file can hang Psalm (a 1.5 MB array literal took over five minutes
 *     and never finished): {@link PSALM_TIMEOUT_MS} ends the run, a failure.
 *   - WordPress: `configs/psalm/wordpress-taint.phpstub` makes `$wpdb`'s
 *     query methods SQL sinks and declares WordPress's escapes; without it
 *     `$wpdb` is no sink at all and WordPress functions end every flow.
 *   - A function that hands its argument on is one place for the whole project
 *     unless it says `@psalm-taint-specialize`: a visitor's value put through
 *     it in one file then comes out in every other. The WordPress stub says it
 *     for each, and `configs/psalm/php-calls.phpstub` for the seven of PHP's
 *     own that Psalm 7 shares (`str_replace`, `preg_replace`, …; 3.28.2).
 *   - A class Psalm does not know stops it (3.28.0, measured on 6.21.5 and
 *     7.46.0): 6 never reads a class whose parent, interface or trait is
 *     missing, and says nothing; 7 also stops at a parameter typed with one
 *     and after its first use, and says so (`UnanalyzedCode`). WordPress and
 *     `vendor/` are never among the files, so a widget, a REST controller or a
 *     framework's controller had no findings at all.
 *     `configs/psalm/declare-missing.php` declares each missing one, empty; what
 *     7 still leaves unread is counted in the tool's reason.
 *   - Psalm 7 checks types in the taint run too: every other issue type is
 *     suppressed (a 44-file plugin had 3 534 of them), and the plugins it would
 *     switch on by a `composer.json` stay off.
 *   - A test suite's files are left out, counted in the reason
 *     ({@link testOnlySources}).
 *   - The project's own `@psalm-taint-escape` annotations are honoured, as
 *     inline suppressions are; `@psalm-suppress` does not hide a taint issue.
 *   - Psalm needs PHP 8.2 or newer (its PHAR refuses 8.1): checked first, and
 *     a missing or older PHP is a named gap (`php`). It is never told
 *     `--shepherd` (that uploads statistics) and opens no socket (traced).
 *   - Windows, and a PHP without pcntl, run it on one thread: WooCommerce
 *     (3 144 files) took 19 minutes on one, 3 on eight.
 */

import { availableParallelism, tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { findFileOnPath } from '../platform/binaryPath.js';
import { presentInProject, readProjectTextOrUndefined } from '../platform/projectFs.js';
import { resolveConfigsDir } from '../platform/configsDir.js';
import { ensureUserBinOnPath } from '../platform/userBin.js';
import { scannerAvailable } from '../tools/scanHelpers.js';
import type { ToolRun } from '../types.js';
import { runProcess, type ProcessRunResult } from './processRunner.js';
import { toPosixPath, toRelativeIfPossible } from './scannerParsers/index.js';

/** The `tools_run` name of the Psalm pass, and the missing-tools name of the PHP runtime it needs. */
export const PSALM = 'psalm';
const PHP_RUNTIME = 'php';

/** The oldest Psalm and PHP this pass runs (see the module comment). */
const PSALM_MIN_MAJOR = 6;
export const PHP_MIN_VERSION: readonly [number, number] = [8, 2];

/** How long one run may take: WooCommerce on one thread took 19 minutes. */
const PSALM_TIMEOUT_MS = 40 * 60_000;
/** Reading the names in every file takes seconds; this ends a PHP that hangs. */
const DECLARE_TIMEOUT_MS = 5 * 60_000;

/** What Psalm analyses as PHP. */
const PHP_SOURCE = /\.(php|phtml|inc)$/i;
/** Dependencies, never analysed: a path with one of these directories. */
const DEPENDENCY_DIR = /(^|\/)(vendor|node_modules)\//;

/** The project's own PHP sources among `files` (project-relative): never a dependency's, whatever the listing holds. */
export function phpSources(files: readonly string[]): string[] {
  return files
    .map(toPosixPath)
    .filter((f) => PHP_SOURCE.test(f) && !DEPENDENCY_DIR.test(f))
    .sort();
}

/** Whether `files` hold a `.php` or `.phtml` file outside `vendor/` — what makes Psalm run (an `.inc` alone may be C's). */
export function hasPhpSource(files: readonly string[]): boolean {
  return phpSources(files).some((f) => /\.(php|phtml)$/i.test(f));
}

/** A folder of tests by its name; it is one when a file in it is a test case ({@link TEST_CASE}): a quiz plugin has an `includes/tests/`. */
const TEST_FOLDER = /^(?:.*?\/)?(?:tests?|__tests__)\//i;
/** PHPUnit's, WordPress's and Pest's. */
const TEST_CASE = /\bextends\s+[\\\w]*TestCase\b|^\s*(?:uses|pest)\s*\(/im;
/** Reads what a visitor sent (writing `$_GET['x'] = …`, as a test does, is not reading it). */
const READS_REQUEST = /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b(?!\s*(?:\[[^\]\n]*\]\s*)*=[^=])|php:\/\/input|\b(?:filter_input|apache_request_headers|getallheaders)\b/;
const DECLARES_CLASS = /^\s*(?:(?:final|abstract|readonly)\s+)*(?:class|trait|interface|enum)\s+\w/m;

/**
 * The sources that only run with the tests, left out of the analysis
 * (3.28.0). A test suite declares its own `update_option()` or
 * `apply_filters()`, one array for everything, and through it Psalm joined
 * every option written to every option read: a 1 480-file plugin, 726 of them
 * tests, went from 240 findings to 68, in 88 seconds and not 324. A script
 * there that takes a request itself — it can be opened by its address, as
 * PHPUnit's `eval-stdin.php` was — stays.
 */
export function testOnlySources(projectPath: string, sources: readonly string[]): ReadonlySet<string> {
  const folders = new Map<string, Array<{ file: string; text: string | undefined }>>();
  for (const file of sources) {
    const folder = TEST_FOLDER.exec(file)?.[0];
    if (folder === undefined) continue;
    const inFolder = folders.get(folder) ?? [];
    inFolder.push({ file, text: readProjectTextOrUndefined(projectPath, file) });
    folders.set(folder, inFolder);
  }
  const only = [...folders.values()]
    .filter((inFolder) => inFolder.some(({ text }) => text !== undefined && TEST_CASE.test(text)))
    .flat()
    .filter(({ text }) => text !== undefined && (!READS_REQUEST.test(text) || DECLARES_CLASS.test(text)));
  return new Set(only.map(({ file }) => file));
}

/** `configs/psalm/wordpress-taint.phpstub`, the plugin's own. */
function wordpressTaintStub(): string {
  return join(resolveConfigsDir(), 'psalm', 'wordpress-taint.phpstub');
}

/** `configs/psalm/php-calls.phpstub`: PHP's functions that Psalm 7 shares among their callers. */
function phpCallsStub(): string {
  return join(resolveConfigsDir(), 'psalm', 'php-calls.phpstub');
}

function xmlAttr(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

/** What a run needs besides the files: the stubs to load, the Psalm it is for, and the issue types that Psalm 7 is told to leave out. */
interface PsalmConfigOptions {
  /** Psalm's major version: 7 has attributes 6 refuses. */
  major: number;
  /** `configs/psalm/wordpress-taint.phpstub`, for a WordPress project. */
  wordpressStub: string | null;
  /** `configs/psalm/php-calls.phpstub`, for Psalm 7 and newer: 6 refuses its types. */
  phpCallsStub?: string | null;
  /** The empty declarations of the classes nobody defines (`configs/psalm/declare-missing.php`). */
  missingClassesStub?: string | null;
  /** The issue types that are not about taint. */
  suppress?: readonly string[];
}

/** The configuration Psalm is run with: `files` absolute. */
export function psalmConfigXml(files: readonly string[], options: PsalmConfigOptions): string {
  const { wordpressStub } = options;
  const stubs = [options.phpCallsStub ?? null, wordpressStub, options.missingClassesStub ?? null].filter((s): s is string => s !== null);
  return [
    '<?xml version="1.0"?>',
    '<psalm errorLevel="1" findUnusedCode="false" findUnusedBaselineEntry="false" allFunctionsGlobal="true" allConstantsGlobal="true"',
    ...(options.major >= 7 ? ['       loadLibraryPlugins="false"'] : []),
    '       xmlns="https://getpsalm.org/schema/config">',
    '    <projectFiles>',
    ...files.map((f) => `        <file name="${xmlAttr(f)}" />`),
    '    </projectFiles>',
    '    <fileExtensions><extension name=".php" /><extension name=".phtml" /><extension name=".inc" /></fileExtensions>',
    '    <enableExtensions><extension name="pdo" /><extension name="mysqli" /></enableExtensions>',
    ...(options.major >= 7 && options.suppress !== undefined && options.suppress.length > 0
      ? ['    <issueHandlers>', ...options.suppress.map((type) => `        <${type} errorLevel="suppress" />`), '    </issueHandlers>']
      : []),
    ...(stubs.length > 0 ? [`    <stubs>${stubs.map((s) => `<file name="${xmlAttr(s)}" />`).join('')}</stubs>`] : []),
    ...(wordpressStub !== null ? ['    <globals><var name="wpdb" type="\\wpdb" /></globals>'] : []),
    '</psalm>',
    '',
  ].join('\n');
}

/** `PHP 8.4.4` / `8.4.4` → `[8, 4]`; `Psalm 6.20.1@…` → `[6, 20]`; null when no version is there. */
export function versionOf(output: string, prefix: 'php' | 'psalm'): [number, number] | null {
  const m = (prefix === 'psalm' ? /Psalm\s+v?(\d+)\.(\d+)/i : /^\s*(?:PHP\s+)?(\d+)\.(\d+)/im).exec(output);
  return m === null ? null : [Number(m[1]), Number(m[2])];
}

/** `Psalm 6.20.1@376425b8…` → `6.20.1`, the version `tools_run` records; null when none is there. */
export function psalmRelease(output: string): string | null {
  return /Psalm\s+v?(\d+\.\d+(?:\.\d+)?)/i.exec(output)?.[1] ?? null;
}

/** The total of `--output-format=count`'s `TaintedSql: 3` lines; null when a line is something else. */
export function countedIssues(stdout: string): number | null {
  let total = 0;
  for (const line of stdout.split(/\r?\n/)) {
    if (line.trim() === '') continue;
    const m = /^\s*(\w+):\s*(\d+)\s*$/.exec(line);
    if (m === null) return null;
    total += Number(m[2]);
  }
  return total;
}

interface PsalmJudgement {
  ok: boolean;
  reason?: string;
  /** The issues, when the report is sound. */
  issues: unknown[];
}

/** What `configs/psalm/declare-missing.php` prints; null when it is something else. */
export function declarationsOf(stdout: string): { declared: number; issues: string[] } | null {
  try {
    const out = JSON.parse(stdout) as { declared?: unknown; issues?: unknown } | null;
    if (typeof out?.declared !== 'number' || !Array.isArray(out.issues)) return null;
    return { declared: out.declared, issues: out.issues.filter((t): t is string => typeof t === 'string' && /^[A-Za-z]+$/.test(t)) };
  } catch {
    return null;
  }
}

/** Psalm 7's `UnanalyzedCode`, as words for the tool's reason; null when it read everything. */
export function unreadCode(issues: readonly unknown[], projectPath: string): string | null {
  const places = issues.flatMap((raw) => {
    const issue = raw as { type?: unknown; file_path?: unknown; line_from?: unknown } | null;
    if (issue?.type !== 'UnanalyzedCode' || typeof issue.file_path !== 'string') return [];
    return [`${toRelativeIfPossible(issue.file_path, projectPath)}:${String(issue.line_from)}`];
  });
  if (places.length === 0) return null;
  return `Psalm stopped before the end of ${places.length} function(s) or class(es), whose flows are not seen: ${places.slice(0, 3).join(', ')}${places.length > 3 ? ', …' : ''}`;
}

/** One run, judged (see the module comment). */
export function judgePsalm(args: { run: Pick<ProcessRunResult, 'outcome' | 'exitCode' | 'stdout' | 'stderr'>; report: string | null }): PsalmJudgement {
  const { run } = args;
  const fail = (reason: string): PsalmJudgement => ({ ok: false, reason, issues: [] });
  if (run.outcome === 'timed_out') return fail(`did not finish in ${PSALM_TIMEOUT_MS / 60_000} minutes (a file that makes Psalm hang: list it in .guardianignore after review)`);
  if (run.outcome === 'cancelled' || run.outcome === 'output_too_large') return fail(`did not finish (${run.outcome})`);
  // `failed` is also how runProcess says "exited non-zero": Psalm's 2 is "issues found".
  if (run.exitCode === null) return fail(`did not run${run.stderr.trim() !== '' ? `: ${run.stderr.trim().split(/\r?\n/)[0] ?? ''}` : ''}`);
  if (run.exitCode !== 0 && run.exitCode !== 2) {
    // A PHP fatal error (memory, a missing extension) and Psalm's own crash both print one line that says why.
    const said = `${run.stderr}\n${run.stdout}`.split(/\r?\n/).map((l) => l.trim()).find((l) => l !== '');
    return fail(`exit ${String(run.exitCode)}${said ? `: ${said.slice(0, 300)}` : ''}`);
  }
  if (args.report === null) return fail('Psalm wrote no report');
  let issues: unknown;
  try {
    issues = JSON.parse(args.report);
  } catch {
    return fail('the report is not JSON (the run was cut short)');
  }
  if (!Array.isArray(issues)) return fail('the report is not a list of issues');
  const counted = countedIssues(run.stdout);
  if (counted === null || counted !== issues.length) {
    return fail(`the report holds ${issues.length} issue(s) and Psalm counted ${counted === null ? 'something else' : String(counted)}`);
  }
  return { ok: true, issues };
}

interface PsalmPass {
  toolRun: ToolRun | null;
  missing: string[];
  /** The JSON report, when it holds an issue. */
  report: string | null;
  cancelled: boolean;
}

const atLeast = (v: [number, number], min: readonly [number, number]): boolean => v[0] > min[0] || (v[0] === min[0] && v[1] >= min[1]);

/** The Psalm to run: the release PHAR, else a `psalm` launcher (Composer's, a distribution's) — each run by `php`. */
export function findPsalm(env: NodeJS.ProcessEnv = process.env): string | null {
  return findFileOnPath('psalm.phar', env) ?? findFileOnPath('psalm', env);
}

/**
 * Psalm's taint analysis over the PHP among `files` (project-relative):
 * every one of them, whatever a scope holds — a flow crosses files, and the
 * caller keeps the findings inside its scope. No entry when there is no PHP
 * outside `vendor/`; `skipped` when Psalm, or PHP 8.2+, is not there; `ok`,
 * or `failed` with the reason.
 */
export async function psalmTaint(args: {
  projectPath: string;
  files: readonly string[];
  wordpress: boolean;
  scopeFiles?: number;
  reportDir: string;
  env: NodeJS.ProcessEnv;
  signal: AbortSignal;
  onLog?: (line: string) => void;
}): Promise<PsalmPass> {
  const listed = phpSources(args.files);
  if (!hasPhpSource(listed)) return { toolRun: null, missing: [], report: null, cancelled: false };
  const testOnly = testOnlySources(args.projectPath, listed);
  const others = listed.filter((f) => !testOnly.has(f));
  // A project that is nothing but tests is analysed as it is: no finding is not the same as nothing read.
  const analysed = hasPhpSource(others) ? others : listed;
  ensureUserBinOnPath();
  const skipped = (reason: string, missing: string): PsalmPass => ({
    toolRun: { name: PSALM, status: 'skipped', reason },
    missing: [missing],
    report: null,
    cancelled: false,
  });
  const psalm = findPsalm();
  if (psalm === null) return skipped('not_installed', PSALM);
  if (!(await scannerAvailable(PHP_RUNTIME))) {
    return skipped(`php is not installed: Psalm runs on PHP ${PHP_MIN_VERSION.join('.')} or newer`, PHP_RUNTIME);
  }
  const probe = (probeArgs: string[]) =>
    runProcess({ command: 'php', args: probeArgs, cwd: args.reportDir, env: args.env, signal: args.signal, timeoutMs: 60_000 });
  const php = versionOf((await probe(['-r', 'echo PHP_VERSION;'])).stdout, 'php');
  if (php === null || !atLeast(php, PHP_MIN_VERSION)) {
    const found = php === null ? 'its version could not be read' : `it is ${php.join('.')}`;
    return skipped(`Psalm needs PHP ${PHP_MIN_VERSION.join('.')} or newer and ${found}`, PHP_RUNTIME);
  }
  const versionRun = await probe([psalm, '--version']);
  const versionOutput = `${versionRun.stdout}\n${versionRun.stderr}`;
  const version = versionOf(versionOutput, 'psalm');
  if (version === null || version[0] < PSALM_MIN_MAJOR) {
    const found = version === null ? `its version could not be read (${psalm})` : `it is ${version.join('.')}`;
    return skipped(`Psalm ${PSALM_MIN_MAJOR} or newer is needed and ${found}`, PSALM);
  }

  // dev-guardian's own directory: the configuration, and the empty root Psalm loads autoloaders from.
  const work = mkdtempSync(join(tmpdir(), 'guardian-psalm-'));
  try {
    const root = join(work, 'a', 'root');
    mkdirSync(root, { recursive: true });
    const config = join(work, 'psalm.xml');
    const stub = args.wordpress ? wordpressTaintStub() : null;
    const sources = analysed.map((f) => join(args.projectPath, ...f.split('/')));
    const versionText = psalmRelease(versionOutput) ?? version.join('.');

    // The classes nobody defines, declared empty (see the module comment).
    const list = join(work, 'files.json');
    const missingClasses = join(work, 'missing-classes.phpstub');
    writeFileSync(list, JSON.stringify(sources), 'utf8');
    const declaring = await runProcess({
      command: 'php',
      args: [join(resolveConfigsDir(), 'psalm', 'declare-missing.php'), psalm, list, missingClasses],
      cwd: args.reportDir,
      env: args.env,
      signal: args.signal,
      timeoutMs: DECLARE_TIMEOUT_MS,
    });
    const declarations = declaring.exitCode === 0 ? declarationsOf(declaring.stdout) : null;
    if (declarations === null && version[0] >= 7) {
      // 7 would stop at the first WordPress or framework class of nearly every function: that is no analysis.
      const said = `${declaring.stderr}\n${declaring.stdout}`.split(/\r?\n/).map((l) => l.trim()).find((l) => l !== '');
      const reason = `the classes the project does not define could not be declared${said ? `: ${said.slice(0, 300)}` : ''}`;
      return { toolRun: { name: PSALM, version: versionText, status: 'failed', reason }, missing: [], report: null, cancelled: declaring.outcome === 'cancelled' };
    }
    const xml = psalmConfigXml(sources, {
      major: version[0],
      wordpressStub: stub,
      phpCallsStub: version[0] >= 7 ? phpCallsStub() : null,
      missingClassesStub: declarations !== null && declarations.declared > 0 ? missingClasses : null,
      suppress: declarations?.issues ?? [],
    });
    writeFileSync(config, xml, 'utf8');
    const out = join(args.reportDir, 'psalm.json');
    rmSync(out, { force: true });
    const run = await runProcess({
      command: 'php',
      args: [
        psalm,
        `--config=${config}`,
        `--root=${root}`,
        '--no-cache',
        `--threads=${String(Math.max(1, Math.min(availableParallelism(), 8)))}`,
        '--taint-analysis',
        '--output-format=count',
        `--report=${out}`,
        '--no-progress',
      ],
      cwd: root,
      env: args.env,
      signal: args.signal,
      ...(args.onLog ? { onLog: args.onLog } : {}),
      timeoutMs: PSALM_TIMEOUT_MS,
    });
    let report: string | null = null;
    try {
      report = readFileSync(out, 'utf8');
    } catch {
      report = null;
    }
    const judged = judgePsalm({ run, report });
    const cancelled = run.outcome === 'cancelled';
    if (!judged.ok) {
      return { toolRun: { name: PSALM, version: versionText, status: 'failed', reason: judged.reason ?? 'Psalm failed' }, missing: [], report: null, cancelled };
    }
    const unread = unreadCode(judged.issues, args.projectPath);
    const reason = [
      `${analysed.length} PHP file(s) analysed for taint${
        args.scopeFiles !== undefined
          ? ` — the whole project's, for a scope of ${args.scopeFiles} file(s), since a flow crosses files; only the scope's findings are kept`
          : ''
      }`,
      ...(analysed.length < listed.length ? [`${String(listed.length - analysed.length)} test file(s) not analysed: they run only with the tests`] : []),
      ...(presentInProject(args.projectPath, 'vendor') ? ['vendor/ not analysed: a call into it ends a flow'] : []),
      ...(stub !== null ? ["WordPress's APIs modelled ($wpdb's queries as SQL sinks, its escapes)"] : []),
      ...(declarations === null ? ['a class whose parent, interface or trait the project does not define was not read'] : []),
      ...(unread !== null ? [unread] : []),
      `PHP ${php.join('.')}`,
    ].join('; ');
    return {
      toolRun: { name: PSALM, version: versionText, status: 'ok', reason },
      missing: [],
      report: judged.issues.length > 0 ? report : null,
      cancelled,
    };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
