/**
 * Psalm's taint pass judged, configured and parsed (`runners/psalmRun.ts`,
 * `scannerParsers/psalm.ts`). `fixtures/scanners/psalm/` holds real reports
 * of Psalm 6.20.1 (PHP 8.3, `--taint-analysis --report=<f>.json`), the
 * project mounted at `/src`, 2026-10-24:
 *
 *   - `plain-6.20.1.json`: a plain-PHP fixture — shell, include, PDO and
 *     mysqli SQL, XSS, one flow across two files (exit 2);
 *   - `wp-statistics-13.0.7-6.20.1.json`: the wp-statistics plugin with the
 *     WordPress stub — five issues on three sinks, Psalm reporting a sink once
 *     per source that reaches it.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';
import { countedIssues, declarationsOf, hasPhpSource, judgePsalm, phpSources, psalmConfigXml, psalmRelease, testOnlySources, unreadCode, versionOf } from '../../../src/runners/psalmRun.js';
import { psalmParser } from '../../../src/runners/scannerParsers/psalm.js';

afterAll(cleanupTempDirs);
const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => readFileSync(resolve(here, '../../fixtures/scanners/psalm', name), 'utf8');

/** What `--output-format=count` printed for plain-6.20.1.json's eight issues. */
const PLAIN_COUNTS = 'TaintedInclude: 1\nTaintedHtml: 1\nTaintedTextWithQuotes: 1\nTaintedSql: 3\nTaintedShell: 2\n';
const exited = (exitCode: number, stdout = '', stderr = '') => ({ outcome: exitCode === 0 ? ('completed' as const) : ('failed' as const), exitCode, stdout, stderr });

describe('phpSources and hasPhpSource', () => {
  it('.php, .phtml and .inc, never a dependency’s, sorted and /-separated', () => {
    expect(
      phpSources(['b.php', 'a\\c.PHTML', 'x.inc', 'vendor/v.php', 'lib/vendor/w.php', 'node_modules/n.php', 'vendored/ok.php', 'a.js', 'phpunit.xml']),
    ).toEqual(['a/c.PHTML', 'b.php', 'vendored/ok.php', 'x.inc']);
  });

  it('an .inc alone is no PHP project (C has them too)', () => {
    expect(hasPhpSource(['x.inc', 'y.c'])).toBe(false);
    expect(hasPhpSource(['x.inc', 'v.phtml'])).toBe(true);
    expect(hasPhpSource(['vendor/a.php'])).toBe(false);
  });
});

describe('psalmConfigXml', () => {
  it('each file listed, escaped; pdo and mysqli enabled; nothing of the project read', () => {
    const xml = psalmConfigXml(['/p/a&b.php', '/p/"q".php'], { major: 6, wordpressStub: null });
    expect(xml).toContain('<file name="/p/a&amp;b.php" />');
    expect(xml).toContain('<file name="/p/&quot;q&quot;.php" />');
    expect(xml).toContain('<enableExtensions><extension name="pdo" /><extension name="mysqli" /></enableExtensions>');
    expect(xml).toContain('allFunctionsGlobal="true"');
    expect(xml).not.toMatch(/<directory|<stubs|<globals|<plugins/);
  });

  it('the WordPress stub, and $wpdb typed as the stub’s class', () => {
    const xml = psalmConfigXml(['/p/a.php'], { major: 6, wordpressStub: '/plugin/configs/psalm/wordpress-taint.phpstub' });
    expect(xml).toContain('<stubs><file name="/plugin/configs/psalm/wordpress-taint.phpstub" /></stubs>');
    expect(xml).toContain('<globals><var name="wpdb" type="\\wpdb" /></globals>');
  });

  // 3.28.0: 7 checks types in the taint run, and would switch a framework's plugin on by itself.
  it('Psalm 7: only taint reported, no plugin switched on; the missing classes’ stub after WordPress’s', () => {
    const options = { major: 7, wordpressStub: '/c/wp.phpstub', missingClassesStub: '/w/missing.phpstub', suppress: ['UndefinedClass', 'MixedAssignment'] };
    const seven = psalmConfigXml(['/p/a.php'], options);
    expect(seven).toContain('loadLibraryPlugins="false"');
    expect(seven).toMatch(/<issueHandlers>\s*<UndefinedClass errorLevel="suppress" \/>\s*<MixedAssignment errorLevel="suppress" \/>\s*<\/issueHandlers>/);
    expect(seven).toContain('<stubs><file name="/c/wp.phpstub" /><file name="/w/missing.phpstub" /></stubs>');
    // Attributes and handlers 6 does not know, and does not need.
    const six = psalmConfigXml(['/p/a.php'], { ...options, major: 6 });
    expect(six).not.toMatch(/loadLibraryPlugins|issueHandlers/);
    expect(six).toContain('/w/missing.phpstub');
  });
});

// 3.28.2: one that does not say so is a single place for the whole project (test/e2e/psalmSast.test.ts).
describe('the declarations of functions that hand a value on', () => {
  const declared = (stub: string): Array<{ name: string; doc: string }> =>
    [...readFileSync(resolve(here, '../../../../configs/psalm', stub), 'utf8').matchAll(/\/\*\*((?:(?!\*\/)[^])*)\*\/\s*(?:public )?function (\w+)/g)].map((m) => ({ name: m[2] ?? '', doc: m[1] ?? '' }));

  it.each(['wordpress-taint.phpstub', 'php-calls.phpstub'])('%s: each call on its own, but $wpdb->prepare (Psalm 6 would lose its flow)', (stub) => {
    const flows = declared(stub).filter(({ doc }) => doc.includes('@psalm-flow'));
    expect(flows.length).toBeGreaterThan(6);
    expect(flows.filter(({ doc }) => !doc.includes('@psalm-taint-specialize')).map(({ name }) => name)).toEqual(stub.startsWith('wordpress') ? ['prepare'] : []);
  });

  it("PHP's own are for Psalm 7, before the other declarations", () => {
    expect(declared('php-calls.phpstub').map(({ name }) => name)).toEqual(['str_replace', 'str_ireplace', 'preg_filter', 'preg_replace', 'mb_convert_encoding', 'reset', 'end']);
    const xml = psalmConfigXml(['/p/a.php'], { major: 7, wordpressStub: '/c/wp.phpstub', phpCallsStub: '/c/php-calls.phpstub' });
    expect(xml).toContain('<stubs><file name="/c/php-calls.phpstub" /><file name="/c/wp.phpstub" /></stubs>');
  });
});

describe('declarationsOf and unreadCode', () => {
  it('reads what declare-missing.php prints, and nothing else', () => {
    expect(declarationsOf('{"declared":3,"issues":["UndefinedClass","x y",4]}\n')).toEqual({ declared: 3, issues: ['UndefinedClass'] });
    for (const bad of ['', 'PHP Warning: x', 'null', '{"declared":"3","issues":[]}', '{"declared":3}']) expect(declarationsOf(bad), bad).toBeNull();
  });

  it('names the first places Psalm 7 left unread', () => {
    const at = (line: number) => ({ type: 'UnanalyzedCode', file_path: '/p/src/a.php', line_from: line });
    expect(unreadCode([{ type: 'TaintedSql', file_path: '/p/a.php', line_from: 1 }], '/p')).toBeNull();
    expect(unreadCode([at(1), at(2), at(3), at(4)], '/p')).toMatch(/end of 4 function\(s\) or class\(es\).*: src\/a\.php:1, src\/a\.php:2, src\/a\.php:3, …$/);
  });
});

describe('testOnlySources: a test suite is left out, what only looks like one is not', () => {
  const project = (files: Record<string, string>): { root: string; left: string[] } => {
    const root = makeTempDir('psalm-tests-');
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), `<?php\n${text}\n`);
    }
    return { root, left: [...testOnlySources(root, phpSources(Object.keys(files)))].sort() };
  };

  it('every file of a folder that holds a test case: the bootstrap\'s stubs and the fixtures too', () => {
    const { left } = project({
      'src/a.php': 'class A extends Base {}',
      'tests/phpunit/bootstrap.php': 'function update_option($k, $v) { $GLOBALS["o"][$k] = $v; }',
      'tests/phpunit/ATest.php': 'final class ATest extends \\PHPUnit\\Framework\\TestCase { function t() { $x = $_GET["a"]; } }',
      'tests/fixtures/data.php': 'return [];',
      'packages/b/Tests/test-b.php': 'class B_Test extends WP_UnitTestCase {}',
      'packages/c/tests/Pest.php': 'uses(TestCase::class)->in("Feature");',
    });
    expect(left).toEqual(['packages/b/Tests/test-b.php', 'packages/c/tests/Pest.php', 'tests/fixtures/data.php', 'tests/phpunit/ATest.php', 'tests/phpunit/bootstrap.php']);
  });

  it('a folder named tests with no test case in it is the product\'s: a quiz', () => {
    expect(project({ 'includes/tests/question.php': 'class Question { function show() { echo $_GET["q"]; } }' }).left).toEqual([]);
  });

  it('a script there that takes a request itself stays; one that only writes to `$_GET`, or reads it in a class, does not', () => {
    const { left } = project({
      'tests/ATest.php': 'class ATest extends TestCase {}',
      'tests/eval-stdin.php': "eval('?>' . file_get_contents('php://input'));",
      'tests/open.php': "include $_GET['page'];",
      'tests/set.php': "$_GET['page'] = 'x'; $_SERVER['A']['B'] = 1;",
      'tests/Helper.php': "abstract class Helper { function f() { return $_POST['x']; } }",
    });
    expect(left).toEqual(['tests/ATest.php', 'tests/Helper.php', 'tests/set.php']);
  });
});

describe('versionOf and countedIssues', () => {
  it('reads PHP’s and Psalm’s versions', () => {
    expect(versionOf('8.4.4', 'php')).toEqual([8, 4]);
    expect(versionOf('Psalm 6.20.1@376425b8e67b79773add388e16b4f6be5693dc87\r\n', 'psalm')).toEqual([6, 20]);
    expect(versionOf('<?php echo 1;', 'psalm')).toBeNull();
    expect(psalmRelease('Psalm 6.20.1@376425b8e67b79773add388e16b4f6be5693dc87\r\n')).toBe('6.20.1');
    expect(psalmRelease('Psalm 7.0')).toBe('7.0');
    expect(psalmRelease('nothing')).toBeNull();
  });

  it('sums the per-type counts; nothing counted is 0; any other line is not a count', () => {
    expect(countedIssues(PLAIN_COUNTS)).toBe(8);
    expect(countedIssues('')).toBe(0);
    expect(countedIssues('TaintedSql: 1\nPHP Warning: something\n')).toBeNull();
  });
});

describe('judgePsalm', () => {
  it('exit 2 with a report as long as the counts: ok', () => {
    const r = judgePsalm({ run: exited(2, PLAIN_COUNTS), report: fixture('plain-6.20.1.json') });
    expect(r.ok).toBe(true);
    expect(r.issues).toHaveLength(8);
  });

  it('exit 0 is no clean run unless the report says so — and findings under GITHUB_WORKFLOW (exit 0) are kept', () => {
    expect(judgePsalm({ run: exited(0, ''), report: '[]\n' })).toEqual({ ok: true, issues: [] });
    expect(judgePsalm({ run: exited(0, PLAIN_COUNTS), report: fixture('plain-6.20.1.json') }).issues).toHaveLength(8);
    expect(judgePsalm({ run: exited(0, ''), report: null }).reason).toBe('Psalm wrote no report');
  });

  it('a report cut short, not a list, or disagreeing with the counts is a failure', () => {
    const plain = fixture('plain-6.20.1.json');
    expect(judgePsalm({ run: exited(2, PLAIN_COUNTS), report: plain.slice(0, 500) }).reason).toMatch(/not JSON/);
    expect(judgePsalm({ run: exited(0, ''), report: '{"issue_counts":[]}' }).reason).toBe('the report is not a list of issues');
    expect(judgePsalm({ run: exited(2, 'TaintedSql: 3\n'), report: plain }).reason).toBe('the report holds 8 issue(s) and Psalm counted 3');
  });

  it('any other exit names what PHP or Psalm printed; a run that did not finish or start fails', () => {
    const crash =
      'Uncaught RuntimeException: PHP Error: Failed to set memory limit to 33554432 bytes (Current memory usage is 57143296 bytes)';
    expect(judgePsalm({ run: exited(1, `${crash}\n`), report: null }).reason).toBe(`exit 1: ${crash}`);
    expect(judgePsalm({ run: exited(255, '', 'PHP Fatal error:  Allowed memory size of 104857600 bytes exhausted\n'), report: null }).reason).toMatch(
      /^exit 255: PHP Fatal error: {2}Allowed memory size/,
    );
    expect(judgePsalm({ run: { outcome: 'timed_out', exitCode: null, stdout: '', stderr: '' }, report: null }).reason).toMatch(/^did not finish in 40 minutes/);
    expect(judgePsalm({ run: { outcome: 'failed', exitCode: null, stdout: '', stderr: 'spawn php ENOENT' }, report: null }).reason).toBe(
      'did not run: spawn php ENOENT',
    );
  });
});

describe('psalmParser', () => {
  it('the real report: one finding per sink, project-relative, the CWE and severity from the type, the trace source first', () => {
    const { findings } = psalmParser.parse(fixture('plain-6.20.1.json'), { project_path: '/src' });
    expect(findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)}`)).toEqual([
      'TaintedShell cmd.php:2',
      'TaintedInclude incl.php:2',
      'TaintedShell lib/helpers.php:6',
      'TaintedSql mysqli.php:3',
      'TaintedSql mysqli.php:4',
      'TaintedSql sqli.php:3',
      'TaintedHtml xss.php:2',
      'TaintedTextWithQuotes xss.php:2',
    ]);
    expect(findings[0]).toMatchObject({ tool: 'psalm', severity: 'critical', cwe: ['CWE-78'], category: 'security', subcategory: 'taint' });
    expect(findings.find((f) => f.rule_id === 'TaintedSql')).toMatchObject({ severity: 'high', cwe: ['CWE-89'] });
    expect(findings.find((f) => f.rule_id === 'TaintedHtml')).toMatchObject({ severity: 'medium', cwe: ['CWE-79'] });
    const crossFile = findings.find((f) => f.file_path === 'lib/helpers.php');
    expect(crossFile?.message).toMatch(/^Detected tainted shell code: \$_GET → .*\(interproc\.php:\d+\).* → call to shell_exec/);
  });

  it('a sink reported once per source is one finding', () => {
    const { findings } = psalmParser.parse(fixture('wp-statistics-13.0.7-6.20.1.json'), { project_path: '/src' });
    expect(findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)}`)).toEqual([
      'TaintedTextWithQuotes includes/admin/class-wp-statistics-admin-ajax.php:106',
      'TaintedExtract includes/admin/class-wp-statistics-admin-template.php:54',
      'TaintedSql includes/class-wp-statistics-visitor.php:373',
    ]);
  });

  // 3.28.0: Psalm 7 distrusts the command line and the environment too:.
  it.each(['$argv', 'getopt', 'getenv', 'STDIN'])('a flow from %s is info, says why, and gives way to a request into the same sink, whatever the order', (source) => {
    const issue = (first: string, column = 1) => ({
      type: 'TaintedShell', file_path: '/src/a.php', line_from: 3, line_to: 3, column_from: column, message: 'Detected tainted shell code',
      taint_trace: [{ label: first, file_path: '/src/a.php', line_from: 1 }, { label: 'call to system' }],
    });
    const parse = (...issues: unknown[]) => psalmParser.parse(JSON.stringify(issues), { project_path: '/src' }).findings;
    expect(parse(issue(source))).toMatchObject([{ severity: 'info', message: expect.stringMatching(/the text comes from whoever runs the program/) as string }]);
    for (const both of [parse(issue(source), issue('$_GET')), parse(issue('$_GET'), issue(source))]) {
      expect(both).toMatchObject([{ severity: 'critical', message: expect.stringMatching(/\$_GET/) as string }]);
    }
    expect(parse(issue(source, 1), issue('$_GET', 9)).map((f) => f.severity)).toEqual(['info', 'critical']);
  });

  it("Psalm 7's own types have a severity and a CWE each", () => {
    const of = (type: string) => psalmParser.parse(JSON.stringify([{ type, file_path: '/src/a.php', line_from: 1, line_to: 1, column_from: 1, message: 'm' }]), { project_path: '/src' }).findings[0];
    expect(of('TaintedNosql')).toMatchObject({ severity: 'high', cwe: ['CWE-943'] });
    for (const type of ['TaintedUrlPath', 'TaintedUrlComponent', 'TaintedUrlScheme', 'TaintedHtmlAttribute', 'TaintedRedirect', 'TaintedLlmPrompt', 'TaintedHardcodedSecret', 'TaintedPii', 'TaintedStackTrace', 'TaintedTimingComparison']) {
      expect(of(type)?.cwe?.length, type).toBe(1);
    }
  });

  it('a file outside the project, a type that is no taint and a report that is not JSON give nothing', () => {
    const issue = (type: string, file: string) => ({ type, file_path: file, line_from: 1, line_to: 1, column_from: 1, message: 'm' });
    expect(psalmParser.parse(JSON.stringify([issue('TaintedSql', '/elsewhere/a.php'), issue('UndefinedFunction', '/src/a.php')]), { project_path: '/src' }).findings).toEqual([]);
    expect(psalmParser.parse('not json', { project_path: '/src' }).findings).toEqual([]);
  });
});
