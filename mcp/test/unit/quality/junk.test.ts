/**
 * `quality/junk.ts` — code nobody needs and tests that cannot fail, read from the text.
 * Each rule has what it must find and, beside it, what looks like it and is not.
 */
import { describe, expect, it } from 'vitest';
import { JunkReader, RE_NOT_TEXT } from '../../../src/quality/junk.js';
import type { Finding } from '../../../src/types.js';

const read = (files: Record<string, string>, opts: { partial?: boolean; quiet?: string[] } = {}): Finding[] => {
  const junk = new JunkReader();
  for (const [path, text] of Object.entries(files)) junk.add({ path, text }, opts.quiet?.includes(path) === true);
  return junk.findings(opts.partial === true);
};
const found = (files: Record<string, string>, opts?: Parameters<typeof read>[1]): string[] =>
  read(files, opts).map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${f.line_start ?? 0}`);

describe('names', () => {
  const files = {
    'src/main.ts': "import { used } from './a';\nused();\n",
    'src/a.ts': "export function used(): number { return 1; }\nexport function lonely(): number { return 2; }\nexport const tested = (): number => 3;\nused();\n",
    'src/a.test.ts': "import { tested } from './a';\nit('three', () => { expect(tested()).toBe(3); });\n",
  };
  const b = { ...files, 'src/b.ts': 'function inside(): void {}\n' };
  it('a name found nowhere else, and one only the tests use', () => {
    expect(found(files)).toEqual(['unused-name src/a.ts:2', 'only-tests-use-it src/a.ts:3']);
  });
  it('a helper of the tests is for the tests', () => {
    const helper = { 'test/help/dom.ts': 'export function lines() { return 1; }\nexport function nobody() { return 1; }\n', 'test/a.test.ts': "import { lines } from './help/dom';\nit('three', () => { expect(lines()).toBe(3); });\n" };
    expect(found({ ...helper, 'src/main.ts': "import { x } from '../test/help/dom';\n" })).toEqual(['unused-name test/help/dom.ts:2']);
  });
  it('a string, a template or a document is a use', () => {
    expect(found({ ...files, 'views/x.html': '<a onclick="lonely()">', 'hooks.json': '{"run": "tested"}' })).toEqual([]);
  });
  it('a library: what it exports is for others; one that says it is private is no library', () => {
    expect(found({ ...b, 'package.json': '{"name":"x","main":"src/a.js"}' })).toEqual(['unused-name src/b.ts:1']);
    expect(found({ ...b, 'package.json': '{"name":"x","private":true,"main":"src/a.js"}' })).toEqual(['unused-name src/a.ts:2', 'only-tests-use-it src/a.ts:3', 'unused-name src/b.ts:1']);
    expect(found({ 'composer.json': '{"name":"a/b","autoload":{}}', 'src/a.php': '<?php\nfunction lonely() {}\n' })).toEqual([]);
    expect(found({ 'composer.json': '{"name":"a/b","type":"wordpress-plugin","autoload":{}}', 'src/a.php': '<?php\nfunction lonely() {}\n' })).toEqual(['unused-name src/a.php:2']);
    expect(found({ 'pyproject.toml': '[build-system]\nrequires = []\n[project]\nname = "x"\n', 'x/a.py': 'def lonely():\n    return 1\n' })).toEqual([]);
    expect(found({ 'package.json': '{"name":"x","version":"1.0.0"}', 'src/b.ts': 'export function lonely() {}\n', 'src/c.ts': "import './b';\n" })).toEqual(['unused-name src/b.ts:1']);
  });
  it('an export of a file nothing imports, or whose every name is handed on, may be asked for by name', () => {
    expect(found({ 'src/page.ts': 'export function generate() { return 1; }\n' })).toEqual([]);
    expect(found({ ...files, 'src/all.ts': "import * as a from './a';\nrun(a);\n" })).toEqual([]);
  });
  it('a file the scan leaves out: what it uses counts, nothing is said of it', () => {
    expect(found({ ...files, 'old/x.ts': 'lonely(tested);\nfunction mine() {}\n' }, { quiet: ['old/x.ts'] })).toEqual([]);
  });
  it('a name a program puts together, a value that runs, a class its folder finds', () => {
    expect(found({ 'a.php': "<?php\nfunction handle_open() {}\nfunction handle_close() {}\ncall_user_func('handle_' . $kind);\n" })).toEqual([]);
    expect(found({ 'src/a.js': 'function onOpenDoor() {}\nwindow[`onOpen${what}`]();\nconst stop = listen(8080);\nconst app2 = new Thing();\nlet later;\n' })).toEqual([]);
    expect(found({ 'app/Policies/PostRules.php': '<?php\nfinal class PostRules {}\n', 'app/PostPolicy.php': '<?php\nclass PostPolicy {}\n', 'app/B.php': '<?php\nclass Mine extends Theirs {}\n' })).toEqual([]);
    expect(found({ 'a.php': '<?php\nfunction Lonely_One() {}\nlonely_one();\n' })).toEqual([]); // its names have no case
  });
  it('says nothing of names when part of the project was not read', () => {
    expect(found(files, { partial: true })).toEqual([]);
  });
  it('a framework calls these by name, a decorator too', () => {
    expect(found({ 'app/page.tsx': 'export function generateMetadata() { return {}; }\nexport async function GET() { return 1; }\n', 'app/views.py': "@app.route(\n    '/',\n    methods=['GET'],\n)\ndef home():\n    return 1\n" })).toEqual([]);
  });
  it('PHP, Python and Go', () => {
    expect(found({ 'a.php': "<?php\nfunction lonely_one() { return 1; }\nfinal class Lonely_Two {}\n", 'a.py': 'def _lonely_three():\n    return 1\n', 'a.go': 'package a\n\nfunc lonelyFour() int { return 1 }\nfunc Exported() int { return 1 }\n' })).toEqual([
      'unused-name a.php:2', 'unused-name a.php:3', 'unused-name a.py:1', 'unused-name a.go:3',
    ]);
  });
});

describe('comments and catches', () => {
  it('code in a comment, never prose or an example', () => {
    const old = '// const a = load();\n// if (a.ready) {\n//   run(a);\n// }\n';
    expect(found({ 'src/x.ts': `const q = 1;\n${old}run(q);\n` })).toEqual(['commented-out-code src/x.ts:2']);
    expect(found({ 'src/x.ts': `const q = 1;\n/*\nconst a = load();\nrun(a);\nstop(a);\n*/\nrun(q);\n` })).toEqual(['commented-out-code src/x.ts:2']);
    for (const why of ['Example:', 'The formula, as the paper writes it:', 'Unfortunately slower than the equivalent', '...']) expect(found({ 'src/x.ts': `// ${why}\n${old}run(1);\n` })).toEqual([]);
    expect(found({ 'src/x.ts': `// TODO: what is this?\n${old}run(1);\n`, 'settings.example.py': '# DEBUG = True\n# PORT = 80\n# HOST = "x"\n' })).toEqual(['commented-out-code src/x.ts:1']);
    expect(found({ 'src/x.php': "<?php\n// 1. If already in the answer, keep it (WordPress did it)\n// 2. If in the request, use it (what the editor saves)\n// 3. Otherwise read it (a fallback)\nrun();\n" })).toEqual([]);
    expect(found({ 'src/x.ts': `/** ${old.replaceAll('//', ' *')} */\nrun(1);\n` })).toEqual([]);
  });
  it('commented code without semicolons, and in Python; never a formula, nor a line that sets what a sentence says', () => {
    expect(found({ 'src/x.js': 'const q = 1\n// const a = load()\n// if (a.ready) {\n//   run(a)\n// }\nrun(q)\n' })).toEqual(['commented-out-code src/x.js:2']);
    expect(found({ 'x.go': 'package x\n\nfunc main() {\n\t// a := load()\n\t// if a.ready {\n\t// \trun(a)\n\t// }\n\trun()\n}\n' })).toEqual(['commented-out-code x.go:4']);
    expect(found({ 'src/x.py': 'q = 1\n# def old(a):\n#     b = load(a)\n#     return b\nrun(q)\n' })).toEqual(['commented-out-code src/x.py:2']);
    expect(found({ 'x.go': 'package x\n\nfunc main() {\n\t// r = y + z\n\t// t = x * r\n\t// u = t - z\n\trun()\n}\n' })).toEqual([]);
    expect(found({ 'src/x.js': '// ptr = pointer to the start\n// len = how many of them\n// out = where they go\nrun()\n' })).toEqual([]);
  });
  it('a comment that says what the next line says, never a title or a reason', () => {
    expect(found({ 'src/x.ts': '// Update the user name\nupdateUserName(user, name);\n' })).toEqual(['comment-repeats-code src/x.ts:1']);
    expect(found({ 'src/x.php': '<?php\n// Atualiza o nome\natualiza_nome($nome);\n' })).toEqual(['comment-repeats-code src/x.php:2']);
    expect(found({ 'src/x.ts': '// ---- user name ----\nupdateUserName(user);\n// The bank rounds user names down\nupdateUserName(user);\n// User names\nupdateUserName(user);\n// Import user\nimport { user } from "./user";\n' })).toEqual([]);
    expect(found({ 'a.go': 'package a\n\n// Open the file\nfunc OpenFile() {}\n' })).toEqual([]); // Go's documentation
  });
  it('a catch that throws what it caught, never one that does something', () => {
    expect(found({ 'src/x.ts': 'try { run(); } catch (e) {\n  throw e;\n}\n', 'x.php': "<?php\ntry { run(); } catch (\\Exception $e) { throw $e; }\n" })).toEqual(['catch-only-rethrows src/x.ts:1', 'catch-only-rethrows x.php:2']);
    expect(found({ 'src/x.ts': 'try { run(); } catch (e) { log(e); throw e; }\ntry { run(); } catch (e) { throw e; } finally { stop(); }\ntry { run(); } catch (e) {\n  // the caller shows it\n  throw e;\n}\n', 'x.php': "<?php\ntry { run(); } catch (A $e) { throw $e; } catch (\\Exception $e) { log($e); }\n" })).toEqual([]);
  });
});

describe('tests', () => {
  const t = (body: string, more: Record<string, string> = {}): string[] => found({ 'src/used.ts': 'export const load = () => 1;\nload();\n', 'test/a.test.ts': body, ...more });
  it('no assertion', () => {
    expect(t("it('loads', () => {\n  load();\n});\n")).toEqual(['test-without-assertion test/a.test.ts:1']);
    expect(t("test('loads', async ({ page }) => {\n  await page.goto('/');\n});\n")).toEqual(['test-without-assertion test/a.test.ts:1']);
  });
  it('an assertion in it, in a helper of its own or of another file, or by another name', () => {
    expect(t("it('loads', () => { expect(load()).toBe(1); });\nit('b', () => { check(load()); });\n")).toEqual([]);
    expect(t("const same = (a) => {\n  expect(a).toBe(1);\n};\nconst twice = (a) => { same(a); same(a); };\nit('c', () => { twice(load()); });\n")).toEqual([]);
    expect(t("import { opens } from './support/pages';\nit('d', () => { opens(load()); });\n", { 'test/support/pages.ts': 'export function opens(a) {\n  expect(a).toBe(1);\n}\n' })).toEqual([]);
    expect(t("it('e', () => { if (load() !== 1) throw new Error('no'); });\nit('f', () => {\n  // @ts-expect-error a number is refused\n  load(1);\n});\n")).toEqual([]);
  });
  it('says nothing when a call in it can not be seen, or something else checks', () => {
    expect(t("import { opens } from 'some-library';\nit('d', () => { opens(load()); });\n")).toEqual([]);
    expect(t("test('d', (t) => { t.same(load(), 1); });\ntest('e', (t) => { load(); t.end(); });\n")).toEqual(['test-without-assertion test/a.test.ts:2']);
    expect(t("afterEach(() => { expect(errors).toEqual([]); });\nit('d', () => { load(); });\n")).toEqual([]);
    expect(t("function it(name, run) { run(); }\nit('d', () => { load(); });\n")).toEqual([]);
  });
  it('a test that something does not fail, a todo and a table are not that', () => {
    expect(t("it('does not throw on an empty list', () => { load(); });\nit.todo('later');\nit.each([1])('%s', (n) => { load(n); });\n")).toEqual([]);
  });
  it('a bracket or a quote in a regular expression does not end the test', () => {
    expect(t("it('reads', () => {\n  const m = /a\\)b['\"]/.exec(load());\n  expect(m).toBeNull();\n});\n")).toEqual([]);
  });
  it('an assertion that is always true, but not beside a mock that checks by itself', () => {
    expect(t("it('works', () => { expect(true).toBe(true); });\n")).toEqual(['test-of-a-constant test/a.test.ts:1']);
    const php = (body: string): Record<string, string> => ({ 'tests/ATest.php': `<?php\nclass ATest extends TestCase {\n  public function test_it() {\n    ${body}\n    $this->assertTrue(true);\n  }\n}\n` });
    expect(found(php('run();'))).toEqual(['test-of-a-constant tests/ATest.php:5']);
    expect(found(php("$repo->shouldReceive('find')->once();"))).toEqual([]);
  });
  it('a source of the project read as text, never a file the test wrote or one of another language', () => {
    const read = (f: string, from = '__dirname'): string => `it('x', () => { expect(readFileSync(join(${from}, '${f}'), 'utf8')).toContain('load'); });\n`;
    expect(t(read('../src/used.ts'))).toEqual(['test-reads-source test/a.test.ts:1']);
    expect(t(read('src/used.ts', 'process.cwd()'))).toEqual(['test-reads-source test/a.test.ts:1']);
    expect(t(read('src/used.ts', 'dir'))).toEqual([]);
    expect(t(`const ROOT = join(__dirname, '..');\n${read('src/used.ts', 'ROOT')}`)).toEqual(['test-reads-source test/a.test.ts:2']);
    expect(t(read('../src/written.ts'))).toEqual([]);
    expect(t(read('../src/lib.rs'), { 'src/lib.rs': 'fn main() {}\n' })).toEqual([]);
  });
  it('that a deleted file is still deleted, never that a file the code removes is gone', () => {
    expect(t("it('x', () => { expect(existsSync('src/old/thing.ts')).toBe(false); });\n")).toEqual(['test-of-a-deletion test/a.test.ts:1']);
    expect(t("it('x', () => { expect(existsSync(join(tmp, 'thing.ts'))).toBe(false); });\n")).toEqual([]);
  });
  it('Python, Go, Rust and PHP', () => {
    expect(found({
      'src/load.py': 'def load():\n    return 1\n', 'load.go': 'package a\n\nfunc load() int { return 1 }\n', 'src/load.rs': 'pub fn load() -> i32 { 1 }\n', 'load.php': '<?php\nfunction load() { return 1; }\n',
      'tests/test_a.py': 'def test_loads():\n    load()\n\ndef test_checks():\n    assert load() == 1\n',
      'a_test.go': 'package a\n\nfunc TestLoads(t *testing.T) {\n\tload()\n}\n\nfunc TestChecks(t *testing.T) {\n\tif load() != 1 { t.Fatal("no") }\n}\n',
      'tests/a.rs': '#[test]\nfn loads() {\n    load();\n}\n\n#[test]\nfn checks() {\n    prop_assert_eq!(load(), 1);\n}\n',
      'tests/BTest.php': '<?php\nclass BTest extends TestCase {\n  public function test_loads() {\n    load();\n  }\n  /** @dataProvider provider */\n  public static function test_provider() {\n    return [];\n  }\n}\n',
    })).toEqual([
      'test-without-assertion tests/test_a.py:1', 'test-without-assertion a_test.go:3', 'test-without-assertion tests/a.rs:2', 'test-without-assertion tests/BTest.php:3',
    ]);
  });
  it('a helper whose head ends on another line, and one whose end can not be told', () => {
    expect(found({ 'tests/ATest.php': "<?php\nclass ATest extends TestCase {\n  public function test_it() {\n    $this->same(load());\n  }\n  private function same(\n    int $a\n  )\n  {\n    $this->assertSame(1, $a);\n  }\n}\nfunction load() { return 1; }\n" })).toEqual([]);
    expect(found({ 'tests/a.rs': '#[test]\nfn a() {\n    same(1);\n}\n\nfn same<T>(a: T)\nwhere\n    T: PartialEq<i32>,\n{\n    assert!(a == 1);\n}\n' })).toEqual([]);
    expect(found({ 'tests/ATest.php': '<?php\nclass ATest extends TestCase {\n  public function testRuns(): void {\n    $this->prepare();\n  }\n  private function prepare() {\n    $this->x = 1;\n  }\n}\n' })).toEqual(['test-without-assertion tests/ATest.php:3']);
  });
  it('Python: an assertion by another name, a doctest, a skipped test; a test inside the code in Rust', () => {
    const py = (text: string): string[] => found({ 'src/load.py': 'def load():\n    return 1\nload()\n', 'tests/test_a.py': text });
    expect(py('class TestA(TestCase):\n    def test_a(self):\n        Equal = self.assertEqual\n        Equal(load(), 1)\n')).toEqual([]);
    expect(py('def test_a():\n    """\n    >>> load()\n    1\n    """\n')).toEqual([]);
    expect(py('import pytest\n\n@pytest.mark.skip\ndef test_a():\n    load()\n')).toEqual([]);
    expect(py('def prepare():\n    x = 1\n\ndef test_a():\n    prepare()\n')).toEqual(['test-without-assertion tests/test_a.py:4']);
    expect(found({ 'src/lib.rs': 'pub fn load() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn loads() {\n        load();\n    }\n}\n' })).toEqual(['test-without-assertion src/lib.rs:7']);
  });
  it('a value compared with itself; a source read to be run, or copied, is not read as text', () => {
    expect(t("it('x', () => { const a = load(); expect(a).toBe(a); });\n")).toEqual(['test-of-a-constant test/a.test.ts:1']);
    expect(t("it('x', () => { const code = readFileSync(join(__dirname, '../src/used.ts'), 'utf8'); expect(runInNewContext(code)).toBe(1); });\n")).toEqual([]);
  });
  it('Rust: a test the compiler checks, or an unknown macro, asks something; Go: a race', () => {
    const rs = (body: string): string[] => found({ 'src/lib.rs': 'pub fn load() -> i32 { 1 }\nmacro_rules! twice { ($e:expr) => { $e; $e } }\n', 'tests/a.rs': `#[test]\nfn a() ${body}\n` });
    for (const body of ['{\n    needs::<Thing>();\n}', '{\n    let _: Thing = load();\n}', '-> Result<(), E> {\n    load();\n    Ok(())\n}', '{\n    their! { load() }\n}', '{\n    fn sent<T: Send>() {}\n    load();\n}']) expect(rs(body)).toEqual([]);
    expect(rs('{\n    twice!(load());\n}')).toEqual(['test-without-assertion tests/a.rs:2']);
    expect(found({ 'a.go': 'package a\n\nfunc load() int { return 1 }\nvar x = load()\n', 'a_test.go': 'package a\n\nfunc TestTwo(t *testing.T) {\n\tgo load()\n\tload()\n}\n' })).toEqual([]);
  });
});

describe('the whole', () => {
  it('fixtures, builds and generated files are data; five of one rule in a file, and how many there are', () => {
    expect(found({ 'test/fixtures/a.ts': 'function lonely() {}\n', 'dist/a.js': 'function lonely2() {}\n', 'src/api.generated.ts': 'function lonely3() {}\n' })).toEqual([]);
    const many = read({ 'src/a.ts': Array.from({ length: 9 }, (_, i) => `function lonely${i}() {}`).join('\n') });
    expect(many).toHaveLength(5);
    expect(many[0]?.message).toContain('(9 in this file; the first 5 are listed.)');
    expect(new Set(many.map((f) => `${f.severity} ${f.category} ${f.subcategory ?? ''} ${f.tool}`))).toEqual(new Set(['info quality junk guardian-junk']));
  });
  it('code a program wrote is data; a tracked build file uses what it names and does not define', () => {
    expect(found({ 'src/api.go': '// Code generated by protoc. DO NOT EDIT.\npackage a\n\nfunc lonely() {}\n' })).toEqual([]);
    const junk = new JunkReader();
    junk.add({ path: 'src/a.js', text: 'function asked() {}\nfunction copied() {}\n' }, false);
    junk.add({ path: 'dist/a.js', text: 'function copied() {}\nasked();\n' }, 'output');
    expect(junk.findings(false).map((f) => f.title)).toEqual(['copied is used nowhere in this project']);
  });
  it('what a comment says is for the tests is no surprise when only they use it', () => {
    const files = (why: string): Record<string, string> => ({ 'src/main.ts': "import { used } from './a';\nused();\n", 'src/a.ts': `export const used = () => 1;\n\n/** ${why} */\nexport function reset() { return 1; }\n`, 'src/a.test.ts': "import { reset } from './a';\nit('three', () => { expect(reset()).toBe(1); });\n" });
    expect(found(files('Starts again, for tests.'))).toEqual([]);
    expect(found(files('Starts again.'))).toEqual(['only-tests-use-it src/a.ts:4']);
  });
  it('a secret in what is quoted is masked, in the title too', () => {
    const [f] = read({ 'src/a.js': `const adminPassword = "${'Zx9-kQ2vLm'}7TrPOD";\n` });
    expect(f?.rule_id).toBe('unused-name');
    expect(f?.snippet).not.toContain('kQ2vLm');
  });
  it('half a megabyte made to be slow is read in time', () => {
    const start = performance.now();
    const n = 250_000;
    for (const [path, text] of [
      ['src/a.js', `const a = 1;\n${'\n'.repeat(n)}a;\n`], ['src/b.js', '=/['.repeat(n / 3)], ['src/c.js', `// ${'f(a) '.repeat(n / 5)}\n`], ['src/A.java', `catch (${'a'.repeat(n)}`],
      ['test/a.test.js', 'it("a", () => {\n'.repeat(n / 16)], ['test/b.test.js', `it(\`${'\\'.repeat(n)}\n\`, () => { load(); });\n`], ['test/c.js', Array.from({ length: 4000 }, (_, i) => `function h${i}(a) { if (a) { push(a); } }`).join('\n')],
    ] as const) read({ [path]: text });
    expect(performance.now() - start).toBeLessThan(15_000);
  });
  it('a long file of short tests is read in time', () => {
    const start = performance.now();
    const n = 2000;
    read({ 'src/load.py': 'def load(a):\n    return a\n', 'tests/test_a.py': Array.from({ length: n }, (_, i) => `def test_${i}(path):\n    with open(path, encoding=enc) as f:\n        assert load(f) == ${i}\n\n`).join('') });
    read({ 'src/used.ts': 'export const load = () => 1;\n', 'test/a.test.ts': Array.from({ length: n }, (_, i) => `it('${i}', () => {\n  expect(readFileSync(target(outDir, name), 'utf8')).toContain('${i}');\n});\n`).join('') });
    expect(performance.now() - start).toBeLessThan(5_000);
  });
  it('knows what is no text', () => {
    expect(['a.png', 'x/package-lock.json', 'b.woff2'].every((p) => RE_NOT_TEXT.test(p))).toBe(true);
    expect(['a.ts', 'package.json', 'b.md'].some((p) => RE_NOT_TEXT.test(p))).toBe(false);
  });
});
