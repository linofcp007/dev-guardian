/**
 * `quality/junk.ts` — code nobody needs and tests that cannot fail, read from the text.
 * Each rule has what it must find and, beside it, what looks like it and is not.
 */
import { describe, expect, it } from 'vitest';
import { detectJunk, RE_NOT_TEXT } from '../../../src/quality/junk.js';

const found = (files: Record<string, string>, opts: { published?: boolean; partial?: boolean } = {}): string[] =>
  detectJunk(
    Object.entries(files).map(([path, text]) => ({ path, text })),
    { published: () => opts.published === true, partial: opts.partial === true },
  ).map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${f.line_start ?? 0}`);

describe('names', () => {
  const files = {
    'src/a.ts': "export function used(): number { return 1; }\nexport function lonely(): number { return 2; }\nexport const tested = (): number => 3;\nused();\n",
    'src/a.test.ts': "import { tested } from './a';\nit('three', () => { expect(tested()).toBe(3); });\n",
  };
  it('a name found nowhere else, and one only the tests use', () => {
    expect(found(files)).toEqual(['unused-name src/a.ts:2', 'only-tests-use-it src/a.ts:3']);
  });
  it('a string, a template or a document is a use', () => {
    expect(found({ ...files, 'views/x.html': '<a onclick="lonely()">', 'hooks.json': '{"run": "tested"}' })).toEqual([]);
  });
  it('a published package: what it exports is for others', () => {
    expect(found({ ...files, 'src/b.ts': 'function inside(): void {}\n' }, { published: true })).toEqual(['unused-name src/b.ts:1']);
  });
  it('says nothing of names when part of the project was not read', () => {
    expect(found(files, { partial: true })).toEqual([]);
  });
  it('a framework calls these by name, a decorator too', () => {
    expect(found({ 'app/page.tsx': 'export function generateMetadata() { return {}; }\nexport async function GET() { return 1; }\n', 'app/views.py': "@app.route('/')\ndef home():\n    return 1\n" })).toEqual([]);
  });
  it('PHP, Python and Go', () => {
    expect(found({ 'a.php': "<?php\nfunction lonely_one() { return 1; }\nfinal class Lonely_Two {}\n", 'a.py': 'def lonely_three():\n    return 1\n', 'a.go': 'package a\n\nfunc lonelyFour() int { return 1 }\nfunc Exported() int { return 1 }\n' })).toEqual([
      'unused-name a.php:2', 'unused-name a.php:3', 'unused-name a.py:1', 'unused-name a.go:3',
    ]);
  });
});

describe('comments and catches', () => {
  it('code in a comment, never prose or an example', () => {
    const old = '// const a = load();\n// if (a.ready) {\n//   run(a);\n// }\n';
    expect(found({ 'src/x.ts': `const q = 1;\n${old}run(q);\n` })).toEqual(['commented-out-code src/x.ts:2']);
    expect(found({ 'src/x.ts': `const q = 1;\n/*\nconst a = load();\nrun(a);\nstop(a);\n*/\nrun(q);\n` })).toEqual(['commented-out-code src/x.ts:2']);
    expect(found({ 'src/x.ts': `// Example:\n${old}run(1);\n` })).toEqual([]);
    expect(found({ 'src/x.php': "<?php\n// 1. If already in the answer, keep it (WordPress did it)\n// 2. If in the request, use it (what the editor saves)\n// 3. Otherwise read it (a fallback)\nrun();\n" })).toEqual([]);
    expect(found({ 'src/x.ts': `/** ${old.replaceAll('//', ' *')} */\nrun(1);\n` })).toEqual([]);
  });
  it('a comment that says what the next line says, never a title or a reason', () => {
    expect(found({ 'src/x.ts': '// Update the user name\nupdateUserName(user, name);\n' })).toEqual(['comment-repeats-code src/x.ts:1']);
    expect(found({ 'src/x.ts': '// ---- user name ----\nupdateUserName(user);\n// The bank rounds user names down\nupdateUserName(user);\n' })).toEqual([]);
  });
  it('a catch that throws what it caught, never one that does something', () => {
    expect(found({ 'src/x.ts': 'try { run(); } catch (e) {\n  throw e;\n}\n', 'x.php': "<?php\ntry { run(); } catch (\\Exception $e) { throw $e; }\n" })).toEqual(['catch-only-rethrows src/x.ts:1', 'catch-only-rethrows x.php:2']);
    expect(found({ 'src/x.ts': 'try { run(); } catch (e) { log(e); throw e; }\ntry { run(); } catch (e) { throw e; } finally { stop(); }\n', 'x.php': "<?php\ntry { run(); } catch (A $e) { throw $e; } catch (\\Exception $e) { log($e); }\n" })).toEqual([]);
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
    const read = (f: string): string => `it('x', () => { expect(readFileSync(join(dir, '${f}'), 'utf8')).toContain('load'); });\n`;
    expect(t(read('used.ts'))).toEqual(['test-reads-source test/a.test.ts:1']);
    expect(t(read('written.ts'))).toEqual([]);
    expect(t(read('lib.rs'), { 'src/lib.rs': 'fn main() {}\n' })).toEqual([]);
  });
  it('that a deleted file is still deleted, never that a file the code removes is gone', () => {
    expect(t("it('x', () => { expect(existsSync('src/old/thing.ts')).toBe(false); });\n")).toEqual(['test-of-a-deletion test/a.test.ts:1']);
    expect(t("it('x', () => { expect(existsSync(join(tmp, 'thing.ts'))).toBe(false); });\n")).toEqual([]);
  });
  it('Python, Go, Rust and PHP', () => {
    expect(found({
      'tests/test_a.py': 'def test_loads():\n    load()\n\ndef test_checks():\n    assert load() == 1\n',
      'a_test.go': 'package a\n\nfunc TestLoads(t *testing.T) {\n\tload()\n}\n\nfunc TestChecks(t *testing.T) {\n\tif load() != 1 { t.Fatal("no") }\n}\n',
      'tests/a.rs': '#[test]\nfn loads() {\n    load();\n}\n\n#[test]\nfn checks() {\n    prop_assert_eq!(load(), 1);\n}\n',
      'tests/BTest.php': '<?php\nclass BTest extends TestCase {\n  public function test_loads() {\n    load();\n  }\n}\n',
    })).toEqual([
      'test-without-assertion tests/test_a.py:1', 'test-without-assertion a_test.go:3', 'test-without-assertion tests/a.rs:1', 'test-without-assertion tests/BTest.php:3',
    ]);
  });
});

describe('the whole', () => {
  it('fixtures, builds and generated files are data; five of one rule in a file, and how many there are', () => {
    expect(found({ 'test/fixtures/a.ts': 'function lonely() {}\n', 'dist/a.js': 'function lonely2() {}\n', 'src/api.generated.ts': 'function lonely3() {}\n' })).toEqual([]);
    const many = detectJunk([{ path: 'src/a.ts', text: Array.from({ length: 9 }, (_, i) => `function lonely${i}() {}`).join('\n') }], { published: () => false, partial: false });
    expect(many).toHaveLength(5);
    expect(many[0]?.message).toContain('(9 in this file; the first 5 are listed.)');
    expect(new Set(many.map((f) => `${f.severity} ${f.category} ${f.subcategory ?? ''} ${f.tool}`))).toEqual(new Set(['info quality junk guardian-junk']));
  });
  it('knows what is no text', () => {
    expect(['a.png', 'x/package-lock.json', 'b.woff2'].every((p) => RE_NOT_TEXT.test(p))).toBe(true);
    expect(['a.ts', 'package.json', 'b.md'].some((p) => RE_NOT_TEXT.test(p))).toBe(false);
  });
});
