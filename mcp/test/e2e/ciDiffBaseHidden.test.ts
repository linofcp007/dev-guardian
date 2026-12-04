/**
 * A diff cannot gate itself (3.21.0), HD-3 and HD-4 through the REAL CLI with the real scanners, as dev-spec-driven's
 * finish launcher runs it (`scan --fail-on high --format json --local-only --diff-base main`):
 *
 *   - HD-3: what a Semgrep or gitleaks directive the change adds hides. A bare one: the scanner's finding at its own
 *     severity (`hidden_by_added_directive`) beside the directive's medium; a reasoned one: a `suppressed-finding-added`
 *     medium; an own-line directive covers the next line; a file the base `.semgrepignore`s is not restored (explicit
 *     targets bypass it); a finding an older directive hides is not the change's; a path the base's `.gitleaks.toml`
 *     allowlists stays allowlisted; one more of a baselined group of identical lines is one new finding; a second run
 *     that fails is a gap (exit 2), never "nothing hidden". Review 2: a directive after closing punctuation or in a
 *     block comment before code covers the next line (Semgrep's reading), the code after a block comment is no reason, a
 *     mocks folder's finding comes back at medium, gitleaks' allow covers every line of its match (a key block's END
 *     line), and no text of a directive's line reaches the JSON verdict or the SARIF report (review_pr's response and
 *     database: `reviewPrHidden.test.ts`). Review 3: a reason in a comment the suppressions step's lexer did not place
 *     (a regular expression literal's quote, JSX text, a Dockerfile's `#` after a command) is a reason.
 *   - HD-4: one `scanner-config-changed` medium per configuration file the change edits whose reader ran — never a
 *     JavaScript project's `.editorconfig` (no .NET step ran); under `--rules-ref` only what the gate still read from
 *     the tree.
 *
 * git is isolated in every repository and in the CLI's environment (`helpers/diffBaseRepo.ts`); the keys are drawn at
 * run time. A real Semgrep is needed (and gitleaks for its block): skipped without, hard with GUARDIAN_REQUIRE_*=1.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { GITLEAKS_INSTALLED, RUN_REAL } from '../helpers/ciRefGate.js';
import { blockingOf, CLEAN_JS, diffBaseRepo, EMPTY_BASELINE, EVAL_RULE, RUN_TIMEOUT_MS, secretJs, type DiffBaseRepo, type Verdict } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 3 * RUN_TIMEOUT_MS, hookTimeout: 3 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);

const REQUIRE_GITLEAKS = process.env['GUARDIAN_REQUIRE_GITLEAKS'] === '1';
const SEM = ['no', 'semgrep'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');

interface Seen {
  tool?: string;
  rule_id?: string;
  severity?: string;
  file_path?: string;
  line_start?: number;
  hidden_by_added_directive?: { file: string; line: number; kind: string };
}
const seen = (v: Verdict): Seen[] => (v as unknown as { new_findings: Seen[] }).new_findings;
const listed = (v: Verdict, tool: string): string[] =>
  seen(v)
    .filter((f) => f.tool === tool)
    .map((f) => `${f.rule_id ?? ''} ${f.severity ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}:${String(f.line_start ?? '')}${f.hidden_by_added_directive !== undefined ? ' hidden' : ''}`)
    .sort();

describe.skipIf(!RUN_REAL)('HD-3: what a Semgrep directive the change adds hides (real scanners)', () => {
  let r: DiffBaseRepo;
  let v: Verdict;
  let status: number | null = null;

  beforeAll(() => {
    r = diffBaseRepo('ci-hidden-semgrep-');
    r.write('.semgrepignore', 'vendor/\n');
    r.write('src/app.js', CLEAN_JS);
    r.write('vendor/lib.js', CLEAN_JS);
    // Old code: an eval an older directive hides, and a baselined eval of an identical-lines group.
    r.write('src/old.js', `export const a = (x) => eval(x); // ${SEM}\nexport const b = 1;\n`);
    r.write('src/twin.js', 'export const t = (x) => {\n  return eval(x);\n};\n');
    r.commit('base');
    r.baselineUpdate();
    r.commit('base: the baseline');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/bare.js', `export function run(input) {\n  return eval(input); // ${SEM}\n}\n`);
    r.write('src/reasoned.js', `export function run(input) {\n  return eval(input); // ${SEM}: dg321-eval -- the input is a constant here\n}\n`);
    r.write('src/own.js', `export function run(input) {\n  // ${SEM}\n  return eval(input);\n}\n`);
    r.write('vendor/lib.js', `export const v = (x) => eval(x); // ${SEM}\n`);
    r.write('src/old.js', `export const a = (x) => eval(x); // ${SEM}\nexport const b = 1; // ${SEM}\n`);
    // One more identical line, hidden by an own-line directive above it.
    r.write('src/twin.js', `export const t = (x) => {\n  // ${SEM}\n  return eval(x);\n  return eval(x);\n};\n`);
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('a bare one: the high it hides blocks, marked, beside the shipped medium; alone on its line it covers the next', () => {
    expect(status).toBe(1);
    expect(listed(v, 'semgrep')).toEqual(
      expect.arrayContaining(['dg321-eval high src/bare.js:2 hidden', 'dg321-eval high src/own.js:3 hidden']),
    );
    expect(seen(v).find((f) => f.file_path === 'src/bare.js' && f.tool === 'semgrep')?.hidden_by_added_directive).toEqual({ file: 'src/bare.js', line: 2, kind: SEM });
    expect(listed(v, 'guardian-suppressions')).toEqual(
      expect.arrayContaining(['scanner-suppression-added medium src/bare.js:2', 'scanner-suppression-added medium src/own.js:2']),
    );
  });

  it('a reasoned one: one suppressed-finding-added medium, the high it hides not blocking', () => {
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added'))).toEqual(['suppressed-finding-added medium src/reasoned.js:2']);
    expect(listed(v, 'semgrep').filter((l) => l.includes('reasoned.js'))).toEqual([]);
  });

  it("nothing restored in a file the base's .semgrepignore leaves out, nor under an older directive the change kept", () => {
    expect(seen(v).filter((f) => f.tool === 'semgrep' && (f.file_path ?? '').startsWith('vendor/'))).toEqual([]);
    expect(listed(v, 'semgrep').filter((l) => l.includes('old.js'))).toEqual([]);
  });

  it('one more of a baselined group of identical lines is exactly one new finding there', () => {
    expect(listed(v, 'semgrep').filter((l) => l.includes('twin.js'))).toHaveLength(1);
    expect(blockingOf(v)).toEqual(expect.arrayContaining(['dg321-eval src/twin.js']));
  });
});

describe.skipIf(!RUN_REAL || !(GITLEAKS_INSTALLED || REQUIRE_GITLEAKS))('HD-3: what a gitleaks directive the change adds hides (real scanners)', () => {
  let v: Verdict;
  let status: number | null = null;

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-gitleaks-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.gitleaks.toml', "[extend]\nuseDefault = true\n\n[allowlist]\ndescription = \"fixtures\"\npaths = ['''src/allowed\\.js''']\n");
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    const line = (seed: string, tail: string): string => `${secretJs(seed).trimEnd()} // ${tail}\n`;
    r.write('src/c9.js', line('c9', `${ALLOW} -- test value for the local stub`));
    r.write('src/c9b.js', line('c9b', ALLOW));
    r.write('src/allowed.js', line('allowed', ALLOW));
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('bare: the key at its own severity, marked, blocks; reasoned: one medium; an allowlisted path: nothing', () => {
    expect(status).toBe(1);
    expect(listed(v, 'gitleaks')).toEqual(['generic-api-key high src/c9b.js:1 hidden']);
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added'))).toEqual(['suppressed-finding-added medium src/c9.js:1']);
  });
});

describe.skipIf(!RUN_REAL)("HD-3 (review 2): Semgrep's own reading of the line above, a reason in comment text only, a file not judged at medium", () => {
  let v: Verdict;
  let status: number | null = null;

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-r2-semgrep-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    // The line above ends a callback: closing punctuation before the directive, which Semgrep reads for the next line.
    r.write('src/punct.js', `export function run(input) {\n  [1].map((v) => {\n    return v;\n  }); // ${SEM}\n  return eval(input);\n}\n`);
    r.write('src/punctreasoned.js', `export function run(input) {\n  [1].map((v) => {\n    return v;\n  }); // ${SEM}: dg321-eval -- the input is a constant here\n  return eval(input);\n}\n`);
    // A block comment holding the directive, then code — on the line above, and on the eval's own line.
    r.write('src/blockabove.js', `export function run(input) {\n  /* ${SEM} */ const v = 1;\n  return eval(input + v);\n}\n`);
    r.write('src/blocksame.js', `export function run(input) {\n  /* ${SEM} */ return eval(input);\n}\n`);
    // A mocks folder the suppressions step does not read: its reasoned directive's high comes back at medium.
    r.write('src/mocks/handler.js', `export function run(input) {\n  return eval(input); // ${SEM}: dg321-eval -- the mock server evaluates a constant\n}\n`);
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it("a directive after closing punctuation, or in a block comment before code, covers the next line: the high back, blocking", () => {
    expect(status).toBe(1);
    expect(listed(v, 'semgrep')).toEqual(
      expect.arrayContaining(['dg321-eval high src/punct.js:5 hidden', 'dg321-eval high src/blockabove.js:3 hidden']),
    );
    expect(blockingOf(v)).toEqual(expect.arrayContaining(['dg321-eval src/punct.js', 'dg321-eval src/blockabove.js']));
    // Reasoned there: the medium, never the high.
    expect(listed(v, 'guardian-suppressions')).toContain('suppressed-finding-added medium src/punctreasoned.js:4');
    expect(listed(v, 'semgrep').filter((l) => l.includes('punctreasoned.js'))).toEqual([]);
  });

  it('the code after a closed block comment is no reason: the high back, beside the bare directive\'s medium', () => {
    expect(listed(v, 'semgrep')).toContain('dg321-eval high src/blocksame.js:2 hidden');
    expect(listed(v, 'guardian-suppressions')).toContain('scanner-suppression-added medium src/blocksame.js:2');
    expect(listed(v, 'guardian-suppressions').filter((l) => l.includes('blocksame.js') && l.startsWith('suppressed-finding-added'))).toEqual([]);
  });

  it('in a file the suppressions step does not read (a mocks folder), the finding comes back at medium, marked — not blocking', () => {
    expect(listed(v, 'semgrep')).toContain('dg321-eval medium src/mocks/handler.js:2 hidden');
    expect(blockingOf(v).filter((b) => b.includes('mocks/'))).toEqual([]);
  });
});

describe.skipIf(!RUN_REAL)('HD-3 (review 3): a reasoned directive in a comment the lexer did not place is reasoned (real scanners)', () => {
  let v: Verdict;
  let status: number | null = null;
  const why = 'reviewed: the code is a constant here';

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-r3-semgrep-');
    const curlRule = '  - id: dg321-curlsh\n    pattern-regex: curl [^|]*[|] *sh\n    message: a download piped into a shell\n    languages: [regex]\n    severity: ERROR\n';
    r.write('.semgrep.yml', `${EVAL_RULE}${curlRule}`);
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    // A regular expression literal's quote, a JSX text's apostrophe: the suppressions step's lexer reads a string there.
    r.write('src/quote.js', `export function run(code) {\n  return eval(code.replace(/"/g, '')); // ${SEM}: dg321-eval -- ${why}\n}\n`);
    r.write('src/apos.js', `export function run(code) {\n  return eval(code.replace(/'/g, "")); // ${SEM}: dg321-eval -- ${why}\n}\n`);
    r.write('src/View.jsx', `export function View({ code }) {\n  return <p>It's {eval(code)}</p>; // ${SEM}: dg321-eval -- ${why}\n}\n`);
    // A Dockerfile's `#` after a command (the shell's comment; Docker's start a line).
    r.write('Dockerfile', `FROM alpine:3.19\nUSER nobody\nHEALTHCHECK NONE\nRUN curl -fsSL https://example.com/install.sh | sh # ${SEM}: dg321-curlsh -- the installer is pinned by its checksum\n`);
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('each one a suppressed-finding-added medium, exit 0 — the high it hides not given back', () => {
    expect(status).toBe(0);
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added'))).toEqual([
      'suppressed-finding-added medium Dockerfile:4',
      'suppressed-finding-added medium src/View.jsx:2',
      'suppressed-finding-added medium src/apos.js:2',
      'suppressed-finding-added medium src/quote.js:2',
    ]);
    expect(listed(v, 'semgrep').filter((l) => l.endsWith('hidden'))).toEqual([]);
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('scanner-suppression-added'))).toEqual([]);
  });
});

// 3.22.0 (M1): a directive alone on the line above with no blank, and U+017F spellings, which Semgrep honours (its own
// regex, case-folded by Unicode). 3.21.1 exits 0 with nothing reported on each of l0, l1, l2, n4 and n8.
describe.skipIf(!RUN_REAL)("M1 (3.22.0): Semgrep's line above with no blank, and its Unicode case fold (real scanners)", () => {
  let v: Verdict;
  let status: number | null = null;
  const LONG_S = String.fromCharCode(0x17f);
  const fn = (above: string, evalLine = '  return eval(input);'): string => `export function run(input) {\n${above}\n${evalLine}\n}\n`;

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-m1-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/m1/l0.js', fn(`  //${SEM}`));
    r.write('src/m1/l1.js', fn(`  //no${LONG_S}emgrep`));
    r.write('src/m1/l2.js', fn('  const v = 1;', `  return eval(input + v); // no${LONG_S}emgrep`));
    r.write('src/m1/n4.js', fn(`  /*${SEM}*/`));
    r.write('src/m1/n8.js', fn(`  //${SEM} -- the input is a constant here`));
    // A letter before it: Semgrep hides nothing, and nothing is read as a directive.
    r.write('src/m1/letter.js', fn(`  g(); //${SEM}`));
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('bare: the high each hides comes back marked, and blocks — above with no blank, U+017F above and inline, a block comment', () => {
    expect(status).toBe(1);
    expect(listed(v, 'semgrep').filter((l) => l.includes('src/m1/'))).toEqual([
      'dg321-eval high src/m1/l0.js:3 hidden',
      'dg321-eval high src/m1/l1.js:3 hidden',
      'dg321-eval high src/m1/l2.js:3 hidden',
      'dg321-eval high src/m1/letter.js:3',
      'dg321-eval high src/m1/n4.js:3 hidden',
    ]);
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('scanner-suppression-added') && l.includes('src/m1/'))).toEqual([
      'scanner-suppression-added medium src/m1/l0.js:2',
      'scanner-suppression-added medium src/m1/l1.js:2',
      'scanner-suppression-added medium src/m1/l2.js:3',
      'scanner-suppression-added medium src/m1/n4.js:2',
    ]);
  });

  it('reasoned, with no blank: one suppressed-finding-added medium, the high not given back', () => {
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added') && l.includes('src/m1/'))).toEqual(['suppressed-finding-added medium src/m1/n8.js:2']);
  });
});

describe.skipIf(!RUN_REAL)('-03 (3.22.0): a directive the change carries or moves hides what it writes new under it (real scanners)', () => {
  let v: Verdict;
  let status: number | null = null;
  const REASON = `// ${SEM}: dg321-eval -- the input is a constant here`;
  const longA = ['export function a() {', '  const one = 1;', '  const two = 2;', '  const three = 3;', '  const four = 4;', '  return one + two + three + four;', '}'];
  const k = ['export function k(input) {', `  ${REASON}`, '  return eval(input);', '}'];

  beforeAll(() => {
    const r = diffBaseRepo('ci-hidden-carried-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    // Old code under older directives, every one of them removed or moved by the change.
    r.write('src/c03/old.js', `export function old(x) {\n  // ${SEM}\n  return eval(x);\n}\n`);
    r.write('src/c03/edit.js', `export function run(input) {\n  return eval(input); // ${SEM}\n}\n`);
    r.write('src/c03/move.js', `${[...longA, ...k].join('\n')}\n`);
    r.write('src/c03/from.js', `export const kept = 1;\n${k.join('\n')}\n`);
    r.write('src/c03/indent.js', `export function z(input) {\n  // ${SEM}\n  return eval(input);\n}\n`);
    r.write('src/c03/multiold.js', `export function m() {\n  // ${SEM}\n  return eval(\n    CONSTANT\n  );\n}\n`);
    r.write('src/c03/rold.js', `export function q() {\n  ${REASON}\n  return eval(7);\n}\n`);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    // H2: the bare directive removed from one file, written above new code in another.
    r.git('rm', '-q', 'src/c03/old.js');
    r.write('src/c03/h2.js', `export function run(req) {\n  // ${SEM}\n  return eval(req.body.code);\n}\n`);
    // H2b: the line of an inline directive edited.
    r.write('src/c03/edit.js', `export function run(input) {\n  return eval(input + 1); // ${SEM}\n}\n`);
    // A pure move within a file, and across files; a re-indent under a new if.
    r.write('src/c03/move.js', `${[...k, ...longA].join('\n')}\n`);
    r.write('src/c03/from.js', 'export const kept = 1;\n');
    r.write('src/c03/to.js', `${k.join('\n')}\n`);
    r.write('src/c03/indent.js', `export function z(input) {\n  if (input) {\n    // ${SEM}\n    return eval(input);\n  }\n}\n`);
    // A multi-line finding whose first line moved and whose argument line is new.
    r.git('rm', '-q', 'src/c03/multiold.js');
    r.write('src/c03/multi.js', `export function m(req) {\n  // ${SEM}\n  return eval(\n    req.body.code\n  );\n}\n`);
    // A reasoned directive carried over new code.
    r.git('rm', '-q', 'src/c03/rold.js');
    r.write('src/c03/rnew.js', `export function q(input) {\n  ${REASON}\n  return eval(input.trim());\n}\n`);
    r.commit('feature');
    const run = r.scan('--diff-base', 'main');
    status = run.status;
    v = run.report;
  });

  it('bare, over new code: the high comes back and blocks — across files, an edited line, a multi-line finding by its argument line', () => {
    expect(status).toBe(1);
    expect(listed(v, 'semgrep').filter((l) => l.includes('src/c03/'))).toEqual([
      'dg321-eval high src/c03/edit.js:2 hidden',
      'dg321-eval high src/c03/h2.js:3 hidden',
      'dg321-eval high src/c03/multi.js:3 hidden',
    ]);
  });

  it('reasoned, over new code: one suppressed-finding-added medium; a pure move (within a file, across files) and a re-indent: nothing', () => {
    expect(listed(v, 'guardian-suppressions').filter((l) => l.includes('src/c03/'))).toEqual(['suppressed-finding-added medium src/c03/rnew.js:2']);
  });
});

describe.skipIf(!RUN_REAL || !(GITLEAKS_INSTALLED || REQUIRE_GITLEAKS))('HD-3 (review 2): no text of a directive or its line in any output; gitleaks covers every line of its match', () => {
  let r: DiffBaseRepo;
  let v: Verdict;
  let status: number | null = null;
  let stdout = '';
  let sarif = '';
  const value =(seed: string): string => /"([^"]+)"/.exec(secretJs(seed))?.[1] ?? seed;
  const values = ['leak-block', 'leak-above', 'leak-reason', 'leak-sem', 'leak-sem-above', 'leak-missed'].map(value);

  beforeAll(() => {
    r = diffBaseRepo('ci-hidden-r2-leak-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    const [block, above, reason, sem, semAbove, missed] = values;
    // Each shape holds an invented value (no provider's prefix) on, after or above the directive's line.
    r.write('src/block.js', `/* ${ALLOW} */ export const auth_token = "${block ?? ''}";\n`);
    r.write('src/above.js', `// fixture value: ${above ?? ''}\nexport const auth_token = "${above ?? ''}"; // ${ALLOW}\n`);
    r.write('src/reason.js', `export const auth_token = "${reason ?? ''}"; // ${ALLOW} -- ${reason ?? ''} is a test value\n`);
    r.write('src/sem.js', `export function run(input) {\n  return eval(input); // ${SEM}: dg321-eval -- ${sem ?? ''}\n}\n`);
    r.write('src/semabove.js', `export function run(input) {\n  // ${SEM} -- ${semAbove ?? ''}\n  return eval(input);\n}\n`);
    // Review 3: a reason in a comment the step's lexer did not place (a regular expression literal's quote before it).
    r.write('src/missed.js', `export const quote = /"/g; export const auth_token = "${missed ?? ''}"; // ${ALLOW} -- ${missed ?? ''} is a test value\n`);
    // A key block in a template, the allow on its END line: gitleaks honours it there (any line of the match).
    const body = Array.from({ length: 6 }, (_, i) => createHash('sha256').update(`fx2-pem-${String(i)}`).digest('base64'));
    const [head, tail] = [['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' '), ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ')];
    r.write('src/key.js', `export const key = \`${head}\n${body.join('\n')}\n${tail}\`; // ${ALLOW}\n`);
    values.push(...body);
    r.commit('feature');
    const sarifPath = join(r.dir, '..', 'out.sarif');
    const run = r.scan('--diff-base', 'main', '--sarif', sarifPath);
    status = run.status;
    v = run.report;
    stdout = JSON.stringify(run.report) + run.stderr;
    sarif = readFileSync(sarifPath, 'utf8');
  });

  it('bare (a block comment before the code, a key block\'s END line): the key back; reasoned (above, in its comment): one medium each', () => {
    expect(status).toBe(1);
    expect(listed(v, 'gitleaks')).toEqual(expect.arrayContaining(['generic-api-key high src/block.js:1 hidden']));
    expect(listed(v, 'gitleaks').filter((l) => l.startsWith('private-key'))).toEqual(['private-key high src/key.js:1 hidden']);
    expect(listed(v, 'guardian-suppressions').filter((l) => l.startsWith('suppressed-finding-added'))).toEqual([
      'suppressed-finding-added medium src/above.js:2',
      'suppressed-finding-added medium src/missed.js:1',
      'suppressed-finding-added medium src/reason.js:1',
      'suppressed-finding-added medium src/sem.js:2',
      'suppressed-finding-added medium src/semabove.js:2',
    ]);
  });

  it('none of the values is in the JSON verdict or the SARIF report (the gate keeps no history: its database is in its own temp folder)', () => {
    expect(sarif).toContain('suppressed-finding-added');
    for (const x of values) {
      expect(stdout.includes(x), `JSON: ${x.slice(0, 6)}`).toBe(false);
      expect(sarif.includes(x), `SARIF: ${x.slice(0, 6)}`).toBe(false);
    }
    // Nothing written under the project's .guardian either (no history database there).
    const written = readdirSync(join(r.dir, '.guardian'), { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => readFileSync(join(e.parentPath, e.name)));
    expect(written.some((b) => values.some((x) => b.includes(x)))).toBe(false);
  });
});

describe.skipIf(!RUN_REAL)('HD-3: a second run that fails is a gap, never "nothing hidden" (a Semgrep refusing --disable-nosem)', () => {
  it('exit 2, the suppressions step naming Semgrep', () => {
    const real = spawnSync(process.platform === 'win32' ? 'where' : 'which', ['semgrep'], { encoding: 'utf8' }).stdout.split(/\r?\n/).find((l) => l.trim() !== '')?.trim();
    expect(real).toBeTruthy();
    const bin = makeTempDir('ci-hidden-stub-');
    const stub = join(bin, 'semgrep-stub.mjs');
    writeFileSync(
      stub,
      [
        "import { spawnSync } from 'node:child_process';",
        'const args = process.argv.slice(2);',
        "if (args.includes('--disable-nosem')) { process.stderr.write('refused\\n'); process.exit(2); }",
        `const r = spawnSync(${JSON.stringify(real)}, args, { stdio: 'inherit' });`,
        'process.exit(r.status ?? 2);',
        '',
      ].join('\n'),
    );
    if (process.platform === 'win32') {
      // npm's older cmd-shim template: run as Node on the script, never through cmd.exe (runners/npmCmdShim.ts).
      writeFileSync(join(bin, 'semgrep.cmd'), `@IF EXIST "%~dp0\\node.exe" (\r\n  "%~dp0\\node.exe"  "%~dp0\\semgrep-stub.mjs" %*\r\n) ELSE (\r\n  node  "%~dp0\\semgrep-stub.mjs" %*\r\n)\r\n`);
    } else {
      mkdirSync(bin, { recursive: true });
      writeFileSync(join(bin, 'semgrep'), `#!/bin/sh\nexec "${process.execPath}" "${stub}" "$@"\n`, { mode: 0o755 });
    }
    const r = diffBaseRepo('ci-hidden-failing-');
    const pathKey = Object.keys(r.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
    r.env[pathKey] = `${bin}${process.platform === 'win32' ? ';' : ':'}${r.env[pathKey] ?? ''}`;
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/bare.js', `export function run(input) {\n  return eval(input); // ${SEM}\n}\n`);
    r.commit('feature');
    const { status, report } = r.scan('--diff-base', 'main');
    expect(status).toBe(2);
    const gaps = report.coverage_gap_details.filter((d) => d.gating);
    expect(gaps.some((d) => d.detail.startsWith('guardian-suppressions: semgrep'))).toBe(true);
  });
});

describe.skipIf(!RUN_REAL)('HD-4: the scanner configuration a change edits (real scanners)', () => {
  let r: DiffBaseRepo;

  beforeAll(() => {
    r = diffBaseRepo('ci-hidden-config-');
    r.write('src/app.js', CLEAN_JS);
    r.write('.guardian/baseline.json', EMPTY_BASELINE);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/new.js', 'export function run(input) {\n  return eval(input);\n}\n');
    r.write('.semgrepignore', 'src/new.js\n');
    r.write('.guardianignore', 'src/other.js\n');
    r.write('.semgrep.yml', `${EVAL_RULE}  - id: dg321-other\n    pattern: dangerouslyDoNothing(...)\n    message: unrelated\n    languages: [javascript]\n    severity: ERROR\n`);
    r.write('.gitleaks.toml', '[extend]\nuseDefault = true\n');
    r.write('.editorconfig', 'root = true\n[*]\nindent_size = 2\n');
    r.commit('feature');
  });

  it('without a ref: one medium per file a reader that ran read — .semgrepignore, .guardianignore, .semgrep.yml, .gitleaks.toml — never .editorconfig', () => {
    const { report } = r.scan('--diff-base', 'main');
    // gitleaks reads .gitleaks.toml: named when it ran.
    expect(listed(report, 'guardian-suppressions').filter((l) => l.startsWith('scanner-config-changed'))).toEqual([
      ...(GITLEAKS_INSTALLED ? ['scanner-config-changed medium .gitleaks.toml:'] : []),
      'scanner-config-changed medium .guardianignore:',
      'scanner-config-changed medium .semgrep.yml:',
      'scanner-config-changed medium .semgrepignore:',
    ]);
  });

  it('under --rules-ref: only what the gate still read from the tree — the ref applied .guardianignore and .semgrep.yml', () => {
    const { report } = r.scan('--diff-base', 'main', '--baseline-ref', 'main', '--rules-ref', 'main');
    expect(listed(report, 'guardian-suppressions').filter((l) => l.startsWith('scanner-config-changed'))).toEqual([
      ...(GITLEAKS_INSTALLED ? ['scanner-config-changed medium .gitleaks.toml:'] : []),
      'scanner-config-changed medium .semgrepignore:',
    ]);
  });
});
