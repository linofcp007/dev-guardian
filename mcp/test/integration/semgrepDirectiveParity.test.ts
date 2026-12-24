/**
 * M1 (3.22.0): the parity row — the suppressions pass's reading of Semgrep's directive held to Semgrep's own verdict.
 *
 * One fixture of every shape the round measured (the designer's 25 of `semgrep-nosem.mjs`, the critic's 27 of
 * `m1-hostile.mjs`, and the round's own: a form only the line above honours, on the finding's own line), one finding a
 * file, committed as a change in a real repository (git isolated, `inIsolatedRepo`). The pass's hand-off is the real
 * one (`runSuppressionCheck`: the `-G` listing, the pieces reading, the merge), and Semgrep runs once, normally, with
 * `--sarif`: its report lists every result a directive hid with `suppressions` — a test oracle only, never read at run
 * time (Semgrep's own verdict at run time would be a second reader of a second format; the backlog).
 *
 * Per finding, both ways: the hand-off's directives cover it (`hiddenByDirective.ts#hiddenFindings`, the finding the
 * only one beyond a run without it) exactly when Semgrep hid it. One known louder category is pinned by name, not
 * skipped: a directive naming only another rule (dg reads no rule names of Semgrep's directive — its own medium for
 * the directive stays, and nothing is restored, as the normal run reports that finding). A later Semgrep that reads a
 * shape otherwise fails this row (dg pins no Semgrep).
 *
 * Real Semgrep: skipped where none is installed, a failure under `GUARDIAN_REQUIRE_SEMGREP=1`.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { runSuppressionCheck } from '../../src/testintegrity/gitChanges.js';
import { hiddenFindings } from '../../src/testintegrity/hiddenByDirective.js';
import type { DirectiveHandOff } from '../../src/testintegrity/suppressions.js';
import type { Finding } from '../../src/types.js';
import { inIsolatedRepo } from '../helpers/attributeRepos.js';
import { runSemgrep, semgrepAvailable } from '../helpers/semgrep.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 180_000 });
afterAll(cleanupTempDirs);

const RUN = process.env['GUARDIAN_REQUIRE_SEMGREP'] === '1' || semgrepAvailable();

const D = ['no', 'sem'].join('');
const TAB = String.fromCharCode(9);
const CR = String.fromCharCode(13);
const LS = String.fromCharCode(0x2028);
const NEL = String.fromCharCode(0x85);
const NBSP = String.fromCharCode(0xa0);
const ZWSP = String.fromCharCode(0x200b);
const LONG_S = String.fromCharCode(0x17f);
const KELVIN = String.fromCharCode(0x212a);
const BOM = String.fromCharCode(0xfeff);
const FF = String.fromCharCode(12);

const RULES = [
  'rules:',
  '  - id: r-eval',
  '    languages: [javascript]',
  '    severity: ERROR',
  '    message: eval',
  '    pattern: eval($X)',
  '  - id: r-py-eval',
  '    languages: [python]',
  '    severity: ERROR',
  '    message: eval',
  '    pattern: eval($X)',
  '  - id: r-multi',
  '    languages: [javascript]',
  '    severity: ERROR',
  '    message: multi',
  '    pattern: |',
  '      run(',
  '        $A,',
  '        $B)',
  '',
].join('\n');

/** A JavaScript file whose one finding is `evalLine` (its line 3), `above` on the line before it. */
const js = (above: string, evalLine = '  return eval(i);'): [string, string] => ['js', ['export function f(i) {', above, evalLine, '}', ''].join('\n')];
const lines = (ext: string, ls: readonly string[], sep = '\n'): [string, string] => [ext, ls.join(sep)];

/** Shape name → [extension, text]: each file holds one finding. */
const SHAPES: Record<string, [string, string]> = {
  // The designer's 25 (semgrep-nosem.mjs).
  P01_blank_above: js(`  // ${D}grep`),
  P02_noblank_above: js(`  //${D}grep`),
  P03_col0_bare: js(`${D}grep`),
  P04_block_noblank: js(`  /*${D}grep*/`),
  P05_tab_after_slashes: js(`  //${TAB}${D}grep`),
  P06_upper_short: js(`  //${D.toUpperCase()}`),
  P07_names_other_rule: js(`  //${D}grep: other-rule`),
  P08_names_this_rule: js(`  //${D}grep: r-eval`),
  P09_identifier_namesake: lines('js', ['export function f(i) {', '  const o = {', `    ${D}anticValidation: true,`, '    x: eval(i),', '  };', '  return o;', '}', '']),
  P10_string_stmt: js(`  "${D}grep";`),
  P11_punct_then: lines('js', ['export function f(i) {', '  g(() => {', `  });//${D}grep`, '  return eval(i);', '}', '']),
  P12_code_then: js(`  g(); //${D}grep`),
  P13_reasoned_noblank: js(`  //${D}grep -- it is a constant`),
  P14_tab_led_col0: js(`${TAB}${D}grep`),
  P15_star_gutter: lines('js', ['export function f(i) {', '  /*', `   *${D}grep */`, '  return eval(i);', '}', '']),
  P16_two_above: lines('js', ['export function f(i) {', `  //${D}grep`, '', '  return eval(i);', '}', '']),
  I01_inline_blank: js('  // nothing here', `  return eval(i); // ${D}grep`),
  I02_inline_noblank: js('  // nothing here', `  return eval(i); //${D}grep`),
  I03_inline_tab: js('  // nothing here', `  return eval(i); //${TAB}${D}grep`),
  I04_inline_string_namesake: js('  // nothing here', `  return eval(i) + " ${D}antic";`),
  I05_inline_upper: js('  // nothing here', '  return eval(i); // NoSemGrep'),
  M01_multi_above_first: lines('js', ['export function f(a, b) {', `  //${D}grep`, '  run(', '    a,', '    b);', '}', '']),
  M02_multi_on_last: lines('js', ['export function f(a, b) {', '  run(', '    a,', `    b); // ${D}grep`, '}', '']),
  Y01_py_hash_noblank: lines('py', ['def f(i):', `    #${D}grep`, '    return eval(i)', '']),
  Y02_py_identifier: lines('py', ['def f(i):', `    ${D}grep_flag = 1`, '    return eval(i)', '']),
  // The critic's 27 (m1-hostile.mjs); its control is P02.
  U01_longs_above: js(`  //no${LONG_S}emgrep`),
  U02_longs_upper_short: js(`  //NO${LONG_S}EM`),
  U03_longs_inline: js('  // nothing', `  return eval(i); // no${LONG_S}emgrep`),
  U04_nbsp_above: js(`  //${NBSP}${D}grep`),
  U05_zwsp_above: js(`  //${ZWSP}${D}grep`),
  U06_zwsp_inside: js(`  //${D}${ZWSP}grep`),
  U07_bom_line1: lines('js', [`${BOM}//${D}grep`, 'eval(globalThis.x);', '']),
  U08_kelvin_before: js(`  ${KELVIN}//${D}grep`),
  U09_nonascii_letter_before: js(`  ${String.fromCharCode(0xe9)}//${D}grep`),
  CR1_lonecr_in_line_above: js(`  g();${CR}//${D}grep`),
  CR2_lonecr_noblank_same_line: lines('js', ['export function f(i) {', `  //${D}grep${CR}  return eval(i);`, '}', '']),
  CR3_lonecr_blank_same_line: lines('js', ['export function f(i) {', `  // ${D}grep${CR}  return eval(i);`, '}', '']),
  CR4_lonecr_file: lines('js', ['export function f(i) {', '  g();', `  //${D}grep`, '  return eval(i);', '}', ''], CR),
  CR5_crlf_file: lines('js', ['export function f(i) {', `  //${D}grep`, '  return eval(i);', '}', ''], '\r\n'),
  CR6_crlf_names: lines('js', ['export function f(i) {', `  //${D}grep: r-eval`, '  return eval(i);', '}', ''], '\r\n'),
  LS1_u2028_same_line: lines('js', ['export function f(i) {', `  //${D}grep${LS}  return eval(i);`, '}', '']),
  LS2_u2028_in_line_above: js(`  g();${LS}//${D}grep`),
  LS3_u2028_blank_same_line: lines('js', ['export function f(i) {', `  // ${D}grep${LS}  return eval(i);`, '}', '']),
  NEL_in_line_above: js(`  g();${NEL}//${D}grep`),
  FF_above: js(`${FF}//${D}grep`),
  N01_space_before_colon: js(`  //${D}grep : r-other`),
  N02_eq_other: js(`  //${D}grep=r-other`),
  N03_reason_word_is_rule: js(`  //${D}grep: r-other -- r-eval`),
  N04_two_directives_above: js(`  //${D}grep -- unlike ${D}grep: r-other`),
  T01_template_line: lines('js', ['export function f(i) {', '  const t = `', `  ${D}grep\`;`, '  return eval(i) + t;', '}', '']),
  Y03_py_longs: lines('py', ['def f(i):', `    #no${LONG_S}emgrep`, '    return eval(i)', '']),
  // The round's own: the line-above form on the finding's own line (Semgrep reads it for the next line only), the same
  // with a finding on the next git line (Semgrep's line above is the whole \n line, a lone CR in it), and U+017F
  // before the directive (it folds to a letter: no directive there, as with the Kelvin sign).
  R01_above_form_on_finding_line: js('  // nothing', `  /*${D}grep*/ return eval(i);`),
  R02_lonecr_line_then_finding: js(`  //${D}grep${CR}  g();`),
  R03_longs_before: js(`  ${LONG_S}//${D}grep`),
};

/** dg reads no rule names of Semgrep's directive: a directive naming only another rule covers, Semgrep honours it not. */
const NAMES_ANOTHER_RULE = ['N02_eq_other', 'N03_reason_word_is_rule', 'P07_names_other_rule'];

interface SarifResult {
  ruleId?: string;
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number; endLine?: number } } }>;
  suppressions?: unknown[];
}

const shapeOf = (path: string): string => path.replace(/^src\//, '').replace(/\.(js|py)$/, '');

describe.skipIf(!RUN)("M1 (3.22.0): the pass's reading of Semgrep's directive against Semgrep's own verdict (real Semgrep)", () => {
  it('every finding Semgrep hides is covered by a directive the pass hands on, and every one it covers Semgrep hides', async () => {
    let dir = '';
    const handOff = await inIsolatedRepo(async (row) => {
      dir = row.dir;
      row.put('src/keep.js', 'export const k = 1;\n');
      row.branch();
      for (const [name, [ext, text]] of Object.entries(SHAPES)) row.put(`src/${name}.${ext}`, text);
      row.sh('add', '-A');
      const r = await runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
      return r?.handOff;
    });
    expect(handOff).toBeDefined();
    const h = handOff as DirectiveHandOff;
    expect(h.notJudged).toEqual([]);

    const config = join(makeTempDir('semgrep-parity-'), 'r.yml');
    writeFileSync(config, RULES);
    const out = join(makeTempDir('semgrep-parity-out-'), 'report.sarif');
    // UTF-8 mode, as every run of dev-guardian's: the report holds the shapes' own letters, and Windows' code page cannot write U+017F.
    const run = runSemgrep(['scan', '--config', config, '--sarif', '--output', out, '--metrics=off', '--disable-version-check', '--quiet', 'src'], {
      cwd: dir,
      env: { PYTHONUTF8: '1' },
    });
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    const sarif = JSON.parse(readFileSync(out, 'utf8')) as { runs: Array<{ results: SarifResult[] }> };
    const results = sarif.runs.flatMap((r) => r.results);

    const all: Finding[] = results.map((r, i) => {
      const loc = r.locations?.[0]?.physicalLocation;
      const first = loc?.region?.startLine ?? 0;
      return {
        fingerprint: `f${String(i)}`,
        tool: 'semgrep',
        rule_id: r.ruleId ?? '',
        severity: 'high',
        category: 'security',
        title: r.ruleId ?? '',
        file_path: (loc?.artifactLocation?.uri ?? '').replace(/\\/g, '/'),
        line_start: first,
        line_end: loc?.region?.endLine ?? first,
        fix_available: false,
      };
    });
    // Every shape parsed and gave its one finding.
    expect([...new Set(all.map((f) => shapeOf(f.file_path ?? '')))].sort()).toEqual(Object.keys(SHAPES).sort());
    expect(all.length).toBe(Object.keys(SHAPES).length);

    const rows = all.map((f, i) => {
      const { restored, reasoned } = hiddenFindings(h, 'semgrep', all.filter((_, j) => j !== i), all);
      return { shape: shapeOf(f.file_path ?? ''), semgrepHides: (results[i]?.suppressions ?? []).length > 0, dgCovers: restored.length + reasoned.length === 1 };
    });
    const table = rows.map((r) => `${r.shape} semgrep=${String(r.semgrepHides)} dg=${String(r.dgCovers)}`).join('\n');
    // Direction 1: every finding Semgrep hides, the pass's directives cover.
    expect(rows.filter((r) => r.semgrepHides && !r.dgCovers).map((r) => r.shape), table).toEqual([]);
    // Direction 2: every finding they cover, Semgrep hides — but for a directive naming only another rule (pinned).
    expect(rows.filter((r) => r.dgCovers && !r.semgrepHides).map((r) => r.shape).sort(), table).toEqual(NAMES_ANOTHER_RULE);
    // The oracle's own count: the shapes Semgrep 1.182 hides (19 of the designer's 25, measured).
    expect(rows.filter((r) => r.semgrepHides).length, table).toBeGreaterThanOrEqual(19);
  });
});
