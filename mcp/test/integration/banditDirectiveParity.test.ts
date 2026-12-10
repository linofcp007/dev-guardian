/**
 * 3.22.0 review 1 (DGHD-02 / -03): the parity row for Bandit — the suppressions pass's reading of `# nosec` held to
 * Bandit's own verdict, as `semgrepDirectiveParity.test.ts` holds Semgrep's.
 *
 * One fixture of every shape review 1 measured (its `bandit-shapes.mjs` b00–b17 and `bandit-gate.mjs`' b12b: Python's
 * blanks after `#` — NBSP, form feed, vertical tab, U+3000, U+2003, U+001C, and review 2's U+001D to U+001F —, a
 * `#…nosec` later in a comment, a second `#`, a `# nosec` on line 1 over a bidi character — B613, a check of the whole
 * file —, a lone CR, a comment inside a Python 3.12 f-string field, a same-quote f-string, a function's and an except
 * block's body, a call's middle line), and files that declare another encoding than UTF-8 (the `e` shapes, 3.23.0: the
 * word anywhere on a line there), committed as a change in a real repository (git isolated, `inIsolatedRepo`). The
 * pass's hand-off is the real one (`runSuppressionCheck`), and Bandit runs twice over the files (`banditOnFiles`, as the gate runs it): normally and with
 * `--ignore-nosec`. A finding of the second run the first did not report is one Bandit hid.
 *
 * Per finding, both ways: the hand-off's directives cover it (`hiddenByDirective.ts#hiddenFindings`, the finding the
 * only one beyond a run without it) exactly when Bandit hid it. The louder shapes are pinned by name, not skipped: a
 * `#nosec` in a string (the pass reads it anywhere on a line its comment reading finds none on — uncertain is louder),
 * the word in a string of a file that declares another encoding (3.23.0), and a `# nosec` naming only another test (the
 * pass reads no test ids of Bandit's directive: its own medium for the directive stays). A later Bandit that reads a shape otherwise fails this row (dg pins no Bandit).
 *
 * Where Bandit runs on a Python before 3.12 (bookworm's 3.11), the two f-string shapes (a comment in a field, the same
 * quote in a field) are syntax errors to it: no finding either way, measured; the hand-off still names their directives
 * (asserted apart). Real Bandit: skipped where none is installed, a failure under `GUARDIAN_REQUIRE_BANDIT=1`.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { banditOnFiles } from '../../src/runners/fileBatchScan.js';
import { banditParser } from '../../src/runners/scannerParsers/bandit.js';
import { runSuppressionCheck } from '../../src/testintegrity/gitChanges.js';
import { hiddenFindings } from '../../src/testintegrity/hiddenByDirective.js';
import type { DirectiveHandOff } from '../../src/testintegrity/suppressions.js';
import type { Finding } from '../../src/types.js';
import { inIsolatedRepo } from '../helpers/attributeRepos.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

const BANDIT_INSTALLED = await isInstalled('bandit');
if (!BANDIT_INSTALLED && process.env['GUARDIAN_REQUIRE_BANDIT'] === '1') {
  throw new Error('GUARDIAN_REQUIRE_BANDIT=1 but Bandit is not installed');
}

const C = (n: number): string => String.fromCharCode(n);
const NS = ['no', 'sec'].join('');
const CALL = 'subprocess.call(cmd, shell=True)';
/** A module whose one B602 is `return <call><tail>` on its line 5 (B404 on line 1). */
const call = (tail: string, line = `    return ${CALL}`): string => `import subprocess\n\n\ndef f(cmd):\n${line}${tail}\n`;
/** {@link call}'s module in a file that declares `encoding` (after `first`): the bytes `blank`, a blank of it, between the `#` and the word. */
const declared = (encoding: string, blank: readonly number[], first = ''): Buffer =>
  Buffer.concat([Buffer.from(`${first}# -*- coding: ${encoding} -*-\n${call('  #').trimEnd()}`), Buffer.from(blank), Buffer.from(`${NS}\n`)]);

/** Shape name → file content (review 1's `bandit-shapes.mjs` and `bandit-gate.mjs`, verbatim; 3.23.0's `e` shapes, bytes). */
const SHAPES: Record<string, string | Buffer> = {
  b00_control_bare: call(`  # ${NS}`),
  b01_nbsp: call(`  #${C(0xa0)}${NS}`),
  b02_formfeed: call(`  #${C(0x0c)}${NS}`),
  b03_vtab: call(`  #${C(0x0b)}${NS}`),
  b04_ideographic_space: call(`  #${C(0x3000)}${NS}`),
  b05_em_space: call(`  #${C(0x2003)}${NS}`),
  b06_file_sep_1c: call(`  #${C(0x1c)}${NS}`),
  b06b_group_sep_1d: call(`  #${C(0x1d)}${NS}`),
  b06c_record_sep_1e: call(`  #${C(0x1e)}${NS}`),
  b06d_unit_sep_1f: call(`  #${C(0x1f)}${NS}`),
  b07_text_then_nbsp: call(`  # see #${C(0xa0)}${NS}`),
  b08_tab_control: call(`  #${C(9)}${NS}`),
  b09_second_hash: call(`  # legacy,#${NS}`),
  b10_line1_bidi: `import os  # ${NS}\n\n\ndef f():\n    s = "abc${C(0x202e)}def"\n    return s\n`,
  b11_line1_bare_bidi: `# ${NS}\nimport os\n\n\ndef f():\n    s = "abc${C(0x202e)}def"\n    return s\n`,
  b12_lonecr_above: `import subprocess\rimport os\n\n\ndef f(cmd):\n    return ${CALL}  # ${NS}\n`,
  b12b_lonecr_nosec_below: `import subprocess\rimport os\n\ndef f(cmd):\n    return ${CALL}\n    # ${NS}\n`,
  b13_fstring_comment: `import subprocess\n\n\ndef f(cmd):\n    return subprocess.call(f"""{\n        cmd  # ${NS}\n    }""", shell=True)\n`,
  b14_fstring_samequote: `import subprocess\n\n\ndef f(cmd):\n    return subprocess.call(f"{'"'}" + cmd, shell=True)  # ${NS}\n`,
  b15_def_body_nosec: `def f(password="hunter2"):\n    x = 1\n    y = 2  # ${NS}\n    return x + y\n`,
  b16_multiline_mid: `import subprocess\n\n\ndef f(cmd):\n    return subprocess.call(\n        cmd,  # ${NS}\n        shell=True,\n    )\n`,
  b17_except_body: `def f():\n    try:\n        return 1\n    except Exception:  # ok\n        pass  # ${NS}\n`,
  // A file that declares another encoding (3.23.0): a blank of it before the word.
  e01_latin_1: declared('latin-1', [0xa0]),
  e04_gbk: declared('gbk', [0xa1, 0xa1]),
  e05_shift_jis: declared('shift_jis', [0x81, 0x40]),
  e06_cp437: declared('cp437', [0xff]),
  // Declared on line 2.
  e07_line2_iso_8859_15: declared('iso-8859-15', [0xa0], '#!/usr/bin/env python3\n'),
  // Blanks whose bytes are all ASCII: the second one's end in a letter.
  e08_utf_7: declared('utf-7', [0x2b, 0x41, 0x4b, 0x41, 0x2d]),
  e09_iso2022_jp: declared('iso2022_jp', [0x1b, 0x24, 0x42, 0x21, 0x21, 0x1b, 0x28, 0x42]),
  // The louder ones, pinned below.
  L01_string_only: call('', `    return subprocess.call(cmd + "#${NS}", shell=True)`),
  L02_names_another_test: call(`  # ${NS} B404`),
  L03_declared_string: `# -*- coding: latin-1 -*-\n${call('', `    return subprocess.call(cmd + "${NS}", shell=True)`)}`,
};

/** The shapes whose finding the pass covers and Bandit does not hide: louder, by name. */
const LOUDER = ['L01_string_only', 'L02_names_another_test', 'L03_declared_string'];
/** Python 3.12 syntax (PEP 701): hidden there; a syntax error to Bandit on an older Python (bookworm's 3.11, measured). */
const PY312_ONLY = ['b13_fstring_comment', 'b14_fstring_samequote'];
/** The shapes Bandit 1.9.4 hides on any Python: measured by review 1 (the `e` ones in 3.23.0). */
const BANDIT_HIDES = [
  'b00_control_bare',
  'b01_nbsp',
  'b02_formfeed',
  'b03_vtab',
  'b04_ideographic_space',
  'b05_em_space',
  'b06_file_sep_1c',
  'b06b_group_sep_1d',
  'b06c_record_sep_1e',
  'b06d_unit_sep_1f',
  'b07_text_then_nbsp',
  'b08_tab_control',
  'b09_second_hash',
  'b10_line1_bidi',
  'b11_line1_bare_bidi',
  'b12b_lonecr_nosec_below',
  'b15_def_body_nosec',
  'b16_multiline_mid',
  'b17_except_body',
  'e01_latin_1',
  'e04_gbk',
  'e05_shift_jis',
  'e06_cp437',
  'e07_line2_iso_8859_15',
  'e08_utf_7',
  'e09_iso2022_jp',
];

const shapeOf = (path: string): string => path.replace(/\\/g, '/').replace(/^src\//, '').replace(/\.py$/, '');

describe.skipIf(!BANDIT_INSTALLED)("DGHD-02/-03 (3.22.0 review 1): the pass's reading of # nosec against Bandit's own verdict (real Bandit)", () => {
  it('every finding Bandit hides is covered by a directive the pass hands on, and every one it covers Bandit hides', async () => {
    let dir = '';
    const handOff = await inIsolatedRepo(async (row) => {
      dir = row.dir;
      row.put('src/keep.py', 'X = 1\n');
      row.branch();
      for (const [name, text] of Object.entries(SHAPES)) row.put(`src/${name}.py`, text);
      row.sh('add', '-A');
      const r = await runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
      return r?.handOff;
    });
    expect(handOff).toBeDefined();
    const h = handOff as DirectiveHandOff;
    expect(h.notJudged).toEqual([]);
    // The pass names a Bandit directive in every shape — the f-string field's too, whatever Python Bandit runs on.
    const named = new Set(h.directives.filter((d) => d.kind === 'bandit').map((d) => shapeOf(d.file)));
    expect(Object.keys(SHAPES).filter((s) => !named.has(s))).toEqual([]);
    expect(h.directives.find((d) => shapeOf(d.file) === 'b13_fstring_comment')?.line).toBe(6);

    const files = Object.keys(SHAPES).map((s) => `src/${s}.py`);
    const io = { env: process.env, signal: new AbortController().signal };
    const normalRun = await banditOnFiles({ files, cwd: dir, reportDir: makeTempDir('bandit-parity-n-'), ...io });
    const ignoreRun = await banditOnFiles({ files, cwd: dir, reportDir: makeTempDir('bandit-parity-i-'), ignoreNosec: true, ...io });
    expect([normalRun.toolRun.status, ignoreRun.toolRun.status], `${normalRun.toolRun.reason ?? ''} ${ignoreRun.toolRun.reason ?? ''}`).toEqual(['ok', 'ok']);
    const parse = (reports: readonly string[]): Finding[] =>
      reports.flatMap((raw) => banditParser.parse(raw, { project_path: dir }).findings).map((f) => ({ ...f, file_path: (f.file_path ?? '').replace(/\\/g, '/').replace(/^(\.\/)+/, '') }));
    const normal = parse(normalRun.reports);
    const all = parse(ignoreRun.reports);
    const place = (f: Finding): string => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)}`;
    const reported = new Map<string, number>();
    for (const f of normal) reported.set(place(f), (reported.get(place(f)) ?? 0) + 1);

    const rows = all.map((f, i) => {
      const left = reported.get(place(f)) ?? 0;
      if (left > 0) reported.set(place(f), left - 1);
      const { restored, reasoned } = hiddenFindings(h, 'bandit', all.filter((_, j) => j !== i), all);
      return { shape: shapeOf(f.file_path ?? ''), rule: f.rule_id ?? '', banditHides: left === 0, dgCovers: restored.length + reasoned.length === 1 };
    });
    const table = rows.map((r) => `${r.shape} ${r.rule} bandit=${String(r.banditHides)} dg=${String(r.dgCovers)}`).join('\n');
    // Direction 1: every finding Bandit hides, the pass's directives cover.
    expect(rows.filter((r) => r.banditHides && !r.dgCovers).map((r) => `${r.shape} ${r.rule}`), table).toEqual([]);
    // Direction 2: every finding they cover, Bandit hides — but the louder shapes (pinned).
    expect([...new Set(rows.filter((r) => r.dgCovers && !r.banditHides).map((r) => r.shape))].sort(), table).toEqual(LOUDER);
    // The oracle's own list: the shapes Bandit 1.9.4 hides on any Python; the 3.12 ones hidden where Bandit parses them,
    // and where it does not, a syntax error the run names (no finding of theirs either way).
    const hidden = new Set(rows.filter((r) => r.banditHides).map((r) => r.shape));
    expect(BANDIT_HIDES.filter((s) => !hidden.has(s)), table).toEqual([]);
    expect([...hidden].filter((s) => !BANDIT_HIDES.includes(s) && !PY312_ONLY.includes(s)), table).toEqual([]);
    const unparsed = new Set(normalRun.partial.map((p) => shapeOf(p.file.replace(/^(\.\/)+/, ''))));
    for (const s of PY312_ONLY) {
      const found = rows.some((r) => r.shape === s);
      expect(found ? `${s} hidden=${String(hidden.has(s))}` : `${s} unparsed=${String(unparsed.has(s))}`, table).toBe(found ? `${s} hidden=true` : `${s} unparsed=true`);
    }
    // B613, a check of the whole file, is what b10 / b11's line-1 # nosec hides.
    const b613 = rows.filter((r) => r.rule === 'B613').sort((a, b) => a.shape.localeCompare(b.shape));
    expect(b613.map((r) => [r.shape, r.banditHides, r.dgCovers]), table).toEqual([
      ['b10_line1_bidi', true, true],
      ['b11_line1_bare_bidi', true, true],
    ]);
  });
});
