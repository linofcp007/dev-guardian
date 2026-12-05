/**
 * W-P (3.22.0): the passes that read the change itself under `--diff-base` are a property of their steps
 * (`ScanStepResult.reads_change`), and the verdict JSON lists them (`diff_passes`) — dev-spec-driven's finish takes its
 * set of passes from there, never from a list of its own (K15). Two properties pinned here, never a name list: every
 * flagged step is named `guardian-<name>` and every step so named is flagged (the synthesised suppressions step too,
 * W4); every note of a flagged step starts with its name and `: ` (K14: "this pass did not look at everything").
 * The tool handlers are mocked at the `TOOLS` boundary as in `ciRunScans.test.ts`; the passes run for real on a git row.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { evaluateGate } from '../../src/ci/gate.js';
import { renderJson } from '../../src/ci/report.js';
import { runScans } from '../../src/ci/runScans.js';
import type { ScanStepResult } from '../../src/ci/types.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { TOOLS, type ToolModule } from '../../src/tools/index.js';
import { inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
import { withPersonalMachine } from '../helpers/personalMachine.js';
import { suppressionCase } from '../helpers/suppressionCases.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);

// The configuration comparison failing (a git failure no fixture reaches once the passes' own git succeeded): the one
// way to the suppressions step `configChangesStep` makes when the suppressions pass did not apply.
const { compare } = vi.hoisted(() => ({ compare: { fails: false } }));
const COMPARE_NOTE = 'the scanner configuration files this change edits could not be compared with the merge base (a fixture): none was named';
vi.mock('../../src/ci/configChanged.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/ci/configChanged.js')>();
  return {
    ...actual,
    scannerConfigChanges: async (...args: Parameters<typeof actual.scannerConfigChanges>) =>
      compare.fails ? { findings: [], note: COMPARE_NOTE } : actual.scannerConfigChanges(...args),
  };
});

const HANDLERS = ['detect_stack', 'security_scan_full', 'license_compatibility', 'map_attack_surface', 'scan_dast', 'validate_finding'];
const originalHandlers = new Map<string, ToolModule['handler']>();
beforeEach(() => {
  compare.fails = false;
  for (const name of HANDLERS) {
    const tool = TOOLS.find((t) => t.name === name);
    if (!tool) throw new Error(`fixture error: '${name}' is not a registered tool`);
    if (!originalHandlers.has(name)) originalHandlers.set(name, tool.handler);
    tool.handler = async () => ({ ok: true });
  }
});
afterEach(() => {
  compare.fails = false;
  for (const [name, handler] of originalHandlers) {
    const tool = TOOLS.find((t) => t.name === name);
    if (tool) tool.handler = handler;
  }
  originalHandlers.clear();
});

/** What dev-spec-driven's reader accepts as a pass's name (its shape filter). */
const PASS_NAME = /^guardian-[a-z0-9-]{1,48}$/;

/** K14 + K15 as properties of a run's steps: the flag and the name go together, and every flagged note is prefixed. */
function holdsTheContract(steps: readonly ScanStepResult[]): ScanStepResult[] {
  const flagged = steps.filter((s) => s.reads_change === true);
  for (const s of steps) expect(s.reads_change === true, `${s.tool}: flagged iff named like a pass`).toBe(PASS_NAME.test(s.tool));
  for (const s of flagged) {
    for (const note of s.notes ?? []) expect(note.startsWith(`${s.tool}: `), note).toBe(true);
  }
  return flagged;
}

const diffPassesOf = (steps: ScanStepResult[]): unknown =>
  (JSON.parse(renderJson(evaluateGate({ findings: [], baseline: null, failOn: 'high', steps, droppedBaselineEntries: 0 }))) as { diff_passes?: unknown }).diff_passes;

const TEST_HEAD = "describe('a', () => {\n  it('works', () => { expect(1).toBe(1); });\n";

/**
 * A change on `row` that every one of the four passes applies to: `pad` after each file's text — over 2 MiB, each
 * tracked file is left unread with a note, and an untracked file holding the home path is added (the personal-data
 * step reads a tracked file on its diff, whatever its size: an untracked one over 2 MiB is its note).
 */
async function everyPass(row: GitRow, home: string, pad: string): Promise<Awaited<ReturnType<typeof runScans>>> {
  row.put('a.test.ts', `${TEST_HEAD}});\n${pad}`);
  row.put('src/x.py', `x = 1\n${pad}`);
  row.branch();
  row.put('a.test.ts', `${TEST_HEAD}  it.only('later', () => { expect(2).toBe(2); });\n});\n${pad}`);
  // A code line between the marker and the directive: a whole-line comment directly above one is its reason.
  row.put('src/x.py', `x = 1\n# TODO: later\nz = 3\n${suppressionCase('Semgrep: a comment').lines[0] ?? ''}\nROOT = "${home}"\n${pad}`);
  if (pad !== '') row.put('notes/build.log', `built in ${home}\n${pad}`);
  return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'main', commit: row.sh('rev-parse', 'main'), prefix: '' } });
}

describe('W-P: the passes that read the change, by property', () => {
  it('the four passes apply: diff_passes names each, in run order; [] without --diff-base', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async (home) => {
        const withBase = await everyPass(row, home, '');
        const without = await runScans({ projectPath: resolveProjectPath(row.dir).path });
        return { withBase, without };
      }),
    );
    expect(holdsTheContract(got.withBase.steps).map((s) => s.tool)).toEqual(['guardian-test-integrity', 'guardian-suppressions', 'guardian-deferrals', 'guardian-personal-data']);
    expect(diffPassesOf(got.withBase.steps)).toEqual(['guardian-test-integrity', 'guardian-suppressions', 'guardian-deferrals', 'guardian-personal-data']);
    // Each pass found what it reads: the fixture is no vacuous "all four".
    expect([...new Set(got.withBase.findings.map((f) => f.tool).filter((t) => PASS_NAME.test(t)))].sort()).toEqual(
      ['guardian-deferrals', 'guardian-personal-data', 'guardian-suppressions', 'guardian-test-integrity'],
    );
    expect(holdsTheContract(got.without.steps)).toEqual([]);
    expect(diffPassesOf(got.without.steps)).toEqual([]);
  }, 180_000);

  it('every note of a flagged step starts with its name — each of the four noting a file over 2 MiB', async () => {
    const pad = `// ${'x'.repeat(76)}\n`.repeat(27_000);
    const got = await inIsolatedRepo(async (row) => withPersonalMachine(row, null, async (home) => everyPass(row, home, pad)));
    const flagged = holdsTheContract(got.steps);
    expect(flagged.map((s) => s.tool)).toEqual(['guardian-test-integrity', 'guardian-suppressions', 'guardian-deferrals', 'guardian-personal-data']);
    // Not vacuous: every one of them has a note to check.
    for (const s of flagged) expect(s.notes?.length ?? 0, s.tool).toBeGreaterThan(0);
  }, 180_000);

  // Review 1 of 3.22.0 (R1-DGDEF-02): the configuration check named the change's own .guardianignore edit (tool
  // guardian-suppressions) while diff_passes named the deferral pass alone — the step was made for the check's note only.
  // A property of the verdict: every finding of a pass shaped `guardian-<name>` has that pass in diff_passes, once. Two
  // shapes: DG-IGN's gi (the suppressions pass does not apply: no directive), then a bare directive added beside it (the
  // pass applies: its own step stands for the check, never a second one).
  it('every finding of a diff pass has its pass in diff_passes, once: the gi shape, then the suppressions pass applying too', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async () => {
        for (const p of ['src/x.py', 'src/y.py']) row.put(p, 'x = 1\n');
        row.branch();
        const diffBase = { ref: 'BASE', commit: row.sh('rev-parse', 'HEAD'), prefix: '' };
        row.put('.guardianignore', 'src/x.py\n');
        row.put('src/x.py', 'x = 1\n# TODO: later\n');
        const gi = await runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase });
        row.put('src/y.py', `x = 1\n${suppressionCase('Semgrep: a comment').lines[0] ?? ''}\n`);
        const both = await runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase });
        return { gi, both };
      }),
    );
    for (const r of [got.gi, got.both]) {
      holdsTheContract(r.steps);
      const passes = diffPassesOf(r.steps) as string[];
      expect(new Set(passes).size, passes.join(',')).toBe(passes.length);
      for (const tool of new Set(r.findings.map((f) => f.tool).filter((t) => PASS_NAME.test(t)))) expect(passes, tool).toContain(tool);
    }
    // Not vacuous: in the gi shape the suppressions finding is the check's alone, and the step made for it has no note.
    const of = (r: typeof got.gi, tool: string): string[] => r.findings.filter((f) => f.tool === tool).map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}`).sort();
    expect(of(got.gi, 'guardian-suppressions')).toEqual(['scanner-config-changed .guardianignore']);
    expect(diffPassesOf(got.gi.steps)).toEqual(['guardian-deferrals', 'guardian-suppressions']);
    expect(got.gi.steps.find((s) => s.tool === 'guardian-suppressions')?.notes).toBeUndefined();
    expect(of(got.both, 'guardian-suppressions')).toEqual(['scanner-config-changed .guardianignore', 'scanner-suppression-added src/y.py']);
    expect(diffPassesOf(got.both.steps)).toEqual(['guardian-suppressions', 'guardian-deferrals']);
  }, 180_000);

  it('W4: the suppressions step made for a configuration note when that pass did not apply is flagged, its note prefixed', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async () => {
        row.put('src/x.py', 'x = 1\n');
        row.branch();
        row.put('src/x.py', 'x = 1\n# TODO: later\n');
        compare.fails = true;
        return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'main', commit: row.sh('rev-parse', 'main'), prefix: '' } });
      }),
    );
    expect(holdsTheContract(got.steps).map((s) => s.tool)).toEqual(['guardian-deferrals', 'guardian-suppressions']);
    expect(got.steps.find((s) => s.tool === 'guardian-suppressions')).toMatchObject({ reads_change: true, notes: [`guardian-suppressions: ${COMPARE_NOTE}`] });
    expect(diffPassesOf(got.steps)).toEqual(['guardian-deferrals', 'guardian-suppressions']);
  }, 180_000);
});
