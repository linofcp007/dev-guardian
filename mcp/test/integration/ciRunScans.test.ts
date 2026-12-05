/**
 * `runScans` orchestrates the CI scan pipeline over the SAME tool handlers
 * the MCP server calls — see `runScans.ts`'s own doc comment. Every handler
 * is mocked at the `TOOLS` boundary (see the module doc comment on
 * `mockTool` below): this suite verifies ORCHESTRATION — order, refusal
 * handling, exception handling, where findings come from, temp-dir hygiene
 * — never scanning itself, so none of it needs Semgrep installed.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { evaluateGate } from '../../src/ci/gate.js';
import { renderHuman, renderJson } from '../../src/ci/report.js';
import { runScans, SCAN_SEQUENCE } from '../../src/ci/runScans.js';
import { CI_EXIT } from '../../src/ci/types.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { TOOLS } from '../../src/tools/index.js';
import type { ToolModule } from '../../src/tools/index.js';
import type { Finding, ToolResult } from '../../src/types.js';
import {
  CAP_REASON,
  CAP_REPORTED,
  capBase,
  capChange,
  CARRY_REPORTED,
  CARRY_TREE,
  carryBase,
  carryChange,
  DELETED_DIR,
  DELETED_TREE,
  deletedTreeBase,
  deletedTreeChange,
  IGNORED_BASE,
  ignoredChange,
  MOVED_INTO_IGNORED,
  REPORTED,
  rowOf,
} from '../helpers/ignoredChange.js';
import { inIsolatedRepo } from '../helpers/attributeRepos.js';
import { withPersonalMachine } from '../helpers/personalMachine.js';
import { suppressionCase } from '../helpers/suppressionCases.js';
import { makeTempDir, cleanupTempDirs } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);

/**
 * Vitest per-test timeout for the `runScans` block below, overriding the 10s
 * default in `vitest.config.ts`.
 *
 * Every tool handler in this file is mocked, so nothing here is doing real
 * scanner work — but `runScans` still creates and removes a real temp
 * directory per call, and the "removes its ephemeral temp directory" test
 * makes two full pipeline runs. Measured well under a second idle; measured
 * at 10.018s, and therefore FAILED as "Test timed out in 10000ms", on a
 * full-suite run with other work on the machine. An 18-millisecond overshoot
 * of a shared default is a report about the machine, not about `runScans`.
 */
const RUN_SCANS_SUITE_TIMEOUT_MS = 60_000;

/**
 * `runScans.ts`'s ephemeral directory lives under the SAME shared OS
 * `tmpdir()` every other process on the machine uses — including, in this
 * project's own suite, a real (unmocked) CLI subprocess invocation from
 * `test/e2e/ciCliFixture.test.ts` (headless-ci-cli, Task 5), which vitest
 * can legitimately schedule concurrently with THIS file: file-level
 * parallelism is vitest's default, so two different test files' real
 * `runScans()` calls can overlap in wall-clock time. A before/after diff of
 * the whole `dev-guardian-ci-*` namespace (this test's original approach)
 * is therefore not a reliable leak signal on its own: a directory belonging
 * to that OTHER, unrelated run can legitimately exist at this test's own
 * "after" snapshot purely by timing, and a set-equality assertion has no
 * way to tell "an entry we personally created is still here" apart from
 * "an unrelated concurrent process's entry happens to exist right now" —
 * confirmed as a real, reproducible flake (not a hypothetical) when Task 5
 * added that second real caller.
 *
 * The fix spies on `mkdtemp` itself — still calling through to the real
 * implementation, so `runScans`'s own behaviour is completely unchanged —
 * to record the EXACT path(s) THIS file's own calls create, and checks only
 * those. `vi.hoisted` is required because `vi.mock` factories run in an
 * isolated, hoisted scope that cannot close over a plain outer `let`.
 */
const { createdCiTempDirs } = vi.hoisted(() => ({ createdCiTempDirs: [] as string[] }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  return {
    ...actual,
    mkdtemp: vi.fn(async (...args: Parameters<typeof actual.mkdtemp>) => {
      const dir = await actual.mkdtemp(...args);
      createdCiTempDirs.push(dir);
      return dir;
    }),
  };
});

/** Every name `runScans` can invoke, in the order `SCAN_SEQUENCE` documents. */
const ALL_NAMES = [
  'detect_stack',
  'security_scan_full',
  'license_compatibility',
  'map_attack_surface',
  'scan_dast',
  'validate_finding',
];

/** The order a run with NO base url takes — `scan_dast` dropped out. */
const ORDER_WITHOUT_DAST = [
  'detect_stack',
  'security_scan_full',
  'license_compatibility',
  'map_attack_surface',
  'validate_finding',
];

/** The full documented order, `scan_dast` included between map_attack_surface
 *  and validate_finding. */
const ORDER_WITH_DAST = [
  'detect_stack',
  'security_scan_full',
  'license_compatibility',
  'map_attack_surface',
  'scan_dast',
  'validate_finding',
];

function ok(payload: Record<string, unknown> = {}): ToolResult<Record<string, unknown>> {
  return { ok: true, ...payload };
}

/**
 * Replaces one registered tool's handler in place. This IS "mocking at the
 * TOOLS boundary": `runScans.ts` looks tools up by name in this exact array
 * (`TOOLS.find(t => t.name === name)`), so overwriting `.handler` here is
 * indistinguishable, from `runScans`'s point of view, from a real handler —
 * except it never touches a filesystem, a scanner binary, or the network.
 * `afterEach` below restores the real handler so tests stay independent of
 * each other and of run order within this file.
 */
const originalHandlers = new Map<string, ToolModule['handler']>();

function mockTool(name: string, impl: ToolModule['handler']): void {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`fixture error: '${name}' is not a registered tool`);
  if (!originalHandlers.has(name)) originalHandlers.set(name, tool.handler);
  tool.handler = impl;
}

beforeEach(() => {
  for (const name of ALL_NAMES) {
    mockTool(name, async () => ok());
  }
});

afterEach(() => {
  for (const [name, handler] of originalHandlers) {
    const tool = TOOLS.find((t) => t.name === name);
    if (tool) tool.handler = handler;
  }
  originalHandlers.clear();
});

function makeProjectDir(): string {
  return makeTempDir('guardian-ci-project-');
}

describe('runScans', () => {
  it('SCAN_SEQUENCE documents the full order, scan_dast included', () => {
    // Guards against SCAN_SEQUENCE itself being defined as the short,
    // dast-less sequence — buildSequence would then have nothing to add
    // scan_dast back to when a base url IS given.
    expect(SCAN_SEQUENCE).toEqual(ORDER_WITH_DAST);
  });

  it('runs the steps in the documented order', async () => {
    // Order is not cosmetic: map_attack_surface must precede scan_dast and
    // validate_finding, both of which refuse without a surface snapshot.
    const calls: string[] = [];
    for (const name of ALL_NAMES) {
      mockTool(name, async () => {
        calls.push(name);
        return ok();
      });
    }

    await runScans({ projectPath: makeProjectDir() });

    // Literal array, NOT a reference to SCAN_SEQUENCE — asserting against
    // the constant itself would pass even if the constant encoded the wrong
    // order, since the implementation and the assertion would be reading
    // the same (possibly wrong) value.
    expect(calls).toEqual(ORDER_WITHOUT_DAST);
  });

  it('includes scan_dast only when a base url is given, positioned between map_attack_surface and validate_finding', async () => {
    const calls: string[] = [];
    let dastInput: Record<string, unknown> | undefined;
    for (const name of ALL_NAMES) {
      mockTool(name, async (input) => {
        calls.push(name);
        if (name === 'scan_dast') dastInput = input;
        return ok();
      });
    }

    await runScans({
      projectPath: makeProjectDir(),
      baseUrl: 'https://example.test',
      authorizedTarget: true,
    });

    expect(calls).toEqual(ORDER_WITH_DAST);
    // A wrong-but-plausible implementation calls scan_dast in the right SLOT
    // but forgets to forward the arguments it needs to do anything real with
    // — catching that requires checking the input, not just the call order.
    expect(dastInput).toMatchObject({
      base_url: 'https://example.test',
      authorized_target: true,
    });
  });

  it('passes local_only to security_scan_full when asked, and only then', async () => {
    const inputs: Array<Record<string, unknown>> = [];
    mockTool('security_scan_full', async (input) => {
      inputs.push(input);
      return ok();
    });
    await runScans({ projectPath: makeProjectDir(), localOnly: true });
    await runScans({ projectPath: makeProjectDir() });
    expect(inputs[0]?.['local_only']).toBe(true);
    expect(inputs[1]?.['local_only']).toBeUndefined();
  });

  it("hands every step the reason the tree is not built (a pull request's, without --build-pr), and only when given", async () => {
    const seen: Array<string | undefined> = [];
    mockTool('security_scan_full', async (_input, plugin) => {
      seen.push(plugin.buildRefused);
      return ok();
    });
    await runScans({ projectPath: makeProjectDir(), buildRefused: "the tree is a pull request's" });
    await runScans({ projectPath: makeProjectDir() });
    expect(seen).toEqual(["the tree is a pull request's", undefined]);
  });

  // Follow-up X1: the files a step's scanner only partly parsed travel to the
  // gate — per missing name, so `--accept-partial-parse` can be matched
  // against exactly the gap they cause.
  it('carries each step\'s partly parsed files into partial_parses, per missing name', async () => {
    const partial = (file: string) => ({ file, type: 'PartialParsing', message: 'Syntax error' });
    mockTool('security_scan_full', async () =>
      ok({
        tools_run: [
          { name: 'semgrep', status: 'ok', reason: 'partial', partially_parsed: [partial('wp/a.php'), partial('b.js')] },
          { name: 'bandit', status: 'ok' },
        ],
        missing_tools: ['semgrep'],
      }),
    );
    mockTool('map_attack_surface', async () =>
      ok({
        tools_run: [{ name: 'semgrep', status: 'ok', partially_parsed: [partial('wp/a.php')] }],
        missing_tools: ['semgrep'],
        partially_parsed: [partial('wp/a.php')],
      }),
    );
    mockTool('scan_dast', async () =>
      ok({
        tools_run: [{ name: 'guardian-dast', status: 'ok' }],
        missing_tools: ['guardian-dast:partial-surface'],
        summary: { surface_gaps: { missing_tools: ['semgrep'], partially_parsed: [partial('wp/a.php')] } },
      }),
    );
    mockTool('license_compatibility', async () =>
      ok({
        // Not missing: a partial list on a run whose name is not a gap names no gap.
        tools_run: [{ name: 'trivy', status: 'ok', partially_parsed: [partial('x')] }],
        missing_tools: [],
      }),
    );

    const { steps } = await runScans({ projectPath: makeProjectDir(), baseUrl: 'https://example.test' });
    const of = (tool: string) => steps.find((s) => s.tool === tool);
    const pp = (file: string, type = 'PartialParsing') => ({ file, type });
    expect(of('security_scan_full')?.partial_parses).toEqual({ semgrep: [pp('wp/a.php'), pp('b.js')] });
    expect(of('map_attack_surface')?.partial_parses).toEqual({ semgrep: [pp('wp/a.php')] });
    expect(of('scan_dast')?.partial_parses).toEqual({ 'guardian-dast:partial-surface': [pp('wp/a.php')] });
    expect(of('license_compatibility')?.partial_parses).toBeUndefined();
    expect(of('detect_stack')?.partial_parses).toBeUndefined();
  });

  // 3.20.0, fix round 3 (R3-SEC-05): a run's own notes (`ToolRun.notes` — the secrets working-tree pass's files under a
  // working-tree-encoding past its size bounds or not on disk) are its step's notes, prefixed with the run's name: the
  // verdict's coverage_notes and the human report's "notes (not gating):". No CLI output prints a run's reason. A
  // failed run's are not copied: its gap's line holds its reason already.
  it("carries each run's own notes into its step's notes, prefixed with the run's name — never a failed run's, never gating", async () => {
    const NOTE = '1 tracked file(s) under a working-tree-encoding attribute not read from the working tree: not on disk';
    mockTool('security_scan_full', async () =>
      ok({
        tools_run: [
          { name: 'gitleaks', status: 'ok', reason: 'history: 2 commit(s) scanned' },
          { name: 'gitleaks-working-tree', status: 'ok', reason: `working tree: 1 file(s) scanned; ${NOTE}`, notes: [NOTE] },
          { name: 'other-pass', status: 'failed', reason: `it failed; another note`, notes: ['another note'] },
        ],
        missing_tools: [],
      }),
    );
    const { steps } = await runScans({ projectPath: makeProjectDir() });
    const step = steps.find((s) => s.tool === 'security_scan_full');
    expect(step?.notes).toEqual([`gitleaks-working-tree: ${NOTE}`]);
    expect(steps.find((s) => s.tool === 'detect_stack')?.notes).toBeUndefined();
    const v = evaluateGate({ findings: [], baseline: null, failOn: 'high', steps, droppedBaselineEntries: 0 });
    expect(v.coverageNotes).toEqual([`gitleaks-working-tree: ${NOTE}`]);
    expect((JSON.parse(renderJson(v)) as { coverage_notes: string[] }).coverage_notes).toEqual([`gitleaks-working-tree: ${NOTE}`]);
    expect(renderHuman(v)).toContain(`notes (not gating):\n  - gitleaks-working-tree: ${NOTE}`);
  });

  // A file whose taint analysis timed out travels to the gate with its own
  // type (review of the LLM pack, round 2, I-C). Since review 8 (finding 3)
  // the gate reports it as a note and never gates on it — a medium-sized
  // codebase never reached exit 0 — while a per-file Timeout still gates
  // unless the project's committed .guardian/scan.yml accepts it.
  it('a Fixpoint timeout reaches the gate with its type and is a note; a per-file Timeout gates unless scan.yml accepts it', async () => {
    const gateFor = async (type: string, acceptTimeouts: string[]) => {
      mockTool('security_scan_full', async () =>
        ok({
          tools_run: [{ name: 'semgrep', status: 'ok', reason: 'partial', partially_parsed: [{ file: 'sql/base.py', type, message: 'x' }] }],
          missing_tools: ['semgrep'],
        }),
      );
      const { steps } = await runScans({ projectPath: makeProjectDir() });
      const step = steps.find((s) => s.tool === 'security_scan_full');
      expect(step?.partial_parses).toEqual({ semgrep: [{ file: 'sql/base.py', type }] });
      const v = evaluateGate({
        findings: [],
        baseline: null,
        failOn: 'high',
        steps,
        droppedBaselineEntries: 0,
        acceptedPartialParses: ['sql/base.py'],
        acceptedTimeouts: acceptTimeouts,
      });
      return { exitCode: v.exitCode, coverage: v.coverage, accepted: v.acceptedGaps.length, notes: v.coverageNotes.length };
    };
    expect(await gateFor('Timeout', [])).toEqual({ exitCode: CI_EXIT.INCOMPLETE_SCAN, coverage: 'partial', accepted: 0, notes: 0 });
    expect(await gateFor('Timeout', ['sql/base.py'])).toEqual({ exitCode: CI_EXIT.PASS, coverage: 'partial', accepted: 1, notes: 0 });
    expect(await gateFor('Fixpoint timeout', [])).toEqual({ exitCode: CI_EXIT.PASS, coverage: 'partial', accepted: 0, notes: 1 });
  });

  it("returns the project's .guardian/scan.yml as the scans read it", async () => {
    const dir = makeProjectDir();
    mkdirSync(join(dir, '.guardian'), { recursive: true });
    writeFileSync(join(dir, '.guardian', 'scan.yml'), 'semgrep:\n  accept_timeouts:\n    - big.js\n');
    mockTool('security_scan_full', async () => ok({ tools_run: [], missing_tools: [] }));
    const { scanSettings } = await runScans({ projectPath: dir });
    expect(scanSettings.kind).toBe('loaded');
    expect(scanSettings.settings.semgrep.acceptTimeouts).toEqual(['big.js']);
  });

  // Round 3 (N-1): the plugin pack's own fixpoint timeouts stay on the run
  // for history, but they are not the scan's gap and never reach the gate.
  it("the plugin pack's own fixpoint timeouts never reach the gate: exit 0 alone, and an accepted parse gap beside them still passes", async () => {
    const pack = { file: 'hooks/bashGuard.ts', type: 'Fixpoint timeout (plugin pack)', message: 'x', functions: 1 };
    const gateOf = async (run: Record<string, unknown>, missing: string[], accept: string[]) => {
      mockTool('security_scan_full', async () => ok({ tools_run: [run], missing_tools: missing }));
      const { steps } = await runScans({ projectPath: makeProjectDir() });
      const step = steps.find((s) => s.tool === 'security_scan_full');
      const v = evaluateGate({ findings: [], baseline: null, failOn: 'high', steps, droppedBaselineEntries: 0, acceptedPartialParses: accept });
      return { partial_parses: step?.partial_parses, exitCode: v.exitCode, coverage: v.coverage };
    };
    expect(await gateOf({ name: 'semgrep', status: 'ok', reason: 'note', partially_parsed: [pack] }, [], [])).toEqual({
      partial_parses: undefined,
      exitCode: CI_EXIT.PASS,
      coverage: 'full',
    });
    const parse = { file: 'wp/a.php', type: 'PartialParsing', message: 'x' };
    const mixed = await gateOf({ name: 'semgrep', status: 'ok', reason: 'partial', partially_parsed: [parse, pack] }, ['semgrep'], ['wp/a.php']);
    expect(mixed).toEqual({ partial_parses: { semgrep: [{ file: 'wp/a.php', type: 'PartialParsing' }] }, exitCode: CI_EXIT.PASS, coverage: 'partial' });
  });

  it('never carries a DAST surface gap that is more than a partial parse', async () => {
    const partial = { file: 'wp/a.php', type: 'PartialParsing', message: 'x' };
    for (const surface_gaps of [
      // Its route recovery failed too: routes were lost to something no one accepted.
      { missing_tools: ['semgrep'], partially_parsed: [partial], failed_steps: [{ name: 'semgrep-metavar-recovery', status: 'failed' }] },
      // Another scanner missing from the surface.
      { missing_tools: ['semgrep', 'other'], partially_parsed: [partial] },
      // No file at all.
      { missing_tools: ['semgrep'], partially_parsed: [] },
    ]) {
      mockTool('scan_dast', async () =>
        ok({ tools_run: [{ name: 'guardian-dast', status: 'ok' }], missing_tools: ['guardian-dast:partial-surface'], summary: { surface_gaps } }),
      );
      const { steps } = await runScans({ projectPath: makeProjectDir(), baseUrl: 'https://example.test' });
      expect(steps.find((s) => s.tool === 'scan_dast')?.partial_parses).toBeUndefined();
    }
  });

  it('does NOT abort when a step refuses — it records and continues', async () => {
    // The wrong implementation stops at the first refusal and reports LESS
    // than one that continues and says what it missed — every step after
    // the refusal must still be called, not just "some" of them.
    const calls: string[] = [];
    for (const name of ALL_NAMES) {
      mockTool(name, async () => {
        calls.push(name);
        return ok();
      });
    }
    mockTool('map_attack_surface', async () => {
      calls.push('map_attack_surface');
      return { ok: false, error: { code: 'no_surface_snapshot', message: 'no snapshot yet' } };
    });

    const result = await runScans({
      projectPath: makeProjectDir(),
      baseUrl: 'https://example.test',
    });

    expect(calls).toEqual(ORDER_WITH_DAST);
    expect(result.steps.map((s) => s.tool)).toEqual(ORDER_WITH_DAST);

    const surfaceStep = result.steps.find((s) => s.tool === 'map_attack_surface');
    expect(surfaceStep?.ran).toBe(false);
    expect(surfaceStep?.reason).toContain('no snapshot yet');

    // Every OTHER step still ran clean.
    for (const step of result.steps) {
      if (step.tool === 'map_attack_surface') continue;
      expect(step.ran).toBe(true);
    }
  });

  it('records a step that throws as ran:false rather than crashing the run', async () => {
    const calls: string[] = [];
    for (const name of ALL_NAMES) {
      mockTool(name, async () => {
        calls.push(name);
        return ok();
      });
    }
    mockTool('security_scan_full', async () => {
      calls.push('security_scan_full');
      throw new Error('boom: semgrep process crashed');
    });

    // A wrong implementation with no try/catch around the handler call
    // would let this throw escape runScans() entirely, and this await
    // would reject instead of resolving.
    const result = await runScans({ projectPath: makeProjectDir() });

    expect(calls).toEqual(ORDER_WITHOUT_DAST);
    const step = result.steps.find((s) => s.tool === 'security_scan_full');
    expect(step?.ran).toBe(false);
    expect(step?.reason).toContain('boom: semgrep process crashed');

    // The rest of the pipeline still ran and is recorded.
    expect(result.steps.map((s) => s.tool)).toEqual(ORDER_WITHOUT_DAST);
  });

  it('records a step as ran:false, not a crash, when the named tool is not registered', async () => {
    // A typo'd name or a tool removed later must not take the whole run
    // down, and must not vanish silently either — it has to show up in
    // `steps` as a named, reasoned gap, same as any other refusal.
    const tool = TOOLS.find((t) => t.name === 'license_compatibility');
    if (!tool) throw new Error('fixture error: license_compatibility must be registered');
    const index = TOOLS.indexOf(tool);
    TOOLS.splice(index, 1);
    try {
      const result = await runScans({ projectPath: makeProjectDir() });

      expect(result.steps.map((s) => s.tool)).toEqual(ORDER_WITHOUT_DAST);
      const missing = result.steps.find((s) => s.tool === 'license_compatibility');
      expect(missing?.ran).toBe(false);
      expect(missing?.reason).toBeTruthy();

      // Steps after the gap still ran.
      const surfaceStep = result.steps.find((s) => s.tool === 'map_attack_surface');
      const validateStep = result.steps.find((s) => s.tool === 'validate_finding');
      expect(surfaceStep?.ran).toBe(true);
      expect(validateStep?.ran).toBe(true);
    } finally {
      TOOLS.splice(index, 0, tool);
    }
  });

  it('uses an ephemeral database that does not touch the project directory', async () => {
    const projectPath = makeProjectDir();

    await runScans({ projectPath });

    // The baseline file is written by the CLI, not this module — and
    // nothing else here should create .guardian/ under the SCANNED project
    // either. A wrong implementation that opens its database via
    // openDatabase({ projectPath }) (which resolves .guardian/guardian.db
    // under the given project root) would fail this.
    expect(existsSync(join(projectPath, '.guardian'))).toBe(false);
  });

  it('removes its ephemeral temp directory on exit, on both a clean run and a thrown step', async () => {
    const projectPath = makeProjectDir();
    createdCiTempDirs.length = 0;

    await runScans({ projectPath });
    expect(createdCiTempDirs).toHaveLength(1);
    expect(existsSync(createdCiTempDirs[0] ?? '')).toBe(false);

    mockTool('detect_stack', async () => {
      throw new Error('boom');
    });
    await runScans({ projectPath });
    expect(createdCiTempDirs).toHaveLength(2);
    expect(existsSync(createdCiTempDirs[1] ?? '')).toBe(false);
  });

  it('collects findings from every step that produced them', async () => {
    const projectPath = makeProjectDir();

    const sastFinding: Finding = {
      fingerprint: 'fp-sast-1',
      tool: 'semgrep',
      severity: 'high',
      category: 'security',
      title: 'SQL injection',
      file_path: 'src/db.ts',
      fix_available: false,
    };
    const dastFinding: Finding = {
      fingerprint: 'fp-dast-1',
      tool: 'guardian-dast',
      severity: 'medium',
      category: 'security',
      title: 'Missing CORS header',
      fix_available: false,
    };

    // Both mocks persist through the REAL storage layer handed to them via
    // `ctx`, mirroring what the real scan-tool factory / scan_dast handler
    // do. The point of this test: if runScans read findings out of the
    // RETURN VALUE instead of back out of storage, it would see none here,
    // since neither mock's return payload carries a `findings` field.
    mockTool('security_scan_full', async (_input, ctx) => {
      const scanId = 'scan-sast-1';
      ctx.storage.scans.insert({
        scan_id: scanId,
        scan_type: 'security_full',
        project_path: projectPath,
        tree_hash: 'th1',
      });
      ctx.storage.findings.bulkInsert([{ ...sastFinding, scan_id: scanId }]);
      ctx.storage.scans.finalize({
        scan_id: scanId,
        status: 'completed',
        tools_run: [{ name: 'semgrep', status: 'ok' }],
        missing_tools: [],
      });
      return ok();
    });
    mockTool('scan_dast', async (_input, ctx) => {
      const scanId = 'scan-dast-1';
      ctx.storage.scans.insert({
        scan_id: scanId,
        scan_type: 'dast',
        project_path: projectPath,
        tree_hash: 'th1',
      });
      ctx.storage.findings.bulkInsert([{ ...dastFinding, scan_id: scanId }]);
      ctx.storage.scans.finalize({
        scan_id: scanId,
        status: 'completed',
        tools_run: [{ name: 'guardian-dast', status: 'ok' }],
        missing_tools: [],
      });
      return ok();
    });

    const result = await runScans({ projectPath, baseUrl: 'https://example.test' });

    expect(result.findings.map((f) => f.fingerprint).sort()).toEqual(['fp-dast-1', 'fp-sast-1']);
  });

  it("gates on every unscoped row of the scanned project, whatever its status — never another path's, never a scoped one", async () => {
    // Task 24: the findings used to be every scan row in the database, up to
    // 50, whatever project each belonged to and scoped or not. They are this
    // project's unscoped rows now — and ANY status (fix round 1, I1): a
    // `failed` row often carries real findings (scan_iac fails the whole row
    // when one pass exits non-zero, yet keeps Trivy's results), and the gate's
    // rule is that a real regression outranks a coverage gap, never hides
    // behind it. The throwaway database has no older row to fall back on.
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const elsewhere = resolveProjectPath(makeProjectDir()).path;
    const finding = (fingerprint: string, severity: Finding['severity'] = 'high'): Finding => ({
      fingerprint, tool: 'semgrep', severity, category: 'security', title: fingerprint, fix_available: false,
    });

    mockTool('security_scan_full', async (_input, ctx) => {
      const persist = (
        scanId: string,
        project: string,
        fp: Finding,
        extra: { type?: 'sast' | 'iac'; meta?: Record<string, unknown>; failed?: boolean } = {},
      ): void => {
        ctx.storage.scans.insert({
          scan_id: scanId, scan_type: extra.type ?? 'sast', project_path: project, tree_hash: 't',
          ...(extra.meta !== undefined ? { meta: extra.meta } : {}),
        });
        ctx.storage.findings.bulkInsert([{ ...fp, scan_id: scanId }]);
        ctx.storage.scans.finalize({
          scan_id: scanId,
          status: extra.failed === true ? 'failed' : 'completed',
          tools_run: extra.failed === true
            ? [{ name: 'trivy-config', status: 'ok' }, { name: 'actionlint', status: 'failed' }]
            : [{ name: 'semgrep', status: 'ok' }],
          missing_tools: [],
        });
      };
      persist('other-project', elsewhere, finding('fp-elsewhere'));
      // scan_iac's shape: Trivy found a critical misconfiguration, actionlint
      // failed, so the row is `failed` — and the misconfiguration is real.
      persist('failed-iac', projectPath, { ...finding('fp-failed', 'critical'), tool: 'trivy' }, { type: 'iac', failed: true });
      persist('whole', projectPath, finding('fp-project'));
      // Last, so it is the NEWEST row: what keeps it out is that it is
      // scoped, not that something newer superseded it.
      persist('scoped', projectPath, finding('fp-scoped'), { meta: { scope: { kind: 'paths', paths: ['src'] } } });
      return ok();
    });

    const result = await runScans({ projectPath });

    expect(result.findings.map((f) => f.fingerprint).sort()).toEqual(['fp-failed', 'fp-project']);
  });

  // Review 12, finding 11: gitleaks reads history as -U0 hunks, and a private
  // key replaced in place had its BEGIN / END lines in none. Under a ref, the
  // files changed since it are read whole: scan_secrets scoped to their paths,
  // right after security_scan_full; its findings gate like the rest.
  it('with changedSince: scan_secrets reads the changed files whole (scope.paths), after security_scan_full, and its findings gate', async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    git('init', '-q');
    writeFileSync(join(projectPath, 'same.js'), '1\n');
    writeFileSync(join(projectPath, 'key.pem'), 'a\n');
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    writeFileSync(join(projectPath, 'key.pem'), 'b\n');
    // A NUL byte: git reads the file as binary, and `git log -p` prints no hunk of it.
    writeFileSync(join(projectPath, 'blob.js'), '\0\nc\n');
    git('add', '-A');
    git('commit', '-qm', 'pr');

    const order: string[] = [];
    const inputs: unknown[] = [];
    mockTool('security_scan_full', async () => {
      order.push('security_scan_full');
      return ok();
    });
    mockTool('license_compatibility', async () => {
      order.push('license_compatibility');
      return ok();
    });
    mockTool('scan_secrets', async (input, ctx) => {
      order.push('scan_secrets');
      inputs.push(input);
      ctx.storage.scans.insert({ scan_id: 'whole', scan_type: 'secrets', project_path: projectPath, tree_hash: 't', meta: { scope: { kind: 'paths' } } });
      const leak = { tool: 'gitleaks', severity: 'high' as const, category: 'security' as const, title: 'key', fix_available: false, scan_id: 'whole' };
      ctx.storage.findings.bulkInsert([
        { ...leak, fingerprint: 'fp-key', file_path: 'key.pem', line_start: 1, line_end: 6, snippet: 'rule=private-key' },
        // One line: whole in the hunk that added it, so the history pass judged
        // it (with what applies only to history) — not taken from here...
        { ...leak, fingerprint: 'fp-one-line', file_path: 'key.pem', line_start: 1, line_end: 1, snippet: 'rule=aws-access-token' },
        // ...unless no hunk held it.
        { ...leak, fingerprint: 'fp-binary', file_path: 'blob.js', line_start: 2, line_end: 2, snippet: 'rule=aws-access-token' },
      ]);
      ctx.storage.scans.finalize({ scan_id: 'whole', status: 'completed', tools_run: [{ name: 'gitleaks-working-tree', status: 'ok' }], missing_tools: [] });
      return ok({ tools_run: [{ name: 'gitleaks-working-tree', status: 'ok' }], missing_tools: [] });
    });

    const result = await runScans({ projectPath, changedSince: { ref: 'BASE', commit, prefix: '' } });
    expect(order).toEqual(['security_scan_full', 'scan_secrets', 'license_compatibility']);
    expect(inputs).toEqual([{ project_path: projectPath, force: true, scope: { paths: ['blob.js', 'key.pem'] } }]);
    expect(result.findings.map((f) => f.fingerprint).sort()).toEqual(['fp-binary', 'fp-key']);

    // Without a ref, no such step.
    inputs.length = 0;
    await runScans({ projectPath });
    expect(inputs).toEqual([]);
  });

  it('with changedSince and a commit git cannot diff: a failed scan_secrets step — a gap, never a pass', async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    spawnSync('git', ['init', '-q'], { cwd: projectPath });
    const result = await runScans({ projectPath, changedSince: { ref: 'BASE', commit: 'f'.repeat(40), prefix: '' } });
    const step = result.steps.find((s) => s.tool === 'scan_secrets');
    expect(step).toMatchObject({ ran: false, reason: expect.stringMatching(/^the files changed since BASE could not be listed/) });
    const verdict = evaluateGate({ findings: [], baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.INCOMPLETE_SCAN);
  });

  // The test-integrity step (mcp/src/testintegrity/): under a diff base the
  // change since it is read for weakened tests, and its findings gate like any
  // other — a focused `.only` blocks at --fail-on high. No diff base, no step.
  it('with diffBase: the change since it is read for weakened tests, and a focused test blocks the gate', async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    git('init', '-q');
    mkdirSync(join(projectPath, 'src'), { recursive: true });
    const lines = (...l: string[]): string => `${l.join('\n')}\n`;
    writeFileSync(join(projectPath, 'src', 'a.test.js'), lines("it('a', () => { expect(1).toBe(1); });", "it('b', () => { expect(2).toBe(2); });"));
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    writeFileSync(join(projectPath, 'src', 'a.test.js'), lines("it.only('a', () => { expect(1).toBe(1); });", "it.skip('b', () => { expect(2).toBe(2); });"));

    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    const step = result.steps.find((s) => s.tool === 'guardian-test-integrity');
    expect(step).toMatchObject({ ran: true, missing_tools: [] });
    // Nothing left unread: no notes key (since 3.21.0 the step's notes are every note of its reason).
    expect(step?.notes).toBeUndefined();
    expect(step?.tools_run[0]).toMatchObject({ name: 'guardian-test-integrity', status: 'ok' });
    const weakened = result.findings.filter((f) => f.tool === 'guardian-test-integrity');
    expect(weakened.map((f) => `${f.rule_id} ${f.file_path}:${f.line_start} ${f.severity}`).sort()).toEqual([
      'test-focused src/a.test.js:1 high',
      'test-skipped src/a.test.js:2 medium',
    ]);
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(verdict.blocking.map((f) => f.rule_id)).toEqual(['test-focused']);

    // No diff base: no step, no finding of the check.
    const plain = await runScans({ projectPath });
    expect(plain.steps.some((s) => s.tool === 'guardian-test-integrity')).toBe(false);
    expect(plain.findings.some((f) => f.tool === 'guardian-test-integrity')).toBe(false);
  });

  // 3.17.0: the suppressions step reads the same change, as its own step. A bare scanner suppression is medium: it
  // blocks at --fail-on medium, never at the default high, and the step is never a gap.
  it('with diffBase: a bare nosemgrep added is a guardian-suppressions medium — exit 0 at --fail-on high, 1 at medium', async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    git('init', '-q');
    mkdirSync(join(projectPath, 'src'), { recursive: true });
    writeFileSync(join(projectPath, 'src', 'app.py'), 'print(1)\n');
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    const bare = suppressionCase('Semgrep: a comment').lines[0] ?? '';
    writeFileSync(join(projectPath, 'src', 'app.py'), `print(1)\n${bare}\n`);

    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    const step = result.steps.find((s) => s.tool === 'guardian-suppressions');
    expect(step).toMatchObject({ ran: true, missing_tools: [] });
    expect(step?.notes).toBeUndefined();
    expect(step?.tools_run[0]).toMatchObject({ name: 'guardian-suppressions', status: 'ok' });
    // No test file changed: the test-integrity step does not apply, as before.
    expect(result.steps.some((s) => s.tool === 'guardian-test-integrity')).toBe(false);
    const added = result.findings.filter((f) => f.tool === 'guardian-suppressions');
    expect(added.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} ${f.severity}`)).toEqual([
      'scanner-suppression-added src/app.py:2 medium',
    ]);
    const atHigh = evaluateGate({ findings: result.findings, baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(atHigh.exitCode).toBe(CI_EXIT.PASS);
    const atMedium = evaluateGate({ findings: result.findings, baseline: null, failOn: 'medium', steps: result.steps, droppedBaselineEntries: 0 });
    expect(atMedium.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(atMedium.blocking.map((f) => f.rule_id)).toEqual(['scanner-suppression-added']);

    // The same line with a reason: counted, no finding — nothing blocks at medium either.
    writeFileSync(join(projectPath, 'src', 'app.py'), `print(1)\n${suppressionCase('Semgrep: a reason').lines[0] ?? ''}\n`);
    const reasoned = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    expect(reasoned.findings.filter((f) => f.tool === 'guardian-suppressions')).toEqual([]);
    expect(reasoned.steps.find((s) => s.tool === 'guardian-suppressions')?.tools_run[0]?.reason).toMatch(/1 suppression\(s\) added — 1 with a reason/);
    expect(evaluateGate({ findings: reasoned.findings, baseline: null, failOn: 'medium', steps: reasoned.steps, droppedBaselineEntries: 0 }).exitCode).toBe(CI_EXIT.PASS);

    // A file past the text bound: not read, said as the step's note — the verdict's coverage_notes, never a gap.
    writeFileSync(join(projectPath, 'src', 'big.py'), `${bare}\n${'# x\n'.repeat(600_000)}`);
    const bounded = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    const noted = bounded.steps.find((s) => s.tool === 'guardian-suppressions');
    expect(noted?.notes).toEqual(['guardian-suppressions: 1 changed file(s) over 2 MiB or unreadable were not read for suppressions']);
    const verdict = evaluateGate({ findings: bounded.findings, baseline: null, failOn: 'high', steps: bounded.steps, droppedBaselineEntries: 0 });
    // 3.21.0: every step's notes are the verdict's — the suppressions step's first; the deferral-marker step reads the
    // same untracked .py (its own note), and the personal-data step, wherever this machine has a value, every path.
    expect(verdict.coverageNotes).toEqual(bounded.steps.flatMap((s) => s.notes ?? []));
    expect(verdict.coverageNotes[0]).toBe(noted?.notes?.[0]);
    expect(verdict.coverageNotes).toContain('guardian-deferrals: 1 changed file(s) over 2 MiB or unreadable were not read for deferral markers');
    expect(verdict.coverageGaps).toEqual([]);
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
  });

  // 3.21.0 (HD-3): what a directive the change adds hides is looked for only in a scanner the gate's security scan ran.
  // Semgrep that ran with no run of its own to repeat (through Docker) is the suppressions step's gap; a scanner that
  // did not run there (gitleaks here, not installed) is not run again — its own step already says it did not run. The
  // attack-surface map's own Semgrep run reports no finding of the gate: it is not the one a directive hides from.
  it('with diffBase: a directive over the Semgrep the security scan ran through Docker is a gap; a scanner it did not run is not run again', async () => {
    mockTool('map_attack_surface', async () => ok({ tools_run: [{ name: 'semgrep', status: 'ok' }], missing_tools: [] }));
    const SEM = ['no', 'semgrep'].join('');
    const ALLOW = ['gitleaks', 'allow'].join(':');
    const scan = (semgrep: 'ok' | 'skipped'): ReturnType<typeof runScans> =>
      inIsolatedRepo(async (row) => {
        row.put('src/app.py', 'print(1)\n');
        row.branch();
        const projectPath = resolveProjectPath(row.dir).path;
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('src/app.py', `print(1)\nx = 1  # ${SEM}\ny = 2  # ${ALLOW}\n`);
        mockTool('security_scan_full', async () =>
          ok({
            tools_run: [
              { name: 'semgrep', status: semgrep, reason: semgrep === 'ok' ? 'docker (an image)' : 'not_installed' },
              { name: 'gitleaks', status: 'skipped', reason: 'not_installed' },
            ],
            missing_tools: semgrep === 'ok' ? ['gitleaks'] : ['semgrep', 'gitleaks'],
          }),
        );
        return runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
      });
    const docker = (await scan('ok')).steps.find((s) => s.tool === 'guardian-suppressions');
    expect(docker?.missing_tools).toEqual(['semgrep']);
    expect(docker?.tools_run.map((r) => `${r.name} ${r.status}`)).toEqual(['guardian-suppressions ok', 'semgrep skipped']);
    expect(docker?.tools_run[1]?.reason).toMatch(/through Docker/);
    const absent = (await scan('skipped')).steps.find((s) => s.tool === 'guardian-suppressions');
    expect(absent?.missing_tools).toEqual([]);
    expect(absent?.tools_run.map((r) => r.name)).toEqual(['guardian-suppressions']);
  });

  // 3.22.0 review 1 (DGHD-08): Bandit's twin — a # nosec the change adds over a Bandit the security scan ran with no
  // report of its own to repeat (no `banditRuns` trace) is the suppressions step's gap, never "nothing hidden"; over a
  // Bandit it did not run, no run and no gap.
  it('with diffBase: a # nosec over the Bandit the security scan ran with no report to repeat is a gap; a Bandit it did not run is not run again', async () => {
    mockTool('map_attack_surface', async () => ok({ tools_run: [], missing_tools: [] }));
    const NOSEC = ['no', 'sec'].join('');
    const scan = (bandit: 'ok' | 'skipped'): ReturnType<typeof runScans> =>
      inIsolatedRepo(async (row) => {
        row.put('src/app.py', 'print(1)\n');
        row.branch();
        const projectPath = resolveProjectPath(row.dir).path;
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('src/app.py', `print(1)\nx = 1  # ${NOSEC}\n`);
        mockTool('security_scan_full', async () =>
          ok({
            tools_run: [{ name: 'bandit', status: bandit, ...(bandit === 'skipped' ? { reason: 'not_installed' } : {}) }],
            missing_tools: bandit === 'ok' ? [] : ['bandit'],
          }),
        );
        return runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
      });
    const untraced = (await scan('ok')).steps.find((s) => s.tool === 'guardian-suppressions');
    expect(untraced?.missing_tools).toEqual(['bandit']);
    expect(untraced?.tools_run.map((r) => `${r.name} ${r.status}`)).toEqual(['guardian-suppressions ok', 'bandit skipped']);
    expect(untraced?.tools_run[1]?.reason).toMatch(/ran Bandit with no report of its own to repeat/);
    const absent = (await scan('skipped')).steps.find((s) => s.tool === 'guardian-suppressions');
    expect(absent?.missing_tools).toEqual([]);
    expect(absent?.tools_run.map((r) => r.name)).toEqual(['guardian-suppressions']);
  });

  // 3.21.0: the deferral-marker step reads the same change, after the suppressions step. A new unreferenced marker is
  // medium: it blocks at --fail-on medium, never at the default high — and a --compact report still lists it (the
  // input of dev-spec-driven's deferral-markers blocker). Git isolated for the row.
  it('with diffBase: a new TODO is a guardian-deferrals medium — exit 0 at high, 1 at medium, kept in --compact', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/app.py', 'print(1)\n');
      row.branch();
      const projectPath = resolveProjectPath(row.dir).path;
      const commit = row.sh('rev-parse', 'HEAD');
      // A code line between them: a whole-line comment directly above a suppression is its reason.
      row.put('src/app.py', `print(1)\n# TODO: the empty input\nx = 1\n${suppressionCase('Semgrep: a comment').lines[0] ?? ''}\n`);
      return runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    });
    const names = got.steps.map((s) => s.tool).filter((t) => t.startsWith('guardian-'));
    expect(names).toEqual(['guardian-suppressions', 'guardian-deferrals']);
    const step = got.steps.find((s) => s.tool === 'guardian-deferrals');
    expect(step).toMatchObject({ ran: true, missing_tools: [] });
    expect(step?.notes).toBeUndefined();
    expect(step?.tools_run[0]).toMatchObject({ name: 'guardian-deferrals', status: 'ok', reason: expect.stringMatching(/: 1 added — 1 naming no issue or task reported$/) });
    const deferred = got.findings.filter((f) => f.tool === 'guardian-deferrals');
    expect(deferred.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} ${f.severity}`)).toEqual(['deferral-added src/app.py:2 medium']);
    const atHigh = evaluateGate({ findings: got.findings, baseline: null, failOn: 'high', steps: got.steps, droppedBaselineEntries: 0 });
    expect(atHigh.exitCode).toBe(CI_EXIT.PASS);
    const compact = JSON.parse(renderJson(atHigh, { toolVersion: '3.21.0', compact: true })) as { new_findings: Finding[]; blocking_findings: Finding[] };
    expect(compact.blocking_findings).toEqual([]);
    expect(compact.new_findings.map((f) => f.rule_id)).toEqual(['deferral-added']);
    const atMedium = evaluateGate({ findings: got.findings, baseline: null, failOn: 'medium', steps: got.steps, droppedBaselineEntries: 0 });
    expect(atMedium.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(atMedium.blocking.map((f) => f.rule_id).sort()).toEqual(['deferral-added', 'scanner-suppression-added']);
  });

  // 3.21.0: this machine's personal data the change adds, a step of its own after the deferral-marker one — an
  // invented home and address (test/helpers/personalMachine.ts), git isolated for the row. Medium for the home path
  // (exit 1 at --fail-on medium), low for the address (exit 1 at low only).
  it("with diffBase: this machine's home path and address added — guardian-personal-data, exit 0 at high, 1 at medium", async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async (home) => {
        row.sh('config', 'user.name', 'Fixture Person');
        row.sh('config', 'user.email', 'person@example.net');
        row.put('README.md', 'x\n');
        row.branch();
        const projectPath = resolveProjectPath(row.dir).path;
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('README.md', `x\ncd ${home}\n`);
        row.put('package.json', `${JSON.stringify({ author: 'F <person@example.net>' })}\n`);
        return runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
      }),
    );
    expect(got.steps.map((s) => s.tool).filter((t) => t.startsWith('guardian-'))).toEqual(['guardian-test-integrity', 'guardian-personal-data']); // package.json changed: the test-integrity step applies
    const step = got.steps.find((s) => s.tool === 'guardian-personal-data');
    expect(step).toMatchObject({ ran: true, missing_tools: [] });
    expect(step?.tools_run[0]).toMatchObject({ name: 'guardian-personal-data', status: 'ok', reason: expect.stringMatching(/\(looked for: your home path, your git email\): 2 added value\(s\) reported$/) });
    const leaked = got.findings.filter((f) => f.tool === 'guardian-personal-data');
    expect(leaked.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start)} ${f.severity}`).sort()).toEqual([
      'git-email-added package.json:1 low',
      'home-path-added README.md:2 medium',
    ]);
    const at = (failOn: 'high' | 'medium' | 'low') => evaluateGate({ findings: got.findings, baseline: null, failOn, steps: got.steps, droppedBaselineEntries: 0 });
    expect(at('high').exitCode).toBe(CI_EXIT.PASS);
    expect(at('medium').blocking.map((f) => f.rule_id)).toEqual(['home-path-added']);
    expect(at('low').blocking.map((f) => f.rule_id).sort()).toEqual(['git-email-added', 'home-path-added']);
    // The verdict JSON names where, never the value.
    expect(renderJson(at('low'), { toolVersion: '3.21.0' })).not.toMatch(/fixture-person|person@example\.net/i);
  });

  // Review 1 of 3.21.0, R1-DGNEW-01: a private list holding a NUL made Node refuse git's argv, the scan threw (the
  // CLI's exit 3, "scan failed to run", the folded values in the message). Such a list is not read, said in a note;
  // the step still reads the change for the home.
  it('with diffBase: a private list holding a NUL — the personal-data step runs, its note, the home reported, no value', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, Buffer.from(`acme.corp\nClient${String.fromCharCode(0)}Corp\n`, 'utf8'), async (home) => {
        row.put('README.md', 'x\n');
        row.branch();
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('README.md', `x\ncd ${home}\nhost build.acme.corp\n`);
        return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' } });
      }),
    );
    const step = got.steps.find((s) => s.tool === 'guardian-personal-data');
    expect(step?.tools_run[0]?.status).toBe('ok');
    expect(step?.notes).toEqual(['guardian-personal-data: your private list (personal-terms.txt) was not read (not text: it holds a NUL character): none of its terms was looked for']);
    expect(got.findings.filter((f) => f.tool === 'guardian-personal-data').map(rowOf)).toEqual(['home-path-added README.md:2 medium']);
    const verdict = evaluateGate({ findings: got.findings, baseline: null, failOn: 'high', steps: got.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
    expect(renderJson(verdict, { toolVersion: '3.21.0' })).not.toMatch(/fixture-person|acme\.corp|clientcorp/i);
  });

  // Review 2 of 3.21.0, R2-DGFX-01: the same list with a change that adds only a listed term — no home path, no
  // address — made the step "not apply": no step, no note, the user believed the terms were looked for.
  it('with diffBase: a private list holding a NUL, the change adding only a listed term — the note in coverage_notes', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, Buffer.from(`acme.corp\nClient${String.fromCharCode(0)}Corp\n`, 'utf8'), async () => {
        row.put('README.md', 'x\n');
        row.branch();
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('README.md', 'x\nhost build.acme.corp\n');
        return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' } });
      }),
    );
    const note = 'guardian-personal-data: your private list (personal-terms.txt) was not read (not text: it holds a NUL character): none of its terms was looked for';
    expect(got.steps.find((s) => s.tool === 'guardian-personal-data')?.notes).toEqual([note]);
    const verdict = evaluateGate({ findings: got.findings, baseline: null, failOn: 'medium', steps: got.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
    expect((JSON.parse(renderJson(verdict, { toolVersion: '3.21.0' })) as { coverage_notes: string[] }).coverage_notes).toContain(note);
    expect(renderJson(verdict, { toolVersion: '3.21.0' })).not.toMatch(/fixture-person|acme\.corp|clientcorp/i);
  });

  // Review 1 of 3.21.0, R1-DGNEW-08: on a shallow clone the deferral step finds no merge base and did not read the
  // change — with no note, dev-spec-driven's deferral-markers blocker was silently off. Its skip is a coverage note now
  // (the `guardian-deferrals: ` prefix dev-spec-driven reads as the pass's partial coverage), never a gap.
  it('with diffBase: a shallow clone with no merge base — the deferral step says so in coverage_notes', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export {};\n');
      row.branch();
      row.put('src/a.ts', 'export {};\n// TODO: the empty input\n');
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'feature');
      const clone = join(row.root, 'shallow');
      const gitIn = (cwd: string, ...args: string[]): string => {
        const r = spawnSync('git', ['-c', 'commit.gpgsign=false', ...args], { cwd, env: process.env, encoding: 'utf8' });
        if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
        return r.stdout.trim();
      };
      gitIn(row.root, 'clone', '-q', '--depth', '1', '--branch', 'feature', `file:///${row.dir.split(String.fromCharCode(92)).join('/')}`, clone);
      gitIn(clone, 'fetch', '-q', '--depth', '1', 'origin', 'main:refs/remotes/origin/main');
      const commit = gitIn(clone, 'rev-parse', 'origin/main');
      return runScans({ projectPath: resolveProjectPath(clone).path, diffBase: { ref: 'origin/main', commit, prefix: '' } });
    });
    const note = 'guardian-deferrals: no merge base of origin/main and HEAD in this clone: the change was not read for deferral markers';
    const step = got.steps.find((s) => s.tool === 'guardian-deferrals');
    expect(step?.tools_run[0]?.status).toBe('skipped');
    expect(step?.notes).toEqual([note]);
    const verdict = evaluateGate({ findings: got.findings, baseline: null, failOn: 'high', steps: got.steps, droppedBaselineEntries: 0 });
    expect(verdict.coverageNotes).toContain(note);
    expect((JSON.parse(renderJson(verdict)) as { coverage_notes: string[] }).coverage_notes).toContain(note);
  });

  // Review 1 of 3.21.0, R1-DGNEW-05: the deferral-marker and personal-data steps skip what .guardianignore lists, as
  // the suppressions step does: not listed before the bounds (the reasons count the files read), and a file renamed
  // INTO a listed directory is not reported — only the control file under src/ is.
  it('with diffBase: the deferral-marker and personal-data steps skip a path .guardianignore lists, a rename into it too', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async (home) => {
        // Enough kept lines that git reads the move as a rename (`-M`, half the bytes kept) beside the long home path.
        const kept = Array.from({ length: 80 }, (_, i) => `v${String(i)} = ${String(i)}\n`).join('');
        const added = `# TODO: later\nROOT = "${home}"\n`;
        row.put('.guardianignore', 'vendor/\n');
        row.put('src/moved.py', kept);
        row.put('vendor/lib/x.py', 'y = 1\n');
        row.branch();
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('vendor/lib/x.py', `y = 1\n${added}`);
        rmSync(join(row.dir, 'src', 'moved.py'));
        row.put('vendor/moved.py', `${kept}${added}`);
        row.put('src/b.py', added);
        row.sh('add', '-A');
        return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' } });
      }),
    );
    const of = (tool: string): string[] => got.findings.filter((f) => f.tool === tool).map(rowOf).sort();
    expect(of('guardian-deferrals')).toEqual(['deferral-added src/b.py:1 medium']);
    expect(of('guardian-personal-data')).toEqual(['home-path-added src/b.py:2 medium']);
    // Two files read by each: src/b.py and the rename's old path (kept) — never vendor/lib/x.py.
    expect(got.steps.find((s) => s.tool === 'guardian-deferrals')?.tools_run[0]?.reason).toMatch(/^read 2 changed file\(s\) with a deferral marker /);
    expect(got.steps.find((s) => s.tool === 'guardian-personal-data')?.tools_run[0]?.reason).toMatch(/^read 2 changed file\(s\) that may hold your personal data /);
  });

  // 3.22.0 (DG-IGN): a .guardianignore line the change adds hides none of the markers it adds — the deferral-marker step
  // reads a path the tree's list leaves out when the merge base's keeps it, and the CLI keeps what the step kept. The
  // edit itself is still named; the personal-data step keeps the tree's list (stated, NEW-2).
  it('with diffBase: a .guardianignore line the change adds — its new marker reported, the edit named, the personal-data step on the tree’s list', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async (home) => {
        for (const p of ['src/x.py', 'src/a.py']) row.put(p, 'x = 1\n');
        row.branch();
        const commit = row.sh('rev-parse', 'HEAD');
        row.put('.guardianignore', 'src/x.py\n');
        // A suppression and a home path beside the marker: those two steps keep the tree's list (K11).
        row.put('src/x.py', `x = 1\n# TODO: later\nROOT = "${home}"\ny = 2  # nosec\n`);
        return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' } });
      }),
    );
    const of = (tool: string): string[] => got.findings.filter((f) => f.tool === tool).map(rowOf).sort();
    expect(of('guardian-deferrals')).toEqual(['deferral-added src/x.py:2 medium']);
    expect(of('guardian-personal-data')).toEqual([]);
    expect(of('guardian-suppressions')).toEqual(['scanner-config-changed .guardianignore:- medium']);
    const step = got.steps.find((s) => s.tool === 'guardian-deferrals');
    expect(step?.tools_run[0]?.reason).toMatch(/: 1 added — 1 naming no issue or task reported; 1 file\(s\) the change's own \.guardianignore lists read anyway$/);
    expect(step?.notes).toBeUndefined();
    const atMedium = evaluateGate({ findings: got.findings, baseline: null, failOn: 'medium', steps: got.steps, droppedBaselineEntries: 0 });
    expect(atMedium.blocking.map((f) => f.rule_id).sort()).toEqual(['deferral-added', 'scanner-config-changed']);
  });

  // Review 1 of 3.22.0 (R1-DGDEF-04, older): a .guardianignore that lists itself dropped its own scanner-config-changed
  // finding — the configuration check's findings went through the tree's list —, so dev-spec-driven's W did not name the
  // edit (the marker under it was reported: DG-IGN). The list's own edit stays named; every other file the check names
  // stays under the list, as before: a listed vendored folder's .gitattributes.
  it('with diffBase: a .guardianignore that lists itself — its own edit named, a listed folder’s .gitattributes still left out', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/x.py', 'x = 1\n');
      row.put('vendor/lib/.gitattributes', '*.js text\n');
      row.branch();
      const commit = row.sh('rev-parse', 'HEAD');
      row.put('.guardianignore', '.guardianignore\nsrc/x.py\nvendor/\n');
      row.put('src/x.py', 'x = 1\n# TODO: later\n');
      row.put('vendor/lib/.gitattributes', '*.js -diff\n');
      return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' } });
    });
    const of = (tool: string): string[] => got.findings.filter((f) => f.tool === tool).map(rowOf).sort();
    expect(of('guardian-suppressions')).toEqual(['scanner-config-changed .guardianignore:- medium']);
    expect(of('guardian-deferrals')).toEqual(['deferral-added src/x.py:2 medium']);
  });

  // 3.22.0 (DG-IGN, K8): under --rules-ref the ref's copy plays the tree's part, and the merge base's list still decides
  // with it — a ref that lists the changed file does not hide the marker the change adds there.
  it("with diffBase and rulesRef: the ref's list leaves the file out, the merge base's keeps it — the marker reported", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/x.py', 'x = 1\n');
      row.branch();
      const commit = row.sh('rev-parse', 'HEAD');
      row.sh('checkout', '-q', '-b', 'rules', 'main');
      row.put('.guardianignore', 'src/x.py\n');
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'rules');
      const rules = row.sh('rev-parse', 'HEAD');
      row.sh('checkout', '-q', 'feature');
      row.put('src/x.py', 'x = 1\n# TODO: later\n');
      return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'BASE', commit, prefix: '' }, rulesRef: { ref: 'rules', commit: rules, prefix: '' } });
    });
    expect(got.findings.filter((f) => f.tool === 'guardian-deferrals').map(rowOf)).toEqual(['deferral-added src/x.py:2 medium']);
  });

  // Review 1 of 3.20.0, R1-DGMX-01: past its 500-file bound the weakened-tests step said how many flagged test files it
  // did not read in its reason alone, which no CLI output prints (the suppressions step's notes are coverage_notes): a
  // .only in the 501st went unread with no word, in the human report and the JSON alike. The note is one of the step's
  // notes now — the verdict JSON's coverage_notes —, never a gap (exit 0).
  it('with diffBase: 501 flagged test files, a .only in the one past the bound — the weakened-tests note is in the JSON coverage_notes, exit 0', async () => {
    const result = await inIsolatedRepo(async (row) => {
      const names = Array.from({ length: 501 }, (_, i) => `legacy/t${String(i).padStart(4, '0')}.test.ts`);
      for (const n of names) row.put(n, "it('a', () => { expect(1).toBe(1); });\n");
      row.branch();
      for (let i = 0; i < names.length; i += 200) row.sh('update-index', '--assume-unchanged', '--', ...names.slice(i, i + 200));
      row.put(names[500] ?? '', "it.only('a', () => { expect(1).toBe(1); });\n");
      return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'main', commit: row.sh('rev-parse', 'main'), prefix: '' } });
    });
    const note =
      'guardian-test-integrity: 1 more file(s) git is told to assume unchanged or to skip (assume-unchanged, skip-worktree, core.ignoreStat) past the first 500 were not read: clear the flags to have them read (git config core.ignoreStat false where it is set — git flags every file again otherwise —, then git update-index --no-assume-unchanged / --no-skip-worktree)';
    const step = result.steps.find((s) => s.tool === 'guardian-test-integrity');
    expect(step).toMatchObject({ ran: true, missing_tools: [], notes: [note] });
    expect(result.findings.filter((f) => f.tool === 'guardian-test-integrity')).toEqual([]);
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
    expect((JSON.parse(renderJson(verdict)) as { coverage_notes: string[] }).coverage_notes).toContain(note);
  }, 180_000);

  // 3.21.0: the step's notes were its flags note alone; every other note of its reason (a test file over 2 MiB, one under
  // a working-tree-encoding over 2 MiB, the ident bounds, a cut move search) reached no CLI output. Each is now one of
  // the step's notes, prefixed with its name: the verdict's coverage_notes and "notes (not gating):".
  it('with diffBase: a test file over 2 MiB, an it.skip added — the no-assertion-count clause is a prefixed step note, exit 0', async () => {
    const head = "describe('a', () => {\n  it('works', () => { expect(1).toBe(1); });\n";
    const pad = `// ${'x'.repeat(76)}\n`.repeat(27_000);
    const result = await inIsolatedRepo(async (row) => {
      row.put('a.test.ts', `${head}});\n${pad}`);
      row.branch();
      row.put('a.test.ts', `${head}  it.skip('later', () => { expect(2).toBe(2); });\n});\n${pad}`);
      return runScans({ projectPath: resolveProjectPath(row.dir).path, diffBase: { ref: 'main', commit: row.sh('rev-parse', 'main'), prefix: '' } });
    });
    const note = 'guardian-test-integrity: a.test.ts is over 2 MiB: its texts were not compared (no assertion count)';
    const step = result.steps.find((s) => s.tool === 'guardian-test-integrity');
    expect(step).toMatchObject({ ran: true, missing_tools: [], notes: [note] });
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
    expect(verdict.coverageGaps).toEqual([]);
    expect((JSON.parse(renderJson(verdict)) as { coverage_notes: string[] }).coverage_notes).toContain(note);
    expect(renderHuman(verdict)).toContain(`notes (not gating):\n  - ${note}`);
  }, 180_000);

  // Review 1 of 3.17.0, R1-DG-D-1, narrowed by review 2 (R2-DG-D-1): the suppressions step skips what the
  // project's .guardianignore lists, as review_pr's and a diff-scoped scan_sast's pass do (reviewPr.test.ts holds
  // review_pr's side) — a file moved INTO a left-out directory included. The weakened-tests step reads every path,
  // as in 3.16.1. With --rules-ref, the ref's copy decides: a change cannot leave its own suppression out by
  // adding its directory to the file.
  it("with diffBase: the suppressions step skips a path .guardianignore lists, the weakened-tests step does not — the ref's copy under rulesRef", async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    const write = (rel: string, text: string): void => {
      const abs = join(projectPath, ...rel.split('/'));
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, text);
    };
    git('init', '-q');
    for (const [rel, text] of Object.entries(IGNORED_BASE)) write(rel, text);
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    for (const [rel, text] of Object.entries(ignoredChange())) write(rel, text);
    rmSync(join(projectPath, DELETED_DIR), { recursive: true, force: true });
    rmSync(join(projectPath, ...MOVED_INTO_IGNORED.from.split('/')));
    // Staged, the move is a rename git reads (`-M`): listed by its old path, which is kept, and read.
    git('add', '-A', '--', MOVED_INTO_IGNORED.from, MOVED_INTO_IGNORED.to);
    const of = (r: Awaited<ReturnType<typeof runScans>>, tool: string): string[] =>
      r.findings
        .filter((f) => f.tool === tool)
        .map(rowOf)
        .sort();

    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    expect(of(result, 'guardian-suppressions')).toEqual(REPORTED.suppressions);
    expect(of(result, 'guardian-test-integrity')).toEqual(REPORTED.integrityCli);
    const atMedium = evaluateGate({ findings: result.findings, baseline: null, failOn: 'medium', steps: result.steps, droppedBaselineEntries: 0 });
    expect(atMedium.blocking.map((f) => f.file_path ?? '').sort()).toEqual(['legacy/old.test.js', 'src/b.py', 'src/c.test.js', 'third_party/lib/a.test.js']);

    // The change adds its own directory to .guardianignore: read from the tree, src/ is left out of the
    // suppressions step; read from the base (--rules-ref), it is reported. The weakened-tests step reads either way.
    // 3.21.0 (HD-4): read from the tree, the edit itself is said — a medium on .guardianignore (what it leaves out was
    // not judged as the merge base would); under --rules-ref the ref's copy decides, and nothing more is said.
    write('.guardianignore', `${IGNORED_BASE['.guardianignore'] ?? ''}src/\n`);
    const fromTree = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    expect(of(fromTree, 'guardian-suppressions')).toEqual(['scanner-config-changed .guardianignore:- medium']);
    expect(of(fromTree, 'guardian-test-integrity')).toEqual(REPORTED.integrityCli);
    const fromRef = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' }, rulesRef: { ref: 'BASE', commit, prefix: '' } });
    expect(of(fromRef, 'guardian-suppressions')).toEqual(REPORTED.suppressions);
    expect(of(fromRef, 'guardian-test-integrity')).toEqual(REPORTED.integrityCli);
  });

  // Review 2 of 3.17.0, R2-DG-D-1: nothing at the default --fail-on high changes from 3.16.1 — a focused test in a
  // path .guardianignore lists still blocks the CLI (dev-spec-driven's finish --run reads this exit code).
  it('with diffBase: a focused test in a path .guardianignore lists is high and blocks at --fail-on high, as in 3.16.1', async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    const test = (name: string, mod = ''): string => `it${mod}('${name}', () => { expect(1).toBe(1); });\n`;
    git('init', '-q');
    mkdirSync(join(projectPath, 'e2e'), { recursive: true });
    writeFileSync(join(projectPath, '.guardianignore'), 'e2e/\n');
    writeFileSync(join(projectPath, 'e2e', 'login.test.js'), test('login'));
    writeFileSync(join(projectPath, 'e2e', 'cart.test.js'), test('cart'));
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    writeFileSync(join(projectPath, 'e2e', 'login.test.js'), test('login', '.only'));

    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    expect(result.findings.filter((f) => f.tool === 'guardian-test-integrity').map(rowOf)).toEqual(['test-focused e2e/login.test.js:1 high']);
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'high', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(verdict.blocking.map((f) => f.file_path)).toEqual(['e2e/login.test.js']);
  });

  // Review 2 of 3.17.0, R2-DG-D-3: the step lists only what .guardianignore keeps, BEFORE its 500-file bound — a
  // left-out tree's 600 changed files never fill it, so the bare directive under src/ is read and reported.
  it("with diffBase: a left-out tree's changed files never fill the suppressions step's bound", async () => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    const write = (rel: string, text: string): void => {
      const abs = join(projectPath, ...rel.split('/'));
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, text);
    };
    git('init', '-q');
    for (const [rel, text] of Object.entries(capBase())) write(rel, text);
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    for (const [rel, text] of Object.entries(capChange())) write(rel, text);

    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    expect(result.findings.filter((f) => f.tool === 'guardian-suppressions').map(rowOf)).toEqual(CAP_REPORTED);
    const step = result.steps.find((s) => s.tool === 'guardian-suppressions');
    expect(step?.tools_run[0]?.reason).toMatch(CAP_REASON);
    expect(step?.notes).toBeUndefined();
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'medium', steps: result.steps, droppedBaselineEntries: 0 });
    expect(verdict.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(verdict.coverageNotes).toEqual([]);
  });

  // Review 3 of 3.17.0, R3-DG-1: a listed tree the change DELETES whole is no longer in the project, and the step
  // still never lists it — its member is .guardianignore's own test (a git listing holds only project paths), while
  // the findings' post-filter keeps the result filter's rule (reviewPr.test.ts holds review_pr's side).
  const deletedTree = async (base: Record<string, string>, change: Record<string, string>, tree: string) => {
    const projectPath = resolveProjectPath(makeProjectDir()).path;
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: projectPath, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
      return r.stdout.trim();
    };
    const write = (rel: string, text: string): void => {
      const abs = join(projectPath, ...rel.split('/'));
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, text);
    };
    git('init', '-q');
    for (const [rel, text] of Object.entries(base)) write(rel, text);
    git('add', '-A');
    git('commit', '-qm', 'base');
    const commit = git('rev-parse', 'HEAD');
    rmSync(join(projectPath, tree), { recursive: true, force: true });
    for (const [rel, text] of Object.entries(change)) write(rel, text);
    const result = await runScans({ projectPath, diffBase: { ref: 'BASE', commit, prefix: '' } });
    const step = result.steps.find((s) => s.tool === 'guardian-suppressions');
    const verdict = evaluateGate({ findings: result.findings, baseline: null, failOn: 'medium', steps: result.steps, droppedBaselineEntries: 0 });
    return { rows: result.findings.filter((f) => f.tool === 'guardian-suppressions').map(rowOf), step, verdict };
  };

  it("with diffBase: a listed tree's 600 files the change deletes never fill the suppressions step's bound", async () => {
    const { rows, step, verdict } = await deletedTree(deletedTreeBase(), deletedTreeChange(), DELETED_TREE);
    expect(rows).toEqual(CAP_REPORTED);
    expect(step?.tools_run[0]?.reason).toMatch(CAP_REASON);
    expect(step?.notes).toBeUndefined();
    expect(verdict.exitCode).toBe(CI_EXIT.GATE_FAILED);
    expect(verdict.coverageNotes).toEqual([]);
  });

  it('with diffBase: a directive of a listed tree the change deletes carries none it adds elsewhere', async () => {
    const { rows, step, verdict } = await deletedTree(carryBase(), carryChange(), CARRY_TREE);
    expect(rows).toEqual(CARRY_REPORTED);
    // One file read (src/z.py), nothing carried.
    expect(step?.tools_run[0]?.reason).toMatch(CAP_REASON);
    expect(step?.tools_run[0]?.reason).not.toMatch(/kept or moved/);
    expect(verdict.exitCode).toBe(CI_EXIT.GATE_FAILED);
  });
}, RUN_SCANS_SUITE_TIMEOUT_MS);
