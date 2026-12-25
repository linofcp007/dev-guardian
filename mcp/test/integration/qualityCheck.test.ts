/**
 * `quality_check` without `scripts/scan/quality-scan.sh`.
 *
 * Reproduced against the script: `find … | head -1` under `pipefail` lost
 * ruff (and radon) on a large Python tree; eslint, radon and staticcheck
 * output was captured and thrown away ("recognised but not parsed");
 * `categories` was never read; and `npx eslint` would download ESLint from
 * the network into a project that had none.
 *
 * Scanners are mocked at `runProcess`; the `runShellScript` mock is the
 * script, reporting nothing, so these tests also read the old tool honestly.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * One test writes 3 000 files: a file-level ceiling for a loaded full-suite
 * run, not a global one — see vitest.config.ts.
 */
vi.setConfig({ testTimeout: 180_000 });

vi.mock('../../src/runners/processRunner.js', () => ({ runProcess: vi.fn() }));
vi.mock('../../src/runners/shellRunner.js', () => ({ runShellScript: vi.fn() }));
vi.mock('../../src/tools/scanHelpers.js', async () => {
  const actual = await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>(
    '../../src/tools/scanHelpers.js',
  );
  return { ...actual, scannerAvailable: vi.fn() };
});

import { runProcess, type ProcessRunOptions, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { runShellScript } from '../../src/runners/shellRunner.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import type { Finding, ToolRun } from '../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/qualityCheck.js');
});

const here = dirname(fileURLToPath(import.meta.url));
const FIX = resolve(here, '..', 'fixtures', 'scanners');
const fixture = (name: string): string => readFileSync(join(FIX, name), 'utf8');

type Call = ProcessRunOptions & { args: string[] };
let calls: Call[] = [];
let ruffExit = 0;
/** Overrides of what an analyser writes, for the clean and the broken cases. */
let reports: { eslint?: string; radon?: string; staticcheck?: ProcessRunResult; ruff?: (cwd: string) => string } = {};

function result(exitCode: number, stdout = ''): ProcessRunResult {
  return { outcome: exitCode === 0 ? 'completed' : 'failed', exitCode, stdout, stderr: '', truncated: false };
}

function after(args: readonly string[], flag: string): string {
  return args[args.indexOf(flag) + 1] ?? '';
}

async function fakeScanner(opts: ProcessRunOptions): Promise<ProcessRunResult> {
  const call: Call = { ...opts, args: opts.args ?? [] };
  calls.push(call);
  const a = call.args;
  if (opts.command === 'jscpd') {
    const dir = after(a, '--output');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'jscpd-report.json'), fixture('jscpd.json'));
    return result(0);
  }
  if (opts.command === 'ruff') {
    if (ruffExit === 0) writeFileSync(after(a, '--output-file'), reports.ruff?.(opts.cwd ?? '') ?? fixture('ruff.json'));
    return result(ruffExit);
  }
  if (opts.command === 'radon') {
    writeFileSync(after(a, '-O'), reports.radon ?? fixture('radon-cc.json'));
    return result(0);
  }
  if (opts.command === 'staticcheck') return reports.staticcheck ?? result(1, fixture('staticcheck.jsonl'));
  if (a[0]?.endsWith('eslint.js')) {
    writeFileSync(after(a, '--output-file'), reports.eslint ?? fixture('eslint.json'));
    return result(1);
  }
  return result(0);
}

beforeEach(() => {
  calls = [];
  ruffExit = 0;
  reports = {};
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockImplementation(async (name: string) => `/fake/bin/${name}`);
  vi.mocked(runProcess).mockReset();
  vi.mocked(runProcess).mockImplementation(fakeScanner);
  vi.mocked(runShellScript).mockReset();
  vi.mocked(runShellScript).mockResolvedValue({ outcome: 'completed', exitCode: 0, stdout: '', stderr: '', truncated: false });
});

function plugin(project: string): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return {
    storage: new Storage(db),
    shell: { command: 'bash', args_prefix: [], needs_wsl_path_translate: false, label: 'fake' },
    scriptsDir: project,
    progressNotifier: { send: () => {} },
  };
}

interface QualityResult {
  ok: true;
  scan_id: string;
  coverage: string;
  tools_run: ToolRun[];
  missing_tools: string[];
  findings_count_by_severity: Record<string, number>;
  top_findings: Finding[];
  category_filter?: { categories: string[]; withheld: number; withheld_by_category?: Record<string, number> };
}

async function quality(project: string, input: Record<string, unknown> = {}) {
  const tool = TOOLS.find((t) => t.name === 'quality_check');
  if (!tool) throw new Error('quality_check not registered');
  const p = plugin(project);
  const r = await tool.handler({ project_path: project, force: true, ...input }, p);
  return { r: r as unknown as QualityResult, p };
}

const total = (c: Record<string, number>): number => Object.values(c).reduce((a, b) => a + b, 0);

/** A project with Python, JS (ESLint configured and installed locally) and Go. */
function polyglot(): string {
  const dir = makeTempDir('quality-');
  writeFileSync(join(dir, 'app.py'), 'x = 1\n');
  writeFileSync(join(dir, 'package.json'), '{"name":"x"}\n');
  writeFileSync(join(dir, 'eslint.config.js'), 'export default [];\n');
  mkdirSync(join(dir, 'node_modules', 'eslint', 'bin'), { recursive: true });
  writeFileSync(join(dir, 'node_modules', 'eslint', 'bin', 'eslint.js'), '// fake\n');
  writeFileSync(join(dir, 'go.mod'), 'module x\n');
  return dir;
}

describe('quality_check', () => {
  it('parses eslint, radon and staticcheck into findings alongside jscpd and ruff', async () => {
    const { r, p } = await quality(polyglot());
    expect(r.ok).toBe(true);
    const byTool = new Map<string, number>();
    for (const f of p.storage.findings.listByScan(r.scan_id)) byTool.set(f.tool, (byTool.get(f.tool) ?? 0) + 1);
    expect(Object.fromEntries(byTool)).toEqual({ jscpd: 2, ruff: 3, radon: 3, eslint: 3, staticcheck: 3 });
    expect(total(r.findings_count_by_severity)).toBe(14);
    for (const name of ['jscpd', 'ruff', 'radon', 'eslint', 'staticcheck']) {
      expect(r.tools_run.find((t) => t.name === name)?.status, name).toBe('ok');
    }
    // What the analysers could not read is said, not dropped — and it is a
    // gap: those files were not analysed.
    expect(r.tools_run.find((t) => t.name === 'eslint')?.reason).toMatch(/broken\.js/);
    expect(r.tools_run.find((t) => t.name === 'radon')?.reason).toMatch(/broken\.py/);
    expect(r.tools_run.find((t) => t.name === 'staticcheck')?.reason).toMatch(/bad\.go/);
    expect([...r.missing_tools].sort()).toEqual(['eslint', 'radon', 'staticcheck']);
    expect(r.coverage).toBe('partial');
  });

  it('reads full coverage when every analyser read every file', async () => {
    reports = { eslint: '[]', radon: '{}', staticcheck: result(0, '') };
    const { r } = await quality(polyglot());
    expect(r.missing_tools).toEqual([]);
    expect(r.coverage).toBe('full');
  });

  it('staticcheck exiting non-zero with no JSON is failed — go missing, no packages — never clean', async () => {
    reports = {
      eslint: '[]',
      radon: '{}',
      staticcheck: { ...result(1, ''), stderr: 'staticcheck: exec: "go": executable file not found in $PATH\n' },
    };
    const { r } = await quality(polyglot());
    const sc = r.tools_run.find((t) => t.name === 'staticcheck');
    expect(sc?.status).toBe('failed');
    expect(sc?.reason).toMatch(/"go": executable file not found/);
    expect(r.coverage).toBe('partial');
  });

  it('a staticcheck run whose only output is compile errors analysed nothing — failed', async () => {
    const compileOnly = fixture('staticcheck.jsonl')
      .split('\n')
      .filter((l) => l.includes('"compile"'))
      .join('\n');
    reports = { eslint: '[]', radon: '{}', staticcheck: result(1, compileOnly) };
    const { r } = await quality(polyglot());
    const sc = r.tools_run.find((t) => t.name === 'staticcheck');
    expect(sc?.status).toBe('failed');
    expect(sc?.reason).toMatch(/bad\.go/);
  });

  it('runs ruff and radon on a project with 3 000 .py files and no Python manifest', async () => {
    const dir = makeTempDir('quality-py-');
    mkdirSync(join(dir, 'pkg'));
    for (let i = 0; i < 3000; i++) writeFileSync(join(dir, 'pkg', `m${i}.py`), 'x = 1\n');
    const { r } = await quality(dir);
    expect(calls.some((c) => c.command === 'ruff')).toBe(true);
    expect(calls.some((c) => c.command === 'radon')).toBe(true);
    expect(r.tools_run.find((t) => t.name === 'ruff')?.status).toBe('ok');
  });

  it('never runs npx, and says so when ESLint is configured but not installed locally', async () => {
    const dir = makeTempDir('quality-js-');
    writeFileSync(join(dir, 'package.json'), '{"name":"x"}\n');
    writeFileSync(join(dir, '.eslintrc.json'), '{}\n');
    const { r } = await quality(dir);
    expect(calls.some((c) => c.command === 'npx' || c.args.includes('eslint'))).toBe(false);
    const eslint = r.tools_run.find((t) => t.name === 'eslint');
    expect(eslint?.status).toBe('skipped');
    expect(eslint?.reason).toMatch(/node_modules/);
    expect(r.missing_tools).toContain('eslint');
    expect(r.coverage).toBe('partial');
  });

  it('runs a locally installed ESLint with node, never through npx', async () => {
    await quality(polyglot());
    const eslint = calls.find((c) => c.args[0]?.endsWith('eslint.js'));
    expect(eslint?.command).toBe(process.execPath);
    expect(calls.some((c) => c.command === 'npx')).toBe(false);
  });

  it("the project's ESLint (its code) gets a test command's environment: no credential, no GUARDIAN_*", async () => {
    const saved = { token: process.env['GITHUB_TOKEN'], guardian: process.env['GUARDIAN_OFFLINE'] };
    process.env['GITHUB_TOKEN'] = 'ghp_fake_for_the_test';
    try {
      await quality(polyglot());
    } finally {
      if (saved.token === undefined) delete process.env['GITHUB_TOKEN'];
      else process.env['GITHUB_TOKEN'] = saved.token;
    }
    const eslint = calls.find((c) => c.args[0]?.endsWith('eslint.js'));
    expect(eslint?.extendEnv).toBe(false);
    const names = Object.keys(eslint?.env ?? {});
    expect(names.some((n) => n.toUpperCase() === 'PATH')).toBe(true);
    expect(names).not.toContain('GITHUB_TOKEN');
    expect(names.filter((n) => n.toUpperCase().startsWith('GUARDIAN_'))).toEqual([]);
    expect(saved.guardian).toBe(process.env['GUARDIAN_OFFLINE']);
  });

  it('reads the project itself for code nobody needs and tests that cannot fail — in a scope too, against the whole project', async () => {
    const dir = makeTempDir('quality-junk-');
    mkdirSync(join(dir, 'src'));
    writeFileSync(join(dir, 'package.json'), '{"name":"x","private":true,"main":"src/a.js"}\n');
    writeFileSync(join(dir, 'src', 'a.js'), 'export function used() { return 1; }\nexport function lonely() { return 2; }\n');
    writeFileSync(join(dir, 'src', 'b.js'), "import { used } from './a.js';\nused();\nfunction lonelyToo() {}\n");
    writeFileSync(join(dir, 'src', 'a.test.js'), "it('loads', () => { used(); });\n");
    const { r, p } = await quality(dir, { categories: ['junk', 'weak-test'] });
    const mine = (scan: string, from = p): string[] => from.storage.findings.listByScan(scan).filter((f) => f.tool === 'guardian-junk').map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}`).sort();
    expect(mine(r.scan_id)).toEqual(['test-without-assertion src/a.test.js', 'unused-name src/a.js', 'unused-name src/b.js']);
    expect(r.findings_count_by_severity['info']).toBe(3);
    expect(r.tools_run.find((t) => t.name === 'guardian-junk')).toEqual({ name: 'guardian-junk', status: 'ok' });
    const scoped = await quality(dir, { scope: { paths: ['src/a.js'] } });
    expect(mine(scoped.r.scan_id, scoped.p)).toEqual(['unused-name src/a.js']);
    const noCode = await quality(dir, { scope: { paths: ['package.json'] } });
    expect(noCode.r.tools_run.map((t) => t.name)).not.toContain('guardian-junk');

    // A package others install: what it exports is not unused.
    writeFileSync(join(dir, 'package.json'), '{"name":"x","main":"src/a.js"}\n');
    const published = await quality(dir);
    expect(mine(published.r.scan_id, published.p)).toEqual(['test-without-assertion src/a.test.js', 'unused-name src/b.js']);
    expect(published.r.tools_run.find((t) => t.name === 'guardian-junk')).toMatchObject({ status: 'ok', reason: expect.stringMatching(/^1 exported name\(s\) nothing here uses are not listed/) as unknown });
  });

  it("the junk pass: a file .guardianignore leaves out is a use and never a finding; no file in its languages is a skipped run", async () => {
    const dir = makeTempDir('quality-junk-out-');
    mkdirSync(join(dir, 'old'));
    writeFileSync(join(dir, '.guardianignore'), 'old/\n');
    writeFileSync(join(dir, 'a.js'), 'function lonely() { return 1; }\nfunction kept() { return 1; }\n');
    writeFileSync(join(dir, 'old', 'b.js'), 'kept();\nfunction mine() { return 1; }\n');
    const { r, p } = await quality(dir);
    expect(p.storage.findings.listByScan(r.scan_id).filter((f) => f.tool === 'guardian-junk').map((f) => f.title)).toEqual(['lonely is used nowhere in this project']);

    // What git tracks in a build's folder is scanned by nothing, and may use a name.
    mkdirSync(join(dir, 'build'));
    writeFileSync(join(dir, 'build', 'webpack.config.js'), 'lonely();\nfunction mine() { return 1; }\n');
    for (const args of [['init', '-q'], ['add', '-A']]) execFileSync('git', args, { cwd: dir });
    const tracked = await quality(dir);
    expect(tracked.p.storage.findings.listByScan(tracked.r.scan_id).filter((f) => f.tool === 'guardian-junk')).toEqual([]);

    const none = makeTempDir('quality-junk-none-');
    writeFileSync(join(none, 'a.txt'), 'words\n');
    expect((await quality(none)).r.tools_run.find((t) => t.name === 'guardian-junk')).toEqual({ name: 'guardian-junk', status: 'skipped', reason: 'no file in a language it reads' });
  });

  it('honours categories in the response, and still records every finding', async () => {
    const { r, p } = await quality(polyglot(), { categories: ['duplicate'] });
    expect(total(r.findings_count_by_severity)).toBe(2);
    expect(r.category_filter?.categories).toEqual(['duplicate']);
    expect(r.category_filter?.withheld).toBe(12);
    expect(p.storage.findings.listByScan(r.scan_id)).toHaveLength(14);

    const naming = await quality(polyglot(), { categories: ['naming'] });
    // eslint camelcase + staticcheck ST1003.
    expect(total(naming.r.findings_count_by_severity)).toBe(2);
    const complexity = await quality(polyglot(), { categories: ['complexity'] });
    // radon x3 + eslint complexity.
    expect(total(complexity.r.findings_count_by_severity)).toBe(4);
  });

  // 3.6.1: Ruff 0.5 – 0.12 report a syntax error with `code: null`, which
  // was dropped — run ok, coverage full, the file never linted. Hand-made
  // from Ruff's JSON renderer snapshot at 0.12.0 (ruff is not installed here).
  it.each([
    ['the whole project', {}],
    ['a scope', { scope: { paths: ['broken.py', 'ok.py'] } }],
  ])('a Python file Ruff could not parse is partially_parsed and ruff is missing (%s)', async (_label, input) => {
    reports.ruff = (dir) =>
      JSON.stringify([
        {
          cell: null,
          code: null,
          end_location: { column: 1, row: 2 },
          filename: join(dir, 'broken.py'),
          fix: null,
          location: { column: 15, row: 1 },
          message: 'SyntaxError: Expected one or more symbol names after import',
          noqa_row: null,
          url: null,
        },
      ]);
    const dir = makeTempDir('quality-ruff-syntax-');
    writeFileSync(join(dir, 'broken.py'), 'from x import\n');
    writeFileSync(join(dir, 'ok.py'), 'x = 1\n');
    const { r } = await quality(dir, input);
    const ruff = r.tools_run.find((t) => t.name === 'ruff');
    expect(ruff?.status).toBe('ok');
    expect(ruff?.partially_parsed).toEqual([
      { file: 'broken.py', type: 'Syntax error', message: 'SyntaxError: Expected one or more symbol names after import' },
    ]);
    expect(ruff?.reason).toMatch(/broken\.py/);
    expect(r.missing_tools.filter((m) => m === 'ruff')).toEqual(['ruff']);
    expect(r.coverage).toBe('partial');
  });

  it('a scanner that errors is failed and coverage is partial, not "0 findings"', async () => {
    ruffExit = 2;
    const dir = makeTempDir('quality-fail-');
    writeFileSync(join(dir, 'a.py'), 'x = 1\n');
    const { r } = await quality(dir);
    expect(r.tools_run.find((t) => t.name === 'ruff')?.status).toBe('failed');
    expect(r.coverage).toBe('partial');
  });
});

// --- task 15: .guardian/budgets.yml (duplication %, complexity) ----------
//
// The jscpd fixture (fixtures/scanners/jscpd.json) has duplicatedLines: 28,
// lines: 5000 -> 0.56% duplication (no `percentage` field in the fixture
// itself, so this also exercises the duplicatedLines/lines fallback). The
// radon fixture's highest function/method complexity is 57 ("monster").

function writeBudgets(dir: string, yaml: string): void {
  mkdirSync(join(dir, '.guardian'), { recursive: true });
  writeFileSync(join(dir, '.guardian', 'budgets.yml'), yaml, 'utf8');
}

describe('quality_check budgets', () => {
  it('reports a duplication-budget violation as a finding', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  duplication_pct: 0.5\n');
    const { r, p } = await quality(dir);
    expect(r.tools_run.find((t) => t.name === 'budgets')?.status).toBe('ok');
    const findings = p.storage.findings.listByScan(r.scan_id);
    const violation = findings.find((f) => f.rule_id === 'quality.duplication_pct');
    expect(violation).toBeDefined();
    expect(violation?.category).toBe('quality');
    expect(violation?.tool).toBe('budgets');
  });

  it('reports a complexity-budget violation as a finding', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  complexity: 50\n');
    const { r, p } = await quality(dir);
    const findings = p.storage.findings.listByScan(r.scan_id);
    const violation = findings.find((f) => f.rule_id === 'quality.complexity');
    expect(violation).toBeDefined();
    expect(violation?.message).toContain('57');
  });

  it('reports no budget findings when both measurements are within budget', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  duplication_pct: 50\n  complexity: 1000\n');
    const { r, p } = await quality(dir);
    const findings = p.storage.findings.listByScan(r.scan_id);
    expect(findings.filter((f) => f.tool === 'budgets')).toEqual([]);
    expect(r.tools_run.find((t) => t.name === 'budgets')?.status).toBe('ok');
  });

  it('does nothing when there is no budgets file at all (no tools_run entry, no findings)', async () => {
    const dir = polyglot();
    const { r, p } = await quality(dir);
    expect(r.tools_run.find((t) => t.name === 'budgets')).toBeUndefined();
    expect(p.storage.findings.listByScan(r.scan_id).filter((f) => f.tool === 'budgets')).toEqual([]);
  });

  it('reports budgets as a failed tools_run entry, never silently, when the file is invalid', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  duplication_pct: "not a number"\n');
    const { r } = await quality(dir);
    const entry = r.tools_run.find((t) => t.name === 'budgets');
    expect(entry?.status).toBe('failed');
    expect(entry?.reason).toMatch(/budgets\.yml/);
  });

  it('a duplication-budget violation is visible under categories: [duplicate], not withheld as an unclassified "budget"', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  duplication_pct: 0.5\n');
    const { r } = await quality(dir, { categories: ['duplicate'] });
    expect(r.top_findings.some((f) => f.rule_id === 'quality.duplication_pct')).toBe(true);
    expect(r.category_filter?.withheld_by_category?.['budget']).toBeUndefined();
  });

  it('a complexity-budget violation is visible under categories: [complexity], not withheld as an unclassified "budget"', async () => {
    const dir = polyglot();
    writeBudgets(dir, 'quality:\n  complexity: 50\n');
    const { r } = await quality(dir, { categories: ['complexity'] });
    expect(r.top_findings.some((f) => f.rule_id === 'quality.complexity')).toBe(true);
    expect(r.category_filter?.withheld_by_category?.['budget']).toBeUndefined();
  });
});
