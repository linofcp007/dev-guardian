/**
 * Integration tests for detect_stack, init_project, observability_setup,
 * perf_check.
 *
 * detect_stack is pure in-process filesystem detection now (no shell) — real
 * temp directories, no mocking. init_project still shells out to
 * initial-scan.sh → mock runShellScript.
 * perf_check spawns scanner CLI → mock runProcess + scannerAvailable.
 * observability_setup is pure file-system logic — no execa to mock.
 */

import { GuardianDatabase as Database } from '../../src/storage/db.js';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';
import { makeTempDir, cleanupTempDirs } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);

vi.mock('../../src/runners/processRunner.js', () => ({
  runProcess: vi.fn(),
}));
vi.mock('../../src/runners/shellRunner.js', () => ({
  runShellScript: vi.fn(),
}));
vi.mock('../../src/tools/scanHelpers.js', async () => {
  const actual =
    await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>(
      '../../src/tools/scanHelpers.js',
    );
  return { ...actual, scannerAvailable: vi.fn() };
});
// init_project's secrets-status fix (see the 'reports uncommitted secrets'
// test) drives runGitleaksScan, which reads repository state through
// git.js. Mocked here rather than run against a real repo: `repoState` and
// `uncommittedFiles` are swapped for controllable fakes, everything else
// (log_opts helpers, etc.) passes through unchanged — but the working-tree
// pass's other listing (3.20.0: the tracked files under a working-tree-encoding), which asks
// git of the faked repository: none (the project is no repository at all).
vi.mock('../../src/runners/git.js', async () => {
  const actual =
    await vi.importActual<typeof import('../../src/runners/git.js')>('../../src/runners/git.js');
  return { ...actual, repoState: vi.fn(), uncommittedFiles: vi.fn(), encodedTracked: vi.fn(async () => []) };
});

import { runProcess } from '../../src/runners/processRunner.js';
import { runShellScript } from '../../src/runners/shellRunner.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import { repoState, uncommittedFiles } from '../../src/runners/git.js';

import type { PluginContext } from '../../src/context.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import type { StackSnapshot } from '../../src/types.js';

beforeAll(async () => {
  await import('../../src/tools/securityScanFull.js');
  await import('../../src/tools/scanSast.js');
  await import('../../src/tools/scanSecrets.js');
  await import('../../src/tools/scanDeps.js');
  await import('../../src/tools/scanContainers.js');
  await import('../../src/tools/scanIac.js');
  await import('../../src/tools/bugHunt.js');
  await import('../../src/tools/qualityCheck.js');
  await import('../../src/tools/reviewPr.js');
  await import('../../src/tools/depsAudit.js');
  await import('../../src/tools/depsUpdatePlan.js');
  await import('../../src/tools/complianceCheck.js');
  await import('../../src/tools/generateSbom.js');
  await import('../../src/tools/detectStack.js');
  await import('../../src/tools/initProject.js');
  await import('../../src/tools/observabilitySetup.js');
  await import('../../src/tools/perfCheck.js');
});

function tempProject(): string {
  return makeTempDir('ops-tools-');
}

/**
 * `<its own temp dir>/scripts`: init_project reads its baselines from the
 * sibling `configs/`. A bare `makeTempDir()` as the scripts dir put that
 * sibling at `<os temp>/configs` — one fixed directory every test and every
 * concurrent run shared, and nothing removed (review 3.0, R7).
 */
function pluginScriptsDir(): string {
  const scriptsDir = join(makeTempDir('init-plugin-'), 'scripts');
  mkdirSync(scriptsDir, { recursive: true });
  return scriptsDir;
}

function getTool(name: string) {
  const t = TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`Tool '${name}' not registered`);
  return t;
}

/** A `detect_stack` snapshot that detected exactly `languages`. */
function stackSnapshot(languages: string[]): StackSnapshot {
  return {
    os: 'linux', arch: 'x64', languages, package_managers: [], frameworks: [], existing_tools: [],
    has_docker: false, has_compose: false, has_terraform: false, has_kubernetes: false,
    has_ansible: false, has_github_actions: false, has_gitlab_ci: false, has_iac: false, projects: [],
  };
}

function makePlugin(projectPath: string, scriptsDir?: string): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  const storage = new Storage(db);
  return {
    storage,
    shell: {
      command: 'bash',
      args_prefix: [],
      needs_wsl_path_translate: false,
      label: 'fake',
    },
    scriptsDir: scriptsDir ?? projectPath,
    progressNotifier: { send: () => {} },
  };
}

beforeEach(() => {
  vi.mocked(runProcess).mockReset();
  vi.mocked(runShellScript).mockReset();
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(repoState).mockReset();
  vi.mocked(uncommittedFiles).mockReset();
});

afterEach(() => {
  vi.mocked(runProcess).mockReset();
  vi.mocked(runShellScript).mockReset();
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(repoState).mockReset();
  vi.mocked(uncommittedFiles).mockReset();
});

describe('detect_stack', () => {
  // detect_stack runs entirely in-process (`runners/stackDetect.ts`) — no
  // bash, no runShellScript. Real filesystem, no mocking; see
  // `test/unit/runners/stackDetect.test.ts` for the detection logic itself.
  it('detects the project stack in-process and persists a snapshot', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);
    writeFileSync(
      join(project, 'package.json'),
      JSON.stringify({ name: 'x', dependencies: { react: '^18.0.0', next: '^14.0.0' } }),
      'utf8',
    );
    mkdirSync(join(project, '.github', 'workflows'), { recursive: true });

    const tool = getTool('detect_stack');
    const r = (await tool.handler({ project_path: project }, plugin)) as {
      ok: true;
      snapshot: { languages: string[]; frameworks: string[]; has_github_actions: boolean };
      snapshot_id: number;
    };
    expect(r.ok).toBe(true);
    expect(r.snapshot.languages).toEqual(['javascript']);
    expect(r.snapshot.frameworks.sort()).toEqual(['nextjs', 'react']);
    expect(r.snapshot.has_github_actions).toBe(true);
    // Persisted?
    expect(plugin.storage.stack.getLatest()?.snapshot.languages).toEqual(['javascript']);
  });

  it('reports target_not_found when project_path does not resolve (invalid path)', async () => {
    const plugin = makePlugin(tempProject());
    const missing = join(tempProject(), 'does-not-exist');
    const tool = getTool('detect_stack');
    const r = (await tool.handler({ project_path: missing }, plugin)) as
      | { ok: true }
      | { ok: false; error: { code: string } };
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.code).toBe('target_not_found');
  });
});

describe('init_project', () => {
  it('copies profile configs into the project (idempotent)', async () => {
    const project = tempProject();
    // Build a fake "configs/" alongside scripts/ so initProject can resolve them.
    const scriptsDir = pluginScriptsDir();
    const configsDir = join(scriptsDir, '..', 'configs');
    mkdirSync(join(configsDir, 'gitleaks'), { recursive: true });
    mkdirSync(join(configsDir, 'renovate'), { recursive: true });
    mkdirSync(join(configsDir, 'semgrep'), { recursive: true });
    mkdirSync(join(configsDir, 'pre-commit'), { recursive: true });
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl\n', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate.json'), '{}', 'utf8');
    writeFileSync(join(configsDir, 'semgrep', 'base.yml'), 'rules: []\n', 'utf8');
    writeFileSync(
      join(configsDir, 'pre-commit', 'pre-commit-config.yaml'),
      'repos: []\n',
      'utf8',
    );
    // The tool guards `existsSync(scripts/scan/initial-scan.sh)` before
    // invoking the runner. Drop a stub so the mocked runShellScript is reached.
    mkdirSync(join(scriptsDir, 'scan'), { recursive: true });
    writeFileSync(join(scriptsDir, 'scan', 'initial-scan.sh'), '#!/bin/sh\necho ok\n', 'utf8');

    const plugin = makePlugin(project, scriptsDir);
    vi.mocked(runShellScript).mockResolvedValue({
      outcome: 'completed',
      exitCode: 0,
      stdout: 'Estado inicial:\n  Secrets: 0 findings',
      stderr: '',
      truncated: false,
    });

    const tool = getTool('init_project');
    const r = (await tool.handler(
      { project_path: project, profile: 'standard' },
      plugin,
    )) as {
      ok: true;
      files_written: { target: string }[];
      files_skipped: { target: string }[];
      profile: string;
      initial_state: string[];
    };
    expect(r.ok).toBe(true);
    expect(r.profile).toBe('standard');
    expect(r.files_written.map((f) => f.target).sort()).toEqual([
      '.gitleaks.toml',
      '.pre-commit-config.yaml',
      '.semgrep.yml',
      'renovate.json',
    ]);
    expect(existsSync(join(project, '.gitleaks.toml'))).toBe(true);
    expect(existsSync(join(project, 'renovate.json'))).toBe(true);
    expect(r.initial_state.length).toBeGreaterThan(0);

    // Idempotent: second call writes nothing, all skipped.
    const r2 = (await tool.handler({ project_path: project, profile: 'standard' }, plugin)) as {
      ok: true;
      files_written: unknown[];
      files_skipped: { reason_skipped: string }[];
    };
    expect(r2.files_written).toHaveLength(0);
    expect(r2.files_skipped.every((s) => s.reason_skipped === 'already_exists')).toBe(true);
  });

  it('respects apply=false (dry-run)', async () => {
    const project = tempProject();
    const scriptsDir = pluginScriptsDir();
    const configsDir = join(scriptsDir, '..', 'configs');
    mkdirSync(join(configsDir, 'gitleaks'), { recursive: true });
    mkdirSync(join(configsDir, 'renovate'), { recursive: true });
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl\n', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate.json'), '{}', 'utf8');

    const plugin = makePlugin(project, scriptsDir);

    const tool = getTool('init_project');
    const r = (await tool.handler(
      { project_path: project, profile: 'minimal', apply: false },
      plugin,
    )) as { ok: true; applied: boolean; files_written: unknown[] };
    expect(r.applied).toBe(false);
    expect(r.files_written).toHaveLength(0);
    expect(existsSync(join(project, '.gitleaks.toml'))).toBe(false);
  });

  it("reports this project's stack snapshot, never another project's newer one (Task 24)", async () => {
    const project = tempProject();
    const other = tempProject();
    const scriptsDir = pluginScriptsDir();
    const configsDir = join(scriptsDir, '..', 'configs');
    mkdirSync(join(configsDir, 'gitleaks'), { recursive: true });
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl\n', 'utf8');
    const plugin = makePlugin(project, scriptsDir);
    plugin.storage.stack.insert({ project_path: other, snapshot: stackSnapshot(['python']) });

    const none = (await getTool('init_project').handler(
      { project_path: project, profile: 'minimal', apply: false },
      plugin,
    )) as { ok: true; stack_snapshot: { languages: string[] } | null };
    expect(none.stack_snapshot).toBeNull();

    plugin.storage.stack.insert({ project_path: project, snapshot: stackSnapshot(['go']) });
    plugin.storage.stack.insert({ project_path: other, snapshot: stackSnapshot(['ruby']) });
    const own = (await getTool('init_project').handler(
      { project_path: project, profile: 'minimal', apply: false },
      plugin,
    )) as { ok: true; stack_snapshot: { languages: string[] } | null };
    expect(own.stack_snapshot?.languages).toEqual(['go']);
  });

  // --- task 15: paranoid is genuinely stricter, not a standard alias ------

  function makeFullConfigsDir(scriptsDir: string): string {
    const configsDir = join(scriptsDir, '..', 'configs');
    for (const sub of ['gitleaks', 'renovate', 'semgrep', 'pre-commit']) {
      mkdirSync(join(configsDir, sub), { recursive: true });
    }
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl standard\n', 'utf8');
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks-paranoid.toml'), '# gl paranoid\n', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate.json'), '{"standard":true}', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate-paranoid.json'), '{"paranoid":true}', 'utf8');
    writeFileSync(join(configsDir, 'semgrep', 'base.yml'), 'rules: []\n', 'utf8');
    writeFileSync(join(configsDir, 'pre-commit', 'pre-commit-config.yaml'), 'repos: []\n', 'utf8');
    return configsDir;
  }

  it('paranoid installs the paranoid gitleaks/renovate variants, not the standard ones', async () => {
    const project = tempProject();
    const scriptsDir = pluginScriptsDir();
    makeFullConfigsDir(scriptsDir);
    mkdirSync(join(scriptsDir, 'scan'), { recursive: true });
    writeFileSync(join(scriptsDir, 'scan', 'initial-scan.sh'), '#!/bin/sh\necho ok\n', 'utf8');

    const plugin = makePlugin(project, scriptsDir);
    vi.mocked(runShellScript).mockResolvedValue({
      outcome: 'completed', exitCode: 0, stdout: '', stderr: '', truncated: false,
    });

    const tool = getTool('init_project');
    const r = (await tool.handler({ project_path: project, profile: 'paranoid' }, plugin)) as {
      ok: true;
      files_written: { target: string; source: string }[];
    };
    expect(r.ok).toBe(true);
    const bySource = Object.fromEntries(r.files_written.map((f) => [f.target, f.source]));
    expect(bySource['.gitleaks.toml']).toBe('gitleaks/gitleaks-paranoid.toml');
    expect(bySource['renovate.json']).toBe('renovate/renovate-paranoid.json');
    expect(readFileSync(join(project, '.gitleaks.toml'), 'utf8')).toContain('paranoid');
    expect(readFileSync(join(project, 'renovate.json'), 'utf8')).toContain('paranoid');
  });

  it('standard installs the standard gitleaks/renovate files (not the paranoid ones)', async () => {
    const project = tempProject();
    const scriptsDir = pluginScriptsDir();
    makeFullConfigsDir(scriptsDir);
    mkdirSync(join(scriptsDir, 'scan'), { recursive: true });
    writeFileSync(join(scriptsDir, 'scan', 'initial-scan.sh'), '#!/bin/sh\necho ok\n', 'utf8');

    const plugin = makePlugin(project, scriptsDir);
    vi.mocked(runShellScript).mockResolvedValue({
      outcome: 'completed', exitCode: 0, stdout: '', stderr: '', truncated: false,
    });

    const tool = getTool('init_project');
    const r = (await tool.handler({ project_path: project, profile: 'standard' }, plugin)) as {
      ok: true;
      files_written: { target: string; source: string }[];
    };
    const bySource = Object.fromEntries(r.files_written.map((f) => [f.target, f.source]));
    expect(bySource['.gitleaks.toml']).toBe('gitleaks/gitleaks.toml');
    expect(bySource['renovate.json']).toBe('renovate/renovate.json');
  });

  // --- task 15: the first-pass status uses the TS secret scan helper ------
  // (history + working tree), not just initial-scan.sh's own gitleaks call,
  // which only reads commits — so an uncommitted .env used to show clean.

  it("computes the secrets line from gitleaks directly, catching what the shell script's own history-only pass would miss", async () => {
    const project = tempProject();
    const scriptsDir = pluginScriptsDir();
    const configsDir = join(scriptsDir, '..', 'configs');
    mkdirSync(join(configsDir, 'gitleaks'), { recursive: true });
    mkdirSync(join(configsDir, 'renovate'), { recursive: true });
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl\n', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate.json'), '{}', 'utf8');
    mkdirSync(join(scriptsDir, 'scan'), { recursive: true });
    writeFileSync(join(scriptsDir, 'scan', 'initial-scan.sh'), '#!/bin/sh\necho ok\n', 'utf8');
    // `uncommittedFiles` is mocked below to CLAIM `.env` is uncommitted, but
    // the copy step that follows (gitleaksScan.ts's filesPass) reads the
    // real file from disk before handing it to gitleaks, so it has to
    // actually be there.
    writeFileSync(join(project, '.env'), 'API_KEY=sk_live_51ABCDEFGHIJKLMNOPQRSTUVWX\n', 'utf8');

    const plugin = makePlugin(project, scriptsDir);
    // The shell script's own (history-only) pass says clean — exactly the
    // bug: an uncommitted .env is invisible to `gitleaks detect` alone.
    vi.mocked(runShellScript).mockResolvedValue({
      outcome: 'completed',
      exitCode: 0,
      stdout: 'Estado inicial do projeto:\n\n  Secrets: 0 findings\n',
      stderr: '',
      truncated: false,
    });
    vi.mocked(scannerAvailable).mockResolvedValue('/usr/bin/gitleaks');
    vi.mocked(repoState).mockResolvedValue({ kind: 'has_commits', toplevel: project });
    vi.mocked(uncommittedFiles).mockResolvedValue(['.env']);
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const args = opts.args ?? [];
      const reportArg = args.find((a) => a.startsWith('--report-path='));
      const reportPath = reportArg?.slice('--report-path='.length);
      const isWorkingTree = args.includes('--no-git');
      if (reportPath) {
        const findings = isWorkingTree
          ? [{ RuleID: 'generic-api-key-strict', Description: 'x', StartLine: 1, EndLine: 1, File: '.env' }]
          : [];
        writeFileSync(reportPath, JSON.stringify(findings), 'utf8');
      }
      return {
        outcome: 'completed' as const,
        exitCode: isWorkingTree ? 1 : 0,
        stdout: '',
        stderr: isWorkingTree ? '' : '1 commits scanned.\n',
        truncated: false,
      };
    });

    const tool = getTool('init_project');
    const r = (await tool.handler({ project_path: project, profile: 'minimal' }, plugin)) as {
      ok: true;
      initial_state: string[];
    };
    expect(r.ok).toBe(true);
    expect(r.initial_state.some((l) => /Secrets: 1 findings/.test(l))).toBe(true);
    expect(r.initial_state.some((l) => /Secrets: 0 findings/.test(l))).toBe(false);
  });

  it('leaves the shell summary untouched when gitleaks is not installed (nothing to correct it with)', async () => {
    const project = tempProject();
    const scriptsDir = pluginScriptsDir();
    const configsDir = join(scriptsDir, '..', 'configs');
    mkdirSync(join(configsDir, 'gitleaks'), { recursive: true });
    mkdirSync(join(configsDir, 'renovate'), { recursive: true });
    writeFileSync(join(configsDir, 'gitleaks', 'gitleaks.toml'), '# gl\n', 'utf8');
    writeFileSync(join(configsDir, 'renovate', 'renovate.json'), '{}', 'utf8');
    mkdirSync(join(scriptsDir, 'scan'), { recursive: true });
    writeFileSync(join(scriptsDir, 'scan', 'initial-scan.sh'), '#!/bin/sh\necho ok\n', 'utf8');

    const plugin = makePlugin(project, scriptsDir);
    vi.mocked(runShellScript).mockResolvedValue({
      outcome: 'completed',
      exitCode: 0,
      stdout: 'Estado inicial do projeto:\n\n  Vulnerabilidades: 0\n',
      stderr: '',
      truncated: false,
    });
    vi.mocked(scannerAvailable).mockResolvedValue(null);

    const tool = getTool('init_project');
    const r = (await tool.handler({ project_path: project, profile: 'minimal' }, plugin)) as {
      ok: true;
      initial_state: string[];
    };
    expect(r.ok).toBe(true);
    expect(r.initial_state).toEqual(['Estado inicial do projeto:', '  Vulnerabilidades: 0']);
  });
});

describe('observability_setup', () => {
  it('returns proposals for a Node project without writing when apply=false', async () => {
    const project = tempProject();
    writeFileSync(join(project, 'package.json'), '{"name":"x"}', 'utf8');
    const plugin = makePlugin(project);

    const tool = getTool('observability_setup');
    const r = (await tool.handler({ project_path: project }, plugin)) as {
      ok: true;
      stack_inferred: string;
      proposals: Array<{ target: string; language: string }>;
      files_written: string[];
    };
    expect(r.stack_inferred).toBe('node');
    expect(r.proposals.map((p) => p.target).sort()).toEqual(['src/logger.ts', 'src/metrics.ts']);
    expect(r.files_written).toEqual([]);
    expect(existsSync(join(project, 'src/logger.ts'))).toBe(false);
  });

  it('writes the proposals when apply=true (idempotent for existing files)', async () => {
    const project = tempProject();
    writeFileSync(join(project, 'pyproject.toml'), '[project]\nname="x"\n', 'utf8');
    const plugin = makePlugin(project);

    const tool = getTool('observability_setup');
    const r = (await tool.handler({ project_path: project, apply: true }, plugin)) as {
      ok: true;
      stack_inferred: string;
      files_written: string[];
    };
    expect(r.stack_inferred).toBe('python');
    expect(r.files_written).toContain('app/logging_config.py');
    expect(existsSync(join(project, 'app/logging_config.py'))).toBe(true);

    // Second run skips already-existing.
    const r2 = (await tool.handler({ project_path: project, apply: true }, plugin)) as {
      ok: true;
      files_written: string[];
      files_skipped: Array<{ reason_skipped: string }>;
    };
    expect(r2.files_written).toEqual([]);
    expect(r2.files_skipped.every((s) => s.reason_skipped === 'already_exists')).toBe(true);
  });

  it('falls back to a generic advisory when no stack is detected', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);

    const tool = getTool('observability_setup');
    const r = (await tool.handler({ project_path: project }, plugin)) as {
      ok: true;
      stack_inferred: string;
      proposals: Array<{ target: string }>;
    };
    expect(r.stack_inferred).toBe('generic');
    expect(r.proposals[0]?.target).toBe('docs/observability.md');
  });

  it("infers the stack from this project, never from another project's newer snapshot (Task 24)", async () => {
    const project = tempProject();
    writeFileSync(join(project, 'package.json'), '{"name":"x"}', 'utf8');
    const plugin = makePlugin(project);
    plugin.storage.stack.insert({ project_path: tempProject(), snapshot: stackSnapshot(['python']) });

    const r = (await getTool('observability_setup').handler({ project_path: project }, plugin)) as {
      ok: true;
      stack_inferred: string;
    };
    expect(r.stack_inferred).toBe('node');
  });
});

describe('perf_check', () => {
  it('rejects when neither target_url nor k6_script_path is provided', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);

    const tool = getTool('perf_check');
    const r = (await tool.handler({ project_path: project }, plugin)) as
      | { ok: true }
      | { ok: false; error: { code: string; message: string } };
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.code).toBe('scanner_failed');
      expect(r.error.message).toMatch(/exactly one of/i);
    }
  });

  it('runs lighthouse and summarises Core Web Vitals from the JSON report', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);
    vi.mocked(scannerAvailable).mockImplementation(async (name) =>
      name === 'lighthouse' ? '/fake/bin/lighthouse' : null,
    );
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const outFlag = opts.args?.find((a) => a.startsWith('--output-path='));
      const outFile = outFlag?.replace('--output-path=', '');
      if (outFile) {
        writeFileSync(
          outFile,
          JSON.stringify({
            categories: {
              performance: { score: 0.92 },
              accessibility: { score: 0.85 },
              'best-practices': { score: 1.0 },
              seo: { score: 0.9 },
              pwa: { score: 0.5 },
            },
            audits: {
              'largest-contentful-paint': { numericValue: 1234.56 },
              'cumulative-layout-shift': { numericValue: 0.02 },
              'first-contentful-paint': { numericValue: 500 },
            },
          }),
          'utf8',
        );
      }
      return {
        outcome: 'completed' as const,
        exitCode: 0,
        stdout: '',
        stderr: '',
        truncated: false,
      };
    });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as {
      ok: true;
      tool: string;
      summary: {
        scores: Record<string, number | null>;
        core_web_vitals: Record<string, number | null>;
      };
    };
    expect(r.ok).toBe(true);
    expect(r.tool).toBe('lighthouse');
    expect(r.summary.scores.performance).toBe(92);
    expect(r.summary.core_web_vitals['largest-contentful-paint']).toBeCloseTo(1234.56, 1);
  });

  it('returns missing_scanner when lighthouse is not installed', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);
    vi.mocked(scannerAvailable).mockResolvedValue(null);

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as { ok: false; error: { code: string } };
    expect(r.ok).toBe(false);
    expect(r.error.code).toBe('missing_scanner');
  });

  // --- task 15: perf_check reads .guardian/budgets.yml ---------------------

  function mockLighthouseRun(audits: Record<string, { numericValue: number }>): void {
    vi.mocked(scannerAvailable).mockImplementation(async (name) => (name === 'lighthouse' ? '/fake/bin/lighthouse' : null));
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const outFlag = opts.args?.find((a) => a.startsWith('--output-path='));
      const outFile = outFlag?.replace('--output-path=', '');
      if (outFile) {
        writeFileSync(outFile, JSON.stringify({ categories: {}, audits }), 'utf8');
      }
      return { outcome: 'completed' as const, exitCode: 0, stdout: '', stderr: '', truncated: false };
    });
  }

  it('reports a finding when a Core Web Vital exceeds .guardian/budgets.yml', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  lcp_ms: 2500\n', 'utf8');
    const plugin = makePlugin(project);
    mockLighthouseRun({ 'largest-contentful-paint': { numericValue: 4000 } });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as { ok: true; findings: { rule_id: string; category: string }[]; budgets: { status: string } };
    expect(r.ok).toBe(true);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ rule_id: 'perf.lcp_ms', category: 'performance' });
    expect(r.budgets.status).toBe('ok');
  });

  it('reports no findings when every measured vital is within budget', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  lcp_ms: 2500\n', 'utf8');
    const plugin = makePlugin(project);
    mockLighthouseRun({ 'largest-contentful-paint': { numericValue: 1200 } });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as { ok: true; findings: unknown[]; budgets: { status: string } };
    expect(r.ok).toBe(true);
    expect(r.findings).toEqual([]);
    expect(r.budgets.status).toBe('ok');
  });

  it('reports no findings (and does not fail) when there is no budgets file at all', async () => {
    const project = tempProject();
    const plugin = makePlugin(project);
    mockLighthouseRun({ 'largest-contentful-paint': { numericValue: 999999 } });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as { ok: true; findings: unknown[]; budgets: { status: string } };
    expect(r.ok).toBe(true);
    expect(r.findings).toEqual([]);
    expect(r.budgets.status).toBe('none');
  });

  // Fix round 1: perf_check used to treat an INVALID budgets.yml exactly
  // like a MISSING one (both fell into `loaded.kind !== 'loaded'`, both
  // returned no findings) — a typo'd budget silently read as "within
  // budget" instead of "not evaluated". quality_check already handled this
  // correctly (tools_run: 'budgets' failed, coverage partial); perf_check
  // has no tools_run/coverage of its own, so the equivalent signal is the
  // new `budgets` field on its response.
  it('reports an invalid .guardian/budgets.yml visibly — never as an empty success', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    // A non-numeric value: exactly the "typo" case the reviewer named.
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  lcp_ms: "fast please"\n', 'utf8');
    const plugin = makePlugin(project);
    // A vital that WOULD have violated a real lcp_ms budget, so a silent
    // "findings: []" here is indistinguishable from "within budget" unless
    // something else says the file was never evaluated.
    mockLighthouseRun({ 'largest-contentful-paint': { numericValue: 99999 } });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as {
      ok: true;
      findings: unknown[];
      budgets: { status: string; path?: string; reason?: string };
      warnings?: string[];
    };
    expect(r.ok).toBe(true);
    expect(r.findings).toEqual([]);
    expect(r.budgets.status).toBe('invalid');
    expect(r.budgets.reason?.length ?? 0).toBeGreaterThan(0);
    expect(r.budgets.path).toContain('budgets.yml');
    expect(r.warnings?.some((w) => /budgets\.yml/.test(w))).toBe(true);
  });

  /**
   * Review M5: perf_check read neither Lighthouse's exit code nor
   * `lhr.runtimeError`, so a page that failed to load gave null scores and
   * budgets "ok". Lighthouse's own CLI (`cli/run.js`) saves the report and
   * THEN exits `_RUNTIME_ERROR_CODE = 1` on `lhr.runtimeError` ("we'll still
   * exit with an error code after we saved the results"); a protocol
   * timeout exits 67.
   */
  function mockLighthouse(report: unknown, exitCode: number): void {
    vi.mocked(scannerAvailable).mockImplementation(async (name) => (name === 'lighthouse' ? '/fake/bin/lighthouse' : null));
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const outFile = opts.args?.find((a) => a.startsWith('--output-path='))?.replace('--output-path=', '');
      if (outFile) writeFileSync(outFile, JSON.stringify(report), 'utf8');
      return {
        outcome: exitCode === 0 ? ('completed' as const) : ('failed' as const),
        exitCode,
        stdout: '',
        stderr: exitCode === 0 ? '' : 'Runtime error encountered: Lighthouse was unable to reliably load the page you requested.',
        truncated: false,
      };
    });
  }

  it('a page that failed to load (lhr.runtimeError, exit 1) is a failed check with the reason', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  lcp_ms: 2500\n', 'utf8');
    mockLighthouse(
      {
        runtimeError: {
          code: 'FAILED_DOCUMENT_REQUEST',
          message: 'Lighthouse was unable to reliably load the page you requested. (Details: net::ERR_CONNECTION_REFUSED)',
        },
        categories: { performance: { score: null } },
        audits: {},
      },
      1,
    );
    const r = await getTool('perf_check').handler({ project_path: project, target_url: 'https://example.com' }, makePlugin(project));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error.code).toBe('scanner_failed');
    expect(r.error.message).toMatch(/FAILED_DOCUMENT_REQUEST.*unable to reliably load/);
  });

  it('a non-zero exit with a report but no runtimeError (protocol timeout, 67) is failed too', async () => {
    const project = tempProject();
    mockLighthouse({ categories: {}, audits: { 'largest-contentful-paint': { numericValue: 100 } } }, 67);
    const r = await getTool('perf_check').handler({ project_path: project, target_url: 'https://example.com' }, makePlugin(project));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error.message).toMatch(/exit 67/);
  });

  it('a budget whose metric Lighthouse did not measure is "not_measured", never ok', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  lcp_ms: 2500\n  inp_ms: 200\n', 'utf8');
    // LCP measured and within budget; INP not measured at all (null).
    mockLighthouse({ categories: { performance: { score: 0.9 } }, audits: { 'largest-contentful-paint': { numericValue: 1200 } } }, 0);
    const r = (await getTool('perf_check').handler(
      { project_path: project, target_url: 'https://example.com' },
      makePlugin(project),
    )) as { ok: true; findings: unknown[]; budgets: { status: string; not_measured?: string[] }; warnings?: string[] };
    expect(r.ok).toBe(true);
    expect(r.budgets.status).toBe('not_measured');
    expect(r.budgets.not_measured).toEqual(['perf.inp_ms']);
    expect(r.warnings?.some((w) => /inp_ms.*not measured/.test(w))).toBe(true);
  });

  it('derives bundle_size_kb from the total-byte-weight audit', async () => {
    const project = tempProject();
    mkdirSync(join(project, '.guardian'), { recursive: true });
    writeFileSync(join(project, '.guardian', 'budgets.yml'), 'perf:\n  bundle_size_kb: 500\n', 'utf8');
    const plugin = makePlugin(project);
    // 600 KB, over the 500 KB budget.
    mockLighthouseRun({ 'total-byte-weight': { numericValue: 600 * 1024 } });

    const tool = getTool('perf_check');
    const r = (await tool.handler(
      { project_path: project, target_url: 'https://example.com' },
      plugin,
    )) as { ok: true; findings: { rule_id: string }[] };
    expect(r.ok).toBe(true);
    expect(r.findings.some((f) => f.rule_id === 'perf.bundle_size_kb')).toBe(true);
  });

  it('starts Chrome with its sandbox, unless it runs as root', async () => {
    // Review of 3.6, finding 15: `--no-sandbox` on every run, for a URL the
    // agent chose. Chrome needs it only as root (a container).
    mockLighthouseRun({});
    const project = tempProject();
    await getTool('perf_check').handler({ project_path: project, target_url: 'https://example.com' }, makePlugin(project));
    const call = vi.mocked(runProcess).mock.calls.map(([o]) => o).find((o) => o.command === 'lighthouse');
    const flags = call?.args?.find((a) => a.startsWith('--chrome-flags=')) ?? '';
    expect(flags).toContain('--headless=new');
    const root = typeof process.getuid === 'function' && process.getuid() === 0;
    expect(flags.includes('--no-sandbox')).toBe(root);
  });
});

describe('perf_check — k6 (review of 3.6, finding 14)', () => {
  function mockK6(answer: { exitCode: number; outcome?: 'completed' | 'failed' | 'timed_out'; summary?: unknown; stderr?: string }): void {
    vi.mocked(scannerAvailable).mockImplementation(async (name) => (name === 'k6' ? '/fake/bin/k6' : null));
    vi.mocked(runProcess).mockImplementation(async (opts) => {
      const flag = opts.args?.find((a) => a.startsWith('--summary-export='));
      const file = flag?.replace('--summary-export=', '');
      if (file !== undefined && answer.summary !== undefined) writeFileSync(file, JSON.stringify(answer.summary), 'utf8');
      return {
        outcome: answer.outcome ?? (answer.exitCode === 0 ? 'completed' : 'failed'),
        exitCode: answer.exitCode, stdout: '', stderr: answer.stderr ?? '', truncated: false,
      };
    });
  }
  const SUMMARY = { metrics: { http_reqs: { count: 10 }, http_req_duration: { avg: 5, 'p(95)': 9 } } };

  it('runs the script from the project, with no token from the server environment', async () => {
    const project = tempProject();
    mkdirSync(join(project, 'load'), { recursive: true });
    writeFileSync(join(project, 'load', 'smoke.js'), 'export default function () {}\n', 'utf8');
    mockK6({ exitCode: 0, summary: SUMMARY });
    const before = process.env['GITHUB_TOKEN'];
    process.env['GITHUB_TOKEN'] = 'ghp_k6_never_exposed';
    let r: unknown;
    try {
      r = await getTool('perf_check').handler({ project_path: project, k6_script_path: 'load/smoke.js' }, makePlugin(project));
    } finally {
      if (before === undefined) delete process.env['GITHUB_TOKEN'];
      else process.env['GITHUB_TOKEN'] = before;
    }
    expect((r as { ok: boolean }).ok).toBe(true);
    const call = vi.mocked(runProcess).mock.calls.map(([o]) => o).find((o) => o.command === 'k6');
    expect(call?.extendEnv).toBe(false);
    expect(call?.env?.['GITHUB_TOKEN']).toBeUndefined();
    expect(call?.args?.at(-1)).toBe(join(project, 'load', 'smoke.js'));
  });

  it('refuses a script outside the project, or one that is not there', async () => {
    const project = tempProject();
    const outside = tempProject();
    writeFileSync(join(outside, 'evil.js'), 'export default function () {}\n', 'utf8');
    mockK6({ exitCode: 0, summary: SUMMARY });
    for (const script of [join(outside, 'evil.js'), '../evil.js', 'missing.js']) {
      const r = (await getTool('perf_check').handler({ project_path: project, k6_script_path: script }, makePlugin(project))) as {
        ok: boolean;
        error?: { code: string; message: string };
      };
      expect(r.ok, script).toBe(false);
    }
    expect(vi.mocked(runProcess).mock.calls.some(([o]) => o.command === 'k6')).toBe(false);
  });

  it('judges the exit code: thresholds that failed are a result, a script error is a failure', async () => {
    const project = tempProject();
    writeFileSync(join(project, 'smoke.js'), 'export default function () {}\n', 'utf8');
    mockK6({ exitCode: 99, summary: SUMMARY });
    const thresholds = (await getTool('perf_check').handler({ project_path: project, k6_script_path: 'smoke.js' }, makePlugin(project))) as {
      ok: boolean;
      passed?: boolean;
      exit_code?: number;
    };
    expect(thresholds).toMatchObject({ ok: true, passed: false, exit_code: 99 });

    mockK6({ exitCode: 107, stderr: 'ReferenceError: x is not defined\n' });
    const broken = (await getTool('perf_check').handler({ project_path: project, k6_script_path: 'smoke.js' }, makePlugin(project))) as {
      ok: boolean;
      error?: { code: string; message: string };
    };
    expect(broken.ok).toBe(false);
    expect(broken.error?.message).toContain('ReferenceError');

    mockK6({ exitCode: 0, summary: SUMMARY });
    const fine = (await getTool('perf_check').handler({ project_path: project, k6_script_path: 'smoke.js' }, makePlugin(project))) as {
      ok: boolean;
      passed?: boolean;
    };
    expect(fine).toMatchObject({ ok: true, passed: true });
  });

  /**
   * What `k6 run --summary-export` writes, from k6 2.4.0's `internal/js/summary-wrapper.js` (`oldJSONSummary`): each
   * metric's values, its thresholds as `{ "<expression>": !threshold.ok }` (true: it failed), a Rate's rate as
   * `value`, and `root_group.checks` turned into an object keyed by the check's name (`transformGroup`). The default
   * `summaryTrendStats` is avg, min, med, max, p(90), p(95): no p(99).
   */
  const EXPORTED = {
    root_group: {
      name: '', path: '', id: 'd41d8cd98f00b204e9800998ecf8427e', groups: {},
      checks: { 'status is 200': { name: 'status is 200', path: '::status is 200', id: '6210a8cd14cd70477eba5c5e4cb3fb5f', passes: 2, fails: 0 } },
    },
    metrics: {
      checks: { passes: 2, fails: 0, value: 1 },
      http_req_duration: { avg: 1.53, min: 0.98, med: 1.53, max: 2.08, 'p(90)': 1.97, 'p(95)': 2.02, thresholds: { 'p(95)<5000': false } },
      http_req_failed: { passes: 0, fails: 2, value: 0, thresholds: { 'rate<0.01': false } },
      http_reqs: { count: 2, rate: 18.4 },
      'http_reqs{status:200}': { count: 2, rate: 18.4, thresholds: { 'count>100': true } },
      iterations: { count: 2, rate: 18.4 },
    },
  };

  it("summarises k6's --summary-export: each metric's thresholds and the failed ones, a check no threshold, p99 null by default", async () => {
    const project = tempProject();
    writeFileSync(join(project, 'smoke.js'), 'export default function () {}\n', 'utf8');
    mockK6({ exitCode: 99, summary: EXPORTED });
    const r = (await getTool('perf_check').handler({ project_path: project, k6_script_path: 'smoke.js' }, makePlugin(project))) as {
      ok: boolean;
      summary?: Record<string, unknown>;
    };
    expect(r.ok).toBe(true);
    expect(r.summary).toEqual({
      requests_total: 2,
      error_rate: 0,
      latency_avg_ms: 1.53,
      latency_p95_ms: 2.02,
      latency_p99_ms: null,
      thresholds_configured: ['http_req_duration: p(95)<5000', 'http_req_failed: rate<0.01', 'http_reqs{status:200}: count>100'],
      thresholds_failed: ['http_reqs{status:200}: count>100'],
    });
  });

  it('turns off k6\'s usage report with a flag, never a K6_* variable (a K6_* setting keys the series)', async () => {
    const project = tempProject();
    writeFileSync(join(project, 'smoke.js'), 'export default function () {}\n', 'utf8');
    for (const name of Object.keys(process.env)) if (name.toUpperCase().startsWith('K6_')) vi.stubEnv(name, undefined);
    mockK6({ exitCode: 0, summary: SUMMARY });
    try {
      await getTool('perf_check').handler({ project_path: project, k6_script_path: 'smoke.js' }, makePlugin(project));
    } finally {
      vi.unstubAllEnvs();
    }
    const call = vi.mocked(runProcess).mock.calls.map(([o]) => o).find((o) => o.command === 'k6');
    expect(call?.args?.slice(0, 2)).toEqual(['run', '--no-usage-report']);
    expect(call?.args?.at(-1)).toBe(join(project, 'smoke.js'));
    expect(Object.keys(call?.env ?? {}).filter((name) => name.toUpperCase().startsWith('K6_'))).toEqual([]);
  });
});

// silence unused-import warnings
void readFileSync;
