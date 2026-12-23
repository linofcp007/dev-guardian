/**
 * Mocks `scannerAvailable` and `runProcess` so the whole tool runs without
 * Semgrep installed, following the pattern in securityTools.test.ts.
 */
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../src/tools/scanHelpers.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/tools/scanHelpers.js')>();
  return { ...actual, scannerAvailable: vi.fn(), readJsonSafe: vi.fn() };
});
vi.mock('../../src/runners/processRunner.js', () => ({ runProcess: vi.fn() }));

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { readJsonSafe, scannerAvailable } from '../../src/tools/scanHelpers.js';
import { runProcess, type ProcessRunResult } from '../../src/runners/processRunner.js';
import { TOOLS } from '../../src/tools/index.js';
import type { PluginContext } from '../../src/context.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import type { StackSnapshot } from '../../src/types.js';
import '../../src/tools/mapAttackSurface.js';
import { RESOURCES } from '../../src/resources/index.js';
import '../../src/resources/surface.js';
import { MAX_SPEC_FILES } from '../../src/surface/specDiscover.js';
import { okResult } from '../helpers/toolResult.js';
import { makeTempDir, cleanupTempDirs } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);

/**
 * `paths.scanned` of a run that looked at the project. A report without one
 * is a run that scanned nothing (Global Constraint 3), so every fixture that
 * stands for a real scan carries it — as real Semgrep output always does.
 */
const SCANNED = { scanned: ['src/app.ts', 'src/routes/users.ts'] };

/**
 * A project holding one file in a routes-pack language, so there is
 * something for Semgrep to read (a project with none is "not applicable" and
 * never runs Semgrep at all — see the tests of that case).
 */
function surfaceProject(prefix = 'guardian-surface-'): string {
  const dir = makeTempDir(prefix);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src', 'app.ts'), 'export {};\n', 'utf8');
  return dir;
}

const SEMGREP_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'src/routes/users.ts',
      start: { line: 12 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
  ],
});

/**
 * Same as `SEMGREP_OUTPUT` plus a second code route the spec does not
 * document, and a `guardian-mount-express` match in the same file. Without
 * the mount match, `resolveNodeMounts` cannot tell this file apart from an
 * unmounted router module and marks both routes `path_partial: true` (see
 * "marks a route partial when nothing mounts its module" in
 * `resolvers/node.test.ts`) — a partial route is `unmatchable`, never
 * `matched` or `code_only`, which would silently break the diff assertions
 * below. The mount match makes `src/routes/users.ts` a known "mounting
 * file", so both routes it declares are left resolved as-is.
 */
const SEMGREP_OUTPUT_WITH_SHADOW = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'src/routes/users.ts',
      start: { line: 12 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-route-express',
      path: 'src/routes/users.ts',
      start: { line: 20 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: {
          $METHOD: { abstract_content: 'get' },
          $PATH: { abstract_content: '/internal/metrics' },
        },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: 'src/routes/users.ts',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/'" },
          $ROUTER: { abstract_content: 'someRouter' },
        },
      },
    },
  ],
});

/** JS project: extension-less specifier, real route file is `.js` (B2 scenario 1). */
const JS_MOUNT_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'src/routes/users.js',
      start: { line: 5 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: 'src/app.js',
      start: { line: 10 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/api'" },
          $ROUTER: { abstract_content: 'usersRouter' },
        },
      },
    },
    {
      check_id: 'guardian-import-esm',
      path: 'src/app.js',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $SYMBOL: { abstract_content: 'usersRouter' },
          $MODULE: { abstract_content: "'./routes/users'" },
        },
      },
    },
  ],
});

/**
 * The same Express app with the mounting file at the ROOT of the scanned
 * tree — a plain `app.js`, no directory at all, which is how most small Node
 * projects are laid out. `resolveModuleFile` derives the importing file's
 * directory by dropping the last segment, which is `''` here, so a
 * leading-separator check written against the JOINED path reads
 * `'' + '/' + './routes/users'` as absolute and resolves to `/routes/users`
 * — matching no known file, leaving the router unresolved and every route it
 * declares `path_partial`. Nothing else in this file exercises a
 * directory-less importer.
 */
const ROOT_LEVEL_MOUNT_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'routes/users.js',
      start: { line: 5 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: 'app.js',
      start: { line: 10 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/api'" },
          $ROUTER: { abstract_content: 'usersRouter' },
        },
      },
    },
    {
      check_id: 'guardian-import-esm',
      path: 'app.js',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $SYMBOL: { abstract_content: 'usersRouter' },
          $MODULE: { abstract_content: "'./routes/users'" },
        },
      },
    },
  ],
});

/**
 * The same app spelled the way Semgrep reports it on Linux, macOS and every
 * Docker-Semgrep run: absolute POSIX. The companion to
 * `WINDOWS_MOUNT_OUTPUT` below, and the case that had no test at all while
 * `resolveModuleFile` silently dropped the leading `/` — on those hosts the
 * normalised candidate could never equal a known file, so mount resolution
 * degraded to the specifier text and every mounted route went partial.
 */
const POSIX_ABSOLUTE_MOUNT_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: '/srv/app/src/routes/users.js',
      start: { line: 5 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: '/srv/app/src/app.js',
      start: { line: 10 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/api'" },
          $ROUTER: { abstract_content: 'usersRouter' },
        },
      },
    },
    {
      check_id: 'guardian-import-esm',
      path: '/srv/app/src/app.js',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $SYMBOL: { abstract_content: 'usersRouter' },
          $MODULE: { abstract_content: "'./routes/users'" },
        },
      },
    },
  ],
});

/**
 * TS project under NodeNext (this repo's own convention): the import
 * specifier says `.js` but the real matched source file is `.ts` (B2
 * scenario 2 — the mismatch the extension-insensitive match must bridge).
 */
const TS_NODENEXT_MOUNT_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'src/routes/users.ts',
      start: { line: 5 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: 'src/app.ts',
      start: { line: 10 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/api'" },
          $ROUTER: { abstract_content: 'usersRouter' },
        },
      },
    },
    {
      check_id: 'guardian-import-esm',
      path: 'src/app.ts',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $SYMBOL: { abstract_content: 'usersRouter' },
          $MODULE: { abstract_content: "'./routes/users.js'" },
        },
      },
    },
  ],
});

/**
 * The same JS project as `JS_MOUNT_OUTPUT`, spelled the way Semgrep reports it
 * on Windows: absolute, backslash-separated. Every other field is identical,
 * so a difference in the result can only come from path handling.
 */
const WINDOWS_MOUNT_OUTPUT = JSON.stringify({
  paths: SCANNED,
  results: [
    {
      check_id: 'guardian-route-express',
      path: 'C:\\work\\proj\\src\\routes\\users.js',
      start: { line: 5 },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: 'get' }, $PATH: { abstract_content: '/users' } },
      },
    },
    {
      check_id: 'guardian-mount-express',
      path: 'C:\\work\\proj\\src\\app.js',
      start: { line: 10 },
      extra: {
        metadata: { guardian_kind: 'mount', framework: 'express' },
        metavars: {
          $PREFIX: { abstract_content: "'/api'" },
          $ROUTER: { abstract_content: 'usersRouter' },
        },
      },
    },
    {
      check_id: 'guardian-import-esm',
      path: 'C:\\work\\proj\\src\\app.js',
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $SYMBOL: { abstract_content: 'usersRouter' },
          $MODULE: { abstract_content: "'./routes/users'" },
        },
      },
    },
  ],
});

function makeCtx(): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return {
    storage: new Storage(db),
    shell: null,
    scriptsDir: join(process.cwd(), '..', 'scripts'),
    progressNotifier: { notify: async () => {} } as unknown as PluginContext['progressNotifier'],
  };
}

function tool() {
  const found = TOOLS.find((t) => t.name === 'map_attack_surface');
  if (!found) throw new Error('map_attack_surface is not registered');
  return found;
}

/** A `detect_stack` snapshot that detected exactly `languages`. */
function stackSnapshot(languages: string[]): StackSnapshot {
  return {
    os: 'linux', arch: 'x64', languages, package_managers: [],
    frameworks: [], existing_tools: [], has_docker: false, has_compose: false,
    has_terraform: false, has_kubernetes: false, has_ansible: false,
    has_github_actions: false, has_gitlab_ci: false, has_iac: false, projects: [],
  };
}

/** ProcessRunResult has five required fields — a partial mock will not type-check. */
function okRun(outcome: ProcessRunResult['outcome'] = 'completed'): ProcessRunResult {
  return { outcome, exitCode: outcome === 'completed' ? 0 : 1, stdout: '', stderr: '', truncated: false };
}

describe('map_attack_surface', () => {
  beforeEach(() => {
    vi.mocked(scannerAvailable).mockReset();
    vi.mocked(readJsonSafe).mockReset();
    vi.mocked(runProcess).mockReset();
  });

  it('extracts, resolves and persists a snapshot', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      ok: boolean;
      routes_total: number;
      snapshot_id: number;
      sample: { path_resolved: string }[];
      webhooks_total: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.ok).toBe(true);
    expect(result.routes_total).toBe(1);
    expect(result.sample[0]?.path_resolved).toBe('/users');
    expect(result.webhooks_total).toBe(0);
    expect(ctx.storage.surface.getById(result.snapshot_id)?.snapshot.routes).toHaveLength(1);
  });

  it('persists NOTHING when semgrep is unavailable (native or Docker)', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue(null);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      ok: boolean;
      missing_tools: string[];
      snapshot_id: number | null;
      webhooks_total: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.missing_tools).toContain('semgrep');
    expect(result.snapshot_id).toBeNull();
    expect(result.webhooks_total).toBe(0);
    // The critical assertion: a zero-route snapshot must never be written,
    // or scan_dast would later read "this app exposes nothing".
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('falls back to Docker when semgrep is not on PATH', async () => {
    vi.mocked(scannerAvailable).mockImplementation(async (name: string) =>
      name === 'docker' ? '/fake/bin/docker' : null,
    );
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      snapshot_id: number | null;
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.snapshot_id).not.toBeNull();
    expect(result.tools_run[0]?.status).toBe('ok');
    expect(result.tools_run[0]?.reason).toContain('docker');
    const call = vi.mocked(runProcess).mock.calls[0]?.[0];
    expect(call?.command).toBe('docker');
    expect(ctx.storage.surface.getLatest()).not.toBeNull();
  });

  it('reports no_rules for a detected language the pack does not cover', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const projectPath = resolveProjectPath(surfaceProject()).path;
    // The snapshot is THIS project's: it was seeded under '/p' until Task 24,
    // and only passed because the read was "the newest snapshot of any project".
    ctx.storage.stack.insert({ project_path: projectPath, snapshot: stackSnapshot(['elixir']) });

    const result = okResult<{
      coverage: { language: string; status: string }[];
      stack_detected: boolean;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.coverage.find((c) => c.language === 'elixir')?.status).toBe('no_rules');
    expect(result.stack_detected).toBe(true);
  });

  it('reports stack_detected=false and advises detect_stack when no stack snapshot exists', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      stack_detected: boolean;
      note?: string;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.stack_detected).toBe(false);
    expect(result.note).toMatch(/detect_stack/);
  });

  it("never reads ANOTHER project's stack snapshot: its languages and stack_detected are this project's (Task 24)", async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const other = resolveProjectPath(makeTempDir('guardian-surface-other-')).path;
    ctx.storage.stack.insert({ project_path: other, snapshot: stackSnapshot(['elixir']) });

    const projectPath = surfaceProject();
    const result = okResult<{
      coverage: { language: string; status: string }[];
      stack_detected: boolean;
      note?: string;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.coverage.find((c) => c.language === 'elixir')).toBeUndefined();
    expect(result.stack_detected).toBe(false);
    expect(result.note).toMatch(/detect_stack/);
  });

  it("stack_detected is this project's on the degraded path too (semgrep unavailable)", async () => {
    vi.mocked(scannerAvailable).mockResolvedValue(null);
    const ctx = makeCtx();
    const other = resolveProjectPath(makeTempDir('guardian-surface-other-')).path;
    ctx.storage.stack.insert({ project_path: other, snapshot: stackSnapshot(['elixir']) });

    const projectPath = surfaceProject();
    const result = okResult<{ stack_detected: boolean }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(result.stack_detected).toBe(false);
  });

  it('returns the cached snapshot when the tree hash is unchanged', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();

    const first = okResult<{
      snapshot_id: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));
    const second = okResult<{
      snapshot_id: number;
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(second.snapshot_id).toBe(first.snapshot_id);
    expect(second.tools_run[0]?.reason).toBe('cached');
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(1);
  });

  it('never reuses another project\'s snapshot, even when both trees hash the same', async () => {
    // Two empty directories hash the same. The cache used to be keyed by the
    // tree hash alone, across every project in the database.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const first = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: surfaceProject() }, ctx),
    );
    const second = okResult<{ snapshot_id: number; tools_run: { reason?: string }[] }>(
      await tool().handler({ project_path: surfaceProject() }, ctx),
    );
    expect(second.snapshot_id).not.toBe(first.snapshot_id);
    expect(second.tools_run[0]?.reason).not.toBe('cached');
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
  });

  it('does not reuse a snapshot older than 24 h', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const first = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );
    ctx.storage
      .rawHandle()
      .prepare('UPDATE surface_snapshots SET captured_at = ? WHERE id = ?')
      .run(new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(), first.snapshot_id);

    const second = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );
    expect(second.snapshot_id).not.toBe(first.snapshot_id);
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
  });

  it('does not reuse a snapshot mapped with another routes.yml', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    // A plugin root of our own, so the pack can be edited.
    const root = makeTempDir('guardian-surface-root-');
    mkdirSync(join(root, 'scripts'));
    mkdirSync(join(root, 'configs', 'semgrep'), { recursive: true });
    const pack = join(root, 'configs', 'semgrep', 'routes.yml');
    writeFileSync(pack, 'rules: []\n');
    const ctx = { ...makeCtx(), scriptsDir: join(root, 'scripts') };
    const projectPath = surfaceProject();

    const first = okResult<{ snapshot_id: number }>(await tool().handler({ project_path: projectPath }, ctx));
    const hit = okResult<{ snapshot_id: number }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(hit.snapshot_id).toBe(first.snapshot_id);

    writeFileSync(pack, 'rules:\n  - id: guardian-route-new\n');
    const miss = okResult<{ snapshot_id: number }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(miss.snapshot_id).not.toBe(first.snapshot_id);
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
  });

  it('does not answer include_env_vars:true from a snapshot mapped without env vars', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const without = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath, include_env_vars: false }, ctx),
    );
    const withVars = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath, include_env_vars: true }, ctx),
    );
    expect(withVars.snapshot_id).not.toBe(without.snapshot_id);
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
  });

  it('force:true bypasses the cache and re-runs semgrep', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();

    await tool().handler({ project_path: projectPath }, ctx);
    await tool().handler({ project_path: projectPath, force: true }, ctx);

    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
  });

  it('persists NOTHING when semgrep exits 2, even with parseable JSON — and still shows what it read', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    // exitCode 1 means "found matches" under the repo's Semgrep convention —
    // that is success. A genuine failure needs a different exit code.
    vi.mocked(runProcess).mockResolvedValue({
      outcome: 'failed',
      exitCode: 2,
      stdout: '',
      stderr: 'semgrep: fatal: something broke\nmore detail\n',
      truncated: false,
    });
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      snapshot_id: number | null;
      routes_total: number;
      tools_run: { status: string; reason?: string }[];
      note?: string;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    // A run that failed is never the project's surface (Global Constraint 3):
    // a snapshot would be served for 24 h and read by scan_dast as complete.
    expect(result.snapshot_id).toBeNull();
    expect(ctx.storage.surface.getLatest()).toBeNull();
    expect(result.tools_run[0]?.status).toBe('failed');
    expect(result.tools_run[0]?.reason).toMatch(/exit 2/);
    // What it did read is real, and shown — as a partial, unpersisted result.
    expect(result.routes_total).toBe(1);
    expect(result.note).toMatch(/nothing was persisted/);
  });

  it('persists NOTHING when semgrep scanned no file: skipped and named missing, never ok (GC3)', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    // A `.semgrepignore` over the source tree, or a rule file the locale
    // codec cannot read: exit 0, no results, no errors, nothing scanned.
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], errors: [], paths: { scanned: [] } }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      snapshot_id: number | null;
      routes_total: number;
      missing_tools: string[];
      tools_run: { name: string; status: string; reason?: string }[];
      note?: string;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.tools_run[0]).toMatchObject({ name: 'semgrep', status: 'skipped' });
    expect(result.tools_run[0]?.reason).toMatch(/scanned 0 of 1 file/);
    expect(result.missing_tools).toEqual(['semgrep']);
    expect(result.snapshot_id).toBeNull();
    expect(result.note).toMatch(/nothing was persisted/);
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('a report with no paths.scanned at all is a run that scanned nothing too', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [] }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{ snapshot_id: number | null; tools_run: { status: string }[] }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );

    expect(result.tools_run[0]?.status).toBe('skipped');
    expect(result.snapshot_id).toBeNull();
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  // Controller ruling on I3: a file Semgrep could only partly parse is
  // PARTIAL coverage, not a failed scan. Refusing the whole snapshot over one
  // `const NAMESPACE` warning left scan_dast probing nothing on real PHP.
  interface PartialOut {
    snapshot_id: number | null;
    routes_total: number;
    missing_tools: string[];
    tools_run: { name: string; status: string; reason?: string }[];
    partially_parsed?: Array<{ file: string; type: string; message: string }>;
    note?: string;
  }

  function withErrors(errors: unknown[]): string {
    return JSON.stringify({ ...(JSON.parse(SEMGREP_OUTPUT) as Record<string, unknown>), errors });
  }

  it('a warn-level PartialParsing on one file: persisted, Semgrep ok with a named gap, the file and error type listed', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun('failed'));
    const projectPath = surfaceProject();
    const admin = join(projectPath, 'src', 'routes', 'admin.ts');
    vi.mocked(readJsonSafe).mockReturnValue(
      withErrors([
        {
          code: 3,
          level: 'warn',
          type: ['PartialParsing', [{ path: admin, start: { line: 3 }, end: { line: 3 } }]],
          message: `Syntax error at line ${admin}:3:\n \`const x\` was unexpected`,
          path: admin,
          spans: [{ file: admin, start: { line: 3 }, end: { line: 3 } }],
        },
      ]),
    );

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.snapshot_id).not.toBeNull();
    expect(result.routes_total).toBe(1);
    expect(result.tools_run[0]).toMatchObject({ name: 'semgrep', status: 'ok' });
    expect(result.tools_run[0]?.reason).toMatch(/partial/i);
    expect(result.tools_run[0]?.reason).toContain('src/routes/admin.ts');
    // ok AND missing under the same name: ran, with a narrower gap inside it
    // — coverage `partial`, the CI gate's "ran with reduced coverage".
    expect(result.missing_tools).toEqual(['semgrep']);
    expect(result.partially_parsed).toEqual([
      { file: 'src/routes/admin.ts', type: 'PartialParsing', message: `Syntax error at line ${admin}:3:` },
    ]);
    expect(result.note).toMatch(/partly parsed/);
    const stored = ctx.storage.surface.getLatest()?.snapshot;
    expect(stored?.partially_parsed).toEqual(result.partially_parsed);
    expect(stored?.missing_tools).toEqual(['semgrep']);
  });

  it('a cache hit of a partial snapshot still says it is partial, and which file', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    const projectPath = surfaceProject();
    vi.mocked(readJsonSafe).mockReturnValue(
      withErrors([{ level: 'warn', type: 'PartialParsing', message: 'x', path: join(projectPath, 'src', 'app.ts') }]),
    );
    const ctx = makeCtx();
    await tool().handler({ project_path: projectPath }, ctx);
    const second = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(1);
    expect(second.tools_run[0]?.reason).toBe('cached');
    expect(second.missing_tools).toEqual(['semgrep']);
    expect(second.partially_parsed?.map((p) => p.file)).toEqual(['src/app.ts']);
  });

  it('a level-error syntax error confined to one target file is partial too', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    const projectPath = surfaceProject();
    vi.mocked(readJsonSafe).mockReturnValue(
      withErrors([{ level: 'error', type: 'Syntax error', message: 'bad token', path: join(projectPath, 'src', 'x.py') }]),
    );

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));
    expect(result.snapshot_id).not.toBeNull();
    expect(result.partially_parsed).toEqual([{ file: 'src/x.py', type: 'Syntax error', message: 'bad token' }]);
  });

  it('a rule/config error tied to no target is fatal: failed, nothing persisted', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    const projectPath = surfaceProject();
    vi.mocked(readJsonSafe).mockReturnValue(
      withErrors([
        { level: 'warn', type: 'PartialParsing', message: 'x', path: join(projectPath, 'src', 'a.ts') },
        { level: 'error', type: 'Rule parse error', message: 'Invalid pattern for PHP' },
      ]),
    );

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));
    expect(result.tools_run[0]).toMatchObject({ name: 'semgrep', status: 'failed' });
    expect(result.tools_run[0]?.reason).toMatch(/Rule parse error/);
    expect(result.snapshot_id).toBeNull();
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('an error naming the rule file itself is a config error, never a per-file gap', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      withErrors([{ level: 'warn', type: 'InvalidRuleSchemaError', message: 'bad rule', path: '/x/configs/semgrep/routes.yml' }]),
    );

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: surfaceProject() }, ctx));
    expect(result.tools_run[0]?.status).toBe('failed');
    expect(result.snapshot_id).toBeNull();
  });

  // Ruling item 3: not applicable is never a gap. A project with no file in
  // any routes-pack language has nothing for Semgrep to read — the snapshot
  // (ports, env, specs) is still worth persisting, and Semgrep is not needed.
  // Follow-up 2, item 1: with no .semgrepignore, Semgrep applies its own
  // default ignore list (test/, tests/, *_test.go, build/, dist/, vendor/,
  // *.min.js … — measured on 1.176.1). A Terraform module whose only Go is
  // Terratest under test/ scanned "0 of 1" and read as a gap on every run.
  it("Semgrep's default ignore: Terratest under test/ is not a target — not applicable, no gap", async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    const projectPath = makeTempDir('guardian-surface-terratest-');
    writeFileSync(join(projectPath, 'main.tf'), 'resource "null_resource" "x" {}\n', 'utf8');
    mkdirSync(join(projectPath, 'test'));
    writeFileSync(join(projectPath, 'test', 'x_test.go'), 'package test\n', 'utf8');
    writeFileSync(join(projectPath, 'lib.min.js'), 'var a=1\n', 'utf8');

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    expect(vi.mocked(runProcess)).not.toHaveBeenCalled();
    expect(result.tools_run[0]).toMatchObject({ name: 'semgrep', status: 'skipped' });
    expect(result.tools_run[0]?.reason).toMatch(/^not applicable/);
    expect(result.missing_tools).toEqual([]);
    expect(result.snapshot_id).not.toBeNull();
  });

  // Follow-up X3: inside a git work tree Semgrep lists its targets through
  // git, so a route file excluded only by .gitignore is never scanned —
  // measured on 1.176.1. Counting it read "scanned 0 of 1": a gap, exit 2.
  it('a route file excluded only by .gitignore is not a target — not applicable, no gap', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    const projectPath = makeTempDir('guardian-surface-gitignored-');
    writeFileSync(join(projectPath, 'main.tf'), 'resource "null_resource" "x" {}\n', 'utf8');
    mkdirSync(join(projectPath, 'generated'));
    writeFileSync(join(projectPath, 'generated', 'client.js'), "app.get('/x', h);\n", 'utf8');
    writeFileSync(join(projectPath, '.gitignore'), 'generated/\n', 'utf8');
    execFileSync('git', ['init', '-q', '.'], { cwd: projectPath, stdio: 'ignore' });

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    expect(vi.mocked(runProcess)).not.toHaveBeenCalled();
    expect(result.tools_run[0]).toMatchObject({ name: 'semgrep', status: 'skipped' });
    expect(result.tools_run[0]?.reason).toMatch(/^not applicable/);
    expect(result.missing_tools).toEqual([]);
    expect(result.snapshot_id).not.toBeNull();
  });

  it('with a .semgrepignore of its own, Semgrep ignores nothing by default — the test/ file IS a target', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], errors: [], paths: { scanned: [] } }));
    const projectPath = makeTempDir('guardian-surface-own-ignore-');
    writeFileSync(join(projectPath, '.semgrepignore'), 'test/\n', 'utf8');
    mkdirSync(join(projectPath, 'test'));
    writeFileSync(join(projectPath, 'test', 'x_test.go'), 'package test\n', 'utf8');

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    // The user's own ignore excluding every route file is a real gap.
    expect(vi.mocked(runProcess)).toHaveBeenCalled();
    expect(result.tools_run[0]?.reason).toMatch(/scanned 0 of 1 file/);
    expect(result.missing_tools).toEqual(['semgrep']);
  });

  it('no file in any routes-pack language: Semgrep skipped as not applicable, never missing, snapshot persisted', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue(null); // not even installed
    const projectPath = makeTempDir('guardian-surface-tf-');
    writeFileSync(join(projectPath, 'main.tf'), 'resource "null_resource" "x" {}\n', 'utf8');

    const ctx = makeCtx();
    const result = okResult<PartialOut>(await tool().handler({ project_path: projectPath }, ctx));

    expect(vi.mocked(runProcess)).not.toHaveBeenCalled();
    expect(result.tools_run).toEqual([
      { name: 'semgrep', status: 'skipped', reason: expect.stringMatching(/^not applicable/) as unknown as string },
    ]);
    expect(result.missing_tools).toEqual([]);
    expect(result.snapshot_id).not.toBeNull();
    expect(ctx.storage.surface.getLatest()?.snapshot.tools_run[0]?.status).toBe('skipped');
  });

  it('names the Docker route in a failed verdict', async () => {
    vi.mocked(scannerAvailable).mockImplementation(async (name: string) =>
      name === 'docker' ? '/fake/bin/docker' : null,
    );
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({ results: [], paths: SCANNED, errors: [{ type: 'Timeout', message: 'rule timed out' }] }),
    );

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{ tools_run: { status: string; reason?: string }[] }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );

    expect(result.tools_run[0]?.status).toBe('failed');
    expect(result.tools_run[0]?.reason).toMatch(/^docker \(.+\): .*Timeout/);
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('treats exitCode 1 as success — semgrep exits 1 when it FINDS matches', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    // The normal success path for this tool: execa reports outcome 'failed'
    // for any non-zero exit, but exit 1 from Semgrep means "matches found".
    // Without the `|| exitCode === 1` clause in buildToolRun, every run that
    // actually found routes would be reported as a failed scan.
    vi.mocked(runProcess).mockResolvedValue({
      outcome: 'failed',
      exitCode: 1,
      stdout: '',
      stderr: '',
      truncated: false,
    });
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      snapshot_id: number | null;
      routes_total: number;
      tools_run: { status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.tools_run[0]?.status).toBe('ok');
    expect(result.routes_total).toBe(1);
    expect(result.snapshot_id).not.toBeNull();
  });

  it('never serves a failed run from the cache: the next call runs Semgrep again', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    // Genuine failure (exit 2) that still left parseable JSON. It used to be
    // persisted and then served for 24 h — an empty snapshot that is empty
    // *because the scan died*, read as "this application exposes nothing".
    vi.mocked(runProcess).mockResolvedValue({
      outcome: 'failed',
      exitCode: 2,
      stdout: '',
      stderr: 'semgrep: fatal: rule pack failed to load\n',
      truncated: false,
    });
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();

    await tool().handler({ project_path: projectPath }, ctx);
    const second = okResult<{
      snapshot_id: number | null;
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
    expect(second.snapshot_id).toBeNull();
    expect(second.tools_run[0]?.status).toBe('failed');
    expect(second.tools_run[0]?.reason).toContain('rule pack failed to load');
  });

  it('persists nothing when semgrep runs but produces no readable output', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(null);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      snapshot_id: number | null;
      tools_run: { status: string; reason?: string }[];
      webhooks_total: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.snapshot_id).toBeNull();
    expect(result.tools_run[0]?.status).toBe('failed');
    expect(result.webhooks_total).toBe(0);
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('persists nothing and does not throw when semgrep output is not valid JSON', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue('{ this is not json');

    const ctx = makeCtx();
    const projectPath = surfaceProject();

    const result = okResult<{
      ok: boolean;
      snapshot_id: number | null;
      tools_run: { status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.ok).toBe(true);
    expect(result.snapshot_id).toBeNull();
    expect(result.tools_run[0]?.status).toBe('failed');
    expect(result.tools_run[0]?.reason).toMatch(/unparseable/);
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  it('invokes semgrep with the routes rule pack and without --no-git-ignore', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    await tool().handler({ project_path: projectPath }, ctx);

    const call = vi.mocked(runProcess).mock.calls[0]?.[0];
    expect(call?.command).toBe('semgrep');
    const args = call?.args ?? [];
    const configIndex = args.indexOf('--config');
    expect(configIndex).toBeGreaterThanOrEqual(0);
    expect(args[configIndex + 1]).toBe(
      join(ctx.scriptsDir, '..', 'configs', 'semgrep', 'routes.yml'),
    );
    expect(args).not.toContain('--no-git-ignore');
  });

  it('skips env var collection when include_env_vars is false', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({
        paths: SCANNED,
        results: [
          {
            check_id: 'guardian-env-var',
            path: 'src/config.ts',
            start: { line: 1 },
            extra: {
              metadata: { guardian_kind: 'env' },
              metavars: { $NAME: { abstract_content: "'API_KEY'" } },
            },
          },
        ],
      }),
    );

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{ env_vars_total: number; snapshot_id: number }>(
      await tool().handler({ project_path: projectPath, include_env_vars: false }, ctx),
    );

    expect(result.env_vars_total).toBe(0);
    expect(ctx.storage.surface.getById(result.snapshot_id)?.snapshot.env_vars).toHaveLength(0);
  });

  it('says for each route whether a login check was seen, reading the file it is in, and stores it', async () => {
    const projectPath = surfaceProject();
    mkdirSync(join(projectPath, 'src', 'routes'), { recursive: true });
    const source = [
      "app.get('/me', requireAuth, (req, res) => res.json(1));",
      "app.delete('/orders/:id', async (req, res) => {",
      '  await Order.deleteOne({ _id: req.params.id });',
      '});',
    ];
    writeFileSync(join(projectPath, 'src', 'routes', 'users.ts'), source.join('\n'), 'utf8');
    const match = (line: number, method: string, path: string): object => ({
      check_id: 'guardian-route-express',
      path: 'src/routes/users.ts',
      start: { line },
      extra: {
        metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
        metavars: { $METHOD: { abstract_content: method }, $PATH: { abstract_content: path } },
      },
    });
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({ paths: SCANNED, results: [match(1, 'get', '/me'), match(2, 'delete', '/orders/:id')] }),
    );

    const ctx = makeCtx();
    const result = okResult<{
      snapshot_id: number;
      login_checks: { on_route: number; not_seen: number; not_seen_sample: { method: string; path_resolved: string }[]; note: string };
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.login_checks).toMatchObject({ on_route: 1, not_seen: 1, in_file: 0, declared_public: 0, handler_elsewhere: 0 });
    expect(result.login_checks.not_seen_sample).toEqual([
      { method: 'DELETE', path_resolved: '/orders/:id', file: 'src/routes/users.ts', line: 2 },
    ]);
    expect(result.login_checks.note).toContain('a question, not a finding');
    const stored = ctx.storage.surface.getById(result.snapshot_id)?.snapshot.routes;
    expect(stored?.map((r) => [r.login_check, r.auth_hint])).toEqual([['on_route', 'unknown'], ['not_seen', 'unknown']]);
  });

  it('resolves a route in a mounted module for a plain-JS project (extension-less import)', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JS_MOUNT_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      sample: { path_resolved: string; path_partial: boolean; file: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const route = result.sample.find((r) => r.file === 'src/routes/users.js');
    expect(route?.path_resolved).toBe('/api/users');
    expect(route?.path_partial).toBe(false);
  });

  it('resolves a route in a mounted module under NodeNext (.js specifier, .ts source)', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(TS_NODENEXT_MOUNT_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      sample: { path_resolved: string; path_partial: boolean; file: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const route = result.sample.find((r) => r.file === 'src/routes/users.ts');
    expect(route?.path_resolved).toBe('/api/users');
    expect(route?.path_partial).toBe(false);
  });

  it('resolves a mount whose mounting file sits at the root of the tree', async () => {
    // `app.js`, no directory — the shape `resolveModuleFile`'s
    // directory-derivation gets wrong when absoluteness is read from the
    // joined path instead of the directory. The wrong implementation leaves
    // the router unresolved and reports GET /users as `path_partial`, which
    // is a real route reported at the wrong URL, not a missing one.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(ROOT_LEVEL_MOUNT_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      sample: { path_resolved: string; path_partial: boolean; file: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const route = result.sample.find((r) => r.file === 'routes/users.js');
    expect(route?.path_resolved).toBe('/api/users');
    expect(route?.path_partial).toBe(false);
  });

  it('resolves a mount when Semgrep reports absolute POSIX paths', async () => {
    // The Linux/macOS/Docker-Semgrep spelling, and the one `resolveModuleFile`
    // had no test for while it was dropping the leading `/`: the normalised
    // candidate `src/routes/users` could never equal the known file
    // `/srv/app/src/routes/users.js`, so the mount silently degraded.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(POSIX_ABSOLUTE_MOUNT_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      sample: { path_resolved: string; path_partial: boolean; file: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const route = result.sample.find((r) => r.file.endsWith('routes/users.js'));
    expect(route?.path_resolved).toBe('/api/users');
    expect(route?.path_partial).toBe(false);
  });

  it('resolves a mount when Semgrep reports Windows paths', async () => {
    // Semgrep reports paths in the host's native separator, and this tool
    // always hands it an absolute target — so on Windows every path comes back
    // as `C:\project\src\routes\users.js`. An import specifier is always
    // `./routes/users`, so before the paths are normalised the two never met:
    // resolveModuleFile saw one path segment, matched no known file, and every
    // mounted router degraded to path_partial. The bug was invisible to the
    // other mount tests because their fixtures are POSIX strings.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(WINDOWS_MOUNT_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      sample: { path_resolved: string; path_partial: boolean; file: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const route = result.sample.find((r) => r.file.endsWith('users.js'));
    expect(route?.path_resolved).toBe('/api/users');
    expect(route?.path_partial).toBe(false);
  });

  /* ---- redacted output (Semgrep >= ~1.120 without `semgrep login`) ------- */

  /**
   * A two-file Express app: the routes, the mount and the import that binds
   * them. Recovering all three from byte offsets is what makes `/api/list`
   * resolvable — a single-file fixture would not exercise the chain.
   */
  const REDACTED_FILES = new Map<string, string>([
    [
      'src/app.ts',
      "import usersRouter from './routes/users';\n" +
        'const app = express();\n' +
        "app.use('/api', usersRouter);\n" +
        "app.get('/health', (req, res) => res.send('ok'));\n" +
        "app.post('/items/:id', handler);\n",
    ],
    ['src/routes/users.ts', "router.get('/list', (req, res) => res.json([]));\n"],
  ]);

  const EXPRESS_ROUTE = { guardian_kind: 'route', framework: 'express', confidence: 'high' };

  const REDACTED_SPANS: { file: string; span: string; metadata: Record<string, unknown> }[] = [
    {
      file: 'src/app.ts',
      span: "import usersRouter from './routes/users'",
      metadata: { guardian_kind: 'import', framework: 'esm' },
    },
    {
      file: 'src/app.ts',
      span: "app.use('/api', usersRouter)",
      metadata: { guardian_kind: 'mount', framework: 'express' },
    },
    {
      file: 'src/app.ts',
      span: "app.get('/health', (req, res) => res.send('ok'))",
      metadata: EXPRESS_ROUTE,
    },
    { file: 'src/app.ts', span: "app.post('/items/:id', handler)", metadata: EXPRESS_ROUTE },
    {
      file: 'src/routes/users.ts',
      span: "router.get('/list', (req, res) => res.json([]))",
      metadata: EXPRESS_ROUTE,
    },
  ];

  /**
   * The exact shape modern Semgrep emits: `extra.metavars` absent, `lines`
   * and `fingerprint` replaced by "requires login", byte offsets intact.
   * Verified against Semgrep 1.164.0 on this machine.
   */
  function redactedOutput(
    spans: { file: string; span: string; metadata: Record<string, unknown> }[],
    reportedPath: (file: string) => string = (file) => file,
  ): string {
    return JSON.stringify({
      paths: SCANNED,
      results: spans.map(({ file, span, metadata }, i) => {
        const source = REDACTED_FILES.get(file);
        if (source === undefined) throw new Error(`no test source for ${file}`);
        const start = Buffer.from(source, 'utf8').indexOf(Buffer.from(span, 'utf8'));
        if (start < 0) throw new Error(`test span not present in source: ${span}`);
        return {
          check_id: `guardian-redacted-${i}`,
          path: reportedPath(file),
          start: { line: 1, col: 1, offset: start },
          end: { line: 1, col: 1, offset: start + Buffer.byteLength(span, 'utf8') },
          extra: {
            metadata,
            severity: 'INFO',
            fingerprint: 'requires login',
            lines: 'requires login',
          },
        };
      }),
    });
  }

  /** Write REDACTED_FILES into a fresh project and return its path. */
  function projectWithSource(): string {
    const projectPath = surfaceProject();
    for (const [file, source] of REDACTED_FILES) {
      const absolute = join(projectPath, file);
      mkdirSync(join(absolute, '..'), { recursive: true });
      writeFileSync(absolute, source, 'utf8');
    }
    return projectPath;
  }

  it('extracts routes from redacted output by recovering metavars from the file', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());

    const projectPath = projectWithSource();
    vi.mocked(readJsonSafe).mockReturnValue(redactedOutput(REDACTED_SPANS));

    const ctx = makeCtx();
    const result = okResult<{
      routes_total: number;
      snapshot_id: number | null;
      sample: { method: string; path_resolved: string; path_partial: boolean; params: string[] }[];
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(result.routes_total).toBe(3);

    const health = result.sample.find((r) => r.path_resolved === '/health');
    expect(health?.method).toBe('GET');
    expect(health?.path_partial).toBe(false);

    const items = result.sample.find((r) => r.path_resolved === '/items/:id');
    expect(items?.method).toBe('POST');
    expect(items?.params).toEqual(['id']);

    // The whole chain — route + mount + import — recovered from byte offsets.
    const mounted = result.sample.find((r) => r.path_resolved === '/api/list');
    expect(mounted?.method).toBe('GET');
    expect(mounted?.path_partial).toBe(false);

    // A recovered run must not be silent.
    const recovery = result.tools_run.find((r) => r.name.includes('metavar'));
    expect(recovery?.status).toBe('ok');
    expect(recovery?.reason).toMatch(/5/);
    expect(ctx.storage.surface.getById(result.snapshot_id ?? 0)?.snapshot.routes).toHaveLength(3);
  });

  it('recovers when semgrep reports absolute paths (what it does for an absolute target)', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());

    const projectPath = projectWithSource();
    vi.mocked(readJsonSafe).mockReturnValue(
      redactedOutput(REDACTED_SPANS, (file) => join(projectPath, file)),
    );

    const ctx = makeCtx();
    const result = okResult<{
      routes_total: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(result.routes_total).toBe(3);
  });

  it('persists NOTHING when every redacted match is unrecoverable', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    // Offsets point into files that were never written — nothing to slice.
    vi.mocked(readJsonSafe).mockReturnValue(
      redactedOutput(REDACTED_SPANS, (file) => file.replace('src/', 'never-written/')),
    );

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const result = okResult<{
      ok: boolean;
      routes_total: number;
      snapshot_id: number | null;
      note?: string;
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    // Semgrep found matches; we could not read one of them. That is a broken
    // toolchain, not an application with no routes.
    expect(result.ok).toBe(true);
    expect(result.routes_total).toBe(0);
    expect(result.snapshot_id).toBeNull();
    expect(ctx.storage.surface.getLatest()).toBeNull();
    expect(result.note).toMatch(/semgrep login/i);
    expect(result.note).toMatch(/does not require an account/i);
    expect(result.tools_run.some((r) => r.status === 'failed')).toBe(true);
  });

  it('persists a partial recovery and reports the matches it could not read', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());

    const projectPath = projectWithSource();
    const readable = REDACTED_SPANS.filter((s) => s.file === 'src/app.ts');
    const lost = REDACTED_SPANS.filter((s) => s.file === 'src/routes/users.ts');
    const results = [
      ...(JSON.parse(redactedOutput(readable)) as { results: unknown[] }).results,
      ...(
        JSON.parse(redactedOutput(lost, (f) => f.replace('src/', 'gone/'))) as {
          results: unknown[];
        }
      ).results,
    ];
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results, paths: SCANNED }));

    const ctx = makeCtx();
    const result = okResult<{
      routes_total: number;
      snapshot_id: number | null;
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    // The two app.ts routes survive; the unreadable one is reported, not hidden.
    expect(result.routes_total).toBe(2);
    expect(result.snapshot_id).not.toBeNull();
    const recovery = result.tools_run.find((r) => r.name.includes('metavar'));
    expect(recovery?.status).toBe('failed');
    expect(recovery?.reason).toMatch(/1 match\(es\) could not be read/);
    // The remedy has to travel with the loss, or the reader is left guessing.
    expect(recovery?.reason).toMatch(/semgrep login/);
    expect(recovery?.reason).toMatch(/does not require an account/);
  });

  it('reports coverage `unreadable`, never `no_matches`, when routes were lost', async () => {
    // No rule family is refused any more, so the remaining way to lose a route
    // is a genuinely unreadable match: here, a TypeScript file Semgrep matched
    // that is not on disk when the recovery goes to read it — rewritten or
    // deleted mid-scan. The language must NOT report `no_matches`, which reads
    // as "this language exposes nothing" when the truth is "it exposes
    // something we could not read". That distinction is why the status exists,
    // and it outlives the limitation that first motivated it.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());

    const projectPath = projectWithSource();
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({
        paths: SCANNED,
        results: [
          // One readable express route, so the run is not wholly degraded.
          ...(JSON.parse(redactedOutput([REDACTED_SPANS[2] as never])) as { results: unknown[] })
            .results,
          {
            check_id: 'guardian-route-nestjs-get',
            path: 'src/vanished.controller.ts',
            start: { line: 1, col: 1, offset: 0 },
            end: { line: 1, col: 1, offset: 42 },
            extra: {
              metadata: {
                guardian_kind: 'route',
                framework: 'nestjs',
                method: 'GET',
                guardian_focus: 'path',
              },
              severity: 'INFO',
              lines: 'requires login',
            },
          },
        ],
      }),
    );

    const ctx = makeCtx();
    const result = okResult<{
      coverage: { language: string; status: string; unreadable_matches: number }[];
      tools_run: { name: string; status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    const ts = result.coverage.find((c) => c.language === 'typescript');
    expect(ts?.status).toBe('unreadable');
    expect(ts?.unreadable_matches).toBe(1);
    expect(result.coverage.every((c) => c.status !== 'no_matches')).toBe(true);
  });

  it('returns a domain error for an unusable project_path', async () => {
    const ctx = makeCtx();
    const result = await tool().handler(
      { project_path: join(tmpdir(), 'guardian-does-not-exist-xyz') },
      ctx,
    );

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected failure');
    expect(result.error.code).toBe('target_not_found');
    expect(ctx.storage.surface.getLatest()).toBeNull();
  });

  /**
   * Every other fixture in this file spells Semgrep's `path` values
   * RELATIVELY, which is not what production ever sees: `map_attack_surface`
   * always hands Semgrep an ABSOLUTE target, and Semgrep then reports
   * absolute, native-separator paths (this file's own WINDOWS_MOUNT_OUTPUT
   * says so). That gap hid a Critical defect for a whole feature: the module-
   * edge resolvers were handed the absolute set while every candidate they
   * build from a specifier is project-relative, so Python, Go and Rust
   * resolved NOTHING — and `validate_finding` reported every file in those
   * three languages as imported by no route, which is precisely the verdict
   * it must never fabricate. The paths below are therefore built from the
   * real `projectPath`, so this test measures the production convention.
   */
  it('resolves Python, Go and Rust import edges when Semgrep reports absolute paths', async () => {
    const projectPath = surfaceProject();
    const abs = (rel: string): string => join(projectPath, rel);
    const importMatch = (rel: string, module: string, symbol?: string): unknown => ({
      check_id: 'guardian-import',
      path: abs(rel),
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $MODULE: { abstract_content: module },
          ...(symbol === undefined ? {} : { $SYMBOL: { abstract_content: symbol } }),
        },
      },
    });

    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({
        results: [
          {
            check_id: 'guardian-route-express',
            path: abs('api/server.ts'),
            start: { line: 5 },
            extra: {
              metadata: { guardian_kind: 'route', framework: 'express', confidence: 'high' },
              metavars: {
                $METHOD: { abstract_content: 'get' },
                $PATH: { abstract_content: '/items' },
              },
            },
          },
          importMatch('api/server.ts', "'./helper.js'", 'helper'),
          importMatch('pyapp/routes.py', 'pyapp.helpers', 'shout'),
          importMatch('gosvc/main.go', '"example.com/repro/gosvc/pkg/util"'),
          // Rust binds $SYMBOL to the final path segment, and Semgrep joins a
          // multi-segment $MODULE with a space — see buildSpecifier.
          importMatch('src/main.rs', 'crate settings', 'Config'),
        ],
        paths: {
          scanned: [
            abs('api/server.ts'), abs('api/helper.ts'),
            abs('pyapp/routes.py'), abs('pyapp/helpers.py'),
            abs('gosvc/main.go'), abs('gosvc/pkg/util/util.go'),
            abs('src/main.rs'), abs('src/settings.rs'),
          ],
        },
      }),
    );

    const ctx = makeCtx();
    const result = okResult<{
      snapshot_id: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));
    const snapshot = ctx.storage.surface.getById(result.snapshot_id)?.snapshot;

    // An exact set, not a count: a resolver that starts matching the wrong
    // file (Go's basename-vs-directory defect produced exactly that) changes
    // this list's shape, not its length.
    expect(snapshot?.imports.map((e) => `${e.file} -> ${e.module_file}`).sort()).toEqual([
      'api/server.ts -> api/helper.ts',
      'gosvc/main.go -> gosvc/pkg/util/util.go',
      'pyapp/routes.py -> pyapp/helpers.py',
      'src/main.rs -> src/settings.rs',
    ]);
    // Nothing was left unresolved, so no language carries an import gap.
    // Asserted over the whole table rather than per language: a coverage
    // entry only exists for a language with a detected stack, a route, an
    // unreadable match or an UNRESOLVED import, so naming languages here
    // would assert on entries that legitimately do not exist.
    expect(snapshot?.coverage.filter((c) => c.unresolved_imports > 0)).toEqual([]);
  });

  /**
   * Third-party imports: the specifiers the resolvers leave unresolved
   * because they name a package, not a project file. They used to be only
   * counted (`coverage[].unresolved_imports`); validate_finding's dependency
   * provider needs to know WHICH file imports WHICH package, so they are now
   * persisted — project-relative like `imports`, the relative leftovers (a
   * missing `./x`) excluded because they name no package.
   */
  it('persists the bare import specifiers as external_imports, project-relative', async () => {
    const projectPath = surfaceProject();
    const abs = (rel: string): string => join(projectPath, rel);
    const importMatch = (rel: string, module: string, symbol?: string): unknown => ({
      check_id: 'guardian-import',
      path: abs(rel),
      start: { line: 1 },
      extra: {
        metadata: { guardian_kind: 'import' },
        metavars: {
          $MODULE: { abstract_content: module },
          ...(symbol === undefined ? {} : { $SYMBOL: { abstract_content: symbol } }),
        },
      },
    });

    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(
      JSON.stringify({
        results: [
          importMatch('api/server.ts', "'express'", 'express'),
          importMatch('api/server.ts', "'lodash/merge'", 'merge'),
          importMatch('api/server.ts', "'./gone.js'", 'gone'),
          // Semgrep 1.86.0 joins a dotted Python module with a space.
          importMatch('pyapp/views.py', 'yaml urls', 'x'),
        ],
        paths: { scanned: [abs('api/server.ts'), abs('pyapp/views.py')] },
      }),
    );

    const ctx = makeCtx();
    const result = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );
    const snapshot = ctx.storage.surface.getById(result.snapshot_id)?.snapshot;

    // Stored compactly: each importing path once, packages pointing at it.
    expect(snapshot?.external_imports).toEqual({
      files: ['api/server.ts', 'pyapp/views.py'],
      packages: [
        { specifier: 'express', language: 'typescript', files: [0], file_count: 1 },
        { specifier: 'lodash/merge', language: 'typescript', files: [0], file_count: 1 },
        { specifier: 'yaml.urls', language: 'python', files: [1], file_count: 1 },
      ],
    });
  });

  it('does not reuse a cached snapshot captured before external imports were recorded', async () => {
    // Every snapshot persisted before this field existed lacks it. Served
    // from the cache, it would read to the dependency provider as "no
    // package is imported anywhere" for up to a day — so it is recomputed.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const first = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );
    // Rewrite the persisted row the way an older build stored it.
    const row = ctx.storage.rawHandle()
      .prepare('SELECT json FROM surface_snapshots WHERE id = ?')
      .get(first.snapshot_id) as { json: string };
    const legacy = JSON.parse(row.json) as Record<string, unknown>;
    delete legacy['external_imports'];
    ctx.storage.rawHandle()
      .prepare('UPDATE surface_snapshots SET json = ? WHERE id = ?')
      .run(JSON.stringify(legacy), first.snapshot_id);

    const second = okResult<{ snapshot_id: number }>(
      await tool().handler({ project_path: projectPath }, ctx),
    );

    expect(second.snapshot_id).not.toBe(first.snapshot_id);
    expect(vi.mocked(runProcess)).toHaveBeenCalledTimes(2);
    expect(ctx.storage.surface.getById(second.snapshot_id)?.snapshot.external_imports).toEqual({ files: [], packages: [] });
  });
});

describe('map_attack_surface — spec import and diff', () => {
  const SPEC = [
    'openapi: "3.0.0"',
    'paths:',
    '  /users:',
    '    get: {}',
    '  /documented-but-gone:',
    '    get: {}',
  ].join('\n');

  it('imports spec routes, keeps routes_total counting code only, and finds both findings', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT); // one route: GET /users

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), SPEC);
    // A second code route the spec does not document.
    // SEMGREP_OUTPUT_WITH_SHADOW adds GET /internal/metrics.
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT_WITH_SHADOW);

    const r = okResult<{
      routes_total: number;
      spec_routes_total: number;
      spec_diff_summary: { matched: number; code_only: number; spec_only: number } | null;
      shadow_sample: { path: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(r.routes_total).toBe(2);        // code routes only
    expect(r.spec_routes_total).toBe(2);
    expect(r.spec_diff_summary?.matched).toBe(1);
    expect(r.spec_diff_summary?.code_only).toBe(1);
    expect(r.spec_diff_summary?.spec_only).toBe(1);
    expect(r.shadow_sample[0]?.path).toBe('/internal/metrics');
  });

  it('produces no diff at all when the project has no spec', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    const r = okResult<{
      spec_diff_summary: unknown;
      routes_total: number;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    // The trap this guards: with no spec, every code route would otherwise
    // look undocumented.
    expect(r.spec_diff_summary).toBeNull();
    expect(r.routes_total).toBeGreaterThan(0);
  });

  it('keeps spec routes out of the per-language coverage report and the by_language breakdown', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), SPEC);

    const r = okResult<{
      coverage: { language: string }[];
      by_language: { language: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(r.coverage.some((c) => c.language === 'spec')).toBe(false);
    // Same trap one layer up: by_language iterates snapshot.routes directly
    // and must filter to provenance === 'code' the same way buildCoverage
    // does, or a spec-provenance language sneaks into the breakdown.
    expect(r.by_language.some((c) => c.language === 'spec')).toBe(false);
  });

  it('reports a malformed spec without losing the diff of the good one', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), SPEC);
    writeFileSync(join(projectPath, 'swagger.yaml'), 'paths:\n  - [unclosed\n');

    const r = okResult<{
      spec_files: { status: string }[];
      spec_diff_summary: unknown;
    }>(await tool().handler({ project_path: projectPath }, ctx));
    expect(r.spec_files.some((f) => f.status === 'parse_error')).toBe(true);
    expect(r.spec_diff_summary).not.toBeNull();
  });

  /** 25 spec paths — more than SAMPLE_SIZE (20) and more than the single code route below. */
  const MANY_PATHS_SPEC =
    'openapi: "3.0.0"\npaths:\n' +
    Array.from({ length: 25 }, (_, i) => `  /spec-path-${i}:\n    get: {}\n`).join('');

  it('does not let spec routes evict code routes from `sample`', async () => {
    // Reproduces the measured bug: `sample` used to slice snapshot.routes
    // (code + spec mixed) sorted by language first. `'spec'` sorts before
    // `'typescript'`, so 20 spec entries filled every slot and the sole code
    // route never appeared — even though routes_total said 1. A spec sample
    // is served separately in `spec_sample` instead of competing for the
    // same 20 slots.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT); // one code route: GET /users

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), MANY_PATHS_SPEC);

    const r = okResult<{
      routes_total: number;
      spec_routes_total: number;
      sample: { path_resolved: string }[];
      spec_sample: { path_resolved: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(r.routes_total).toBe(1);
    expect(r.spec_routes_total).toBe(25);
    // The result must be internally consistent: routes_total says 1 code
    // route exists, so `sample` — the field a reading agent looks at first —
    // must contain exactly that one, not be dominated by spec entries.
    expect(r.sample).toHaveLength(1);
    expect(r.sample[0]?.path_resolved).toBe('/users');
    // The spec sample is capped at 20 and holds only spec-provenance routes.
    expect(r.spec_sample).toHaveLength(20);
    expect(r.spec_sample.every((s) => s.path_resolved.startsWith('/spec-path-'))).toBe(true);
  });

  it('bypasses the cache when spec_paths is supplied, so different explicit specs are not confused', async () => {
    // Measured bug: the tree-hash cache key says nothing about spec_paths, so
    // a second call with a DIFFERENT explicit spec silently returned the
    // first call's spec_files. Two calls that name different documents must
    // never report the same spec_files.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'a.yaml'), SPEC);
    writeFileSync(join(projectPath, 'b.yaml'), MANY_PATHS_SPEC);

    const first = okResult<{ spec_files: { file: string }[]; spec_routes_total: number }>(
      await tool().handler({ project_path: projectPath, spec_paths: ['a.yaml'] }, ctx),
    );
    const second = okResult<{ spec_files: { file: string }[]; spec_routes_total: number }>(
      await tool().handler({ project_path: projectPath, spec_paths: ['b.yaml'] }, ctx),
    );

    expect(first.spec_routes_total).toBe(2); // SPEC declares /users + /documented-but-gone
    expect(second.spec_routes_total).toBe(25); // MANY_PATHS_SPEC
    expect(first.spec_files.map((f) => f.file)).not.toEqual(second.spec_files.map((f) => f.file));
    expect(second.spec_files.some((f) => f.file.endsWith('b.yaml'))).toBe(true);
    expect(second.spec_files.some((f) => f.file.endsWith('a.yaml'))).toBe(false);
  });

  it('does not persist an explicit spec_paths snapshot, so a later plain call never inherits it', async () => {
    // The write-side half of the same conflation the read-side cache-bypass
    // fixes above: if the explicit-spec_paths snapshot were persisted, it
    // would become "latest for this tree hash", and a later PLAIN call (no
    // spec_paths, same unchanged tree) would read it back from the cache and
    // report the explicitly-named document as if auto-discovery had found
    // it — even though nothing about this project's own layout ever named
    // it. Not persisting closes it at the source.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    // 'a.yaml' is not a conventional spec basename (openapi/swagger/api-docs)
    // and does not live under an openapi/ directory, so auto-discovery would
    // never find it on its own.
    writeFileSync(join(projectPath, 'a.yaml'), MANY_PATHS_SPEC);

    const explicit = okResult<{
      spec_routes_total: number;
      spec_files: { file: string }[];
      snapshot_id: number | null;
    }>(await tool().handler({ project_path: projectPath, spec_paths: ['a.yaml'] }, ctx));

    expect(explicit.spec_routes_total).toBe(25);
    expect(explicit.spec_files.some((f) => f.file.endsWith('a.yaml'))).toBe(true);
    // Nothing was written: no row exists to become "latest for this tree hash".
    expect(explicit.snapshot_id).toBeNull();
    expect(ctx.storage.surface.getLatest()).toBeNull();

    const plain = okResult<{
      spec_routes_total: number;
      spec_files: { file: string }[];
      spec_diff_summary: unknown;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    // The critical assertion: the plain call must NOT report a.yaml — it was
    // never auto-discoverable, so the plain call must see no spec at all.
    expect(plain.spec_routes_total).toBe(0);
    expect(plain.spec_files).toEqual([]);
    expect(plain.spec_diff_summary).toBeNull();
  });

  it('resolves a relative spec_paths entry against project_path, not process.cwd()', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    mkdirSync(join(projectPath, 'docs'), { recursive: true });
    writeFileSync(join(projectPath, 'docs', 'openapi.yaml'), SPEC);

    const r = okResult<{
      spec_routes_total: number;
      spec_files: { status: string; file: string }[];
    }>(await tool().handler({ project_path: projectPath, spec_paths: ['docs/openapi.yaml'] }, ctx));

    expect(r.spec_routes_total).toBe(2);
    expect(r.spec_files[0]?.status).toBe('ok');
    expect(r.spec_files[0]?.file).toBe(join(projectPath, 'docs', 'openapi.yaml'));
  });

  it('reports an explicit spec_paths entry that does not exist, rather than reading as no spec', async () => {
    // Measured bug: a nonexistent explicit path produced spec_files: [],
    // spec_diff: null — indistinguishable from "this project has no spec".
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();

    const r = okResult<{ spec_files: { status: string; file: string; reason?: string }[] }>(
      await tool().handler({ project_path: projectPath, spec_paths: ['does-not-exist.yaml'] }, ctx),
    );

    expect(r.spec_files).toHaveLength(1);
    expect(r.spec_files[0]?.status).toBe('parse_error');
    expect(r.spec_files[0]?.file).toBe(join(projectPath, 'does-not-exist.yaml'));
    expect(r.spec_files[0]?.reason).toMatch(/could not be read/);
  });

  it('applies the file cap to the deduped spec_paths, so a duplicate cannot hide an unreadable path', async () => {
    // Measured bug: `discoverSpecs` dedupes and THEN caps, while this tool's
    // "which named paths were not read" accounting capped the raw list. With
    // duplicates present the caller's window ends earlier than the one
    // discovery actually used, and a path in the gap is reported by neither
    // side: no parse_error row (outside the caller's window) and no
    // truncation row (the deduped set never exceeded the cap). It vanishes.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'dup.yaml'), SPEC);
    const fillers: string[] = [];
    for (let i = 0; i < MAX_SPEC_FILES - 2; i += 1) {
      writeFileSync(join(projectPath, `f${i}.yaml`), 'openapi: "3.0.0"\npaths: {}\n');
      fillers.push(`f${i}.yaml`);
    }

    // Raw length MAX_SPEC_FILES + 1 (the duplicate pushes 'missing.yaml' past
    // the cap); deduped length exactly MAX_SPEC_FILES (nothing is dropped).
    const r = okResult<{
      spec_routes_total: number;
      spec_files: { status: string; file: string; reason?: string }[];
    }>(
      await tool().handler(
        {
          project_path: projectPath,
          spec_paths: ['dup.yaml', 'dup.yaml', ...fillers, 'missing.yaml'],
        },
        ctx,
      ),
    );

    expect(
      r.spec_files.some((f) => f.file.endsWith('missing.yaml') && f.status === 'parse_error'),
    ).toBe(true);
    // Not a truncation: the deduped candidate set fits inside the cap.
    expect(r.spec_files.some((f) => f.reason?.includes('More than'))).toBe(false);
    // And the duplicate is read once, so its two routes are not counted twice.
    expect(r.spec_routes_total).toBe(2);
    expect(r.spec_files.filter((f) => f.file.endsWith('dup.yaml'))).toHaveLength(1);
  });

  it('counts a spec that parses but declares no paths toward specsParsed (diff is not null)', async () => {
    // Pins the `|| report.status === 'no_paths'` clause: a valid document
    // that declares nothing is still a successfully parsed spec and must not
    // disable the diff the way "no spec was found at all" does.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), 'openapi: "3.0.0"\npaths: {}\n');

    const r = okResult<{
      spec_files: { status: string }[];
      spec_diff_summary: unknown;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(r.spec_files[0]?.status).toBe('no_paths');
    expect(r.spec_diff_summary).not.toBeNull();
  });

  it('reports spec_diff as null when the ONLY spec present fails to parse', async () => {
    // The malformed-spec test above always writes a good spec alongside, so
    // it would still pass even if a parse_error counted toward specsParsed.
    // This pins the case that actually matters: no good spec anywhere means
    // specsParsed stays 0 and the diff must be null, not an empty diff.
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(SEMGREP_OUTPUT);

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), 'paths:\n  - [unclosed\n');

    const r = okResult<{
      spec_files: { status: string }[];
      spec_diff_summary: unknown;
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(r.spec_files.some((f) => f.status === 'parse_error')).toBe(true);
    expect(r.spec_diff_summary).toBeNull();
  });

  it('reports the file-count discovery cap as a parse_error spec_files entry', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    mkdirSync(join(projectPath, 'openapi'), { recursive: true });
    for (let i = 0; i < MAX_SPEC_FILES + 3; i += 1) {
      writeFileSync(join(projectPath, 'openapi', `s${i}.yaml`), 'openapi: "3.0.0"\npaths: {}\n');
    }

    const r = okResult<{
      spec_files: { status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(r.spec_files).toHaveLength(MAX_SPEC_FILES + 1); // 20 read + 1 cap report
    expect(
      r.spec_files.some(
        (f) => f.status === 'parse_error' && f.reason?.includes(`${MAX_SPEC_FILES}`),
      ),
    ).toBe(true);
  });

  it('reports an oversized spec file as a parse_error spec_files entry', async () => {
    vi.mocked(scannerAvailable).mockResolvedValue('/fake/bin/semgrep');
    vi.mocked(runProcess).mockResolvedValue(okRun());
    vi.mocked(readJsonSafe).mockReturnValue(JSON.stringify({ results: [], paths: SCANNED }));

    const ctx = makeCtx();
    const projectPath = surfaceProject();
    writeFileSync(join(projectPath, 'openapi.yaml'), 'x'.repeat(6 * 1024 * 1024));

    const r = okResult<{
      spec_files: { status: string; reason?: string }[];
    }>(await tool().handler({ project_path: projectPath }, ctx));

    expect(
      r.spec_files.some((f) => f.status === 'parse_error' && f.reason?.includes('size cap')),
    ).toBe(true);
  });

  it('rejects an empty spec_paths array at the schema level, so it cannot silently revert to auto-discovery', () => {
    // Measured bug: `discoverSpecs` gates on `explicit && explicit.length >
    // 0`, so `spec_paths: []` falls through to the auto-discovery walk —
    // but this tool's own cache-bypass gate (`spec_paths === undefined`,
    // handler.ts:154) and no-persist gate (`spec_paths !== undefined`,
    // handler.ts:261) both treat `[]` as "explicit was supplied". Net: an
    // auto-discovered result that is never cached and never persisted,
    // contradicting spec_paths' own description ("Replaces automatic
    // discovery entirely when supplied") and making `snapshot_id: null`
    // ambiguous between "degraded run" and "successful unpersisted run".
    // `.min(1)` on the array — not just on each element — closes both by
    // rejecting `[]` before it ever reaches the handler.
    const specPathsSchema = tool().inputSchema['spec_paths'];
    if (!specPathsSchema) throw new Error('spec_paths is not in the input schema');
    expect(specPathsSchema.safeParse([]).success).toBe(false);
    expect(specPathsSchema.safeParse(['openapi.yaml']).success).toBe(true);
    expect(specPathsSchema.safeParse(undefined).success).toBe(true);
  });
});

describe('guardian://surface resources', () => {
  function resource(name: string) {
    const found = RESOURCES.find((r) => r.name === name);
    if (!found) throw new Error(`${name} is not registered`);
    return found;
  }

  it('returns { snapshot: null } before anything is captured', async () => {
    const ctx = makeCtx();
    const { json } = await resource('guardian-surface-latest').handler(
      new URL('guardian://surface/latest'),
      {},
      ctx,
    );
    expect(json).toEqual({ snapshot: null });
  });

  it('serves the latest snapshot with its full route list', async () => {
    const ctx = makeCtx();
    // `latest` answers for the server's own project (its working directory).
    const project = makeTempDir('surface-latest-');
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(project);
    try {
      ctx.storage.surface.insert({
        project_path: project,
        tree_hash: 'h',
        snapshot: {
          routes: [], env_vars: [], ports: [], webhooks: [], coverage: [],
          tools_run: [], missing_tools: [], spec_files: [], spec_diff: null,
          imports: [],
        },
      });
      const { json } = await resource('guardian-surface-latest').handler(
        new URL('guardian://surface/latest'),
        {},
        ctx,
      );
      expect(json).toHaveProperty('captured_at');
      expect(json).toHaveProperty('snapshot.routes');
    } finally {
      cwd.mockRestore();
    }
  });

  it('serves a snapshot by id and nulls an unknown id', async () => {
    const ctx = makeCtx();
    const project = makeTempDir('surface-by-id-');
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(project);
    try {
      const inserted = ctx.storage.surface.insert({
        project_path: project,
        tree_hash: 'h',
        snapshot: {
          routes: [], env_vars: [], ports: [], webhooks: [], coverage: [],
          tools_run: [], missing_tools: [], spec_files: [], spec_diff: null,
          imports: [],
        },
      });

      const byId = resource('guardian-surface-by-id');
      const hit = await byId.handler(
        new URL(`guardian://surface/${inserted.id}`),
        { id: String(inserted.id) },
        ctx,
      );
      expect(hit.json).toHaveProperty('snapshot.routes');

      const miss = await byId.handler(new URL('guardian://surface/999'), { id: '999' }, ctx);
      expect(miss.json).toEqual({ snapshot: null });
    } finally {
      cwd.mockRestore();
    }
  });

  // Ids are sequential integers: unscoped, any project's snapshots in a
  // shared or per-user fallback database could be read one id at a time.
  it("answers by id only for the server's own project, like guardian://surface/latest", async () => {
    const ctx = makeCtx();
    const project = makeTempDir('surface-by-id-');
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(project);
    try {
      const other = ctx.storage.surface.insert({
        project_path: makeTempDir('surface-other-'),
        tree_hash: 'h',
        snapshot: {
          routes: [], env_vars: [], ports: [], webhooks: [], coverage: [],
          tools_run: [], missing_tools: [], spec_files: [], spec_diff: null,
          imports: [],
        },
      });
      const r = await resource('guardian-surface-by-id').handler(
        new URL(`guardian://surface/${other.id}`),
        { id: String(other.id) },
        ctx,
      );
      expect(r.json).toEqual({ snapshot: null });
    } finally {
      cwd.mockRestore();
    }
  });
});
