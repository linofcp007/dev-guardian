/**
 * A server whose working directory holds no project (3.21.1). Claude Desktop
 * starts a plugin's MCP server in its own folder — C:\Windows\System32 for
 * the Store app, / on macOS — and names no project; 3.21.0 defaulted every
 * tool to that folder: it scanned System32, wrote its configs and reports
 * there, and kept its history in System32\.guardian. Every tool that falls
 * back to the working directory now refuses a root, home or the system
 * folder and says to ask the user for the project (a lookup keeps answering
 * in home), and nothing is written into a root or the system folder.
 *
 * The system folder is a stand-in under the temp directory, named through
 * windir (SystemRoot, its twin, cannot be moved: Node's crypto stops) — the
 * real one is never touched — and home moves beside it: the temp directory
 * lies in the real home, and a folder below the running account's home is
 * never the system folder.
 */

import { existsSync, mkdirSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { parse, join, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database, openDatabase } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';

const isWindows = process.platform === 'win32';
const ASK = 'Ask the user which folder the project is in and pass it as';

beforeAll(async () => {
  await import('../../src/tools/scanSkill.js');
  await import('../../src/tools/vetPackages.js');
  await import('../../src/tools/depsUpdatePlan.js');
  await import('../../src/tools/healthStatus.js');
  await import('../../src/tools/detectStack.js');
});
afterAll(cleanupTempDirs);

let base: string;
let home: string;
let sys32: string;
beforeEach(() => {
  base = realpathSync.native(makeTempDir('dg-noproject-'));
  home = join(base, 'home');
  const win = join(base, 'Windows');
  sys32 = join(win, 'System32');
  mkdirSync(home);
  mkdirSync(sys32, { recursive: true });
  for (const k of ['HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'XDG_CONFIG_HOME']) vi.stubEnv(k, home);
  // windir, not SystemRoot: Node's crypto stops when SystemRoot names another folder (the scan ids).
  vi.stubEnv('windir', win);
  vi.stubGlobal('fetch', async (input: string | URL | Request): Promise<Response> => {
    throw new Error(`unexpected network call: ${String(input)}`);
  });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function plugin(): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return {
    storage: new Storage(db),
    shell: { command: 'bash', args_prefix: [], needs_wsl_path_translate: false, label: 'fake' },
    scriptsDir: '',
    progressNotifier: { send: () => {} },
  };
}

interface Answer {
  ok: boolean;
  error?: { code: string; message: string };
  report_paths?: string[];
}

async function call(name: string, input: Record<string, unknown>, cwd: string): Promise<Answer> {
  const tool = TOOLS.find((t) => t.name === name);
  if (tool === undefined) throw new Error(`${name} not registered`);
  vi.spyOn(process, 'cwd').mockReturnValue(cwd);
  try {
    return (await tool.handler(input, plugin())) as unknown as Answer;
  } finally {
    vi.mocked(process.cwd).mockRestore();
  }
}

function skill(): string {
  const dir = makeTempDir('dg-noproject-skill-');
  writeFileSync(join(dir, 'SKILL.md'), '---\nname: helper\ndescription: A helper.\n---\n\n# Helper\n', 'utf8');
  return dir;
}

describe('a tool given no project_path in a working directory that is no project (3.21.1)', () => {
  it.runIf(isWindows)('detect_stack in the system folder: unsupported_target, and the refusal says to ask the user', async () => {
    const r = await call('detect_stack', {}, sys32);
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe('unsupported_target');
    expect(r.error?.message).toContain('(system_folder)');
    expect(r.error?.message).toContain(`${ASK} project_path on every call`);
  });

  it.runIf(isWindows)('scan_skill with no target in the system folder is refused: it never audits the folder', async () => {
    const r = await call('scan_skill', { check_deps: false }, sys32);
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe('unsupported_target');
    expect(r.error?.message).toContain('target was not given');
    expect(readdirSync(sys32)).toEqual([]);
  });

  it('scan_skill in home: with no target refused too (home is no skill and no project); with one, its reports stay in home', async () => {
    const r = await call('scan_skill', { check_deps: false }, home);
    expect(r.ok).toBe(false);
    expect(r.error?.message).toContain('(root_or_home)');
    expect(r.error?.message).toContain('target was not given');
    const named = await call('scan_skill', { target: skill(), check_deps: false }, home);
    expect(named.ok).toBe(true);
    expect(named.report_paths?.[0]?.startsWith(join(home, '.guardian', 'reports') + sep)).toBe(true);
  });

  it.runIf(isWindows)('scan_skill with a target, run from the system folder, writes its reports to the temp directory, never there', async () => {
    const r = await call('scan_skill', { target: skill(), check_deps: false }, sys32);
    expect(r.ok).toBe(true);
    expect(existsSync(join(sys32, '.guardian'))).toBe(false);
    const dir = r.report_paths?.[0] ?? '';
    expect(dir.startsWith(realpathSync.native(tmpdir()) + sep) || dir.startsWith(tmpdir() + sep)).toBe(true);
    expect(dir).toContain('guardian-reports-skill-audit-');
  });

  it.runIf(isWindows)("vet_packages in the system folder: refused, never that folder's registry configuration", async () => {
    const r = await call('vet_packages', { ecosystem: 'npm', packages: ['left-pad'] }, sys32);
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe('unsupported_target');
    expect(r.error?.message).toContain(`${ASK} project_path on every call`);
  });

  it('vet_packages in a filesystem root: refused the same way; in home it still answers (a lookup, as wp_plugin_check)', async () => {
    const r = await call('vet_packages', { ecosystem: 'npm', packages: ['left-pad'] }, parse(base).root);
    expect(r.ok).toBe(false);
    expect(r.error?.message).toContain('(root_or_home)');
    expect(r.error?.message).toContain(`${ASK} project_path on every call`);
    expect((await call('vet_packages', { ecosystem: 'npm', packages: ['left-pad'] }, home)).ok).toBe(true);
  });

  // Review of 3.21.1 (R1): for LocalSystem (Jenkins as a service) the temp folder is C:\Windows\Temp. create_fix_pr makes
  // its worktree there (mkdtemp(tmpdir())) and resolves it again: deps_update_plan {project_path: <worktree>} to plan,
  // and the scan tool's resolveProjectPath(project_path) to rescan. Both were refused as system_folder.
  it.runIf(isWindows)("the account's own temp folder inside the system folder: create_fix_pr's worktree re-checks pass", async () => {
    const temp = join(base, 'Windows', 'Temp');
    const worktree = join(temp, 'guardian-fixpr-wt-abc');
    mkdirSync(worktree, { recursive: true });
    vi.stubEnv('TEMP', temp);
    vi.stubEnv('TMP', temp);
    const plan = await call('deps_update_plan', { project_path: worktree }, sys32);
    expect(plan.error?.message ?? '').not.toContain('system_folder');
    expect(plan.ok).toBe(true);
    expect(resolveProjectPath(worktree).path).toBe(realpathSync.native(worktree));
    // The temp folder itself, and the rest of the system folder, stay refused.
    for (const p of [temp, sys32]) expect(() => resolveProjectPath(p), p).toThrow(/system_folder/);
  });

  // R4: health_status, the usual first call, showed the system folder as project_path (a model copied it: refused
  // with no word of asking); it now shows none, and its storage_warning says to ask.
  it.runIf(isWindows)('health_status in the system folder: no project_path, and a warning that asks for one', async () => {
    const r = (await call('health_status', {}, sys32)) as Answer & { project_path?: unknown; storage_warning?: unknown };
    expect(r.ok).toBe(true);
    expect(r.project_path).toBeNull();
    expect(String(r.storage_warning)).toContain('holds no project');
    expect(String(r.storage_warning)).toContain(`${ASK} project_path on every call`);
    const elsewhere = (await call('health_status', {}, home)) as Answer & { project_path?: unknown; storage_warning?: unknown };
    expect(elsewhere.project_path).toBe(home);
    expect(elsewhere.storage_warning).toBeNull();
  });
});

describe('openDatabase {inProject: false} (3.21.1)', () => {
  it("opens the per-user database and leaves the folder alone, even with a database of the folder's own there", () => {
    const dir = join(base, 'folder');
    mkdirSync(join(dir, '.guardian'), { recursive: true });
    const opened = openDatabase({ projectPath: dir, inProject: false });
    try {
      expect(opened.warning).toBeUndefined();
      expect(opened.path.startsWith(join(dir, '.guardian'))).toBe(false);
      expect(opened.path.startsWith(String(process.env['GUARDIAN_DATA_DIR']))).toBe(true);
      expect(readdirSync(join(dir, '.guardian'))).toEqual([]);
    } finally {
      opened.db.close();
    }
  });
});
