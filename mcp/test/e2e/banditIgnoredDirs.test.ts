/**
 * scan_sast's Bandit run leaves out the folders git ignores, as Semgrep does (3.28.0, `tools/scanSast.ts`): a virtual
 * environment in one held 14 000 files beside a project's own 8, and Bandit ran out of its time on them — no Python
 * finding at all, and a gap that no change to the project closes. What a `.gitignore` line cannot do is hide a tracked
 * file: a folder that holds one is still read, whole.
 *
 * Gated on Bandit; `GUARDIAN_REQUIRE_BANDIT=1` turns a missing one into a failure.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { execa } from 'execa';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { PluginContext } from '../../src/context.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import type { ToolRun } from '../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/scanSast.js');
});

const BANDIT_INSTALLED = await isInstalled('bandit');
if (!BANDIT_INSTALLED && process.env['GUARDIAN_REQUIRE_BANDIT'] === '1') {
  throw new Error('GUARDIAN_REQUIRE_BANDIT=1 but Bandit is not installed');
}

const SHELL = 'import subprocess\n\ndef f(x):\n    return subprocess.call(x, shell=True)\n';

async function scanned(files: Record<string, string>, tracked: string[] | null): Promise<{ run: ToolRun | undefined; files: string[] }> {
  const dir = resolveProjectPath(makeTempDir('bandit-ignored-')).path;
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  if (tracked !== null) {
    const git = (...args: string[]) => execa('git', ['-c', 'user.email=t@example.com', '-c', 'user.name=t', ...args], { cwd: dir });
    await git('init', '-q');
    await git('add', '-f', ...tracked);
    await git('commit', '-q', '-m', 'fixture');
  }
  const db = new Database(':memory:');
  runMigrations(db);
  const plugin: PluginContext = { storage: new Storage(db), shell: null, scriptsDir: dir, progressNotifier: { send: () => {} } };
  const tool = TOOLS.find((t) => t.name === 'scan_sast');
  if (!tool) throw new Error('scan_sast is not registered');
  const r = await tool.handler({ project_path: dir, force: true, local_only: true }, plugin);
  if (!r.ok) throw new Error(JSON.stringify(r.error));
  const out = r as unknown as { scan_id: string; tools_run: ToolRun[] };
  const found = plugin.storage.findings.listByScan(out.scan_id).filter((f) => f.tool === 'bandit' && f.rule_id === 'B602');
  return { run: out.tools_run.find((t) => t.name === 'bandit'), files: found.map((f) => f.file_path ?? '').sort() };
}

const FILES = {
  '.gitignore': '.work/\nkept/\nloose.py\n',
  'app/own.py': SHELL,
  'app/new.py': SHELL,
  '.work/deep/env/lib/a.py': SHELL,
  '.work/deep/env/lib/b.py': SHELL,
  'kept/tracked.py': SHELL,
  'kept/other.py': SHELL,
  'loose.py': SHELL,
};

describe.skipIf(!BANDIT_INSTALLED)('scan_sast: Bandit and the folders git ignores (real Bandit)', () => {
  it('an ignored folder is not read, and is named; a folder with a tracked file is, whatever .gitignore says', async () => {
    const { run, files } = await scanned(FILES, ['.gitignore', 'app/own.py', 'kept/tracked.py']);
    expect(run?.status, run?.reason).toBe('ok');
    expect(run?.reason).toContain('2 Python file(s) in 1 folder(s) git ignores not read: .work');
    // Untracked and not ignored (app/new.py), ignored on its own (loose.py) or beside a tracked file (kept/other.py): read, as before.
    expect(files).toEqual(['app/new.py', 'app/own.py', 'kept/other.py', 'kept/tracked.py', 'loose.py']);
  });

  it('outside git nothing is ignored', async () => {
    const { run, files } = await scanned(FILES, null);
    expect(run?.reason).toBeUndefined();
    expect(files).toHaveLength(7);
  });
});
