/**
 * HD-3 (3.21.0, review 2 — R2-DGHD-11 SC2): a diff-scoped `scan_sast`'s restore pass waits for the suppressions pass
 * whose hand-off it runs Semgrep again over — never for Semgrep alone. The row makes the order matter: the suppressions
 * pass is held until the scope's Semgrep run is done, and a moment more (`runSuppressionCheck` wrapped), the passes run
 * side by side with room for all of them. A restore pass that started after Semgrep alone would find no hand-off and
 * restore nothing. Real Semgrep, git isolated (`withRepoEnv`).
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { resetScannerCache } from '../../src/tools/scanHelpers.js';
import { RUN_REAL } from '../helpers/ciRefGate.js';
import { CLEAN_JS, diffBaseRepo, RUN_TIMEOUT_MS, withRepoEnv } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 2 * RUN_TIMEOUT_MS, hookTimeout: 2 * RUN_TIMEOUT_MS });

const gate = vi.hoisted(() => {
  let open: () => void = () => {};
  const semgrepDone = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { semgrepDone, open: () => open() };
});

vi.mock('../../src/runners/fileBatchScan.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/runners/fileBatchScan.js')>();
  return {
    ...actual,
    semgrepOnFiles: async (...args: Parameters<typeof actual.semgrepOnFiles>) => {
      try {
        return await actual.semgrepOnFiles(...args);
      } finally {
        gate.open();
      }
    },
  };
});

vi.mock('../../src/testintegrity/gitChanges.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/testintegrity/gitChanges.js')>();
  return {
    ...actual,
    runSuppressionCheck: async (...args: Parameters<typeof actual.runSuppressionCheck>) => {
      await gate.semgrepDone;
      await new Promise((resolve) => setTimeout(resolve, 2000));
      return actual.runSuppressionCheck(...args);
    },
  };
});

const PARALLEL = 'GUARDIAN_MAX_PARALLEL_SCANNERS';
const saved = process.env[PARALLEL];
afterAll(() => {
  if (saved === undefined) delete process.env[PARALLEL];
  else process.env[PARALLEL] = saved;
  cleanupTempDirs();
});
beforeAll(async () => {
  process.env[PARALLEL] = '32';
  await import('../../src/tools/scanSast.js');
  resetScannerCache();
});

const SEM = ['no', 'semgrep'].join('');

describe.skipIf(!RUN_REAL)('a diff-scoped scan_sast: the restore pass runs after the suppressions pass (real Semgrep)', () => {
  it("a bare directive's high comes back even when the suppressions pass finishes after Semgrep", async () => {
    const r = diffBaseRepo('scoped-restore-order-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/bare.js', `export function run(input) {\n  return eval(input); // ${SEM}\n}\n`);
    r.commit('feature');
    const db = new Database(':memory:');
    runMigrations(db);
    const plugin: PluginContext = { storage: new Storage(db), shell: null, scriptsDir: r.dir, progressNotifier: { send: () => {} } };
    const tool = TOOLS.find((t) => t.name === 'scan_sast');
    if (tool === undefined) throw new Error('scan_sast not registered');
    const res = (await withRepoEnv(r, () => tool.handler({ project_path: r.dir, local_only: true, force: true, scope: { diff: { base: 'main' } } }, plugin))) as unknown as {
      ok: boolean;
      scan_id: string;
    };
    expect(res.ok, JSON.stringify(res).slice(0, 800)).toBe(true);
    const stored = plugin.storage.findings.listByScan(res.scan_id) as Array<{ tool: string; rule_id?: string; severity: string; file_path?: string }>;
    expect(stored.map((f) => `${f.tool} ${f.rule_id ?? ''} ${f.severity} ${(f.file_path ?? '').replace(/\\/g, '/')}`).sort()).toEqual([
      'guardian-suppressions scanner-suppression-added medium src/bare.js',
      'semgrep dg321-eval high src/bare.js',
    ]);
  });
});
