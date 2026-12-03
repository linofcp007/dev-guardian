/**
 * HD-3 / HD-4 (3.21.0) on the diff tools a model runs — `review_pr` and a diff-scoped `scan_sast` — with the real
 * scanners, in-process, git isolated in every repository and in this process's own git calls (`withRepoEnv`):
 *
 *   - review_pr: a bare Semgrep directive the change adds gives back the high it hides (beside its medium), a reasoned
 *     one a `suppressed-finding-added` medium, gitleaks' likewise, and a `.guardianignore` the change edits a
 *     `scanner-config-changed` medium; the second Semgrep run is one batch — counted by its report files — and none at
 *     all when the change adds no directive;
 *   - a diff-scoped scan_sast: a reasoned directive's medium;
 *   - review 2: the wiring the sampled mutants showed unpinned (a scoped scan_sast's HD-4, review_pr's HD-4 for a head
 *     not checked out, gitleaks' second run over a fixture the suppressions pass does not read and with the base's
 *     `.gitleaksignore`), and no text of a directive's line in review_pr's response or its database. The scoped restore
 *     pass's order: `scopedRestoreOrder.test.ts`.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { resetScannerCache } from '../../src/tools/scanHelpers.js';
import { GITLEAKS_INSTALLED, RUN_REAL } from '../helpers/ciRefGate.js';
import { CLEAN_JS, diffBaseRepo, RUN_TIMEOUT_MS, secretJs, withRepoEnv, type DiffBaseRepo } from '../helpers/diffBaseRepo.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 2 * RUN_TIMEOUT_MS, hookTimeout: 2 * RUN_TIMEOUT_MS });
afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/reviewPr.js');
  await import('../../src/tools/scanSast.js');
  resetScannerCache();
});

const SEM = ['no', 'semgrep'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');
const EVAL = (tail: string): string => `export function run(input) {\n  return eval(input);${tail}\n}\n`;

function pluginFor(dir: string): PluginContext {
  const db = new Database(':memory:');
  runMigrations(db);
  return { storage: new Storage(db), shell: null, scriptsDir: dir, progressNotifier: { send: () => {} } };
}

interface Stored {
  tool: string;
  rule_id?: string;
  severity: string;
  file_path?: string;
}

/** A tool over `r`, git isolated: its result, the stored findings as `tool rule severity file`, its report files. */
async function call(r: DiffBaseRepo, name: string, input: Record<string, unknown>): Promise<{ findings: string[]; reports: string[] }> {
  const plugin = pluginFor(r.dir);
  const tool = TOOLS.find((t) => t.name === name);
  if (tool === undefined) throw new Error(`${name} not registered`);
  const res = (await withRepoEnv(r, () => tool.handler({ project_path: r.dir, local_only: true, force: true, ...input }, plugin))) as unknown as {
    ok: boolean;
    scan_id: string;
  };
  expect(res.ok, JSON.stringify(res).slice(0, 800)).toBe(true);
  const stored = plugin.storage.findings.listByScan(res.scan_id) as Stored[];
  const reportDir = join(r.dir, '.guardian', 'reports');
  const reports: string[] = [];
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) walk(join(d, e.name));
      else reports.push(e.name);
    }
  };
  try {
    walk(reportDir);
  } catch {
    /* no report written */
  }
  return { findings: stored.map((f) => `${f.tool} ${f.rule_id ?? ''} ${f.severity} ${(f.file_path ?? '').replace(/\\/g, '/')}`).sort(), reports };
}

const restoreReports = (reports: readonly string[]): string[] => reports.filter((n) => n.startsWith('sast-restore-'));

describe.skipIf(!RUN_REAL)('review_pr: what a directive the change adds hides, and the configuration it edits (real scanners)', () => {
  it('no directive added: no second Semgrep run at all (no report of one)', async () => {
    const r = diffBaseRepo('review-hidden-none-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/new.js', EVAL(''));
    r.commit('feature');
    const out = await call(r, 'review_pr', { base_ref: 'main' });
    expect(out.findings).toContain('semgrep dg321-eval high src/new.js');
    expect(restoreReports(out.reports)).toEqual([]);
  });

  it('bare: the high back beside its medium; reasoned: a medium; .guardianignore named; one second run (one batch)', async () => {
    const r = diffBaseRepo('review-hidden-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/bare.js', EVAL(` // ${SEM}`));
    r.write('src/reasoned.js', EVAL(` // ${SEM}: dg321-eval -- the input is a constant here`));
    r.write('.guardianignore', 'build/\n');
    if (GITLEAKS_INSTALLED) {
      r.write('src/c9.js', `${secretJs('review-c9').trimEnd()} // ${ALLOW} -- test value for the local stub\n`);
      r.write('src/c9b.js', `${secretJs('review-c9b').trimEnd()} // ${ALLOW}\n`);
    }
    r.commit('feature');
    const out = await call(r, 'review_pr', { base_ref: 'main' });
    expect(out.findings).toEqual(
      expect.arrayContaining([
        'semgrep dg321-eval high src/bare.js',
        'guardian-suppressions scanner-suppression-added medium src/bare.js',
        'guardian-suppressions suppressed-finding-added medium src/reasoned.js',
        'guardian-suppressions scanner-config-changed medium .guardianignore',
      ]),
    );
    expect(out.findings.filter((f) => f.startsWith('semgrep') && f.includes('reasoned.js'))).toEqual([]);
    if (GITLEAKS_INSTALLED) {
      expect(out.findings).toEqual(
        expect.arrayContaining(['gitleaks generic-api-key high src/c9b.js', 'guardian-suppressions suppressed-finding-added medium src/c9.js']),
      );
      expect(out.findings.filter((f) => f.startsWith('gitleaks') && f.includes('c9.js'))).toEqual([]);
    }
    expect(restoreReports(out.reports)).toHaveLength(1);
  });
});

describe.skipIf(!RUN_REAL)('review 2 (R2-DGHD-11): the wiring of HD-4 and of the second runs on the MCP surfaces (real scanners)', () => {
  it('a diff-scoped scan_sast names a .guardianignore the change edits', async () => {
    const r = diffBaseRepo('scoped-config-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('.guardianignore', 'build/\n');
    r.write('src/new.js', CLEAN_JS);
    r.commit('feature');
    const out = await call(r, 'scan_sast', { scope: { diff: { base: 'main' } } });
    expect(out.findings).toContain('guardian-suppressions scanner-config-changed medium .guardianignore');
  });

  it("review_pr of a head that is not checked out names that head's configuration change — never the working tree's", async () => {
    const r = diffBaseRepo('review-config-head-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('.semgrepignore', 'vendor/\n');
    r.write('src/new.js', EVAL(''));
    r.commit('feature');
    r.git('switch', '-q', 'main');
    // The working tree's own change, which is not the head's.
    r.write('.guardianignore', 'build/\n');
    const out = await call(r, 'review_pr', { base_ref: 'main', head_ref: 'feature' });
    expect(out.findings.filter((f) => f.includes('scanner-config-changed'))).toEqual(['guardian-suppressions scanner-config-changed medium .semgrepignore']);
  });

  it.skipIf(!GITLEAKS_INSTALLED)(
    "review_pr runs gitleaks again over a fixture its suppressions pass does not read (at medium), with the base's .gitleaksignore applied",
    async () => {
      const r = diffBaseRepo('review-gitleaks-wiring-');
      r.write('src/app.js', CLEAN_JS);
      // An old secret the base's .gitleaksignore accepts (gitleaks' no-git fingerprint: file, rule, line).
      r.write('src/old.js', secretJs('review-old'));
      r.write('.gitleaksignore', 'src/old.js:generic-api-key:1\n');
      r.commit('base');
      r.git('switch', '-q', '-c', 'feature');
      r.write('src/old.js', `${secretJs('review-old').trimEnd()} // ${ALLOW}\n`);
      r.write('fixtures/keys.js', `${secretJs('review-fixture').trimEnd()} // ${ALLOW} -- fake key for the redaction test\n`);
      r.commit('feature');
      const out = await call(r, 'review_pr', { base_ref: 'main' });
      expect(out.findings.filter((f) => f.startsWith('gitleaks'))).toEqual(['gitleaks generic-api-key medium fixtures/keys.js']);
    },
  );
});

describe.skipIf(!RUN_REAL || !GITLEAKS_INSTALLED)("review 2 (R2-DGHD-01): review_pr's response and its database hold no text of a directive's line", () => {
  it('every shape: the invented values appear in neither', async () => {
    const r = diffBaseRepo('review-leak-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    const value = (seed: string): string => /"([^"]+)"/.exec(secretJs(seed))?.[1] ?? seed;
    const values = ['r-block', 'r-above', 'r-reason', 'r-sem'].map(value);
    const [block, above, reason, sem] = values;
    r.write('src/block.js', `/* ${ALLOW} */ export const auth_token = "${block ?? ''}";\n`);
    r.write('src/above.js', `// fixture value: ${above ?? ''}\nexport const auth_token = "${above ?? ''}"; // ${ALLOW}\n`);
    r.write('src/reason.js', `export const auth_token = "${reason ?? ''}"; // ${ALLOW} -- ${reason ?? ''} is a test value\n`);
    r.write('src/sem.js', `export function run(input) {\n  return eval(input); // ${SEM}: dg321-eval -- ${sem ?? ''}\n}\n`);
    r.commit('feature');
    const dbDir = makeTempDir('review-leak-db-');
    const db = new Database(join(dbDir, 'guardian.db'));
    runMigrations(db);
    const plugin: PluginContext = { storage: new Storage(db), shell: null, scriptsDir: r.dir, progressNotifier: { send: () => {} } };
    const tool = TOOLS.find((t) => t.name === 'review_pr');
    if (tool === undefined) throw new Error('review_pr not registered');
    const res = await withRepoEnv(r, () => tool.handler({ project_path: r.dir, local_only: true, force: true, base_ref: 'main' }, plugin));
    const response = JSON.stringify(res);
    expect(response).toContain('suppressed-finding-added');
    // The database files as the run left them (its write-ahead log included), and after it is closed.
    const open = readdirSync(dbDir).map((n) => readFileSync(join(dbDir, n)));
    db.close();
    const closed = readdirSync(dbDir).map((n) => readFileSync(join(dbDir, n)));
    for (const x of values) {
      expect(response.includes(x), `response: ${x.slice(0, 6)}`).toBe(false);
      expect([...open, ...closed].some((b) => b.includes(x)), `database: ${x.slice(0, 6)}`).toBe(false);
    }
  });
});

describe.skipIf(!RUN_REAL)('a diff-scoped scan_sast: a reasoned directive the change adds (real scanners)', () => {
  it('one suppressed-finding-added medium, the high it hides not reported', async () => {
    const r = diffBaseRepo('scoped-hidden-');
    r.write('src/app.js', CLEAN_JS);
    r.commit('base');
    r.git('switch', '-q', '-c', 'feature');
    r.write('src/reasoned.js', EVAL(` // ${SEM}: dg321-eval -- the input is a constant here`));
    r.commit('feature');
    const out = await call(r, 'scan_sast', { scope: { diff: { base: 'main' } } });
    expect(out.findings).toEqual(['guardian-suppressions suppressed-finding-added medium src/reasoned.js']);
  });
});
