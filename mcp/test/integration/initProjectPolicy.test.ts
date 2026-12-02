/**
 * `init_project` under the user's no-pull-request policy
 * (`GUARDIAN_PULL_REQUESTS=off`, `fixpr/policy.ts`): `renovate.json` — the
 * config of a bot whose job is opening pull requests, from either profile's
 * source — is held back in every profile, in the plain copy and in `refresh`,
 * and reported in `files_skipped` as `pull_requests_off`. An existing copy is
 * the user's file: never touched. Unset, the profiles install it as before.
 *
 * The plugin side is a temporary layout (`scripts/` beside `configs/`), the
 * shell is absent and gitleaks reads as not installed, so the call does
 * nothing but the file work this file is about.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../src/tools/scanHelpers.js', async () => {
  const actual = await vi.importActual<typeof import('../../src/tools/scanHelpers.js')>('../../src/tools/scanHelpers.js');
  return { ...actual, scannerAvailable: vi.fn() };
});

import type { PluginContext } from '../../src/context.js';
import { PULL_REQUESTS_ENV } from '../../src/fixpr/policy.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import { TOOLS } from '../../src/tools/index.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/initProject.js');
});
beforeEach(() => {
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockResolvedValue(null);
});
afterEach(() => {
  vi.unstubAllEnvs();
});

const SOURCES: Record<string, string> = {
  'gitleaks/gitleaks.toml': '# gitleaks\n',
  'gitleaks/gitleaks-paranoid.toml': '# gitleaks paranoid\n',
  'renovate/renovate.json': '{"extends":["config:recommended"]}\n',
  'renovate/renovate-paranoid.json': '{"extends":["config:recommended"],"automerge":false}\n',
  'semgrep/base.yml': 'rules: []\n',
  'pre-commit/pre-commit-config.yaml': 'repos: []\n',
};

function setup(): { project: string; ctx: PluginContext } {
  const project = resolveProjectPath(makeTempDir('init-policy-')).path;
  const scriptsDir = join(makeTempDir('init-policy-plugin-'), 'scripts');
  mkdirSync(scriptsDir, { recursive: true });
  for (const [rel, text] of Object.entries(SOURCES)) {
    const file = join(scriptsDir, '..', 'configs', ...rel.split('/'));
    mkdirSync(join(file, '..'), { recursive: true });
    writeFileSync(file, text);
  }
  const db = new Database(':memory:');
  runMigrations(db);
  return { project, ctx: { storage: new Storage(db), shell: null, scriptsDir, progressNotifier: { send: () => {} } } };
}

interface Row { target: string; source: string; reason_skipped?: string }
interface InitResult { ok: boolean; files_written: Row[]; files_skipped: Row[]; files_failed: Row[]; refresh?: { plan: Array<{ target: string }> } }

async function init(ctx: PluginContext, project: string, args: Record<string, unknown>): Promise<InitResult> {
  const tool = TOOLS.find((t) => t.name === 'init_project');
  if (!tool) throw new Error('init_project is not registered');
  const r = (await tool.handler({ project_path: project, ...args }, ctx)) as unknown as InitResult;
  expect(r.ok, JSON.stringify(r)).toBe(true);
  return r;
}

const targets = (rows: readonly Row[]): string[] => rows.map((r) => r.target).sort();

describe('init_project with GUARDIAN_PULL_REQUESTS', () => {
  it('unset: every profile installs renovate.json, as before', async () => {
    const { project, ctx } = setup();
    const r = await init(ctx, project, { profile: 'minimal' });
    expect(targets(r.files_written)).toEqual(['.gitleaks.toml', 'renovate.json']);
    expect(r.files_skipped).toEqual([]);
    expect(readFileSync(join(project, 'renovate.json'), 'utf8')).toBe(SOURCES['renovate/renovate.json']);
  });

  it('off: no renovate.json on disk, the rest written, and the skipped row says why', async () => {
    vi.stubEnv(PULL_REQUESTS_ENV, 'off');
    const { project, ctx } = setup();
    const r = await init(ctx, project, { profile: 'standard' });
    expect(targets(r.files_written)).toEqual(['.gitleaks.toml', '.pre-commit-config.yaml', '.semgrep.yml']);
    expect(existsSync(join(project, 'renovate.json'))).toBe(false);
    expect(r.files_skipped).toEqual([
      { source: 'renovate/renovate.json', target: 'renovate.json', reason: 'dependency update bot config', reason_skipped: 'pull_requests_off' },
    ]);
  });

  it("off, profile paranoid: the paranoid profile's own Renovate source is held back too", async () => {
    vi.stubEnv(PULL_REQUESTS_ENV, ' No ');
    const { project, ctx } = setup();
    const r = await init(ctx, project, { profile: 'paranoid' });
    expect(existsSync(join(project, 'renovate.json'))).toBe(false);
    expect(r.files_skipped.map((s) => [s.source, s.reason_skipped])).toEqual([['renovate/renovate-paranoid.json', 'pull_requests_off']]);
    expect(targets(r.files_written)).not.toContain('renovate.json');
  });

  it('off, refresh: renovate.json is not in the plan, not written, and reported the same way', async () => {
    vi.stubEnv(PULL_REQUESTS_ENV, 'false');
    const { project, ctx } = setup();
    const r = await init(ctx, project, { profile: 'minimal', refresh: true });
    expect(existsSync(join(project, 'renovate.json'))).toBe(false);
    expect(r.refresh?.plan.map((p) => p.target)).toEqual(['.gitleaks.toml']);
    expect(r.files_skipped.map((s) => [s.target, s.reason_skipped])).toEqual([['renovate.json', 'pull_requests_off']]);
  });

  // Copies byte-identical to the shipped ones: the adoption pass records them in the manifest (unset, both — the
  // control); off, it still adopts .gitleaks.toml, but renovate.json is not the policy's to manage at all.
  it.each([
    ['unset', undefined, 'already_exists', true],
    ['off', '0', 'pull_requests_off', false],
  ] as const)("%s: an existing renovate.json is the user's — left byte for byte", async (_name, value, reason, adopted) => {
    if (value !== undefined) vi.stubEnv(PULL_REQUESTS_ENV, value);
    const { project, ctx } = setup();
    writeFileSync(join(project, 'renovate.json'), SOURCES['renovate/renovate.json'] ?? '');
    writeFileSync(join(project, '.gitleaks.toml'), SOURCES['gitleaks/gitleaks.toml'] ?? '');
    const r = await init(ctx, project, { profile: 'minimal' });
    expect(readFileSync(join(project, 'renovate.json'), 'utf8')).toBe(SOURCES['renovate/renovate.json']);
    expect(r.files_skipped.map((s) => [s.target, s.reason_skipped])).toEqual([
      ['.gitleaks.toml', 'already_exists'],
      ['renovate.json', reason],
    ]);
    const filesAdopted = (r as unknown as { files_adopted: string[] }).files_adopted;
    expect(filesAdopted).toContain('.gitleaks.toml');
    expect(filesAdopted.includes('renovate.json')).toBe(adopted);
    const manifest = readFileSync(join(project, '.dev-guardian', 'configs.json'), 'utf8');
    expect(manifest).toContain('.gitleaks.toml');
    expect(manifest.includes('renovate.json')).toBe(adopted);
  });
});
