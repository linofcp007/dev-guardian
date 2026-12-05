/**
 * A diff-scoped scan_sast reports the tests its change weakened — a deleted
 * test file included, for uncommitted and staged changes too (fix round 1 of
 * the review, item 5: the scope's members were the files to SCAN, and a
 * deletion is none of them, so the factory dropped `test-file-deleted`).
 *
 * No scanner is installed here: Semgrep and the rest are skipped, the
 * in-process test-integrity pass still runs.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.setConfig({ testTimeout: 120_000 });

vi.mock('../../src/tools/scanHelpers.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/tools/scanHelpers.js')>();
  return { ...actual, scannerAvailable: vi.fn() };
});

import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { Storage } from '../../src/storage/index.js';
import { TOOLS } from '../../src/tools/index.js';
import { scannerAvailable } from '../../src/tools/scanHelpers.js';
import type { ToolRun } from '../../src/types.js';
import { CAP_REASON, CAP_REPORTED, capBase, capChange, DELETED_TREE, deletedTreeBase, deletedTreeChange } from '../helpers/ignoredChange.js';
import { inIsolatedRepo } from '../helpers/attributeRepos.js';
import { withPersonalMachine } from '../helpers/personalMachine.js';
import { caseText, suppressionCase } from '../helpers/suppressionCases.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);
beforeAll(async () => {
  await import('../../src/tools/scanSast.js');
});
beforeEach(() => {
  vi.mocked(scannerAvailable).mockReset();
  vi.mocked(scannerAvailable).mockResolvedValue(null);
});

function git(cwd: string, ...args: string[]): void {
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
}

function repo(): string {
  const dir = makeTempDir('sast-test-integrity-');
  git(dir, 'init', '-q');
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src', 'a.test.ts'), "it('a', () => { expect(1).toBe(1); });\n");
  writeFileSync(join(dir, 'src', 'b.test.ts'), "it('b', () => { expect(2).toBe(2); });\n");
  writeFileSync(join(dir, 'src', 'app.ts'), 'export const x = 1;\n');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'base');
  return dir;
}

async function scan(dir: string, scope: Record<string, unknown>, pass = 'guardian-test-integrity'): Promise<{ rows: string[]; run: ToolRun | undefined }> {
  const db = new Database(':memory:');
  runMigrations(db);
  const plugin: PluginContext = { storage: new Storage(db), shell: null, scriptsDir: dir, progressNotifier: { send: () => {} } };
  const tool = TOOLS.find((t) => t.name === 'scan_sast');
  if (tool === undefined) throw new Error('scan_sast not registered');
  const r = (await tool.handler({ project_path: dir, force: true, scope }, plugin)) as unknown as { ok: boolean; scan_id: string; tools_run: ToolRun[] };
  expect(r.ok).toBe(true);
  const rows = plugin.storage.findings
    .listByScan(r.scan_id)
    .filter((f) => f.tool === pass)
    .map((f) => `${f.rule_id} ${f.file_path}:${f.line_start ?? '-'}`)
    .sort();
  return { rows, run: r.tools_run.find((t) => t.name === pass) };
}

describe('scan_sast with a change scope reports weakened tests, deletions included', () => {
  it('scope.diff {} (uncommitted): a deleted test file and an added focus', async () => {
    const dir = repo();
    rmSync(join(dir, 'src', 'a.test.ts'));
    writeFileSync(join(dir, 'src', 'b.test.ts'), "it.only('b', () => { expect(2).toBe(2); });\n");
    const { rows, run } = await scan(dir, { diff: {} });
    expect(run?.status).toBe('ok');
    expect(rows).toEqual(['test-file-deleted src/a.test.ts:-', 'test-focused src/b.test.ts:1']);
  });

  it('scope.diff { staged: true }: a test file removed with git rm', async () => {
    const dir = repo();
    git(dir, 'rm', '-q', 'src/a.test.ts');
    const { rows } = await scan(dir, { diff: { staged: true } });
    expect(rows).toEqual(['test-file-deleted src/a.test.ts:-']);
  });

  it('scope.paths: no change set, no check', async () => {
    const dir = repo();
    writeFileSync(join(dir, 'src', 'b.test.ts'), "it.only('b', () => {});\n");
    const { rows, run } = await scan(dir, { paths: ['src'] });
    expect(run).toBeUndefined();
    expect(rows).toEqual([]);
  });
});

// 3.17.0: the suppressions the change adds, a pass of its own on the same scopes.
describe('scan_sast with a change scope reports the suppressions it adds, as guardian-suppressions', () => {
  const bare = caseText(suppressionCase('ESLint: the whole file, every rule'));

  it('scope.diff {}: an untracked file and an edited one, each with a bare whole-file disable', async () => {
    const dir = repo();
    writeFileSync(join(dir, 'src', 'app.ts'), `${bare}export const x = 1;\n`);
    writeFileSync(join(dir, 'src', 'new.ts'), bare);
    const { rows, run } = await scan(dir, { diff: {} }, 'guardian-suppressions');
    expect(run?.status).toBe('ok');
    expect(rows).toEqual(['suppression-added src/app.ts:1', 'suppression-added src/new.ts:1']);
  });

  it('scope.diff { staged: true }: what is staged only', async () => {
    const dir = repo();
    writeFileSync(join(dir, 'src', 'app.ts'), `${bare}export const x = 1;\n`);
    git(dir, 'add', 'src/app.ts');
    writeFileSync(join(dir, 'src', 'new.ts'), bare);
    const { rows } = await scan(dir, { diff: { staged: true } }, 'guardian-suppressions');
    expect(rows).toEqual(['suppression-added src/app.ts:1']);
  });

  it('scope.paths: no change set, no pass', async () => {
    const dir = repo();
    writeFileSync(join(dir, 'src', 'app.ts'), `${bare}export const x = 1;\n`);
    const { rows, run } = await scan(dir, { paths: ['src'] }, 'guardian-suppressions');
    expect(run).toBeUndefined();
    expect(rows).toEqual([]);
  });

  // Review 2 of 3.17.0, R2-DG-D-3: the pass lists only what .guardianignore keeps, before its 500-file bound — a
  // left-out tree's 600 changed files never fill it (the CLI's and review_pr's sides: ciRunScans, reviewPr).
  it("scope.diff {}: a left-out tree's changed files never fill the pass's bound", async () => {
    const dir = makeTempDir('sast-suppressions-cap-');
    const put = (files: Record<string, string>): void => {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(dir, rel, '..'), { recursive: true });
        writeFileSync(join(dir, rel), text);
      }
    };
    git(dir, 'init', '-q');
    put(capBase());
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'base');
    put(capChange());
    const { rows, run } = await scan(dir, { diff: {} }, 'guardian-suppressions');
    expect(rows).toEqual(CAP_REPORTED.map((r) => r.replace(/ medium$/, '')));
    expect(run?.reason).toMatch(CAP_REASON);
  });

  // Review 1 of 3.22.0 (R1-DGDEF-04, older): the factory's .guardianignore filter dropped the configuration check's
  // finding on a list that lists itself (review_pr goes through the same filter); it keeps that one finding now.
  it('scope.diff {}: a .guardianignore that lists itself — its own edit is named', async () => {
    const rows = await inIsolatedRepo(async (row) => {
      row.put('src/x.ts', 'export {};\n');
      row.branch();
      row.put('.guardianignore', '.guardianignore\nsrc/x.ts\n');
      return (await scan(row.dir, { diff: {} }, 'guardian-suppressions')).rows;
    });
    expect(rows).toEqual(['scanner-config-changed .guardianignore:-']);
  });

  // Review 3 of 3.17.0, R3-DG-1: a listed tree the change DELETES whole is in the diff scope (a deletion is a
  // member) and no longer in the project; the pass still never lists it — its member is .guardianignore's own test.
  it("scope.diff {}: a listed tree's 600 files the change deletes never fill the pass's bound", async () => {
    const dir = makeTempDir('sast-suppressions-deleted-');
    const put = (files: Record<string, string>): void => {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(dir, rel, '..'), { recursive: true });
        writeFileSync(join(dir, rel), text);
      }
    };
    git(dir, 'init', '-q');
    put(deletedTreeBase());
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'base');
    rmSync(join(dir, DELETED_TREE), { recursive: true, force: true });
    put(deletedTreeChange());
    const { rows, run } = await scan(dir, { diff: {} }, 'guardian-suppressions');
    expect(rows).toEqual(CAP_REPORTED.map((r) => r.replace(/ medium$/, '')));
    expect(run?.reason).toMatch(CAP_REASON);
  });
});

// 3.21.0: the deferral markers the change adds, a pass of its own on the same scopes (git isolated for the row).
describe('scan_sast with a change scope reports the deferral markers it adds, as guardian-deferrals', () => {
  it('scope.diff {} and { staged: true }: the uncommitted and the staged change; scope.paths: no pass', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/app.ts', 'export const x = 1;\n');
      row.branch();
      row.put('src/app.ts', 'export const x = 1;\n// HACK: until the API settles\n');
      row.put('src/new.py', 'x = 1  # TODO tune\n');
      const worktree = await scan(row.dir, { diff: {} }, 'guardian-deferrals');
      const paths = await scan(row.dir, { paths: ['src'] }, 'guardian-deferrals');
      row.sh('add', 'src/app.ts');
      const staged = await scan(row.dir, { diff: { staged: true } }, 'guardian-deferrals');
      return { worktree, paths, staged };
    });
    expect(got.worktree.run?.status).toBe('ok');
    expect(got.worktree.rows).toEqual(['deferral-added src/app.ts:2', 'deferral-added src/new.py:1']);
    expect(got.staged.rows).toEqual(['deferral-added src/app.ts:2']);
    expect(got.paths.run).toBeUndefined();
    expect(got.paths.rows).toEqual([]);
  });

  // 3.22.0 (DG-IGN): a .guardianignore line the change adds hides none of the markers it adds, here too — the pass
  // reads a listed path the merge base's list keeps, the factory's filter leaves its findings to it; a path the scope's
  // `paths` leave out stays out (not read, not counted).
  it('scope.diff {}: a file the change lists in .guardianignore is read and reported; with paths, one outside them is not read', async () => {
    const got = await inIsolatedRepo(async (row) => {
      for (const p of ['src/x.ts', 'lib/y.ts']) row.put(p, 'export {};\n');
      row.branch();
      row.put('.guardianignore', 'src/x.ts\nlib/\n');
      for (const p of ['src/x.ts', 'lib/y.ts']) row.put(p, 'export {};\n// TODO: later\n');
      return { all: await scan(row.dir, { diff: {} }, 'guardian-deferrals'), src: await scan(row.dir, { diff: {}, paths: ['src'] }, 'guardian-deferrals') };
    });
    expect(got.all.rows).toEqual(['deferral-added lib/y.ts:2', 'deferral-added src/x.ts:2']);
    // The factory's own clause follows (it names the list the scan honoured).
    expect(got.all.run?.reason).toMatch(/^read 2 changed file\(s\) .*: 2 added — 2 naming no issue or task reported; 2 file\(s\) the change's own \.guardianignore lists read anyway; /);
    expect(got.src.rows).toEqual(['deferral-added src/x.ts:2']);
    expect(got.src.run?.reason).toMatch(/^read 1 changed file\(s\) .*: 1 added — 1 naming no issue or task reported; 1 file\(s\) the change's own \.guardianignore lists read anyway; /);
  });
});

// 3.21.0: this machine's personal data the change adds, a pass of its own on the same scopes — an invented home
// (test/helpers/personalMachine.ts), git isolated for the row.
describe("scan_sast with a change scope reports this machine's personal data it adds, as guardian-personal-data", () => {
  it('scope.diff {}: a home path in a fixture and in an untracked notebook, both read', async () => {
    const got = await inIsolatedRepo(async (row) =>
      withPersonalMachine(row, null, async (home) => {
        row.put('test/fixtures/paths.json', '{}\n');
        row.branch();
        row.put('test/fixtures/paths.json', `{}\n${JSON.stringify({ root: home })}\n`);
        row.put('notebook.ipynb', `${JSON.stringify({ trace: `${home}/lib/x.py` })}\n`);
        return scan(row.dir, { diff: {} }, 'guardian-personal-data');
      }),
    );
    expect(got.run?.status).toBe('ok');
    expect(got.rows).toEqual(['home-path-added notebook.ipynb:1', 'home-path-added test/fixtures/paths.json:2']);
  });
});
