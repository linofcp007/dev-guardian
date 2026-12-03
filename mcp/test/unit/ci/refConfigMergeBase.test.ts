/**
 * `ci/refConfig.ts#readBaselineAtMergeBase` (3.21.0, HD-1) against real repositories, git isolated in every row (the
 * module's own git calls too — `inIsolatedRepo`): the commit it reads is the diff passes' merge base — the same
 * `runners/git.ts#mergeBase` call with their inputs, never the ref's tip or a second resolution — on a branch behind
 * its base and on a criss-cross history; and each way the merge base's baseline is not read says why (the tree's
 * reading then stands alone: `unit/ci/gateMergeBase.test.ts`).
 */
import { execFileSync } from 'node:child_process';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { readBaselineAtMergeBase, resolveCiRef } from '../../../src/ci/refConfig.js';
import { resolveProjectPath } from '../../../src/platform/projectPath.js';
import { runSuppressionCheck, runTestIntegrityCheck } from '../../../src/testintegrity/gitChanges.js';
import { inIsolatedRepo, type GitRow } from '../../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../../helpers/tempDir.js';

vi.setConfig({ testTimeout: 120_000 });
afterAll(cleanupTempDirs);

const BASELINE = (entries: unknown[]): string =>
  `${JSON.stringify({ version: 1, generated_at: '2026-12-01T00:00:00.000Z', entries }, null, 2)}\n`;
const ENTRY = { identity: 'id-later', fingerprint: 'fp-later', severity: 'high', title: 'eval of a value', added: '2026-12-02' };
const TEST = "it('adds', () => {\n  expect(1).toBe(1);\n});\n";

const commit = (row: GitRow, message: string): string => {
  row.sh('add', '-A');
  row.sh('commit', '-qm', message, '--allow-empty');
  return row.sh('rev-parse', 'HEAD');
};

/** The `from <sha12>` the weakened-tests and suppressions passes name, over the same change. */
async function passesFrom(dir: string, base: string): Promise<string[]> {
  const opts = { base, target: { kind: 'worktree' as const, untracked: true }, label: 'main' };
  const integrity = await runTestIntegrityCheck(dir, opts);
  const suppressions = await runSuppressionCheck(dir, opts);
  return [integrity?.toolRun.reason ?? '', suppressions?.toolRun.reason ?? ''].map((r) => / from ([0-9a-f]{12}) to /.exec(r)?.[1] ?? `(none in: ${r})`);
}

describe('readBaselineAtMergeBase — one merge base for every reader', () => {
  it("a branch behind its base: the merge base's baseline, never the base's tip — the commit the diff passes compare with", async () => {
    await inIsolatedRepo(async (row) => {
      row.put('a.test.js', TEST);
      row.put('.guardian/baseline.json', BASELINE([]));
      row.branch();
      // The feature: a weakened test and a bare directive, so both passes read the change.
      row.put('a.test.js', TEST.replace("it('adds'", "it.only('adds'"));
      row.put('src/x.js', 'run(); // nosemgrep\n');
      commit(row, 'feature');
      // main moves past the branch point and gains an entry.
      row.sh('checkout', '-q', 'main');
      row.put('.guardian/baseline.json', BASELINE([ENTRY]));
      const tip = commit(row, 'main: accept later');
      row.sh('checkout', '-q', 'feature');
      const dir = resolveProjectPath(row.dir).path;
      const expected = row.sh('merge-base', 'main', 'HEAD');
      expect(expected).not.toBe(tip);
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read).toEqual({ commit: expected, parsed: { file: { version: 1, generated_at: '2026-12-01T00:00:00.000Z', entries: [] }, dropped: 0 } });
      expect(await passesFrom(dir, row.sh('rev-parse', 'main'))).toEqual([expected.slice(0, 12), expected.slice(0, 12)]);
    });
  });

  it('a criss-cross history (two merge bases): the one the diff passes take', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('a.test.js', TEST);
      row.put('.guardian/baseline.json', BASELINE([]));
      row.branch();
      row.put('src/f1.js', 'f1();\n');
      const f1 = commit(row, 'f1');
      row.sh('checkout', '-q', 'main');
      row.put('src/m1.js', 'm1();\n');
      row.put('.guardian/baseline.json', BASELINE([ENTRY]));
      const m1 = commit(row, 'm1');
      row.sh('merge', '-q', '--no-ff', '--no-edit', f1);
      row.sh('checkout', '-q', 'feature');
      row.sh('merge', '-q', '--no-ff', '--no-edit', m1);
      row.put('a.test.js', TEST.replace("it('adds'", "it.only('adds'"));
      row.put('src/x.js', 'run(); // nosemgrep\n');
      const all = row.sh('merge-base', '--all', 'main', 'HEAD').split(/\r?\n/);
      expect(all.length).toBe(2);
      const dir = resolveProjectPath(row.dir).path;
      const expected = row.sh('merge-base', 'main', 'HEAD');
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read.commit).toBe(expected);
      expect(await passesFrom(dir, row.sh('rev-parse', 'main'))).toEqual([expected.slice(0, 12), expected.slice(0, 12)]);
    });
  });

  it('no baseline at the merge base: none (every finding new against it), whatever the tree holds', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('src/a.js', 'a();\n');
      row.branch();
      row.put('.guardian/baseline.json', BASELINE([ENTRY]));
      commit(row, 'feature: the first baseline');
      const dir = resolveProjectPath(row.dir).path;
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read).toEqual({ commit: row.sh('merge-base', 'main', 'HEAD'), parsed: null });
    });
  });

  it('a project in a subdirectory reads its own .guardian/baseline.json at the merge base', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.guardian/baseline.json', BASELINE([ENTRY]));
      row.put('sub/.guardian/baseline.json', BASELINE([]));
      row.branch();
      const dir = resolveProjectPath(`${row.dir}/sub`).path;
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read).toMatchObject({ parsed: { file: { entries: [] } } });
    });
  });

  it('unrelated histories: no merge base — an error naming it, no commit', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('src/a.js', 'a();\n');
      commit(row, 'main');
      row.sh('checkout', '-q', '--orphan', 'feature');
      row.put('.guardian/baseline.json', BASELINE([ENTRY]));
      commit(row, 'orphan');
      const dir = resolveProjectPath(row.dir).path;
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read).toEqual({ commit: null, error: 'no merge base of main and HEAD in this clone (a shallow fetch?)' });
    });
  });

  it('a merge base whose baseline is not a document, or a link out of the repository: an error naming the file, the commit kept', async () => {
    await inIsolatedRepo(async (row) => {
      row.put('.guardian/baseline.json', '<<<<<<< ours\n{}\n=======\n{}\n>>>>>>> theirs\n');
      row.branch();
      const dir = resolveProjectPath(row.dir).path;
      const mb = row.sh('merge-base', 'main', 'HEAD');
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect(read).toMatchObject({ commit: mb });
      expect('error' in read ? read.error : '').toMatch(
        new RegExp(`^\\.guardian/baseline\\.json at the merge base with main \\(${mb.slice(0, 12)}\\) cannot be read: not valid JSON \\(it holds merge-conflict markers\\)`),
      );
    });
    await inIsolatedRepo(async (row) => {
      row.put('src/a.js', 'a();\n');
      commit(row, 'main');
      // A link to outside the repository, in the index (no file-system link needed: Windows runs this too).
      const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: row.dir, input: '../../outside.json', env: process.env }).toString().trim();
      row.sh('update-index', '--add', '--cacheinfo', `120000,${blob},.guardian/baseline.json`);
      row.sh('commit', '-qm', 'link');
      row.sh('checkout', '-q', '-b', 'feature');
      const dir = resolveProjectPath(row.dir).path;
      const read = await readBaselineAtMergeBase(dir, await resolveCiRef(dir, 'main', '--diff-base'));
      expect('error' in read ? read.error : '').toMatch(/^\.guardian\/baseline\.json at the merge base with main \([0-9a-f]{12}\) is a symbolic link out of the repository/);
    });
  });
});
