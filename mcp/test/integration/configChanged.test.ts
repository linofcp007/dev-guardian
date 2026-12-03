/**
 * HD-4 (3.21.0), `ci/configChanged.ts#scannerConfigChanges` against real repositories, git isolated in every row: one
 * `scanner-config-changed` medium per configuration file the change adds, edits or deletes against its merge base,
 * read by a reader that RAN in the gate (a run of its name not skipped; git and dev-guardian itself always) — never by
 * a list of files; under a ref only the files still read from the tree; compared with the working tree, the index or a
 * commit. The real gates: `test/e2e/ciDiffBaseHidden.test.ts`.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { scannerConfigChanges } from '../../src/ci/configChanged.js';
import type { ToolRun } from '../../src/types.js';
import { inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 120_000 });
afterAll(cleanupTempDirs);

const ran = (...names: string[]): ToolRun[] => names.map((name) => ({ name, status: 'ok' }));
const named = (r: { findings: Array<{ file_path?: string; rule_id?: string; severity: string }> }): string[] =>
  r.findings.map((f) => `${f.rule_id ?? ''} ${f.severity} ${f.file_path ?? ''}`).sort();

/** main with one source file, then the change: every file of `files` written on `feature`. */
function change(row: GitRow, files: Record<string, string>): void {
  row.put('src/app.js', 'a();\n');
  row.branch();
  for (const [path, text] of Object.entries(files)) row.put(path, text);
}

const CONFIGS = {
  '.semgrepignore': 'vendor/\n',
  '.editorconfig': 'root = true\n',
  '.gitleaksignore': 'abc:src/x.js:generic-api-key:1\n',
  '.trivyignore': 'CVE-2021-23337\n',
  'src/.gitattributes': '*.js -diff\n',
};

describe('scannerConfigChanges — the configuration a change edits, read by a reader that ran', () => {
  it('a JavaScript gate (Semgrep ran): .semgrepignore and .gitattributes named; .editorconfig, .gitleaksignore, .trivyignore not', async () => {
    const r = await inIsolatedRepo(async (row) => {
      change(row, CONFIGS);
      return scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, ran('semgrep', 'bandit'));
    });
    expect(r.note).toBeNull();
    expect(named(r)).toEqual(['scanner-config-changed medium .semgrepignore', 'scanner-config-changed medium src/.gitattributes']);
    expect(r.findings.find((f) => f.file_path === '.semgrepignore')?.message).toMatch(/^\.semgrepignore is added by this change and semgrep read it from the tree: what it accepts or excludes was not judged as the merge base \([0-9a-f]{12}\) would — review it\.$/);
  });

  it("each reader's run counts by its name or kind (trivy:npm), never a skipped one", async () => {
    const r = await inIsolatedRepo(async (row) => {
      change(row, CONFIGS);
      return scannerConfigChanges(
        row.dir,
        { base: 'main', against: 'worktree', refApplied: false },
        [...ran('gitleaks', 'trivy:npm'), { name: 'dotnet-analyzers', status: 'skipped', reason: 'no project' }],
      );
    });
    expect(named(r)).toEqual([
      'scanner-config-changed medium .gitleaksignore',
      'scanner-config-changed medium .trivyignore',
      'scanner-config-changed medium src/.gitattributes',
    ]);
  });

  it('under a ref, only what the gate still read from the tree; without one, every file — .trivyignore included', async () => {
    const [underRef, refLess] = await inIsolatedRepo(async (row) => {
      change(row, CONFIGS);
      const runs = ran('semgrep', 'trivy:npm', 'gitleaks');
      return Promise.all([
        scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: true }, runs),
        scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, runs),
      ]);
    });
    expect(named(underRef)).not.toContain('scanner-config-changed medium .trivyignore');
    expect(named(underRef)).toContain('scanner-config-changed medium .semgrepignore');
    expect(named(refLess)).toContain('scanner-config-changed medium .trivyignore');
  });

  it('against the index (a staged scope) or a commit (a head not checked out); nothing with no merge base', async () => {
    const r = await inIsolatedRepo(async (row) => {
      change(row, { '.semgrepignore': 'vendor/\n' });
      row.sh('add', '-A');
      const staged = await scannerConfigChanges(row.dir, { base: 'main', against: 'index', refApplied: false }, ran('semgrep'));
      row.put('.semgrep.yml', 'rules: []\n');
      const stagedOnly = await scannerConfigChanges(row.dir, { base: 'main', against: 'index', refApplied: false }, ran('semgrep'));
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'change');
      const head = row.sh('rev-parse', 'HEAD');
      row.sh('checkout', '-q', 'main');
      const atCommit = await scannerConfigChanges(row.dir, { base: 'main', head, against: { commit: head }, refApplied: false }, ran('semgrep'));
      row.sh('checkout', '-q', '--orphan', 'other');
      row.put('x.js', 'x();\n');
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'orphan');
      const none = await scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, ran('semgrep'));
      return { staged, stagedOnly, atCommit, none };
    });
    expect(named(r.staged)).toEqual(['scanner-config-changed medium .semgrepignore']);
    // The unstaged .semgrep.yml is not the index's change.
    expect(named(r.stagedOnly)).toEqual(['scanner-config-changed medium .semgrepignore']);
    expect(named(r.atCommit)).toEqual(['scanner-config-changed medium .semgrep.yml', 'scanner-config-changed medium .semgrepignore']);
    expect(r.none).toEqual({ findings: [], note: null });
  });
});
