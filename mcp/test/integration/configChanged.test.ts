/**
 * HD-4 (3.21.0), `ci/configChanged.ts#scannerConfigChanges` against real repositories, git isolated in every row: one
 * `scanner-config-changed` medium per configuration file the change adds, edits or deletes against its merge base,
 * read by a reader that RAN in the gate (a run of its name not skipped; git and dev-guardian itself always) — never by
 * a list of files; under a ref only the files still read from the tree; compared with the working tree, the index or a
 * commit. The real gates: `test/e2e/ciDiffBaseHidden.test.ts`.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { namesTheIgnoreList, scannerConfigChanges } from '../../src/ci/configChanged.js';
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

/** The change's findings over a base holding `base` and a change writing `files`, Semgrep (and gitleaks) having run. */
async function namedOver(base: Record<string, string>, files: Record<string, string>, runs = ran('semgrep', 'gitleaks')): Promise<string[]> {
  return inIsolatedRepo(async (row) => {
    for (const [path, text] of Object.entries(base)) row.put(path, text);
    change(row, files);
    return named(await scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, runs));
  });
}
const medium = (path: string): string => `scanner-config-changed medium ${path}`;

describe('scannerConfigChanges — a file a .semgrepignore at the merge base includes is Semgrep configuration (R2-DGHD-04)', () => {
  it(":include .gitignore at the base: the change's .gitignore is named, read by Semgrep — not when no Semgrep ran", async () => {
    const base = { '.semgrepignore': ':include .gitignore\n', '.gitignore': 'node_modules/\n' };
    expect(await namedOver(base, { '.gitignore': 'node_modules/\nsrc/new.js\n' })).toEqual([medium('.gitignore')]);
    const r = await inIsolatedRepo(async (row) => {
      for (const [path, text] of Object.entries(base)) row.put(path, text);
      change(row, { '.gitignore': 'node_modules/\nsrc/new.js\n' });
      return scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, ran('semgrep'));
    });
    expect(r.findings[0]?.message).toContain('semgrep (a .semgrepignore includes it) read it from the tree');
    expect(await namedOver(base, { '.gitignore': 'node_modules/\nsrc/new.js\n' }, ran('bandit'))).toEqual([]);
    // No include at the base: .gitignore is no scanner's configuration (it cannot hide committed code without one).
    expect(await namedOver({ '.gitignore': 'node_modules/\n' }, { '.gitignore': 'node_modules/\nsrc/new.js\n' })).toEqual([]);
  });

  it("the path as Semgrep resolves it: from the including file's own folder, `..` inside the project, blanks around the keyword", async () => {
    const nested = { 'sub/.semgrepignore': ':include local.ignore\n', 'sub/local.ignore': 'a.js\n', 'local.ignore': 'a.js\n' };
    expect(await namedOver(nested, { 'sub/local.ignore': 'a.js\nb.js\n', 'local.ignore': 'a.js\nb.js\n' })).toEqual([medium('sub/local.ignore')]);
    const spaced = { '.semgrepignore': `  :include${String.fromCharCode(9)}config/extra.ignore  \n`, 'config/extra.ignore': 'x\n', 'sub/.semgrepignore': ':include ../up.ignore\n', 'up.ignore': 'x\n' };
    expect(await namedOver(spaced, { 'config/extra.ignore': 'x\ny\n', 'up.ignore': 'x\ny\n' })).toEqual([medium('config/extra.ignore'), medium('up.ignore')]);
    // Never an absolute path, out of the project, or an included file's own include (Semgrep follows none of them).
    const notRead = { '.semgrepignore': ':include /abs.ignore\n:include ../out.ignore\n:include one.ignore\n', 'abs.ignore': 'x\n', 'one.ignore': ':include two.ignore\n', 'two.ignore': 'x\n' };
    expect(await namedOver(notRead, { 'abs.ignore': 'y\n', 'two.ignore': 'y\n' })).toEqual([]);
  });

  it('a base .semgrepignore with CRLF line ends (review 3): its include is read', async () => {
    const base = { '.semgrepignore': 'vendor/\r\n:include .gitignore\r\n', '.gitignore': 'node_modules/\r\n' };
    expect(await namedOver(base, { '.gitignore': 'node_modules/\r\nsrc/new.js\r\n' })).toEqual([medium('.gitignore')]);
  });

  it('read at the merge base: a change dropping the include and editing the included file names both', async () => {
    const base = { '.semgrepignore': 'vendor/\n:include extra.ignore\n', 'extra.ignore': 'x\n' };
    expect(await namedOver(base, { '.semgrepignore': 'vendor/\n', 'extra.ignore': 'x\nsrc/new.js\n' })).toEqual([medium('.semgrepignore'), medium('extra.ignore')]);
  });
});

describe('scannerConfigChanges — case variants, compared as a file system that folds case opens them (R2-DGHD-07)', () => {
  it('.SemgrepIgnore, .GuardianIgnore, a gitignored .GitleaksIgnore and an included .GitIgnore are named', async () => {
    const rows = await inIsolatedRepo(async (row) => {
      row.put('.semgrepignore', ':include .gitignore\n');
      row.put('.GitIgnore', 'node_modules/\n');
      change(row, { 'sub/.SemgrepIgnore': 'src/new.js\n', '.GuardianIgnore': 'src/new.js\n', '.GitIgnore': 'node_modules/\n.GitleaksIgnore\n' });
      row.put('.GitleaksIgnore', 'abc:src/x.js:generic-api-key:1\n');
      return named(await scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, ran('semgrep', 'gitleaks')));
    });
    expect(rows).toEqual([medium('.GitIgnore'), medium('.GitleaksIgnore'), medium('.GuardianIgnore'), medium('sub/.SemgrepIgnore')]);
  });
});

// Review 1 of 3.22.0 (R1-DGDEF-04): the check's finding on `.guardianignore` itself is the one the gates' list filters
// keep (ciRunScans.test.ts, scanSastTestIntegrity.test.ts) — named as the check names it, in any case; never another
// file's, another rule's or another tool's.
describe('namesTheIgnoreList — the check\'s own finding on the list, and nothing else', () => {
  it('the .guardianignore / .GuardianIgnore findings the check makes; not a sub-folder\'s, another file\'s, rule\'s or tool\'s', async () => {
    const found = await inIsolatedRepo(async (row) => {
      change(row, { '.GuardianIgnore': 'src/new.js\n', 'sub/.guardianignore': 'x\n', '.semgrepignore': 'vendor/\n' });
      return (await scannerConfigChanges(row.dir, { base: 'main', against: 'worktree', refApplied: false }, ran('semgrep'))).findings;
    });
    expect(found.map((f) => `${f.file_path ?? ''} ${String(namesTheIgnoreList(f))}`).sort()).toEqual(['.GuardianIgnore true', '.semgrepignore false']);
    const list = found.find((f) => f.file_path === '.GuardianIgnore');
    if (list === undefined) throw new Error('fixture error: no finding on the list');
    expect(namesTheIgnoreList({ ...list, file_path: '.guardianignore' })).toBe(true);
    expect(namesTheIgnoreList({ ...list, file_path: 'sub/.guardianignore' })).toBe(false);
    expect(namesTheIgnoreList({ ...list, rule_id: 'scanner-suppression-added' })).toBe(false);
    expect(namesTheIgnoreList({ ...list, tool: 'gitleaks' })).toBe(false);
  });
});
