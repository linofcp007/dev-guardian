/**
 * `create_fix_pr { local_branch: true }` — the delivery that stays on the
 * machine — and the user's no-pull-request policy (`GUARDIAN_PULL_REQUESTS`,
 * `fixpr/policy.ts`), end to end against a real git repository and the real
 * Semgrep with a project rule that ships its own autofix (offline: local
 * rules only, metrics off).
 *
 * What it must hold: a verified fix is committed to its branch
 * `dev-guardian/fix-…` in the user's repository — one commit over HEAD, the
 * fix's files only — and nothing leaves the machine: no ref on `origin`, and
 * `gh` (the harness's stub, which logs every call) is never started, not even
 * to ask about a branch that already exists. Under the policy `apply: true` is
 * refused before anything runs, the local delivery is untouched, and a dry run
 * asks `gh` nothing either.
 *
 * git is isolated for every row: an empty global configuration, no system
 * one, no inherited `GIT_*`, HOME in a temp directory (the harness's own git
 * calls run under it too). There is never a network remote: `origin`, when a
 * row adds one, is a bare repository in tmp.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PULL_REQUESTS_ENV } from '../../src/fixpr/policy.js';
import { TOOLS } from '../../src/tools/index.js';
import { rmDirOrDefer } from '../helpers/tempDir.js';

// Registered before the harness's own beforeEach, so its `git init` runs isolated too.
const isolationDirs: string[] = [];
beforeEach(() => {
  const home = mkdtempSync(join(tmpdir(), 'fixpr-local-home-'));
  isolationDirs.push(home);
  writeFileSync(join(home, 'empty.gitconfig'), '');
  for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
  vi.stubEnv(PULL_REQUESTS_ENV, undefined);
  for (const [k, v] of Object.entries({
    GIT_CONFIG_GLOBAL: join(home, 'empty.gitconfig'),
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
  })) vi.stubEnv(k, v);
});
afterEach(() => {
  vi.unstubAllEnvs();
  for (const d of isolationDirs.splice(0)) rmDirOrDefer(d);
});

// The harness: a throwaway repository and the logging `gh` stub, per test.
const harness = await import('../helpers/createFixPrHarness.js');
const { addOriginRemote, ctx, ghLogContents, ghPrCalls, REGISTRY_BACKED_TIMEOUT_MS, REQUIRE_SEMGREP, SEMGREP_INSTALLED, useFixPrRepo, worktreeCount } = harness;
useFixPrRepo();

const extraDirs: string[] = [];
afterEach(() => { for (const d of extraDirs.splice(0)) rmDirOrDefer(d); });

const git = (...args: string[]): string => execFileSync('git', ['-C', harness.repo, ...args], { encoding: 'utf8' }).trim();

interface LocalOutcomeShape { status: string; branch: string; commit: string | null; detail: string | null }
interface Group { outcome: string; note: string; branch: string; pr: unknown; local?: LocalOutcomeShape }
interface Answer { ok: boolean; applied?: boolean; local_branch?: boolean; groups: Group[]; error?: { code: string; message: string; retry_with?: Record<string, unknown> } }

async function createFixPr(c: ReturnType<typeof ctx>, args: Record<string, unknown>): Promise<Answer> {
  const tool = TOOLS.find((t) => t.name === 'create_fix_pr');
  if (!tool) throw new Error('create_fix_pr is not registered');
  return (await tool.handler({ project_path: harness.repo, ...args }, c as never)) as unknown as Answer;
}

/**
 * One eval in app.js, a registered rule (outside the repository) whose autofix rewrites it, and a local-only scan of
 * it. `moreRules`: rule lines appended to the same file.
 */
async function setupFixableRepo(c: ReturnType<typeof ctx>, moreRules: readonly string[] = []): Promise<void> {
  writeFileSync(join(harness.repo, 'app.js'), 'eval(userInput);\n');
  writeFileSync(join(harness.repo, '.gitignore'), '.guardian/\n');
  git('add', '.');
  git('commit', '-q', '-m', 'app');
  const rulesDir = mkdtempSync(join(tmpdir(), 'fixpr-local-rules-'));
  extraDirs.push(rulesDir);
  const rulesFile = join(rulesDir, 'house.yml');
  writeFileSync(rulesFile, [
    'rules:',
    '  - id: no-eval-fixable',
    '    pattern: eval($X)',
    '    message: eval is dangerous',
    '    languages: [javascript]',
    '    severity: ERROR',
    '    fix: safeEval($X)',
    ...moreRules,
    '',
  ].join('\n'));
  const reg = await TOOLS.find((t) => t.name === 'register_custom_rules')?.handler({ project_path: harness.repo, paths: [rulesFile] }, c as never);
  expect(reg, JSON.stringify(reg)).toMatchObject({ ok: true });
  const sast = (await TOOLS.find((t) => t.name === 'scan_sast')?.handler({ project_path: harness.repo, local_only: true, force: true }, c as never)) as { ok: boolean; scan_id: string };
  expect(sast.ok).toBe(true);
  expect(c.storage.findings.listByScan(sast.scan_id).map((f) => f.title)).toContain('eval is dangerous');
}

const onlyGroup = (r: Answer): Group => {
  expect(r.ok, JSON.stringify(r)).toBe(true);
  expect(r.groups).toHaveLength(1);
  const g = r.groups[0];
  if (g === undefined) throw new Error('no group');
  return g;
};

describe('create_fix_pr — the local delivery and the policy, before anything runs', () => {
  it('T-LB3 apply and local_branch together are refused: nothing runs, gh is never asked', async () => {
    const r = await createFixPr(ctx(), { apply: true, local_branch: true });
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe('invalid_input');
    expect(r.error?.message).toContain('pass one of them');
    expect(ghLogContents()).toBe('');
    expect(worktreeCount()).toBe(1);
  });

  it('T-LB5 GUARDIAN_PULL_REQUESTS=off refuses apply: true with its own code and the call to make instead', async () => {
    vi.stubEnv(PULL_REQUESTS_ENV, 'off');
    const r = await createFixPr(ctx(), { apply: true, sources: ['semgrep'] });
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe('policy_refused');
    expect(r.error?.message).toContain('GUARDIAN_PULL_REQUESTS=off');
    expect(r.error?.message).toContain('local_branch: true');
    expect(r.error?.retry_with).toEqual({ project_path: harness.repo, sources: ['semgrep'], apply: false, local_branch: true });
    expect(ghLogContents()).toBe('');
    expect(worktreeCount()).toBe(1);
  });

  it('T-LB6 the variable is read on every call: off refuses, unset (or any other value) does not', async () => {
    const c = ctx();
    vi.stubEnv(PULL_REQUESTS_ENV, 'NO');
    expect((await createFixPr(c, { apply: true })).error?.code).toBe('policy_refused');
    vi.stubEnv(PULL_REQUESTS_ENV, 'on');
    expect((await createFixPr(c, { apply: true })).ok).toBe(true);
    vi.stubEnv(PULL_REQUESTS_ENV, undefined);
    const unset = await createFixPr(c, { apply: true });
    expect(unset.ok).toBe(true);
    expect(unset.groups).toEqual([]);
  });
});

describe('create_fix_pr { local_branch: true } — real git, real Semgrep', () => {
  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    'T-LB1 / T-LB2 / T-LB4b: the verified fix is committed to its branch, nothing is pushed, gh never runs; a second run stops at the branch; a dry run names it',
    async () => {
      const c = ctx();
      addOriginRemote();
      await setupFixableRepo(c);
      const head = git('rev-parse', 'HEAD');
      const statusBefore = git('status', '--porcelain');

      const first = await createFixPr(c, { sources: ['semgrep'], local_branch: true });
      expect(first.applied).toBe(false);
      expect(first.local_branch).toBe(true);
      const g = onlyGroup(first);
      expect(g.outcome, g.note).toBe('committed_locally');
      expect(g.pr).toBeNull();
      const tip = git('rev-parse', `refs/heads/${g.branch}`);
      expect(g.local).toEqual({ status: 'committed', branch: g.branch, commit: tip, detail: null });
      expect(g.branch).toMatch(/^dev-guardian\/fix-semgrep-[0-9a-f]+$/);
      // One commit over HEAD, holding the fix and nothing else, with the title as its subject.
      expect(git('rev-list', '--count', `${head}..${g.branch}`)).toBe('1');
      expect(git('rev-parse', `${g.branch}~1`)).toBe(head);
      expect(git('diff', '--name-only', head, g.branch)).toBe('app.js');
      expect(git('show', `${g.branch}:app.js`)).toBe('safeEval(userInput);');
      expect(git('log', '-1', '--format=%s', g.branch)).toBe('dev-guardian: automated Semgrep fix (1 finding)');
      // 3.22.0: its body carries what a pull request's would — the findings by rule id (never a finding's title: a
      // Semgrep title is the rule's message, filled from the matched code), the commands, the differential, the verdict.
      const message = git('log', '-1', '--format=%B', g.branch);
      expect(message.startsWith('dev-guardian: automated Semgrep fix (1 finding)\n\nAutomated fix committed by')).toBe(true);
      expect(message).toContain('## Findings covered');
      expect(message).toMatch(/\[\w+\] `[^`\n]*no-eval-fixable` \(`app\.js:1`\)/);
      expect(message).toContain('## Scan differential');
      expect(message).toContain('## Test verdict');
      expect(message).not.toContain('eval is dangerous');
      expect(message).not.toMatch(/pull request/i);
      // The user's checkout is as it was.
      expect(git('rev-parse', 'HEAD')).toBe(head);
      expect(git('status', '--porcelain')).toBe(statusBefore);
      expect(readFileSync(join(harness.repo, 'app.js'), 'utf8')).toBe('eval(userInput);\n');
      // Nothing left the machine: origin holds no ref, and gh was never started.
      expect(harness.originDir).not.toBeNull();
      expect(execFileSync('git', ['-C', harness.originDir ?? '', 'for-each-ref'], { encoding: 'utf8' }).trim()).toBe('');
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);
      expect(g.note).toBe(
        `committed locally: commit ${tip.slice(0, 12)} on branch '${g.branch}' — nothing was pushed. ` +
          `Review it, then merge it yourself (git merge --no-ff ${g.branch}).`,
      );

      // T-LB2: the branch is there — the run stops before any worktree, leaves the branch, asks gh nothing.
      const second = onlyGroup(await createFixPr(c, { sources: ['semgrep'], local_branch: true }));
      expect(second.outcome, second.note).toBe('local_branch_exists');
      expect(second.local).toBeUndefined();
      expect(git('rev-parse', `refs/heads/${g.branch}`)).toBe(tip);
      expect(second.note).toBe(
        `local_branch_exists: branch '${g.branch}' already holds a fix from an earlier run (${tip.slice(0, 12)}): ` +
          `merge it (git merge --no-ff ${g.branch}) or delete it — nothing was applied`,
      );
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);

      // T-LB4b: a dry run without the policy asks gh whether the branch is a pull request's (it is not), and the
      // note no longer steers to apply=true.
      const dry = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
      expect(dry.outcome, dry.note).toBe('local_branch_exists');
      expect(dry.note).toBe(second.note);
      expect(dry.note).not.toContain('apply=');
      expect(ghPrCalls('list')).toBe(1);
      expect(ghPrCalls('create')).toBe(0);
      expect(git('rev-parse', `refs/heads/${g.branch}`)).toBe(tip);
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    "T-LB1c the commit body keeps its headings under the repository's own commit.cleanup=strip (written verbatim)",
    async () => {
      const c = ctx();
      await setupFixableRepo(c);
      git('config', 'commit.cleanup', 'strip');
      const g = onlyGroup(await createFixPr(c, { sources: ['semgrep'], local_branch: true }));
      expect(g.outcome, g.note).toBe('committed_locally');
      const message = git('log', '-1', '--format=%B', g.branch);
      for (const heading of ['## Findings covered', '## Commands run', '## Scan differential', '## Test verdict']) {
        expect(message, heading).toContain(heading);
      }
      expect(ghLogContents()).toBe('');
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    'T-LB4 / T-LB4c / T-LB5b: the dry run offers local_branch first; under the policy it drops the apply half, local_branch still commits, and gh is never asked',
    async () => {
      const c = ctx();
      await setupFixableRepo(c);
      const refsBefore = git('for-each-ref', '--format=%(refname)');

      const unset = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
      expect(unset.outcome, unset.note).toBe('verified_dry_run');
      expect(unset.note).toBe('verified: dry run — re-run with local_branch=true to commit it to a local branch, or apply=true to open a pull request');

      vi.stubEnv(PULL_REQUESTS_ENV, 'off');
      const off = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
      expect(off.outcome, off.note).toBe('verified_dry_run');
      expect(off.note).toBe('verified: dry run — re-run with local_branch=true to commit it to a local branch');
      // The dry runs wrote no ref.
      expect(git('for-each-ref', '--format=%(refname)')).toBe(refsBefore);

      // T-LB5b: the policy refuses only the pull request.
      const local = onlyGroup(await createFixPr(c, { sources: ['semgrep'], local_branch: true }));
      expect(local.outcome, local.note).toBe('committed_locally');
      expect(local.local?.commit).toBe(git('rev-parse', `refs/heads/${local.branch}`));

      // T-LB4c: under the policy a dry run reports the kept branch without asking gh.
      const kept = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
      expect(kept.outcome, kept.note).toBe('local_branch_exists');
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    "T-LB7 a branch git cannot create (the user's own branch named dev-guardian holds the path) is reported as it is — gh is never asked",
    async () => {
      const c = ctx();
      await setupFixableRepo(c);
      // refs/heads/dev-guardian is a file: refs/heads/dev-guardian/fix-… cannot be created next to it.
      git('branch', 'dev-guardian');
      const g = onlyGroup(await createFixPr(c, { sources: ['semgrep'], local_branch: true }));
      expect(g.outcome, g.note).toBe('worktree_failed');
      expect(g.note).toContain(`could not create an isolated worktree for branch '${g.branch}'`);
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);
      expect(git('for-each-ref', '--format=%(refname)', 'refs/heads/')).toBe('refs/heads/dev-guardian\nrefs/heads/main');
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    'T-LB4d under the policy a dry run whose worktree cannot be made asks gh nothing (unset, it asks — as shipped)',
    async () => {
      const c = ctx();
      await setupFixableRepo(c);
      // A regular file where git keeps its worktrees' records: `git worktree add` fails, every other git call works.
      const records = join(harness.repo, '.git', 'worktrees');
      writeFileSync(records, '');
      try {
        const unset = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
        expect(unset.outcome, unset.note).toBe('worktree_failed');
        expect(ghPrCalls('list')).toBe(1);
        vi.stubEnv(PULL_REQUESTS_ENV, 'off');
        const off = onlyGroup(await createFixPr(c, { sources: ['semgrep'] }));
        expect(off.outcome, off.note).toBe('worktree_failed');
        expect(off.note).toContain('could not create an isolated worktree');
        expect(ghPrCalls('list')).toBe(1);
      } finally {
        rmSync(records, { force: true });
      }
      expect(worktreeCount()).toBe(1);
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    'T-LB8 a verified fix whose worktree changed beyond its files is not committed: local_refused, the branch deleted, gh never asked',
    async () => {
      const c = ctx();
      // The project's test command passes and leaves a file in the tree it runs in (not git-ignored).
      writeFileSync(join(harness.repo, 'package.json'), JSON.stringify({
        name: 'x', version: '1.0.0',
        scripts: { test: 'node -e "require(\'fs\').writeFileSync(\'ran-here.txt\',\'x\')"' },
      }));
      await setupFixableRepo(c);
      const g = onlyGroup(await createFixPr(c, { sources: ['semgrep'], local_branch: true }));
      expect(g.outcome, g.note).toBe('local_refused');
      expect(g.local?.status).toBe('refused');
      expect(g.local?.commit).toBeNull();
      expect(g.local?.detail).toContain('ran-here.txt');
      expect(g.note).toMatch(/^nothing committed \(refused\): The worktree changed beyond the fix's own files/);
      expect(g.note).not.toMatch(/pull request/i);
      // The branch the worktree was made on is gone with it, and the user's tree never saw the test's file.
      expect(git('for-each-ref', '--format=%(refname)', 'refs/heads/')).toBe('refs/heads/main');
      expect(existsSync(join(harness.repo, 'ran-here.txt'))).toBe(false);
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );

  it.skipIf(!REQUIRE_SEMGREP && !SEMGREP_INSTALLED)(
    'T-LB9 a fix that does not verify leaves no branch behind in the local mode either, and gh is never asked',
    async () => {
      const c = ctx();
      // A second rule fires on exactly the code the fix writes: the scan differential fails.
      await setupFixableRepo(c, [
        '  - id: safe-eval-appeared',
        '    pattern: safeEval($X)',
        '    message: safeEval appeared',
        '    languages: [javascript]',
        '    severity: WARNING',
      ]);
      const r = await createFixPr(c, { sources: ['semgrep'], local_branch: true });
      expect(r.local_branch).toBe(true);
      const g = onlyGroup(r);
      expect(g.outcome, g.note).toBe('not_verified');
      expect(g.local).toBeUndefined();
      expect(git('for-each-ref', '--format=%(refname)', 'refs/heads/')).toBe('refs/heads/main');
      expect(ghLogContents()).toBe('');
      expect(worktreeCount()).toBe(1);
    },
    REGISTRY_BACKED_TIMEOUT_MS,
  );
});
