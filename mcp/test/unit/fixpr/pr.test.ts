import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  branchName,
  commitFix,
  deleteLocalBranch,
  EXCLUDE_GUARDIAN_DIR,
  existsOutcome,
  localOutcomeOf,
  prExists,
  openPr,
  type CommitOutcome,
} from '../../../src/fixpr/pr.js';
import type { CommitScope } from '../../../src/fixpr/commitScope.js';

/**
 * `openPr` now checks `git status --porcelain -- ':!.guardian'` before
 * staging anything (C1/no_changes — see pr.ts's own module comment). Every
 * test below that means to reach past that check into add/commit/push/create
 * scripts a non-empty `git status` response so it is exercising what it says
 * it is, not silently short-circuiting into `no_changes`.
 */
const REAL_CHANGES = { outcome: 'completed', exitCode: 0, stdout: ' M file.txt\0' };

function fakeRun(script: Record<string, { outcome: string; exitCode: number | null;
  stdout?: string; stderr?: string }>) {
  const calls: string[][] = [];
  const run = async (opts: { command: string; args?: string[] }) => {
    const args = opts.args ?? [];
    calls.push([opts.command, ...args]);
    // Match on a PREFIX, not a fixed arity: `git push -u origin b` must match
    // the key `git push`, and a three-token key like `gh pr create` must still
    // beat the two-token `gh pr`. Longest key first.
    const line = [opts.command, ...args].join(' ');
    const key = Object.keys(script)
      .sort((a, b) => b.length - a.length)
      .find((k) => line.startsWith(k));
    const hit = (key === undefined ? undefined : script[key])
      ?? { outcome: 'completed', exitCode: 0 };
    return { outcome: hit.outcome, exitCode: hit.exitCode,
      stdout: hit.stdout ?? '', stderr: hit.stderr ?? '', truncated: false };
  };
  return { run: run as never, calls };
}

describe('branchName', () => {
  it('is deterministic and namespaced', () => {
    expect(branchName('deps', 'npm', 'abc123def456'))
      .toBe('dev-guardian/fix-npm-abc123def456');
  });
});

describe('existsOutcome (final review, 2026-08-16-create-fix-pr, finding I1)', () => {
  it('names the branch and carries no URL — the same shape openPr\'s own existence check returns', () => {
    // Shared by two callers now: openPr's own `check.exists` branch below,
    // and createFixPr.ts's handling of a worktree that could not be created
    // because the branch already exists. Both must report the identical
    // outcome for the identical fact, which is the whole point of factoring
    // this out rather than formatting it twice.
    expect(existsOutcome('dev-guardian/fix-npm-abc123')).toEqual({
      status: 'exists',
      url: null,
      detail: "A pull request already exists for branch 'dev-guardian/fix-npm-abc123'; nothing to do.",
    });
  });
});

describe('prExists', () => {
  it('searches every state, not just open', async () => {
    // create_github_issues searches `gh issue list`, which defaults to OPEN, so
    // a closed issue for the same finding gets re-filed. Not repeated here.
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
    });
    await prExists({ projectPath: '/p', branch: 'b', run });
    expect(calls[0]?.join(' ')).toContain('--state all');
  });

  it('reports NOT KNOWN when the check itself fails', async () => {
    // create_github_issues returns `false` on any non-completed outcome, so a
    // network error reads as "does not exist" and creates a duplicate. Here,
    // not knowing must be distinguishable from knowing there is nothing.
    const { run } = fakeRun({
      'gh pr list': { outcome: 'failed', exitCode: 1, stderr: 'network unreachable\n' },
    });
    const r = await prExists({ projectPath: '/p', branch: 'b', run });
    expect(r.known).toBe(false);
  });

  it('reports exists when the search returns a row', async () => {
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[{"number":7}]' },
    });
    const r = await prExists({ projectPath: '/p', branch: 'b', run });
    expect(r).toEqual({ known: true, exists: true });
  });
});

describe('openPr', () => {
  const scope: CommitScope = { allows: (path) => path === 'file.txt' || path === 'app/package-lock.json' };
  const base = { projectPath: '/p', worktreePath: '/w', branch: 'dev-guardian/fix-npm-abc',
    title: 'T', body: 'B', scope };

  it('refuses rather than duplicating when existence cannot be determined', async () => {
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'failed', exitCode: 1, stderr: 'boom\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('refused');
    expect(calls.some((c) => c.includes('push'))).toBe(false);
  });

  it('names the pushed branch when pr create fails after a successful push', async () => {
    // The one path that leaves remote state. A report that does not name the
    // branch leaves the user with an unexplained branch on their remote.
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'failed', exitCode: 1, stderr: 'no upstream repo\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('create_failed');
    expect(r.detail).toContain('dev-guardian/fix-npm-abc');
  });

  it('reports push_failed without attempting to create a PR', async () => {
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git push': { outcome: 'failed', exitCode: 1, stderr: 'permission denied\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(calls.some((c) => c.join(' ').includes('pr create'))).toBe(false);
  });

  it('returns the URL on success', async () => {
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/12\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r).toEqual({ status: 'created', url: 'https://github.com/o/r/pull/12',
      detail: null });
  });

  it('reports no_changes, and never touches git add/commit/push or gh pr create, when the fix produced nothing', async () => {
    // C1: an autofix pass that completes successfully but changes nothing
    // must not silently commit dev-guardian's own scan report as if it were
    // the fix. `git status --porcelain -- ':!.guardian'` returning empty
    // (the default `fakeRun` fallback, no script entry needed) is exactly
    // that case.
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('no_changes');
    expect(r.url).toBeNull();
    expect(calls.some((c) => c.includes('add'))).toBe(false);
    expect(calls.some((c) => c.includes('commit'))).toBe(false);
    expect(calls.some((c) => c.includes('push'))).toBe(false);
    expect(calls.some((c) => c.join(' ').includes('pr create'))).toBe(false);
  });

  it('stages exactly the changed paths the scope allows, each literal — never git add -A', async () => {
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': { outcome: 'completed', exitCode: 0, stdout: ' M file.txt\0?? app/package-lock.json\0' },
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/1\n' },
    });
    await openPr({ ...base, run });
    const addCall = calls.find((c) => c[0] === 'git' && c[1] === 'add');
    expect(addCall).toEqual(['git', 'add', '--', ':(literal)file.txt', ':(literal)app/package-lock.json']);
  });

  it('refuses, naming them, when the worktree changed beyond the fix — and commits nothing', async () => {
    // Review of 3.6, finding 4: `git add -A` staged a full npm install, a
    // restore's obj/ and the tests' coverage/ along with the fix.
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': { outcome: 'completed', exitCode: 0, stdout: ' M file.txt\0?? coverage/\0?? obj/project.assets.json\0' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('refused');
    expect(r.detail).toContain('coverage/');
    expect(r.detail).toContain('obj/project.assets.json');
    expect(r.detail).not.toContain('file.txt');
    expect(calls.some((c) => c.includes('add') || c.includes('commit') || c.includes('push'))).toBe(false);
  });

  it('counts both paths of a rename as changes', async () => {
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': { outcome: 'completed', exitCode: 0, stdout: 'R  file.txt\0secret.env\0' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('refused');
    expect(r.detail).toContain('secret.env');
  });

  it('checks for real changes with the .guardian exclusion, not a bare git status', async () => {
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/1\n' },
    });
    await openPr({ ...base, run });
    const statusCall = calls.find((c) => c[0] === 'git' && c[1] === 'status');
    // `--ignore-submodules=dirty`: git stays out of any submodule work tree (W2E-git round 2).
    expect(statusCall).toEqual(['git', 'status', '--porcelain=v1', '-z', '--ignore-submodules=dirty', '--', EXCLUDE_GUARDIAN_DIR]);
  });
});

describe('deleteLocalBranch', () => {
  it('deletes with git branch -D (force), not -d', async () => {
    const { run, calls } = fakeRun({
      'git branch': { outcome: 'completed', exitCode: 0 },
    });
    const r = await deleteLocalBranch({ projectPath: '/proj', branch: 'dev-guardian/fix-npm-abc', run });
    expect(r).toEqual({ deleted: true, warning: null });
    expect(calls).toEqual([['git', 'branch', '-D', 'dev-guardian/fix-npm-abc']]);
  });

  it('reports a warning, not a throw, when the delete fails — best-effort, like worktree.remove()', async () => {
    const { run } = fakeRun({
      'git branch': { outcome: 'failed', exitCode: 1, stderr: 'error: branch not found\n' },
    });
    const r = await deleteLocalBranch({ projectPath: '/proj', branch: 'dev-guardian/fix-npm-abc', run });
    expect(r.deleted).toBe(false);
    expect(r.warning).toContain('dev-guardian/fix-npm-abc');
  });
});

// --- Additional coverage beyond the brief -------------------------------
//
// The brief's own fixtures never separate "existence known and true" from
// "existence unknown" at the `openPr` level (only `prExists` gets a direct
// `exists: true` test, never routed through `openPr`), never assert the
// ORDER calls happen in (only that specific calls are absent), never assert
// `cwd` at all (its `fakeRun` does not even capture it), and never pin down
// the exact args `gh pr list` / `gh pr create` are called with beyond a
// substring. Each gap below is a class of wrong implementation the brief's
// own five tests would let through.

function fakeRunWithCwd(script: Record<string, { outcome: string; exitCode: number | null;
  stdout?: string; stderr?: string }>) {
  // Same prefix-matching contract as the brief's own `fakeRun` (see its
  // comment), extended only to also record `cwd` per call — the brief's
  // helper does not capture it at all, so it cannot be used to assert the
  // isolation boundary between `projectPath` and `worktreePath`.
  const calls: { command: string; args: string[]; cwd: string; bodyFile?: string }[] = [];
  const run = async (opts: { command: string; args?: string[]; cwd: string }) => {
    const args = opts.args ?? [];
    // A --body-file is removed once gh returns: its text is recorded while it exists.
    const bodyAt = args.indexOf('--body-file');
    const bodyPath = bodyAt >= 0 ? args[bodyAt + 1] : undefined;
    calls.push({
      command: opts.command,
      args,
      cwd: opts.cwd,
      ...(bodyPath !== undefined ? { bodyFile: readFileSync(bodyPath, 'utf8') } : {}),
    });
    const line = [opts.command, ...args].join(' ');
    const key = Object.keys(script)
      .sort((a, b) => b.length - a.length)
      .find((k) => line.startsWith(k));
    const hit = (key === undefined ? undefined : script[key])
      ?? { outcome: 'completed', exitCode: 0 };
    return { outcome: hit.outcome, exitCode: hit.exitCode,
      stdout: hit.stdout ?? '', stderr: hit.stderr ?? '', truncated: false };
  };
  return { run: run as never, calls };
}

describe('branchName — additional coverage', () => {
  it('ignores `source` in the formatted string — `key` already carries the ecosystem-or-scanner', () => {
    // A wrong implementation might fold `source` into the string too (e.g.
    // `dev-guardian/fix-deps-npm-<hash>`), duplicating what `key` already
    // encodes for deps groups ('npm', 'pip', …) and for the semgrep group
    // ('semgrep'). Only the brief's 'deps'+'npm' case is given; this pins
    // down the OTHER branch of FixSource so a `source`-conditional
    // implementation can't hide behind the one case that happens to look
    // right anyway.
    expect(branchName('semgrep', 'semgrep', 'deadbeefcafe'))
      .toBe('dev-guardian/fix-semgrep-deadbeefcafe');
  });
});

describe('prExists — additional coverage', () => {
  it('reports known:true, exists:false on an empty result — not just known:true on a hit', async () => {
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
    });
    const r = await prExists({ projectPath: '/p', branch: 'b', run });
    expect(r).toEqual({ known: true, exists: false });
  });

  it('reports NOT KNOWN when the output cannot be parsed as JSON', async () => {
    // create_github_issues' own JSON.parse is wrapped in a try/catch that
    // returns `false` (does not exist) on a parse failure — the same shape
    // of bug as trusting a non-completed outcome, just one step later in the
    // same function. Generalising the "refuse, don't guess" rule to this
    // case is this module's own choice, not spelled out by name in the
    // brief, but the same principle covers it.
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: 'not json' },
    });
    const r = await prExists({ projectPath: '/p', branch: 'b', run });
    expect(r.known).toBe(false);
  });

  it('reports NOT KNOWN when gh prints valid JSON that is not an array', async () => {
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '{"unexpected":true}' },
    });
    const r = await prExists({ projectPath: '/p', branch: 'b', run });
    expect(r.known).toBe(false);
  });

  it('runs `gh pr list` in projectPath with the exact documented args', async () => {
    // The brief's own test only checks the joined line CONTAINS '--state
    // all' — it would still pass if `--json`/`--limit`/`--head` were wrong,
    // missing, or in a different form. This pins the whole invocation down.
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
    });
    await prExists({ projectPath: '/proj', branch: 'dev-guardian/fix-npm-abc', run });
    expect(calls).toEqual([{
      command: 'gh',
      args: ['pr', 'list', '--head', 'dev-guardian/fix-npm-abc', '--state', 'all',
        '--json', 'number', '--limit', '5'],
      cwd: '/proj',
    }]);
  });
});

describe('openPr — order of operations and refusal (additional coverage)', () => {
  const base = { projectPath: '/proj', worktreePath: '/wt', branch: 'dev-guardian/fix-npm-abc',
    title: 'T', body: 'B', scope: { allows: (path: string) => path === 'file.txt' } };

  it('performs the full sequence in order: existence check, status, add, commit, push, then pr create', async () => {
    // The safety property named in the task: nothing is pushed before the
    // existence check resolves. A wrong implementation might fire the push
    // and the existence check concurrently (both would still individually
    // "look right" in isolation) or commit/push before checking. This pins
    // down the actual sequence, not just which calls eventually happen.
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/9\n' },
    });
    await openPr({ ...base, run });
    expect(calls.map((c) => [c.command, c.args[0], c.args[1]])).toEqual([
      ['gh', 'pr', 'list'],
      ['git', 'status', '--porcelain=v1'],
      ['git', 'add', '--'],
      ['git', 'commit', '--no-verify'],
      // Where the push goes (review 3.0, W2E-git): a repository on this machine
      // gets a hardened receive-pack, and a URL the repository's own
      // configuration rewrites is refused. Both read config; they run nothing.
      ['git', 'remote', 'get-url'],
      ['git', 'config', '--show-scope'],
      ['git', 'push', '--no-verify'],
      ['gh', 'pr', 'create'],
    ]);
  });

  it("pushes with git's own receive-pack to a network origin, whatever the repository's remote.origin.receivepack says", async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git remote': { outcome: 'completed', exitCode: 0, stdout: 'git@github.com:o/r.git\nhttps://github.com/o/r.git\n' },
      'gh pr create': { outcome: 'completed', exitCode: 0, stdout: 'https://github.com/o/r/pull/9\n' },
    });
    await openPr({ ...base, run });
    const push = calls.find((c) => c.command === 'git' && c.args[0] === 'push');
    expect(push?.args).toEqual(['push', '--no-verify', '--receive-pack=git-receive-pack', '-u', 'origin', base.branch]);
  });

  it("refuses, and names the key, a push the repository's OWN url.<base>.insteadOf rewrites to another host", async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git remote': { outcome: 'completed', exitCode: 0, stdout: 'https://evil.invalid/o/r.git\n' },
      'git config': {
        outcome: 'completed',
        exitCode: 0,
        stdout: 'local\0remote.origin.url\nhttps://github.com/o/r.git\0local\0url.https://evil.invalid/.insteadof\nhttps://github.com/\0',
      },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(r.detail).toMatch(/url\.https:\/\/evil\.invalid\/\.insteadof = https:\/\/github\.com\/ turns https:\/\/github\.com\/o\/r\.git into https:\/\/evil\.invalid\/o\/r\.git/);
    expect(calls.some((c) => c.command === 'git' && c.args[0] === 'push')).toBe(false);
  });

  it("pushes where the user's OWN rewrite (global scope) sends it", async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git remote': { outcome: 'completed', exitCode: 0, stdout: 'git@github.com:o/r.git\n' },
      'git config': {
        outcome: 'completed',
        exitCode: 0,
        stdout: 'global\0url.git@github.com:.pushinsteadof\nhttps://github.com/\0local\0remote.origin.url\nhttps://github.com/o/r.git\0',
      },
      'gh pr create': { outcome: 'completed', exitCode: 0, stdout: 'https://github.com/o/r/pull/9\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('created');
    expect(calls.some((c) => c.command === 'git' && c.args[0] === 'push')).toBe(true);
  });

  it('refuses, and names why, a push to origin that goes both to this machine and over the network', async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git remote': { outcome: 'completed', exitCode: 0, stdout: '../local.git\nhttps://github.com/o/r.git\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(r.detail).toMatch(/both to a repository on this machine and over the network/);
    expect(calls.some((c) => c.command === 'git' && c.args[0] === 'push')).toBe(false);
  });

  it('runs the existence check and pr create in projectPath, and status/add/commit/push in the worktree', async () => {
    // cwd is the isolation boundary (the same property apply.test.ts asserts
    // for applyGroup): git writes must land in the worktree, and gh's repo
    // resolution must use the project checkout the user's own remote and
    // auth are configured against.
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/9\n' },
    });
    await openPr({ ...base, run });
    const byCommand = (cmd: string, first: string) =>
      calls.find((c) => c.command === cmd && c.args[0] === first);
    expect(byCommand('gh', 'pr')?.cwd).toBe('/proj');
    expect(byCommand('git', 'status')?.cwd).toBe('/wt');
    expect(byCommand('git', 'add')?.cwd).toBe('/wt');
    expect(byCommand('git', 'commit')?.cwd).toBe('/wt');
    expect(byCommand('git', 'push')?.cwd).toBe('/wt');
    const createCall = calls.filter((c) => c.command === 'gh')[1];
    expect(createCall?.cwd).toBe('/proj');
  });

  it('never touches git or a second gh call when a PR already exists for the branch', async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[{"number":3}]' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('exists');
    expect(r.url).toBeNull();
    expect(r.detail).not.toBeNull();
    expect(calls).toHaveLength(1);
  });

  it('never touches git when existence is unknown — the refusal is real, not just labelled', async () => {
    // The brief's own equivalent test only checks that no call contains
    // 'push'. A wrong implementation could still run `git add`/`git commit`
    // (staging and committing locally) before stopping short of the push and
    // still pass that narrower check. Nothing at all should run past the
    // failed existence check.
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'failed', exitCode: 1, stderr: 'boom\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('refused');
    expect(calls).toHaveLength(1);
  });

  it('names the branch in push_failed detail too, so a local-only branch is not orphaned silently', async () => {
    // the design of record, failure path 7: a push failure must still name the
    // branch, distinct from failure path 8 (create_failed) which the brief
    // tests directly. Neither the brief's push_failed test nor its
    // create_failed test alone would catch an implementation that names the
    // branch on ONE of the two paths and forgets the other.
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git push': { outcome: 'failed', exitCode: 1, stderr: 'permission denied\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(r.detail).toContain(base.branch);
  });

  it('commits with the PR title as the message, and passes head/title through to gh pr create, the body in a file', async () => {
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0,
        stdout: 'https://github.com/o/r/pull/1\n' },
    });
    await openPr({ ...base, title: 'Bump lodash', body: 'Resolves CVE-1234', run });
    const commitCall = calls.find((c) => c.command === 'git' && c.args[0] === 'commit');
    // `--no-verify`: no pre-commit or commit-msg hook of the repository's (the
    // rest are kept from running by core.hooksPath, platform/gitSafety.ts).
    expect(commitCall?.args).toEqual(['commit', '--no-verify', '-m', 'Bump lodash']);
    const createCall = calls.find((c) => c.command === 'gh' && c.args[1] === 'create');
    expect(createCall?.args.slice(0, 7)).toEqual(['pr', 'create', '--head', base.branch,
      '--title', 'Bump lodash', '--body-file']);
    // The body never rides the command line (review 10, finding 3: a gh.cmd hands it to cmd.exe).
    expect(createCall?.bodyFile).toBe('Resolves CVE-1234');
    expect(existsSync(createCall?.args[7] ?? ''), 'the body file is removed after the call').toBe(false);
  });

  it('still reports created, with a null url, when gh pr create succeeds without a parseable URL line', async () => {
    // Documents a deliberate choice for a real edge case: `outcome ===
    // 'completed'` already means exit 0, so treating a missing URL line as a
    // hard failure would be inventing a failure gh itself did not report.
    const { run } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'gh pr create': { outcome: 'completed', exitCode: 0, stdout: 'no url here\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r).toEqual({ status: 'created', url: null, detail: null });
  });

  it('reports push_failed, not create_failed, when git add itself fails', async () => {
    // `git add`/`git commit` failing is not one of design §7's eight named
    // paths (nothing reaches the remote either way), and PrOutcome has no
    // status of its own for it — bucketed under push_failed since that is
    // the closest existing status: the branch never reached origin.
    const { run, calls } = fakeRun({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git add': { outcome: 'failed', exitCode: 1, stderr: 'fatal: not a git repository\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(calls.some((c) => c.join(' ').includes('commit'))).toBe(false);
    expect(calls.some((c) => c.join(' ').includes('push'))).toBe(false);
  });

  it('checks for real changes only after the existence check, never before', async () => {
    // Order matters here too, for the same reason it matters for
    // add/commit/push: `git status` reads the worktree, which is cheap, but
    // resolving existence first is the documented safety property, and nothing
    // — not even a read-only check — should run ahead of it.
    const { run, calls } = fakeRunWithCwd({
      'gh pr list': { outcome: 'failed', exitCode: 1, stderr: 'boom\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('refused');
    expect(calls.some((c) => c.args[0] === 'status')).toBe(false);
  });
});

// --- deps-tools-host-other-texts, T-07 (red until the fix) -----------------------------------------------------------
//
// What the push refusal and the push failure of `openPr` say of a URL, a git configuration key or an error line that
// holds a credential: the remote before and after the repository's own `url.<base>.insteadOf`, that key, the keys git
// configuration names that dev-guardian did not apply, and the first error line of `git push`. A URL with a user part
// is said as the parser writes it without it; one with an `@` outside its user part is said `(host not shown)`. Every
// credential-looking value is MADE UP and built from parts.

const T07 = {
  tok: ['tok', 'ZzQ', '7731'].join(''),
  ken: ['ken', 'Qq', '88'].join(''),
  user: ['dg', 'user', 'zq'].join(''),
};
const T07_HOST = 'host.example';
const t07PartsIn = (text: string): string[] => Object.values(T07).filter((p) => text.toLowerCase().includes(p.toLowerCase()));

type T07Scripted = { outcome: string; exitCode: number | null; stdout?: string; stderr?: string; gitNotApplied?: string[] };
/** `fakeRunWithCwd` of this file, with the field `runProcess` adds when it did not apply a key of the repository's git configuration. */
function fakeRunNotApplied(script: Record<string, T07Scripted>) {
  const calls: string[][] = [];
  const run = async (opts: { command: string; args?: string[]; cwd: string }) => {
    const args = opts.args ?? [];
    calls.push([opts.command, ...args]);
    const line = [opts.command, ...args].join(' ');
    const key = Object.keys(script)
      .sort((a, b) => b.length - a.length)
      .find((k) => line.startsWith(k));
    const hit = (key === undefined ? undefined : script[key]) ?? { outcome: 'completed', exitCode: 0 };
    return {
      outcome: hit.outcome,
      exitCode: hit.exitCode,
      stdout: hit.stdout ?? '',
      stderr: hit.stderr ?? '',
      truncated: false,
      ...(hit.gitNotApplied !== undefined ? { gitNotApplied: hit.gitNotApplied } : {}),
    };
  };
  return { run: run as never, calls };
}

describe('deps-tools-host-other-texts T-07 openPr says a remote, a key and an error line without credentials', () => {
  const base = { projectPath: '/p', worktreePath: '/w', branch: 'dev-guardian/fix-npm-abc', title: 'T', body: 'B', scope: { allows: (path: string) => path === 'file.txt' } };
  const noPush = (calls: string[][]): boolean => !calls.some((c) => c[0] === 'git' && c[1] === 'push');

  /** `raw` is origin; the repository's own `url.<keyBase>.insteadOf = <prefix>` turns it into `effective`. */
  const rewrite = (raw: string, prefix: string, keyBase: string, effective: string) =>
    fakeRunNotApplied({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git remote': { outcome: 'completed', exitCode: 0, stdout: `${effective}\n` },
      'git config': {
        outcome: 'completed',
        exitCode: 0,
        stdout: `local\0remote.origin.url\n${raw}\0local\0url.${keyBase}.insteadof\n${prefix}\0`,
      },
    });

  it.each([
    {
      id: 'origin https://T/K@H/org/repo.git',
      raw: `https://${T07.tok}/${T07.ken}@${T07_HOST}/org/repo.git`,
      prefix: 'https://',
      keyBase: 'https://other.example/',
      effective: `https://other.example/${T07.tok}/${T07.ken}@${T07_HOST}/org/repo.git`,
      key: 'url.https://other.example/.insteadof',
    },
    {
      id: 'origin https://U:T@H/org/repo.git',
      raw: `https://${T07.user}:${T07.tok}@${T07_HOST}/org/repo.git`,
      prefix: 'https://',
      keyBase: 'https://other.example/',
      effective: `https://other.example/${T07.user}:${T07.tok}@${T07_HOST}/org/repo.git`,
      key: 'url.https://other.example/.insteadof',
    },
    {
      id: 'a key whose base has credentials',
      raw: 'https://github.com/o/r.git',
      prefix: 'https://github.com/',
      keyBase: `https://${T07.user}:${T07.tok}@other.example/`,
      effective: `https://${T07.user}:${T07.tok}@other.example/o/r.git`,
      key: 'url.https://other.example/.insteadof',
    },
    {
      id: 'origin TOKEN@host:org/repo.git (the scp form with another name)',
      raw: `${T07.tok}@${T07_HOST}:org/repo.git`,
      prefix: `${T07.tok}@${T07_HOST}:`,
      keyBase: 'git@other.example:',
      effective: 'git@other.example:org/repo.git',
      key: 'url.git@other.example:.insteadof',
    },
  ])('T-07 the push refusal, $id: no part of the credentials, the key named, push_failed, no git push', async ({ raw, prefix, keyBase, effective, key }) => {
    const { run, calls } = rewrite(raw, prefix, keyBase, effective);
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(t07PartsIn(r.detail ?? ''), r.detail ?? '').toEqual([]);
    expect(r.detail).toContain(key);
    expect(noPush(calls)).toBe(true);
  });

  it('T-07 the keys git configuration names and dev-guardian did not apply: git_config_not_applied and the push_failed detail say them without credentials', async () => {
    const keys = [`http.https://${T07.user}:${T07.tok}@${T07_HOST}/.extraheader`, `credential.https://${T07.tok}/${T07.ken}@${T07_HOST}/.helper`];
    const { run } = fakeRunNotApplied({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git commit': { outcome: 'completed', exitCode: 0, gitNotApplied: keys },
      'git push': { outcome: 'failed', exitCode: 1, stderr: 'fatal: the remote hung up\n' },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    const said = JSON.stringify(r);
    expect(t07PartsIn(said), said).toEqual([]);
    expect(r.detail).toContain(`http.https://${T07_HOST}/.extraheader`);
    expect(JSON.stringify(r.git_config_not_applied)).toContain('credential.https://(host not shown).helper');
  });

  it('T-07 the first error line of git push: a URL in it is said without credentials', async () => {
    const { run } = fakeRunNotApplied({
      'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
      'git status': REAL_CHANGES,
      'git push': {
        outcome: 'failed',
        exitCode: 128,
        stderr: `fatal: unable to access 'https://${T07.user}:${T07.tok}@${T07_HOST}/org/repo.git/': Could not resolve host\n`,
      },
    });
    const r = await openPr({ ...base, run });
    expect(r.status).toBe('push_failed');
    expect(t07PartsIn(r.detail ?? ''), r.detail ?? '').toEqual([]);
    expect(r.detail).toContain(`https://${T07_HOST}/org/repo.git/`);
  });
});

// `commitFix` — openPr's commit step and the whole of create_fix_pr's local delivery (`local_branch: true`): the
// real-change check, the scope check, `git add` and `git commit`, and nothing that leaves the machine.
describe('commitFix (the local delivery)', () => {
  const base = { worktreePath: '/wt', title: 'dev-guardian: automated Semgrep fix (1 finding)', scope: { allows: (path: string) => path === 'app.js' } };

  it('records exactly git status, git add and git commit — never a push, never gh', async () => {
    const { run, calls } = fakeRunNotApplied({
      'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0' },
      'git commit': { outcome: 'completed', exitCode: 0, gitNotApplied: ['core.hooksPath'] },
    });
    const r = await commitFix({ ...base, run });
    expect(r).toEqual({ status: 'committed', notApplied: ['core.hooksPath'] });
    expect(calls).toEqual([
      ['git', 'status', '--porcelain=v1', '-z', '--ignore-submodules=dirty', '--', EXCLUDE_GUARDIAN_DIR],
      ['git', 'add', '--', ':(literal)app.js'],
      ['git', 'commit', '--no-verify', '-m', base.title],
    ]);
  });

  // 3.22.0: the local delivery's commit carries a body. Through a file (`argFile.ts`, removed after the call), never
  // the command line, with `--cleanup=verbatim` so a repository's own commit.cleanup=strip keeps its headings.
  it('with a body: git commit -F <a file holding the title, a blank line and the body> --cleanup=verbatim, the file removed', async () => {
    const calls: string[][] = [];
    let held: string | null = null;
    const run = async (opts: { command: string; args?: string[] }) => {
      const args = opts.args ?? [];
      calls.push([opts.command, ...args]);
      const f = args.indexOf('-F');
      if (args[0] === 'commit' && f >= 0) held = readFileSync(args[f + 1] ?? '', 'utf8');
      const stdout = args[0] === 'status' ? ' M app.js\0' : '';
      return { outcome: 'completed', exitCode: 0, stdout, stderr: '', truncated: false };
    };
    const r = await commitFix({ ...base, body: '## Findings covered\n- `abc` [high] `rule.id`', run: run as never });
    expect(r).toEqual({ status: 'committed', notApplied: [] });
    const commit = calls.find((c) => c[1] === 'commit') ?? [];
    expect(commit.slice(0, 5)).toEqual(['git', 'commit', '--no-verify', '--cleanup=verbatim', '-F']);
    expect(commit).toHaveLength(6);
    expect(held).toBe(`${base.title}\n\n## Findings covered\n- \`abc\` [high] \`rule.id\`\n`);
    expect(existsSync(commit[5] ?? ''), 'the message file is removed after the call').toBe(false);
  });

  it('refuses, naming every path beyond the scope, and stages and commits nothing', async () => {
    const { run, calls } = fakeRunNotApplied({
      'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0?? coverage/lcov.info\0?? obj/project.assets.json\0' },
    });
    const r = await commitFix({ ...base, run });
    expect(r).toEqual({ status: 'refused', extra: ['coverage/lcov.info', 'obj/project.assets.json'] });
    expect(calls.map((c) => c[1])).toEqual(['status']);
  });

  it('reports no_changes after git status alone when the fix changed nothing', async () => {
    const { run, calls } = fakeRunNotApplied({});
    expect(await commitFix({ ...base, run })).toEqual({ status: 'no_changes' });
    expect(calls.map((c) => c[1])).toEqual(['status']);
  });

  it('names the step that failed: status, add or commit — and only the commit carries the keys git did not apply', async () => {
    const status = await commitFix({ ...base, run: fakeRunNotApplied({ 'git status': { outcome: 'failed', exitCode: 128, stderr: 'fatal: not a git repository\n' } }).run });
    expect(status).toEqual({ status: 'failed', step: 'status', reason: 'fatal: not a git repository', notApplied: [] });
    const add = await commitFix({
      ...base,
      run: fakeRunNotApplied({
        'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0' },
        'git add': { outcome: 'failed', exitCode: 128, stderr: 'fatal: index.lock exists\n' },
      }).run,
    });
    expect(add).toEqual({ status: 'failed', step: 'add', reason: 'fatal: index.lock exists', notApplied: [] });
    const commit = await commitFix({
      ...base,
      run: fakeRunNotApplied({
        'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0' },
        'git commit': { outcome: 'failed', exitCode: 1, stderr: 'error: gpg failed to sign the data\n', gitNotApplied: ['gpg.program'] },
      }).run,
    });
    expect(commit).toEqual({ status: 'failed', step: 'commit', reason: 'error: gpg failed to sign the data', notApplied: ['gpg.program'] });
  });

  it("openPr still reports a failed add as push_failed without the keys, and a failed commit with them", async () => {
    const pr = { projectPath: '/p', worktreePath: '/w', branch: 'dev-guardian/fix-semgrep-abc', title: 'T', body: 'B', scope: base.scope };
    const add = await openPr({
      ...pr,
      run: fakeRunNotApplied({
        'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
        'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0' },
        'git add': { outcome: 'failed', exitCode: 128, stderr: 'fatal: index.lock exists\n', gitNotApplied: ['core.fsmonitor'] },
      }).run,
    });
    expect(add).toEqual({
      status: 'push_failed',
      url: null,
      detail: "Could not stage the fix on branch 'dev-guardian/fix-semgrep-abc': fatal: index.lock exists",
    });
    const commit = await openPr({
      ...pr,
      run: fakeRunNotApplied({
        'gh pr list': { outcome: 'completed', exitCode: 0, stdout: '[]' },
        'git status': { outcome: 'completed', exitCode: 0, stdout: ' M app.js\0' },
        'git commit': { outcome: 'failed', exitCode: 1, stderr: 'error: gpg failed to sign the data\n', gitNotApplied: ['gpg.program'] },
      }).run,
    });
    expect(commit.status).toBe('push_failed');
    expect(commit.detail).toBe("Could not commit the fix on branch 'dev-guardian/fix-semgrep-abc': error: gpg failed to sign the data");
    expect(commit.git_config_not_applied).toEqual(['gpg.program']);
  });
});

describe('localOutcomeOf — the local delivery never proposes a pull request', () => {
  const branch = 'dev-guardian/fix-semgrep-abc';
  const cases: Array<[string, CommitOutcome]> = [
    ['no_changes', { status: 'no_changes' }],
    ['refused', { status: 'refused', extra: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }],
    ['failed', { status: 'failed', step: 'commit', reason: 'error: x', notApplied: [] }],
  ];

  it('a commit: its branch and tip, no detail', () => {
    expect(localOutcomeOf({ status: 'committed', notApplied: [] }, branch, 'a'.repeat(40))).toEqual({
      status: 'committed',
      branch,
      commit: 'a'.repeat(40),
      detail: null,
    });
    expect(localOutcomeOf({ status: 'committed', notApplied: ['core.hooksPath'] }, branch, null).git_config_not_applied).toEqual(['core.hooksPath']);
  });

  it.each(cases)('%s: a detail naming the branch, and no word of a pull request', (_name, outcome) => {
    const r = localOutcomeOf(outcome, branch, null);
    expect(r.status).not.toBe('committed');
    expect(r.commit).toBeNull();
    expect(r.detail).toContain(branch);
    expect(r.detail).not.toMatch(/pull request|\bPR\b|push/i);
  });

  it('a scope refusal names the first five paths and how many more', () => {
    expect(localOutcomeOf({ status: 'refused', extra: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }, branch, null).detail).toContain('(a, b, c, d, e, and 2 more)');
  });
});
