/**
 * `branchName` / `prExists` / `commitFix` / `openPr` — the part of
 * `create_fix_pr` that commits the fix and, for a pull request, leaves the
 * machine (the design of record).
 * Everything before this module runs entirely inside a disposable worktree;
 * this module is the first (and only) place in that flow that talks to the
 * user's own GitHub remote — a branch push and a `gh pr create`, in `openPr`
 * only. `commitFix` (the real-change check, the scope check, `git add`,
 * `git commit`) is `openPr`'s commit step and the whole of the local
 * delivery (`create_fix_pr { local_branch: true }`): it never pushes and
 * never runs `gh`.
 *
 * **Two known defects in `../tools/createGithubIssues.ts` are not repeated
 * here** (the design of record), and both are binding requirements, not aspirations:
 *
 *   1. `issueExistsByFingerprint` returns `false` on ANY non-completed `gh`
 *      outcome, so a network error reads as "does not exist" and creates a
 *      duplicate. Here, `prExists` returns `{ known: false, reason }` on any
 *      failure to determine existence — a failed `gh` call, unparsable
 *      output, an unexpected shape — and `openPr` REFUSES on that, rather
 *      than guessing. Not knowing is never treated as knowing there is
 *      nothing.
 *   2. `create_github_issues` searches with `gh issue list`, which defaults
 *      to OPEN issues only, so a closed issue for the same finding is
 *      silently re-filed. Here the search is `--state all`, covering open,
 *      closed and merged pull requests alike.
 *
 * **Order of operations is the safety property.** `openPr` resolves
 * `prExists` FIRST, unconditionally, and returns immediately on `refused` or
 * `exists` — before a commit or a push has happened. Nothing here pushes
 * speculatively and rolls back; the existence check gates every write that
 * follows it.
 *
 * **`prExists` has a SECOND caller besides `openPr` (final review,
 * 2026-08-16-create-fix-pr, finding I1).** `branchName` is deterministic
 * (§5, below) so that a repeat run for the same findings lands on the same
 * branch — but `created`, `push_failed` and `create_failed` all deliberately
 * keep that branch (`createFixPr.ts`'s own `KEEPS_BRANCH`), which means the
 * NEXT run's `git worktree add -b <branch>` collides before `openPr` is ever
 * reached at all. Left alone, that makes `prExists` — the entire mechanism
 * this section exists to describe — unreachable for the one case it was
 * built for: recognising a pull request this tool itself already opened.
 * `createFixPr.ts` now calls `prExists` directly when `createWorktree`
 * reports a branch collision, and maps a genuine hit to `existsOutcome`
 * below — the exact same outcome `openPr`'s own check would have produced
 * had it been reachable. A collision `prExists` cannot resolve (no `gh`, a
 * transient failure, or a branch kept by `push_failed`/`create_failed` with
 * no PR to find) falls back to reporting the worktree failure honestly,
 * unchanged from before this fix.
 *
 * **Of the eight failure paths in the design of record, one leaves remote state**: `gh
 * pr create` failing after a successful push. That is the one case where a
 * `detail` that just says "creating the PR failed" is not good enough — the
 * user is left with a branch on their own remote and nothing explaining it.
 * `create_failed`'s `detail` always names the pushed branch, so the report
 * alone is enough to open the pull request by hand. `push_failed` names the
 * branch too, for a smaller version of the same reason: the branch still
 * exists locally (in the worktree, and — because `git worktree remove` never
 * deletes the branch it was checked out on — in the main repository's own
 * refs even after the worktree is gone) even though the push itself never
 * landed.
 *
 * **`cwd` is the isolation boundary, not incidental plumbing** (the same
 * point `apply.ts` and `verify.ts` make about their own subprocess calls):
 * `git add` / `git commit` / `git push` run with `cwd: worktreePath` — that
 * is where the applied fix and the working directory actually are. `gh pr
 * list` and `gh pr create` run with `cwd: projectPath` — `gh` resolves which
 * GitHub repository (and which of the user's own local auth applies) from
 * the git remote of its working directory, and `projectPath` is the checkout
 * the user actually set that up in; the brief fixes `gh pr create`'s `cwd`
 * explicitly, and `prExists` has no `worktreePath` to give `gh pr list` even
 * if it wanted to.
 *
 * Transport is the local `gh` CLI only — no tokens, no REST, no Octokit, the
 * same as `create_github_issues`. This repository has never handled a GitHub
 * credential and does not begin here.
 *
 * **`.guardian/**` never becomes part of the commit (task-7-review.md C1).**
 * `createFixPr.ts` re-runs the group's originating scanner INSIDE the
 * worktree to verify the fix, and that scanner writes its own JSON report to
 * `<worktree>/.guardian/reports/**` (`ensureReportDir`,
 * `../tools/scanHelpers.ts`). `git add -A` would stage that report file
 * alongside — or, when the fix itself changed nothing real, INSTEAD OF —
 * whatever the fix actually touched, and `git commit` would then happily
 * commit it: a tree that contains dev-guardian's own scan output is never
 * empty, even when the fix was a no-op. Measured: a commit titled "automated
 * Semgrep fix" whose entire diff was `sast.json`. The real-change check
 * below uses an exclude pathspec for `.guardian` at any depth
 * (`EXCLUDE_GUARDIAN_DIR`), so it never sees that directory — and `git add`
 * no longer stages "everything": it stages exactly the changed paths the
 * group's `CommitScope` allows (`commitScope.ts`), and refuses, naming them,
 * when anything else changed (review of 3.6, finding 4: an install, a
 * restore's `obj/` or a test run's artifacts became part of the PR).
 *
 * **An empty diff is an explicit outcome (`no_changes`), not inferred from
 * `git commit` refusing an empty tree.** Checked directly — `git status
 * --porcelain` with that pathspec on the worktree — after the existence check
 * and before `git add`, so a fix that genuinely changed nothing never
 * reaches `git commit`, `git push` or `gh pr create` at all. Relying on
 * `git commit`'s own refusal instead would still work (it does refuse an
 * empty tree), but its message — "nothing to commit, working tree clean" —
 * sits several lines past `describeFailure`'s own "first non-blank line"
 * convention (`On branch <name>`), so the caller sees the wrong line and the
 * outcome is bucketed under `push_failed`, indistinguishable from a real
 * failure.
 */

import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withTextFile } from '../runners/argFile.js';
import { runProcess, type ProcessRunResult } from '../runners/processRunner.js';
import { gitKeysSaid, urlsSaidIn, urlSaid } from '../redaction/urlSaid.js';
import { GIT_COMMAND, gitSafetyFor, isRepositoryScope, localReceivePackCommand, parseConfigListing } from '../platform/gitSafety.js';
import type { CommitScope } from './commitScope.js';
import type { FixSource } from './types.js';

/**
 * The paths `git status --porcelain=v1 -z` names, repository-relative: each
 * record is `XY <path>`, and a rename or copy (`R`, `C`) carries its source
 * path in the next record — both are changes the commit would hold.
 */
function changedPaths(stdout: string): string[] {
  const records = stdout.split('\0');
  const out: string[] = [];
  for (let i = 0; i < records.length; i++) {
    const record = records[i] ?? '';
    if (record.length < 4) continue;
    out.push(record.slice(3));
    const x = record[0];
    if (x === 'R' || x === 'C') {
      const source = records[i + 1];
      if (source !== undefined && source.length > 0) out.push(source);
      i += 1;
    }
  }
  return [...new Set(out)];
}

/** Excludes dev-guardian's own scan-report artifacts from both staging and
 *  the "did anything real change" check — see the module comment (C1). At
 *  ANY depth: a project in a subdirectory of its repository has its re-scan
 *  reports in `<subdir>/.guardian/`, which the plain `:!.guardian` (root
 *  only) staged — measured with `git status` on both shapes. */
export const EXCLUDE_GUARDIAN_DIR = ':(exclude,glob)**/.guardian/**';

export interface PrOutcome {
  status: 'created' | 'exists' | 'refused' | 'no_changes' | 'push_failed' | 'create_failed';
  url: string | null;
  /** Always set when status !== 'created'. Names the pushed branch when one exists. */
  detail: string | null;
  /**
   * Keys of the repository's own git configuration the commit and push did
   * not apply (`platform/gitSafety.ts`) — a repository-local
   * `core.sshCommand` or credential helper among them can be why a push
   * failed. Absent when there were none.
   */
  git_config_not_applied?: string[];
}

const BRANCH_PREFIX = 'dev-guardian/fix-';

/**
 * Deterministic and namespaced (the design of record): the same set of findings always
 * produces the same branch, so a repeat run is recognisable as one instead
 * of silently piling up duplicates. The first parameter is accepted — not
 * just `key` — so a caller can pass a `FixGroup`'s three relevant fields
 * (`group.source, group.key, group.hash`) directly, but it never appears in
 * the formatted string: `key` already IS the ecosystem-or-scanner identifier
 * ('npm', 'pip', … for deps; 'semgrep' for semgrep — see `FixGroup.key`'s own
 * doc comment in `types.ts`), so folding it in again would only repeat the
 * same word `key` already carries. (Named `_source`, not `source`: unused on
 * purpose, and `noUnusedParameters` is on.)
 */
export function branchName(_source: FixSource, key: string, hash: string): string {
  return `${BRANCH_PREFIX}${key}-${hash}`;
}

/**
 * The `PrOutcome` for a branch that already has a pull request — shared
 * between `openPr`'s own existence check below and `createFixPr.ts`'s
 * handling of a worktree that could not be created because the branch
 * already exists locally (final review, 2026-08-16-create-fix-pr, finding
 * I1): both learn the same fact ("this branch already has a PR") through the
 * same `prExists` call and must report it identically, so this is the one
 * place that formats it.
 */
export function existsOutcome(branch: string): PrOutcome {
  return {
    status: 'exists',
    url: null,
    detail: `A pull request already exists for branch '${branch}'; nothing to do.`,
  };
}

/**
 * `known: false` whenever the search could not be trusted — a failed `gh`
 * call, output that did not parse as JSON, or JSON that was not the array
 * `gh pr list --json number` promises. `openPr` treats every one of those
 * the same way: refuse, never assume absence.
 */
export async function prExists(opts: {
  projectPath: string;
  branch: string;
  run?: typeof runProcess;
}): Promise<{ known: true; exists: boolean } | { known: false; reason: string }> {
  const run = opts.run ?? runProcess;
  const { projectPath, branch } = opts;

  const result = await run({
    command: 'gh',
    // `--state all`: the defect this must not repeat (module comment, point
    // 2) is a search that defaults to open-only and re-files something that
    // already exists in another state.
    args: ['pr', 'list', '--head', branch, '--state', 'all', '--json', 'number', '--limit', '5'],
    cwd: projectPath,
  });

  if (hasFailed(result)) {
    return { known: false, reason: describeFailure(result, 'gh pr list') };
  }

  let rows: unknown;
  try {
    rows = JSON.parse(result.stdout || '[]');
  } catch (e) {
    return {
      known: false,
      reason: `'gh pr list' printed output that could not be parsed as JSON: ${errorMessage(e)}`,
    };
  }
  if (!Array.isArray(rows)) {
    return { known: false, reason: "'gh pr list' returned JSON that was not an array" };
  }
  return { known: true, exists: rows.length > 0 };
}

/**
 * What `commitFix` did on the worktree's branch. `notApplied`: the keys of the
 * repository's own git configuration the `git add` and `git commit` did not
 * apply (`platform/gitSafety.ts`), raw — the caller says them by the rule.
 */
export type CommitOutcome =
  | { status: 'committed'; notApplied: string[] }
  | { status: 'no_changes' }
  /** The worktree changed beyond the scope: `extra` is every such path; nothing was staged. */
  | { status: 'refused'; extra: string[] }
  | { status: 'failed'; step: 'status' | 'add' | 'commit'; reason: string; notApplied: string[] };

/**
 * The fix, committed on the worktree's branch and nothing else: the
 * real-change check, the scope check, `git add` of exactly the changed paths
 * the scope allows and `git commit` — every git call `cwd: worktreePath`. It
 * never pushes and never runs `gh`: `openPr` does both after it, and
 * `create_fix_pr { local_branch: true }` stops here (the branch is the
 * delivery; the user merges it).
 */
export async function commitFix(opts: {
  worktreePath: string;
  title: string;
  /**
   * The commit message's body (3.22.0, the local delivery's: `buildPrBody { delivery: 'commit' }`). Without it the
   * commit is the title alone — the pull-request flow, whose body is the PR's.
   */
  body?: string;
  /** What the commit may hold (`commitScope.ts`): exactly these paths are staged. */
  scope: CommitScope;
  run?: typeof runProcess;
}): Promise<CommitOutcome> {
  const run = opts.run ?? runProcess;
  const { worktreePath, title, body, scope } = opts;

  // Explicit empty-diff check — see the module comment (C1). Excludes
  // .guardian the same way the `git add` below does, so the re-scan's own
  // report is never what makes an otherwise-unchanged tree look non-empty.
  // `git status --porcelain` needs no `--quiet`/exit-code interpretation:
  // empty stdout IS "nothing staged, nothing unstaged, nothing untracked".
  const status = await run({
    command: GIT_COMMAND,
    // No submodule is initialised in the worktree; `dirty` keeps git out of
    // one all the same (platform/gitSafety.ts). `-z`: a path is printed as
    // it is, never quoted or escaped.
    args: ['status', '--porcelain=v1', '-z', '--ignore-submodules=dirty', '--', EXCLUDE_GUARDIAN_DIR],
    cwd: worktreePath,
  });
  if (hasFailed(status)) {
    return { status: 'failed', step: 'status', reason: describeFailure(status, 'git status'), notApplied: [] };
  }
  const changed = changedPaths(status.stdout);
  if (changed.length === 0) return { status: 'no_changes' };
  // The commit is the fix and nothing else (`commitScope.ts`): anything else
  // the install, the re-scan or the project's tests left in the worktree is
  // named, and nothing is committed.
  const extra = changed.filter((path) => !scope.allows(path));
  if (extra.length > 0) return { status: 'refused', extra };

  const add = await run({
    command: GIT_COMMAND,
    // Exactly the paths checked above, each literal (no glob, no magic).
    args: ['add', '--', ...changed.map((path) => `:(literal)${path}`)],
    cwd: worktreePath,
  });
  if (hasFailed(add)) {
    return { status: 'failed', step: 'add', reason: describeFailure(add, 'git add'), notApplied: [] };
  }

  // `--no-verify`: no pre-commit or commit-msg hook. It is not enough on its
  // own — git still runs prepare-commit-msg, post-commit and
  // reference-transaction (measured) — so `runProcess` also points
  // core.hooksPath where no hook can exist (`platform/gitSafety.ts`). A body goes through a file (`argFile.ts`: a
  // multi-line or long argument is refused for a batch-file git, and runs past cmd.exe's line), and
  // `--cleanup=verbatim` keeps its `## …` headings — a repository's own `commit.cleanup=strip` would drop them.
  const commit =
    body === undefined
      ? await run({ command: GIT_COMMAND, args: ['commit', '--no-verify', '-m', title], cwd: worktreePath })
      : await withTextFile(`${title}\n\n${body}\n`, (file) =>
          run({ command: GIT_COMMAND, args: ['commit', '--no-verify', '--cleanup=verbatim', '-F', file], cwd: worktreePath }),
        );
  const notApplied = [...new Set<string>([...(add.gitNotApplied ?? []), ...(commit.gitNotApplied ?? [])])];
  if (hasFailed(commit)) {
    return { status: 'failed', step: 'commit', reason: describeFailure(commit, 'git commit'), notApplied };
  }
  return { status: 'committed', notApplied };
}

/** The paths a scope refusal names: the first five, then how many more. */
function namedPaths(extra: readonly string[]): string {
  return extra.slice(0, 5).join(', ') + (extra.length > 5 ? `, and ${extra.length - 5} more` : '');
}

/** The detail of a `commitFix` step that failed — the same words for a pull request and a local commit. */
function failedStepDetail(branch: string, failed: { step: 'status' | 'add' | 'commit'; reason: string }): string {
  switch (failed.step) {
    case 'status':
      return `Could not determine whether branch '${branch}' has real changes to commit: ${failed.reason}`;
    case 'add':
      return `Could not stage the fix on branch '${branch}': ${failed.reason}`;
    case 'commit':
      return `Could not commit the fix on branch '${branch}': ${failed.reason}`;
  }
}

/**
 * `create_fix_pr { local_branch: true }`'s per-group result: the fix
 * committed on its branch in the user's repository, never pushed.
 */
export interface LocalOutcome {
  status: 'committed' | 'no_changes' | 'refused' | 'commit_failed';
  branch: string;
  /** The branch's tip after the commit; null when nothing was committed, or the tip could not be read. */
  commit: string | null;
  /** Always set when status !== 'committed'. */
  detail: string | null;
  /** As `PrOutcome.git_config_not_applied`. Absent when there were none. */
  git_config_not_applied?: string[];
}

/**
 * `commitFix`'s outcome as the local delivery reports it. `tip` is the
 * branch's commit read after a `committed` (null when it could not be read).
 * No word of it proposes a pull request: the branch is the delivery.
 */
export function localOutcomeOf(outcome: CommitOutcome, branch: string, tip: string | null): LocalOutcome {
  const said = (keys: readonly string[]): { git_config_not_applied?: string[] } =>
    keys.length > 0 ? { git_config_not_applied: gitKeysSaid([...keys].sort()) } : {};
  switch (outcome.status) {
    case 'committed':
      return { status: 'committed', branch, commit: tip, detail: null, ...said(outcome.notApplied) };
    case 'no_changes':
      return {
        status: 'no_changes',
        branch,
        commit: null,
        detail:
          `The fix produced no changes to commit on branch '${branch}' (dev-guardian's own scan report is excluded ` +
          'from this check, so it cannot mask a no-op fix). Nothing was committed.',
      };
    case 'refused':
      return {
        status: 'refused',
        branch,
        commit: null,
        detail:
          `The worktree changed beyond the fix's own files (${namedPaths(outcome.extra)}) — left by the install, the ` +
          `re-scan or the project's tests, and not git-ignored. Nothing was committed to branch '${branch}'; ` +
          'git-ignore what they are, or make the change by hand.',
      };
    case 'failed':
      return { status: 'commit_failed', branch, commit: null, detail: failedStepDetail(branch, outcome), ...said(outcome.notApplied) };
  }
}

/**
 * Branch, commit, push, and open the pull request — in that order, stopping
 * at the first thing that does not succeed. See the module comment for why
 * the existence check runs first and unconditionally, and for the `cwd`
 * chosen at each step.
 */
export async function openPr(opts: {
  projectPath: string;
  worktreePath: string;
  branch: string;
  title: string;
  body: string;
  /** What the commit may hold (`commitScope.ts`): exactly these paths are staged. */
  scope: CommitScope;
  run?: typeof runProcess;
}): Promise<PrOutcome> {
  const run = opts.run ?? runProcess;
  const { projectPath, worktreePath, branch, title, body, scope } = opts;

  // Gated FIRST, before this function does anything else — see the module
  // comment on order of operations. Nothing below this point runs unless the
  // check came back both known and negative.
  const check = await prExists({ projectPath, branch, run });
  if (!check.known) {
    return {
      status: 'refused',
      url: null,
      detail:
        `Could not determine whether a pull request already exists for branch ` +
        `'${branch}': ${check.reason}. Refusing to push, to avoid risking a duplicate.`,
    };
  }
  if (check.exists) {
    return existsOutcome(branch);
  }

  const committed = await commitFix({ worktreePath, title, scope, run });
  if (committed.status === 'no_changes') {
    return {
      status: 'no_changes',
      url: null,
      detail:
        `The fix produced no changes to commit on branch '${branch}' (dev-guardian's own scan ` +
        `report is excluded from this check, so it cannot mask a no-op fix). No pull request was opened.`,
    };
  }
  if (committed.status === 'refused') {
    return {
      status: 'refused',
      url: null,
      detail:
        `The worktree changed beyond the fix's own files (${namedPaths(committed.extra)}) — left by the install, the re-scan or ` +
        `the project's tests, and not git-ignored. Nothing was committed or pushed for branch '${branch}'; ` +
        'git-ignore what they are, or open the pull request by hand.',
    };
  }
  const notApplied = new Set<string>(committed.notApplied);
  const withNotApplied = (outcome: PrOutcome): PrOutcome =>
    notApplied.size > 0 ? { ...outcome, git_config_not_applied: gitKeysSaid([...notApplied].sort()) } : outcome;
  if (committed.status === 'failed') {
    // Only a failed commit reports the keys: `commitFix` hands none back for
    // a failed status or add, as openPr never did before the commit ran.
    return withNotApplied({ status: 'push_failed', url: null, detail: failedStepDetail(branch, committed) });
  }

  // `--receive-pack`: the repository's own `remote.origin.receivepack` is the
  // FIRST value git finds and wins over any configuration appended after it
  // (measured), and on a local-path or ssh remote it is a command git runs —
  // only a command-line option outranks it. To a repository on this machine,
  // the receive-pack is a git started IN that repository, with git's
  // configuration variables stripped from its environment: its hooks would
  // run — so it gets the hardening on its own command line.
  const receivePack = await receivePackFor(worktreePath, run);
  if ('refused' in receivePack) {
    return withNotApplied({
      status: 'push_failed',
      url: null,
      detail: `Did not push branch '${branch}': ${receivePack.refused}. The commit exists locally on that branch; it was not pushed.`,
    });
  }
  const push = await run({
    command: GIT_COMMAND,
    args: ['push', '--no-verify', `--receive-pack=${receivePack.program}`, '-u', 'origin', branch],
    cwd: worktreePath,
  });
  for (const k of push.gitNotApplied ?? []) notApplied.add(k);
  if (hasFailed(push)) {
    return withNotApplied({
      status: 'push_failed',
      url: null,
      detail:
        `Push to origin failed for branch '${branch}': ${describeFailure(push, 'git push')}. ` +
        `The commit exists locally on that branch; it was not pushed.` +
        (notApplied.size > 0
          ? ` The repository's own git configuration was not applied for ${gitKeysSaid([...notApplied].sort()).join(', ')} ` +
            '(dev-guardian never runs a command a scanned repository configures) — set what the push needs in ' +
            'your own git configuration or environment instead.'
          : ''),
    });
  }

  // cwd: projectPath, per the brief — see the module comment. The body is
  // read from a file (`runners/argFile.ts`): it is markdown built from findings.
  const create = await withTextFile(body, (bodyFile) =>
    run({
      command: 'gh',
      args: ['pr', 'create', '--head', branch, '--title', title, '--body-file', bodyFile],
      cwd: projectPath,
    }),
  );
  if (hasFailed(create)) {
    return withNotApplied({
      status: 'create_failed',
      url: null,
      detail:
        `Branch '${branch}' was pushed to origin, but 'gh pr create' failed: ` +
        `${describeFailure(create, 'gh pr create')}. Open the pull request by hand from that branch.`,
    });
  }

  return withNotApplied({ status: 'created', url: firstUrlLine(create.stdout), detail: null });
}

/**
 * The `--receive-pack` for `git push origin`: git's own `git-receive-pack` for
 * a network remote (on its server, the server's command), and — for a
 * repository on this machine (a path, a `file://` URL) — `git -c … receive-pack`
 * with the hardening for THAT repository (`gitSafety.ts#localReceivePackCommand`).
 * Refused, and named, when origin pushes both to this machine and over the
 * network (one `--receive-pack` cannot suit both), or the destination's
 * configuration cannot be read safely. `get-url --push --all` applies
 * `pushurl`, `insteadOf` and `pushInsteadOf` — the URLs the push itself
 * will use — and runs nothing.
 */
async function receivePackFor(worktreePath: string, run: typeof runProcess): Promise<{ program: string } | { refused: string }> {
  const standard = { program: 'git-receive-pack' };
  const r = await run({ command: GIT_COMMAND, args: ['remote', 'get-url', '--push', '--all', 'origin'], cwd: worktreePath });
  if (hasFailed(r)) return standard;
  const effective = r.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '');
  const rewritten = await repositoryRewrite(worktreePath, run, effective);
  if (rewritten !== null) return { refused: rewritten };
  const local: string[] = [];
  let network = 0;
  for (const url of effective) {
    const path = localPath(worktreePath, url);
    if (path === null) network += 1;
    else local.push(path);
  }
  if (local.length === 0) return standard;
  if (network > 0) {
    return { refused: "origin pushes both to a repository on this machine and over the network, and dev-guardian hardens only the former's receive-pack" };
  }
  const safety = await gitSafetyFor(local);
  if (safety.refused !== null) return { refused: `the push destination's git configuration: ${safety.refused}` };
  const program = localReceivePackCommand(safety);
  if (program === null) return { refused: "the push destination's git configuration has a key that cannot be passed on a command line" };
  return { program };
}

/**
 * Why the push must not go where git would send it, or null: the
 * repository's OWN configuration (`url.<base>.insteadOf` /
 * `pushInsteadOf`, local or worktree scope) rewrites origin's push URL —
 * measured: `get-url --push` and the push itself go to the rewritten host,
 * which then receives the user's credentials. Git has no way to switch a
 * rewrite off from the environment, so the push is refused and the rewrite
 * named. A rewrite from the user's own configuration (`git@github.com:` for
 * `https://github.com/`, say) is theirs, and stands.
 */
async function repositoryRewrite(worktreePath: string, run: typeof runProcess, effective: readonly string[]): Promise<string | null> {
  const r = await run({
    command: GIT_COMMAND,
    args: ['config', '--show-scope', '-z', '--get-regexp', '^(url\\..+\\.(insteadof|pushinsteadof)|remote\\.origin\\.(url|pushurl))$'],
    cwd: worktreePath,
  });
  if (hasFailed(r)) return null;
  const parsed = parseConfigListing(Buffer.from(r.stdout, 'utf8'));
  if ('refused' in parsed) return parsed.refused;
  const pushurls = parsed.entries.filter((e) => e.key === 'remote.origin.pushurl' && e.value !== null).map((e) => e.value ?? '');
  const raw = pushurls.length > 0 ? pushurls : parsed.entries.filter((e) => e.key === 'remote.origin.url' && e.value !== null).map((e) => e.value ?? '');
  if (raw.length === effective.length && raw.every((u, i) => u === effective[i])) return null;
  for (const e of parsed.entries) {
    const rewrite = /^url\.(.+)\.(insteadof|pushinsteadof)$/.exec(e.key);
    if (rewrite === null || !isRepositoryScope(e.scope) || e.value === null || e.value === '') continue;
    const prefix = e.value;
    const hit = raw.find((u) => u.startsWith(prefix));
    if (hit !== undefined) {
      // Every URL said by the rule: the remote before and after the rewrite, the prefix and the base of the key.
      const said = (url: string): string => urlSaid(url, { form: 'whole' });
      const key = `url.${said(rewrite[1] ?? '')}.${rewrite[2] ?? ''}`;
      return (
        `the repository's own git configuration rewrites where origin is pushed — ${key} = ${said(prefix)} turns ${said(hit)} ` +
        `into ${effective.map(said).join(', ')} — and a push carries your credentials, so dev-guardian does not push there`
      );
    }
  }
  return null;
}

/**
 * The directory a push URL names on this machine, or null for one that
 * leaves it: `transport::address` (a remote helper), `scheme://` (http, https,
 * ssh, git) and scp-like `[user@]host:path` — a Windows drive letter (`C:/…`,
 * `C:\…`) is the one colon that does not.
 */
function localPath(worktreePath: string, url: string): string | null {
  if (/^file:\/\//i.test(url)) {
    try {
      return fileURLToPath(url);
    } catch {
      return null;
    }
  }
  if (/^[A-Za-z][A-Za-z0-9+.-]*::/.test(url) || /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(url)) return null;
  if (!/^[A-Za-z]:[\\/]/.test(url) && /^[^/\\]*:/.test(url)) return null;
  return resolve(worktreePath, url);
}

/**
 * Deletes the local branch `createWorktree` made (task-7-review.md C2).
 * `git worktree remove` deliberately never deletes the branch a worktree was
 * checked out on — confirmed by this module's own `push_failed`/
 * `create_failed` messages, which rely on exactly that so a user can find
 * the branch by hand — so once a group's outcome is one where nothing keeps
 * that branch meaningful (verification never reached `openPr`; `openPr`
 * itself refused, found a PR already `exists`ing, or found `no_changes` to
 * commit), the branch is still sitting in the project's own refs after the
 * worktree is gone. Left alone, the design of record's "a dry run leaves nothing behind
 * at all — not a branch" is violated on every dry run, AND a later call for
 * the exact same group collides on that stray branch name in `createWorktree`
 * itself, before `prExists`'s own `--state all` idempotency check is ever
 * reached — the design of record's whole idempotency mechanism, made unreachable.
 *
 * Callers decide WHEN this is safe to call (never after `created`,
 * `push_failed` or `create_failed` — see `createFixPr.ts`'s own `keepBranch`
 * logic); this function only performs the deletion, unconditionally, once
 * asked. `-D` (force), not `-d`: every case this is called for has made no
 * commit beyond HEAD on that branch (verification/apply never got as far as
 * `openPr`'s own `git add`/`commit`, or `openPr` returned before making one),
 * so there is nothing `-d`'s "is this merged" safety check could ever
 * usefully refuse, and a refusal here would just leave the exact stray branch
 * this function exists to remove.
 */
export async function deleteLocalBranch(opts: {
  projectPath: string;
  branch: string;
  run?: typeof runProcess;
}): Promise<{ deleted: boolean; warning: string | null }> {
  const run = opts.run ?? runProcess;
  const result = await run({
    command: GIT_COMMAND,
    args: ['branch', '-D', opts.branch],
    cwd: opts.projectPath,
  });
  if (hasFailed(result)) {
    return {
      deleted: false,
      warning: `could not delete local branch '${opts.branch}': ${describeFailure(result, 'git branch -D')}`,
    };
  }
  return { deleted: true, warning: null };
}

// --------------------------------------------------------------- internal

/**
 * Neither check subsumes the other — the same discipline `verify.ts`'s own
 * `hasFailed` applies to the test differential. A real `runProcess` result
 * never has `outcome === 'completed'` alongside a non-zero `exitCode` (the
 * runner itself downgrades that case to `'failed'`), but a fake supplied by
 * a test is not obliged to preserve that invariant, and neither is some
 * future runner. Checking both is what keeps this correct either way.
 */
function hasFailed(result: { outcome: string; exitCode: number | null }): boolean {
  return result.outcome !== 'completed' || result.exitCode !== 0;
}

/**
 * `git push` (like `git worktree add` — see `worktree.ts`'s own
 * `describeFailure`) routinely writes progress lines to stderr AHEAD of the
 * real reason for a failure: a rejected push commonly reads
 * "Enumerating objects…" then "! [rejected]" / "fatal: …" on separate lines.
 * `fatal:`/`error:`-prefixed lines are preferred when present; otherwise
 * this falls back to the first non-blank line of stderr, then stdout, then a
 * summary synthesised from `outcome`/`exitCode` for the case where neither
 * stream has anything at all (a process killed by `output_too_large` or
 * `timed_out` before writing).
 */
function describeFailure(result: ProcessRunResult, label: string): string {
  // The line is a program's own: a URL in it is said by the rule, not as written.
  return urlsSaidIn(
    preferredErrorLine(result.stderr) ??
      firstNonEmptyLine(result.stderr) ??
      firstNonEmptyLine(result.stdout) ??
      `${label}: ${result.outcome}${result.exitCode !== null ? ` (exit ${result.exitCode})` : ''}`,
  );
}

function preferredErrorLine(text: string): string | null {
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith('fatal:') || trimmed.startsWith('error:')) return trimmed;
  }
  return null;
}

function firstNonEmptyLine(text: string): string | null {
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length > 0) return trimmed;
  }
  return null;
}

/**
 * `gh pr create`'s own success output is the created PR's URL. Taking the
 * FIRST matching line, not the last: `gh` does not document this as stable
 * either way, and "first" is the more conservative reading if a future `gh`
 * version ever adds output ahead of the URL rather than after it.
 */
function firstUrlLine(stdout: string): string | null {
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith('https://')) return trimmed;
  }
  return null;
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
