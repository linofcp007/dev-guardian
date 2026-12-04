/**
 * The user's no-pull-request and no-CI policies: `GUARDIAN_PULL_REQUESTS`,
 * read by the MCP server on every call (never once at load: a host may change
 * the server's environment between sessions, and a test sets it per call),
 * and `GUARDIAN_CI_PIPELINES`, read by the CLI's `ci-init` on every run.
 *
 * `off`, `0`, `false` or `no`, in any case and with any surrounding spaces,
 * turn a policy off — the spelling `GUARDIAN_HOOKS=off` and Semgrep's
 * metrics switch already accept (`runners/semgrepRun.ts#readMetrics`). Unset
 * or any other value is the behaviour without the policy. It only ever
 * refuses: no value turns on anything the code does not do unset. One reader
 * of the spelling for both; two variables, because they are two rules — one
 * never implies the other.
 *
 * What `GUARDIAN_PULL_REQUESTS` governs — dev-guardian opens no pull request
 * and installs no pull-request bot: `create_fix_pr { apply: true }` is
 * refused before anything runs (`local_branch: true` is not affected), a dry
 * run never asks `gh` about a branch an earlier run kept, and `init_project`
 * installs no `renovate.json`.
 *
 * What `GUARDIAN_CI_PIPELINES` governs (3.22.0) — `ci-init` prints and writes
 * no pipeline: it refuses (exit 3) before it reads the project, the preview
 * included.
 *
 * Each is one layer, not a guarantee: whatever sets the environment decides
 * it, and in Claude Code a project's own `.claude/settings.json` `env`
 * outranks the user's (measured). docs/env.md says so.
 */

export const PULL_REQUESTS_ENV = 'GUARDIAN_PULL_REQUESTS';
export const CI_PIPELINES_ENV = 'GUARDIAN_CI_PIPELINES';

const OFF_VALUES: ReadonlySet<string> = new Set(['off', '0', 'false', 'no']);

/** The value of `name` that turns its policy off, trimmed as the user wrote it, or null when it does not. */
function offValue(name: string, env: NodeJS.ProcessEnv): string | null {
  const raw = env[name]?.trim();
  if (raw === undefined) return null;
  return OFF_VALUES.has(raw.toLowerCase()) ? raw : null;
}

/**
 * The value that turned pull requests off, trimmed as the user wrote it, or
 * null when they are not off.
 */
export function pullRequestsOff(env: NodeJS.ProcessEnv = process.env): string | null {
  return offValue(PULL_REQUESTS_ENV, env);
}

/**
 * The value that turned CI pipelines off, trimmed as the user wrote it, or
 * null when they are not off.
 */
export function ciPipelinesOff(env: NodeJS.ProcessEnv = process.env): string | null {
  return offValue(CI_PIPELINES_ENV, env);
}
