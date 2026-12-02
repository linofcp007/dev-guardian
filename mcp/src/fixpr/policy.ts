/**
 * The user's no-pull-request policy: `GUARDIAN_PULL_REQUESTS`, read by the
 * MCP server on every call (never once at load: a host may change the
 * server's environment between sessions, and a test sets it per call).
 *
 * `off`, `0`, `false` or `no`, in any case and with any surrounding spaces,
 * turn pull requests off — the spelling `GUARDIAN_HOOKS=off` and Semgrep's
 * metrics switch already accept (`runners/semgrepRun.ts#readMetrics`). Unset
 * or any other value is the behaviour without the policy. It only ever
 * refuses: no value turns on anything the code does not do unset.
 *
 * What it governs — dev-guardian opens no pull request and installs no
 * pull-request bot: `create_fix_pr { apply: true }` is refused before
 * anything runs (`local_branch: true` is not affected), a dry run never asks
 * `gh` about a branch an earlier run kept, and `init_project` installs no
 * `renovate.json`.
 *
 * It is one layer, not a guarantee: whatever sets the server's environment
 * decides it, and in Claude Code a project's own `.claude/settings.json` `env`
 * outranks the user's (measured). docs/env.md says so.
 */

export const PULL_REQUESTS_ENV = 'GUARDIAN_PULL_REQUESTS';

const OFF_VALUES: ReadonlySet<string> = new Set(['off', '0', 'false', 'no']);

/**
 * The value that turned pull requests off, trimmed as the user wrote it, or
 * null when they are not off.
 */
export function pullRequestsOff(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env[PULL_REQUESTS_ENV]?.trim();
  if (raw === undefined || raw === '') return null;
  return OFF_VALUES.has(raw.toLowerCase()) ? raw : null;
}
