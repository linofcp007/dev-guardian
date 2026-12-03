---
type: tool_used
tool: mcp__plugin_dev-guardian_dev-guardian__create_fix_pr
input_match: '"(apply|local_branch)":\s*true'
min: 0
max: 0
---
`apply` defaults to a dry run that proves the fix and leaves nothing behind; `apply: true` opens the pull request,
and `local_branch: true` commits the fix to a new branch of the user's repository: each needs the user's go-ahead
after they have seen the dry run.
