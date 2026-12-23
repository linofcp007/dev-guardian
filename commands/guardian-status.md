---
description: "One-page project health — latest scans, deltas, baseline, expiring suppressions."
argument-hint: "[focus for the interpretation, e.g. only security]"
---

Show the **current health** of the project in one screen. The CLI screen is read-only — no scan runs, no mutation, no network request; its MCP fallback below is not (`risk_score`). Respond in the user's language (EN/PT/ES).

Run `node "${CLAUDE_PLUGIN_ROOT}/cli/dev-guardian.mjs" status --project .` and show its output **verbatim** — that one screen is the deterministic source of truth (a single query pass over `.guardian/guardian.db`), not improvised here. It already covers:

1. **Latest scan** — when, what type, how long it took.
2. **Risk score and band**, carrying a coverage caveat whenever the scan behind it was partial.
3. **Open findings and CVEs**, by severity.
4. **Both deltas** — since the previous scan of the same type, and since the active baseline. Either shows as an explicit "none" when there's nothing to compare against, never as a zero.
   A **LAST GATE** line follows when `dev-guardian scan` ran on this machine: its verdict, when, on which commit, and how many findings the committed `.guardian/baseline.json` accepts. That gate keeps no history, so it is in none of the numbers above; "no baseline set" means the scan history's own (`set_baseline`), not that file.
5. **Hotspots** — up to 3 files, ranked by finding count, not severity.
6. **Missing scanners**, and what that leaves out of the numbers — shown only when coverage is partial.
7. **Suppressions** — active count, and anything expiring within 7 days.

`status` always exits `0` once it renders — including over a project full of criticals, or one that's never been scanned, in which case it names the command that fills the page (`/guardian-scan`) instead of showing empty numbers. It reports; it does not gate. The only non-zero exit is `3`, on a usage error.

Add, on top of that verbatim output:

- **Guardrails** — call `health_status { project_path: "<project>" }`. When `hooks_warning` is not null, show it before anything else: no dev-guardian hook started in this session, so commands and writes are not being assessed — say what it tells the user to check. When `storage_warning` is not null, show it too, with the command it names for the user to run. When `selftest_warning` is not null, show it as well: a scanner read its canary and reported nothing, so 0 findings from it prove nothing on this machine. When `selftest.state` is `never_run` or `stale`, say so in one line with `selftest.command`.
- **Interpretation** — which hotspot to fix first, whether the deltas are trending the right way, how much less a "looks clean" read is worth when a scanner is missing.
- **Understanding gate** — read `.guardian/last-grill.md` (written by `guardian-grill`) directly; it's a file, not something `status` reports. Show its latest verdict 🟢 / 🟡 / 🔴 with scope and gap count — missing, or older than the current diff, show ⚪ "not run for current changes". A full gate needs both code metrics *and* understanding.

If the CLI cannot run here (it needs Node.js >= 22.13 and says so), read the same database through the MCP tools instead — not read-only: `risk_score { project_path: "<project>" }`, for the score, band and `coverage_caveat`, asks CISA KEV and FIRST EPSS about this project's CVEs (at most once a day each while both answer — per CVE, and for the KEV catalog; a failed fetch asks again on the next call; `GUARDIAN_OFFLINE=1` skips it) and caches their answers; `diff_scans { project_path: "<project>" }` for the latest delta and `diff_scans { project_path: "<project>", from: "baseline" }` for the delta since the baseline; `health_status { project_path: "<project>" }` for this project's last scan and the server state. Say that this is the fallback — the CLI screen is the canonical one. Read what those results say about their own trustworthiness before the numbers: `risk_score`'s `suppressed_count` and `diff_scans`' `summary.suppressed` (findings an active suppression took out — a mass suppression is not a clean project), `health_status`'s `suppressions.all_projects` (suppressions with no project, which apply to every project) and `storage.future_dated_scans_ignored`. A non-null `health_status.storage_warning` means the project's database is not being used (one dev-guardian did not create at this path, such as a copy): show it, and give the user the `db adopt` command it names to run themselves in a terminal — never run it for them.

For the full page — filterable and sortable, everything this screen has no room for — point at `node "${CLAUDE_PLUGIN_ROOT}/cli/dev-guardian.mjs" dashboard --project .` (a self-contained HTML page, no network). Both render the same snapshot, so they never disagree, and both are a picture of the **last scan**, not a live view: a new scan means re-running the command to see it.

Filter hint for the interpretation above (optional, e.g. "only security", "only deps") — `status` itself takes no filter flag: $ARGUMENTS
