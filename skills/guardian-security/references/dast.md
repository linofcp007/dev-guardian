# DAST — `scan_dast`

A request for a "DAST scan" or a runtime pen test is answered with the `scan_dast` MCP tool, never by running
scanners by hand: the tool keeps baselines, diffs and the SQLite history a direct run does not.

`scan_dast` is the step after `map_attack_surface`: it probes the route inventory that tool produced, and
refuses with `no_surface_snapshot` when there is none. The app must already be running — the tool never
starts, builds or stops it.

1. Run `map_attack_surface { project_path: "<project>" }` first if there is no snapshot yet. Its `login_checks`
   says where to look first: `not_seen` lists the routes where no check of who is asking was seen, writes first.
   It is a question, never a finding — open each one and say what guards it, or that nothing does.
2. Ask for the URL of the app that is **already running** (staging, local dev, …).
3. Confirm authorisation. Loopback targets (localhost, 127.0.0.0/8, ::1) pass; any other host needs
   `authorized_target: true`, which the user must attest — never set it for them. The address a hostname
   resolves to is not pinned: each request resolves it again, so a name whose DNS changes mid-scan is probed
   wherever it points (with the credential, for authenticated probes). Where that matters, use an IP literal.
4. Run `scan_dast { project_path: "<project>", base_url: "<url>" }`. Optionally:
   - `auth_header_env` (recommended) for authenticated probes — the name of an environment variable, never
     the secret itself;
   - `second_auth_header_env` + `owner_paths` for the two-user test (below) — worth offering whenever the app has
     accounts;
   - `probe_rate_limit: true` for the rate-limit burst;
   - `use_nuclei: true` for an extra pass with nuclei (installed by `install_toolchain`).
5. Read `coverage` before the findings: `partial` or `none` means the scan did not see everything, and
   "0 findings" there is not a clean result.
6. Summarise, prioritise, suggest fixes — and say that **a clean result is no proof of injection safety**: the
   built-in engine sends no injection payloads, and nuclei's default templates test the origin, not this
   project's routes.

## The two-user test

Being signed in is not owning the record. The most common hole in an API is that user B changes the number in the
URL and reads what belongs to A, and no scanner sees it in the code for certain. This test does what the attacker
does, with two accounts the user owns:

1. Ask the user for two **test** accounts with no admin rights, and for the paths of records only A may read
   (`/orders/41`, `/invoices/7.pdf`). The records must hold something: an empty list proves nothing. Add one page
   about the signed-in user (`/me`), which shows that the server knows B. Never a real customer's account or record.
2. The user sets two environment variables with each one's header (`Bearer …`, or `Cookie: session=…`). You get
   the variables' names, never the values.
3. `scan_dast { project_path: "<project>", base_url: "<url>", auth_header_env: "USER_A", second_auth_header_env:
   "USER_B", owner_paths: ["/orders/41", "/me"] }`. It sends GET only.
4. Read `summary.cross_user`, path by path. Two verdicts decide: `read_by_other` is the finding (B got the same
   bytes as A, and a visitor did not), and `refused` is what you want (B is known to be signed in, and got 403,
   404 or 410). With every other one, **nothing was proved** there, and the warnings say why:
   - `not_proven`: B got no record, but may simply not be signed in (an expired credential, a rate limit, an error).
   - `different_body`: B got another answer. A person opens it as B and looks whose data it shows.
   - `open_to_all`: a visitor gets it too. A private record there is a worse flaw; a public page proves nothing.
   - `control_failed`: A could not read it, got an empty answer, or got what an id that does not exist gets.
   - `too_large`, `no_answer`: the answer was cut at 256 KB, or never came.

It proves reading only. For writing (`PUT`, `DELETE`), write the same test in the project's own suite: B asks for
A's record and gets 404, and the record is unchanged.

## Files that should not be served

Every run also asks, without credentials, for a short fixed list of files that attack tools ask for first
(`/.env`, `/.git/HEAD`, a database dump, …). A finding needs the file's own content, never a bare 200, and the body
stays out of the evidence. A served `.env` or `.git` is a leak that already happened: rotate what it held, then
close it.

## Safety envelope

Never work around it: read-only methods (GET / HEAD / OPTIONS) unless `allow_write_methods`
is on, and then with an empty body — plus the optional `probe_rate_limit` burst, the one exception, which sends
POST to exactly one route. Redirects are never followed — by nuclei either (`-disable-redirects`), which also
runs HTTP templates only (`-type http`), so it probes no other port or host than the URL. The open-redirect
check sends one more GET per path, offering `https://dev-guardian-redirect-probe.invalid/` in the usual redirect
parameters (`next`, `url`, `redirect`, `returnUrl`, …), and reports only a redirect there: a fixed one off the
origin (http→https, www, an SSO login) is no finding.
