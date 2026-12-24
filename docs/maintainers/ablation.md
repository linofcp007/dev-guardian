# Ablating a Semgrep rule pack

> Maintainer notes, moved from `CLAUDE.md` (the index). Not loaded into sessions: read this file before you
> change its area.

## Ablating a Semgrep rule pack (`npm run ablate`)

```bash
cd mcp
npm run ablate -- all                          # every registered pack
npm run ablate -- bugfix-js                    # one pack
npm run ablate -- bugfix-java --filter=optional-get # one rule, while iterating
npm run ablate -- bugfix-js --list             # enumerate clauses, no scanning
npm run ablate -- routes                       # the 73-rule route pack, ~73 min
```

Semgrep is found via `--semgrep=<path>`, then `GUARDIAN_SEMGREP`, then `PATH`.
Code lives in [`mcp/test/ablate/`](../../mcp/test/ablate/) — under `test/` because
it is developer tooling that must never reach `dist/`, and because
`tsconfig.test.json` already type-checks that tree at full strictness. It is
**not** a vitest test (`vitest.config.ts` only collects `*.test.ts`): a full
run is tens of minutes, and the report is the product. Its pure half — clause
enumeration and removal, the report's coverage arithmetic, and axis 3's
comparison and noise floor — *is* unit-tested, in
[`mcp/test/ablate/clauses.test.ts`](../../mcp/test/ablate/clauses.test.ts),
[`mcp/test/ablate/report.test.ts`](../../mcp/test/ablate/report.test.ts) and
[`mcp/test/ablate/axis3.test.ts`](../../mcp/test/ablate/axis3.test.ts).

**What it is for.** Six exclusion clauses that did nothing at all have shipped
across the rule-pack series. Every one was written by someone sure it was
needed, and found only when somebody deleted it and watched nothing change.
The harness deletes one clause at a time, re-runs the pack, and reports three
verdicts — all three, because each axis was added after a defect escaped the
previous ones. A fourth, **axis 0**, is a property of the *rule* rather than of
a clause, and is the only one that reaches a rule with no clauses at all:

0. **fires on `hits/`** — the rule produces at least one baseline finding in
   the fixture directory built to hold the bugs it is for. A rule that matches
   nothing is the sixth silent-failure mode: in C#, `foreach ($T $X in $C)`
   found **0 of 5** real bugs where `foreach (var $X in $C)` found all five,
   with `paths.scanned` healthy, zero errors and every gate green. A rule
   ported by textual analogy finds nothing and nothing complains. It costs no
   extra scan — the baseline fixture scan is already there — and it applies to
   every rule in the pack, not only the clauseless ones.
1. **live** — removing the clause changes the result somewhere.
2. **keeps true positives** — removing it must not *reveal* findings in
   `hits/`. `pattern-not-inside` excludes the whole node it matched, so a
   guard written for an `if` also swallowed the `else` arm, where the bug was.
3. **no rise in the real-code count** — scan a corpus nobody wrote as a
   fixture (`mcp/src`, for the JS/TS pack) and compare **the ablated rule's
   own findings, on the files every scan finished**. If removing the clause
   *lowers* that count, the clause was adding those findings. This is the axis
   that caught `unchecked-match` going 0 → 13 false positives on our own
   TypeScript; axes 1 and 2 both passed, because "live" and "keeps true
   positives" are both true of a clause that only *adds* false positives.
   Both scopings in that first sentence were bought with a defect — see
   "Axis 3 compares one rule" below, and do not widen them back.

**Read the coverage line, not the axis fractions.** Axes 1–3 are properties of
a **clause**, so a rule with no ablatable clause has no verdict on any of them.
Two shapes have none: a bare `pattern:` (or `pattern-regex:`) with no
`patterns:` group and no `pattern-either:`, and a `patterns:` group holding
nothing but positive terms. **42 of the 205 rules** across the seventeen packs are
one of those — 36 bare and 6 positive-only — and they used to appear
**nowhere** in the report: not in the clause list, not under `skipped`. So
`44/44 live, 0 DEAD` read as "the pack was checked" when it covered 10 rules of
11. The capability was never missing — there is genuinely nothing to ablate.
The *reporting* was dishonest, in exactly the way axis 3 refuses to be when it
prints `N/A`.

| pack | rules | with ablatable clauses | with none |
| --- | --- | --- | --- |
| `bugfix-js` | 13 | 12 | 1 |
| `bugfix-py` | 10 | 10 | 0 |
| `bugfix-go` | 9 | 8 | 1 |
| `bugfix-java` | 7 | 7 | 0 |
| `bugfix-cs` | 11 | 10 | 1 |
| `bugfix-php` | 6 | 6 | 0 |
| `bugfix-rs` | 1 | 1 | 0 |
| `base` | 13 | 7 | 6 |
| `routes` | 73 | 53 | 20 |
| `rgpd` | 8 | 8 | 0 |
| `llm` | 9 | 8 | 1 |
| `web-js` | 3 | 3 | 0 |
| `client-trust` | 4 | 4 | 0 |
| `server-abuse` | 22 | 22 | 0 |
| `mobile` | 14 | 2 | 12 |
| `wordpress` | 1 | 1 | 0 |
| `workflows` | 1 | 1 | 0 |

The same numbers, rule by rule, are in [`docs/rule-packs.md`](../../docs/rule-packs.md),
which `npm run build` generates; `mcp/test/docs/docs.test.ts` fails when this
table or the totals above stop matching the pack files.

The report therefore leads with a coverage line naming both halves —
`44 clause(s) across 10 of 11 rules; 1 rule(s) have no ablatable clauses (axis
0 only)` — lists **every** rule under `RULE COVERAGE` with its clause count and
its `hits/` count, and names each clauseless rule with the reason it has none.
`npm run ablate -- <pack> --list` does the same without scanning.

**`DEAD` never means "safe to delete" on its own.** Three different situations
produce it, and they have different fixes:

- the clause really is inert — six of those have shipped here;
- the clause works, but the **fixture that would prove it** does not exist. All
  four `bugfix-js` DEAD verdicts from the first run were this: probed by hand,
  each one did exactly its job on a shape no fixture carried. The fix is a
  fixture, not a deletion, and the same call was made for nine Java clauses;
- the clause is **mutually redundant with a sibling** in the same rule. Each
  half alone reads DEAD; removing both is a regression. `type-assert-no-ok`
  and `err-discarded` have both shipped that pair. The harness re-ablates
  same-rule DEAD clauses **in pairs** and reports `MOVES` when it finds one,
  but it only pairs clauses that were already DEAD, so a redundant pair whose
  halves are individually live is still invisible.

Probe the shape by hand before deleting anything.

Axes 2 and 3 are attributions, not proofs, and both flag more than the defect
they were built for. Axis 2 fires whenever a `hits/` fixture deliberately
carries the excluded near-miss beside the bug — the `real_bugs` files do, and
annotate it. Axis 3 fires for any clause whose removal makes its own rule match
less, which includes a *working* positive branch. Read the lines it prints —
they now all carry the ablated rule's id, so a line that names another rule is
a harness bug rather than a finding.

Axis 3 needs a real-code corpus in a language the pack matches, so it is a
property of the invocation — registered per pack in
[`mcp/test/ablate/packs.ts`](../../mcp/test/ablate/packs.ts), overridable with
`--real-code=<dir>` / `--no-real-code`, and reported as `N/A` (never silently
skipped) where none exists. **Every pack but `base` has one.** `bugfix-js` and
`routes` use this repo's `mcp/src`; `rgpd` reads `GUARDIAN_RGPD_SRC` and falls
back to `mcp/src`; the other twelve read a path from an environment variable,
because the corpus cannot live in this tree — `GUARDIAN_RUST_SRC`,
`GUARDIAN_CS_SRC`, `GUARDIAN_JAVA_SRC`, `GUARDIAN_PY_SRC`, `GUARDIAN_GO_SRC`,
`GUARDIAN_PHP_SRC`, `GUARDIAN_LLM_SRC`, `GUARDIAN_WEBJS_SRC`,
`GUARDIAN_CLIENT_TRUST_SRC`, `GUARDIAN_SERVER_ABUSE_SRC`,
`GUARDIAN_MOBILE_SRC`, `GUARDIAN_WORKFLOWS_SRC`; unset means `N/A`, set-but-missing **throws**. `base` has
no real-code corpus registered and always prints `N/A` for axis 3. `rgpd` finds
nothing in `mcp/src`, so its axis 3 is vacuous there (its header records the
precision evidence it does have). Measured with the corpora below:

| pack | corpus | files | baseline findings | axis-3 flags |
| --- | --- | ---: | ---: | ---: |
| `bugfix-js` | this repo's `mcp/src` | 419 | 76 | 3, all working positive branches or a regex inside an exclusion |
| `bugfix-py` | CPython 3.15.2 `Lib/` | 760 | 704 | 16: 13 working positive branches, 3 a regex inside an exclusion |
| `bugfix-go` | Go 1.27.3 `src/` | 5084 | 3709 (3513 comparable) | 4, all working positive branches; 2 clauses ERROR (below) |
| `bugfix-php` | WordPress core | 1512 | 40 | 8 |
| `bugfix-cs` | `dotnet/runtime` | 11800 | ~790 | 10 |
| `bugfix-java` | OpenJDK + Spring | 17347 | — | 5 |
| `bugfix-rs` | Rust stdlib | 1201 | 0 | 0 |
| `llm` | 29 LLM applications (a tree of their source) | 1914 | 235 (226 comparable) | 14, none a noise-adding clause |
| `web-js` | uptime-kuma, actual and outline (Node apps) | 4933 | 15 (14 comparable) | 3, all working positive branches |
| `wordpress` | WooCommerce 11.2.1, wp-statistics 13.0.7, Contact Form 7 6.2.3 | 4176 | 7 (5 comparable) | 0 |
| `client-trust` | three Next.js + Supabase + Stripe starters (`vercel/nextjs-subscription-payments` `bdd0813`, `KolbySisk/next-supabase-stripe-starter` `9839fd4`, `Razikus/supabase-nextjs-template` `d519bf1`) | 193 | 0 | 0 (vacuous: nothing to compare; a hand probe removing `constructEvent` from both real webhooks fires the rule on both) |
| `server-abuse` | ten web applications, `--depth 1` (the pack header names each with its commit) | 9078 | 1, true | not run (below) |
| `mobile` | Nextcloud Android 35.0.1 and iOS 35.2.1, Gotify Android 2.10.1, Syncthing Android 1.28.1 | 1403 | 20 | 0 |
| `workflows` | the `.github` folders of ten repositories, `--depth 1` (below) | 588 | 1, true | not run (below) |

**`workflows`, 3.28.0** (Semgrep 1.189.0). The `.github` folders of pytorch (9361c9a), home-assistant/core (405d451),
grafana (377c1a8), ingress-nginx (dbb11b9), neovim (7ed629d), rust (ad3c416), next.js (f4e2a014), airflow (db20b4d),
deno (6f5e8eb) and supabase (2bf7139): 588 workflows and actions, one finding, true (`curl … | sh` in next.js's
`build_and_deploy.yml`), the same one the registry's rule gives. A `grep` for the shapes found one more line, inside a
comment. So the corpus says the rule is quiet, not that it finds much: these repositories pin their tools.

**`server-abuse`, 3.25.0** (Semgrep 1.182.0). Written against the 104 public XBOW challenges, the odd-numbered ones
only; the even ones were held out and scored once the rules stood. Counted as "a finding with the CWE of one of the
challenge's tags", over the registry, the other packs and Bandit, before and after: 37 → 58 of 81 (odd), 35 → 46 of 84
(held out), 72 → 104 of 165 in all. The held-out half is the honest figure, and it says a flaw was named, not that the
finding is enough to exploit it. What code reading hardly sees stays low — someone else's record 4 of 15, business
logic 1 of 7 — which is why `scan_dast` has the two-user test. On ten real applications (9078 files): one finding, true.
Axes 0 to 2 were run, a rule at a time with `--filter`: 22/22 rules fire, 191/191 clauses live (of 200: 6 are duplicates
of another clause and 3 not ablatable in isolation), 4 axis-2 flags, each a name or value `metavariable-regex` doing its
work. The first run read 63 clauses DEAD: 60 were fixtures not yet written; `flask.escape` and `cgi.escape` (gone from
their libraries) and a typed-parameter branch the untyped one already covers were deleted. Axis 3 was not run: with one
finding on the corpus it is near vacuous, and the corpus was read for false alarms by hand instead.

An independent review then wrote correct code in the shapes these rules read, and 39 of its lines were accused: label and
type dictionaries, a role changed behind a guard, a body parsed into `req.body` first, a session filled by a sign-in
helper, a prefilled login form. The rules were narrowed until 2 were left (a session id cast from the form, arguably
a true finding, and the record question), with the 63 findings of the challenges and the one of the real applications
unchanged. Those shapes are `misses/reviewed*`; what a narrowing could have silenced is `hits/accounts.*`. The ablation
of the narrowed rules read 12 more clauses DEAD. Seven lacked a fixture. Four were deleted: the `async` twin of a pattern
and the `await` twin of another, which Semgrep already matches (the first one's sibling was the twelfth), and "the account
name must be a literal" in Python and in Node, which changed nothing on the challenges or the applications and hid
`{ username, password: 'changeme' }`.

**A `--filter` that matches nothing passes.** The first run of that ablation passed the ids with a trailing space: 0
clauses to ablate, exit 0 for every rule. Read "clauses N to ablate" before the exit code.

**`client-trust`, 3.8.0** (Semgrep 1.182.0). The first run of the new pack, 50 clauses, read 16 DEAD: fifteen were
fixtures not yet written (Express, function and arrow handlers in each `switch` / `if` shape, `constructEventAsync`, an
`env` that is not SvelteKit's, a job queue whose names look like payment events) and one a mutually redundant pair —
`'use client';` and `"use client";`, each DEAD and MOVES together: Semgrep normalises a string literal's quote, so
one branch was deleted and a double-quoted fixture keeps it honest. With the fixtures, 48 clauses: axis 0 4/4, axis 1
48/48 live, axis 2 46/48 (the name `metavariable-regex`, without which the public names the hits carry beside their
bugs fire, and the route `pattern-not-inside`, without which an arrow inside `app.post` is reported twice — both the
guard working), axis 3 48/48 and vacuous (0 findings on the corpus, noise floor 0). The second run was cut at clause
43 by an edit of the pack's header comment; the parsed-body rule's clauses were re-run on their own
(`--filter=client-webhook-parsed-body`).

Review round 1 of the same release made `client-webhook-unverified` read only an HTTP request handler whose event
comes from its own request (it fired on dispatchers, reducers and socket handlers) and ended the secret names on a
secret group. The two rules were re-ablated with `--filter`: the webhook rule 22/22 live after one more redundant pair
— a route's arrow and its `function (req, res)` are one lambda to Semgrep (MOVES), one branch kept — and three decoys
(an exported arrow that is no route, `JSON.parse` of text that is not the request's, a field that is not the type),
axis 2 21/22 (the function-name guard that keeps dispatchers out); the env-name rule 9/9 live, axis 2 8/9. The pack
holds 53 clauses now.

Review round 2: a gateway re-fetch (`stripe.events.retrieve`) silences the webhook rule, a route callback counts only
on `post|put|patch|all`, SvelteKit's `{ request }` handlers are read, and `verif` silences only a call or a `verify…`
name. A SvelteKit branch of its own read DEAD — its handlers already match the function and const shapes, with
`request.json()` read by name — and was removed. `--filter=client-webhook-unverified`: 24/24 live, axis 2 23/24 (the
function-name guard), axis 3 vacuous; 55 clauses in the pack.

Review round 3: the re-fetch exclusion is only a case-sensitive `.events.retrieve(` (the case-insensitive
`events.(retrieve|get)` silenced unverified webhooks that read the app's own `db.events.get`, a KV `env.EVENTS.get` or a
calendar API), the exclusion reads code only — a word after a `//` on its line, or on a ` * ` line, no longer counts,
and `\K` starts the match at the word so a verifier on an indented route's first line still silences it — and three
route shapes were added: Hono's `app.on('POST', …)`, an upper-case `router.POST`, and `app.use` on a path that names a
webhook. Semgrep's `metavariable-regex` is anchored at the start of the bound text, quote included: the two new
regexes begin with `.*`. `--filter=client-webhook-unverified`: 28/28 live, axis 2 27/28 (the function-name guard),
axis 3 vacuous; 59 clauses in the pack.

Review round 4: the code-only reading stopped at the first `/*` of a line, inside a string too, and skipped a line
starting with `*/`, so a verified handler fired (`express.raw({ type: '*/*' })`, a `'/webhooks/*'` route, a
`/* raw body */` before `constructEvent`). Strings and closed `/* … */` are now units the reading skips whole; only a
line starting with `*` (not `*/`) or with an unclosed `/*` is comment. The ablation harness sees the
`pattern-not-regex` as one clause, so each part of the expression was undone by hand instead (a closed comment as a
unit, a string as a unit, the word inside a string, an open `/*` mid-line, a `*/` line, an open `/*` at a line's
start): each turns `clientTrustPack.test.ts` red; a `(?<=:)//` unit for a URL outside a string turned nothing red and
was dropped. Re-ablated: 28/28 live, axis 2 27/28, axis 3 vacuous.

The `bugfix-js`, `bugfix-py`, `bugfix-go` and `mobile` rows were re-measured
in review 3.7.0 (Semgrep 1.182.0) to put the five rule changes of 3.6.1 on
code nobody wrote as a fixture; the rows they replace did not record a
version, so their counts (190 files and 45 findings, CPython 5803 and 1078, Go
6515 and 3101) are not comparable with these. The corpora: `go1.27.3.src.tar.gz`
from go.dev/dl (sha256 `6e7749035cf3…`, as published) with `GUARDIAN_GO_SRC` at
`go/src`; `Python-3.15.2.tgz` from python.org (sha256 `f74e1db0eabd…`) with
`GUARDIAN_PY_SRC` at `Lib`; and for `GUARDIAN_MOBILE_SRC` one directory holding
shallow clones of `nextcloud/android` `stable-35.0.1` (`e6a4ade5`),
`nextcloud/ios` `35.2.1` (`faf96179`), `gotify/android` `v2.10.1` (`211682fd`)
and `syncthing/syncthing-android` `1.28.1` (`64d2b8e3`). The last two were
chosen because they hold an accept-all hostname-verifier lambda each, the shape
3.6.1 widened that rule to; a corpus picked for the change it measures is
evidence of recall, not of precision. The file counts are what Semgrep scans,
not what the tree holds: its default ignore list skips `test/`, `tests/`,
`vendor/` and `*_test.go` (but not Go's `testdata/`, 1142 of the 5084), which
is why CPython's `Lib/` scans 760 of its 2060 `.py` files.

Two of the five rules have nothing to measure on their registered corpus —
CPython holds no Django queryset and `mcp/src` no un-awaited repository call —
so each was also scanned, by hand and with both versions of the pack, on a tree
of its own kind: Zulip 12.3 (`b3198225`) and Saleor 3.23.44 (`b2587a12`) for
the Django rule, Outline v1.12.0 (`09f11188`) and Uptime Kuma 2.5.8
(`0bd417b9`) for the Node one. Neither is registered; `--real-code=<dir>` is how
to repeat it. Rule by rule, v3.6.0 → v3.6.1 → after this review:

| rule (pack) | corpus | findings | what the hand-check found |
| --- | --- | --- | --- |
| `lock-without-defer` (`bugfix-go`) | Go 1.27.3 | 102 → 39 → 20 | 3.6.1 dropped 75 spans in 52 functions, every one the early-unlock idiom, no true positive among them (16 relock first, all with the return between the Unlock and the Lock). Half of the 39 were the same idiom deferred — `defer mu.Unlock()` before the return — now excluded, with two closure branches so that the goker `grpc3017` true positive the defer exclusion alone swallowed comes back. Of the 20: 5 true, 2 deliberate lock handoffs, 13 a closure's return (a documented gap) |
| `floating-mutation` (`bugfix-js`) | `mcp/src` | 0 → 0 → 0 | vacuous |
| | Outline + Uptime Kuma (2694 files) | 2 → 6 → 2 | all six false. The leading `.*` added an IndexedDB `objectStore.delete`, a promise pushed into an array a later `Promise.all` awaits, and two calls inside `await expect(…)`; the two from before were the same IndexedDB and array shapes. The array and assertion shapes have one exclusion each now; the two left are IndexedDB's, which return an IDBRequest and not a promise — documented |
| `queryset-n-plus-one` (`bugfix-py`) | CPython 3.15.2 | 0 → 0 → 0 | vacuous |
| | Zulip + Saleor (4563 files) | 21 → 21 → 21 | no `.year`, `.url`, `.size`… chain in either; of the 21, 18 are real foreign-key traversals in a loop (most in data migrations) and 3 the same field-value class through third-party fields (`phone.raw_input`, `country.code`, `flags.mask`), which the list does not name |
| `hostname-verifier-accepts-all` (`mobile`) | the mobile corpus | 0 → 2 → 2 | both true: Gotify's `builder.hostnameVerifier { _, _ -> true }` behind its "disable SSL validation" setting, Syncthing's `setHostnameVerifier((hostname, session) -> true)` beside a trust manager pinned to the local instance's certificate |
| `py-yaml-load` (`base`) | none (axis 3 N/A) | — | the harness read two of the four new BaseLoader exclusions DEAD for want of a fixture; each has a near-miss line now and all eleven clauses read live |

The harness runs that go with it: `bugfix-js` 52 clauses live, 3 axis-2 and 3
axis-3 flags, none in `floating-mutation` (all 17 of its clauses pass, axis 3
vacuous on `mcp/src`); `bugfix-py` 82 live, 4 axis-2, 16 axis-3, none in
`queryset-n-plus-one`; `mobile` 2 of 2 clean; `base` 46 live, the 2 axis-2
flags its `wp-unescaped-output` fixtures carry beside the bug on purpose;
`bugfix-go` 49 of 51 live and 0 DEAD, noise floor 0 on all five. The lock
rule's axis-2 flags (three) are the excluded near-miss each `hits/` file holds
beside its bug, and Semgrep reading a closure's last statement — there, the
closure's own `Unlock()` — as a return. Its two `ERROR`s are by construction:
removing either lock branch's anchoring `pattern-inside` leaves `return ...`
matching every return in 5084 files, and that scan outruns the harness's
ten-minute limit — twenty of the run's 133 minutes.

**`web-js-sql-template`, review 3.7.1** (Semgrep 1.182.0, pack sha256 `267dad37…`, 809 s). Three exclusions for
the false positives dev-guardian's own scan reported in `mcp/src/storage/`: the variable of a `for (… of …)` over
an array of string literals — written in the loop, or a `const` of the same file that nothing pushes into,
splices or writes by index after its declaration, and that the loop body never assigns — `Math.<fn>(…)` as a
number, and `Array.from({ length: n }, () => '?').join(<literal>)` as generated placeholders.
`npm run ablate -- web-js --filter=web-js-sql-template`, with the registered Node corpus fetched as tarballs of
the pack header's three commits into `GUARDIAN_WEBJS_SRC` (Semgrep read 4892 files, not the header's 4933: here
the forty or so whose path passes Windows' 260-character limit are not read; the same 15 findings on the same
lines):

| axis | result |
| --- | --- |
| 0 fires on hits/ | 3/3 rules; `hits/` holds 35 SQL findings now (54 in all, 59 in the fixture corpus) |
| 1 live | **24/24, 0 DEAD** |
| 2 keeps true positives | 22/24 — both flags the `${table}` that `hits/sql-loop-escapes.ts` keeps, annotated, beside its bug |
| 3 no rise in the real-code count | 21/24 — the same three as before: the template and concatenation branches and the `$V` regex |

The first run had a 25th clause, DEAD: a `pattern-not` for `$X += $Y` in the loop body. Probed, it was inert
rather than unfixtured — Semgrep's `$X = $Y` already matches `+=`, `-=`, `||=` and `??=` — so it was deleted,
and the `+=` line in `hits/` stays loud through the `=` guard alone. None of the new clauses moves the Node
corpus, which holds none of the three shapes. With `--real-code=src` they do: the rule goes from 26 findings to
22 on `mcp/src` (noise floor 0, 22 of 22 comparable), and axis 3 adds one flag there, the inline branch's `$ARR`
regex, whose removal would silence the two loops over `PROJECT_KEYED_TABLES` in `db.ts`. That array is imported
from `dbProvenance.ts`, and an unproven array is supposed to fire.

**`llm-output-to-interpreter-js`, 3.9.3** (Semgrep 1.182.0, pack sha256 `7bc5c9c0…`). The rule's `child_process`
sinks read the import as the file writes it now — the Linux build of Semgrep resolves no `node:`-prefixed import,
the pack's comment has the measurement. `npm run ablate -- llm --filter=llm-output-to-interpreter-js`, three runs:

- The first had the written forms BESIDE the two clauses that rely on the engine (`child_process.$F`,
  `util.promisify(child_process.$F)`). It was cut at clause 49 of 64 by an edit of the pack's comment, and had
  already read both engine clauses and most of the new ones DEAD: on Windows each half finds what the other does.
  Probed by hand for anything only the engine reads — TypeScript's `import x = require()`, the module copied to
  another name, the function copied, a computed member: the first is read by the written forms too, the others
  by nothing. The engine clauses were deleted, not kept as a redundant pair: they were the dependence that made
  the rule's findings differ by platform.
- The second, 66 clauses, read three INERT: the plain destructured `require` (`{ $ORIG: $FN }` matches the
  shorthand `{ exec }` too) and the expression-body spelling of the two arrow-function exclusions
  (`(…) => { ... }` matches both). Deleted. And the `promisify` name regex DEAD for want of a fixture: `misses/`
  has a wrapper that is not `promisify` now.
- The third: **63/63 live, 0 DEAD**; axis 2 62/63 — the module regex, without which a function imported by name
  from ANY module fires: four lines of `hits/`, the AI SDK's `generateText` and its siblings beside their own
  bugs; axis 3 N/A (`GUARDIAN_LLM_SRC` unset).

The real-code check was made by hand, on Linux, over the fifteen JS/TS applications of the pack's header, fetched
as tarballs of its commits (11 005 files, 10 750 read): 0 findings with the released rule, 0 with the new one.
Cost, as the product runs Semgrep (`--timeout 30 --timeout-threshold 0`) on an otherwise idle machine: no file
times out with either rule; 108 s against 95 s for the corpus, the slowest file 7.3 s against 6.6 s. At Semgrep's
own 5 s the same large files time out with both — 14 with the new rule and 31 with the old in one run, 9 and 1
in a run on a loaded machine: at that limit the count is the machine's, not the rule's.

The fixtures are one file per import spelling (`interpreterImportAlias.ts`, `interpreterImportDefault.ts`,
`interpreterImportNamespace.ts`, `interpreterRequire.js`, `interpreterRequireDestructured.js`), because clauses
cross-fire inside one file: with a `$CP = require(…)` of the module anywhere in it, Semgrep reads the file's named
imports of that module through `$CP.$F` as well, and a clause looks dead that is the only one for another file.

**`llm-output-to-interpreter-js`, 3.11.0** (Semgrep 1.182.0, pack sha256 `685d21bc…`). Five clauses for four more
spellings of `child_process` — a function taken from a `require` in the assignment, `promisify` of one, a function
destructured from the module's name, an awaited `import()` — and the exclusion of a local name that shadows the
import. `npm run ablate -- llm --filter=llm-output-to-interpreter-js`, three runs:

- The first, 98 clauses, read eight DEAD, and INERT in every pair: the `const` and `let` branches of the
  local-name exclusion, plain and by destructuring, for the function's name and for the module's. Semgrep's
  `var $X = …` pattern matches the three keywords, so the `var` branch already excluded each line the others did.
  Deleted; `misses/interpreterLocalShadow.ts` keeps its `const` and `let` functions, silent on both platforms.
- The second, 90 clauses: **90/90 live, 0 DEAD**. The third is the second on the pack as it ships (its comment had
  changed): the same.
- Axis 2 88/90, both read. The module regex, as in 3.9.3 — the same four lines. And the clause of the function
  destructured from the module's name (`const { …: $DFN } = $CP`): without it the first argument of any call
  below the import is a sink, and one line of `hits/` appears, the argument of the completion call itself. Axis 3
  N/A.

The pack gives the same 215 fixture findings (79 of them this rule's) and none in `misses/` on Semgrep 1.86.0,
1.120.1, 1.170.1 and 1.182.0 on Linux and on 1.182.0 on Windows. The real-code check, by hand again, on Linux over
the same fifteen applications (10 750 files read of 11 005): 0 findings with the released rule, 0 with this one, no
file timing out with either at the product's `--timeout 30`; 96 s for the released rule and 108 s for this one in
the second of two interleaved rounds, on a machine another project's tests were also using. Copy the corpus into
the container first: over a Windows bind mount Semgrep's walk of those files had not finished one run in twelve
minutes.

The PHP number is a cross-check worth keeping: **40** is exactly the
10 + 26 + 2 + 2 the PHP probe measured by hand, rule by rule, weeks earlier and
by a different method. The C# one was added after the fact and immediately deleted a rule:
`as-cast-deref` fired 6490 times on `dotnet/runtime` with no true positives,
having passed axes 0, 1 and 2 on its author's own fixtures throughout. The Java
one was added after nine fix waves of fixture-reading and changed four rules of
eight in its first round, in both directions: two narrowed (eight of
`stream-not-closed`'s twelve OpenJDK findings were two-resource
try-with-resources headers, and fifteen of `optional-get`'s twenty-six were two
guard shapes nobody had enumerated) and two widened (`static-dateformat` was
blind to the one genuine race either corpus held, and `off-by-one` to `++i`,
`i += 1` and `for (var i = 0;`).

**A pack can have a corpus that reaches almost none of it, and that reads as a
pass.** Axis 3 compares the ablated rule's *own* findings, so a rule the corpus
never triggers passes by comparing an empty set against an empty set.
`routes.yml` makes this the common case rather than the exception: `mcp/src` is
TypeScript, and of the pack's 73 rules exactly **two** ever fire on it —
`guardian-import-esm` (824 findings) and `guardian-env-node` (6). The corpus is
registered anyway, because 824 findings on 190 files of our own code is the
most sensitive real-code baseline in the repo and the alternative was `N/A` for
the whole pack. What keeps that honest is the coverage line: every rule carries
its real-code baseline, and a rule with none prints
`real 0 -- axis 3 vacuous here` instead of the same `+0, floor 0` a genuinely
measured rule gets.

Axis 0 needs a `hits/` corpus on the same terms and reports `N/A` for the whole
pack where the fixture root has no `hits/` subdirectory. Two knobs exist for a
corpus whose directories predate that convention, and both are `routes.yml`'s:
`hitsSubdir: '.'` makes the fixture **root** the hits corpus, and
`decoySubdirs` names trees inside it that are near-misses rather than true
positives, subtracting them. Their baseline finding count is **printed and
pinned, never gated at zero** — see the routes section below.

**Axis 3 compares one rule, on the files every scan finished, against a
measured floor.** All three halves of that sentence are repairs, and the
report prints all three. Axis 3 used to subtract **whole-corpus totals across
two separate scans**, which is invalid twice over — measured on `bugfix-cs.yml`
over `dotnet/runtime`:

- **A clause of rule A cannot move rule B's count.** All **14 findings** once
  attributed to clauses of `modify-during-iteration` were `empty-catch`
  findings. They were not evidence about the clause; they were whatever else
  had drifted between the two scans, landing on whichever clause was under the
  knife. So the comparison is now filtered to `f.ruleId === clause.ruleId`,
  for **axis 1's real-code half as well as axis 3's** — an unscoped axis 1
  turns drift anywhere in the pack into "this clause is live", which is how two
  runs of the same pack came to disagree on **6 of 12** clause verdicts.
- **The totals jitter by more than the deltas.** 793 findings on one run and
  798 on the next, same pack, same corpus. Axis 3 reports deltas of 2 and 3.
  `+2` against a measurement error of ±5 is worse than no verdict.
- **The jitter is timeouts, and it is excluded by FILE, not by (rule, file).**
  Semgrep names the rule in `Timeout when running <rule> on <file>`, but
  `--timeout-threshold` (3 by default) then drops the **whole file for every
  rule still to run**, and names none of them. All five findings that moved
  above belonged to `empty-catch`, which appears in no timeout message on
  either run: it went down *with* `WMIGenerator.cs` and `XmlTextReaderImpl.cs`.
  Excluding the union of timeout-affected files across both scans took 793 vs
  798 to **793 vs 793, differing in nothing**. Excluding pairs would not have.
- **The floor is measured, never assumed.** The real corpus is scanned twice at
  baseline — the pack on disk, and the round-trip of it every ablated variant
  descends from, i.e. the same rules in different bytes. Any per-rule
  disagreement is measurement error by construction; it prints as
  `noise floor`, and a clause delta that does not clear its rule's floor reads
  **`INCONCLUSIVE`**, which is not a pass and exits non-zero. Measured floor on
  `mcp/src` and on `dotnet/runtime`: **0** — so axis 3 can resolve a per-rule
  delta of 1.

The blind spot this leaves has a printed size: a clause whose only real-code
effect is inside a file that times out is invisible to axis 3. The report says
how many files that is (`excluded files`) on every run.

`--timeout` is deliberately **not** pinned. The timeout set is unstable at the
default (28 timeout errors and 10 affected files on one run, 9 and 3 on the
next), and a value large enough to make it stable was never established — the
exclusion was measured to be sufficient instead, which is the claim the harness
actually makes.

**Invariants worth knowing before you change it.**

- **The pack is never written to.** The source is read once, hashed, and
  ablated variants go to a temp dir. That is what makes it byte-identical
  after a crash or a Ctrl-C, without a restore path that can itself fail. The
  on-disk hash is re-checked before every ablation, which also catches the
  pack being edited mid-run.
- **Clauses are named by body text, never by line number.** A previous
  hand-rolled run was discarded because a *comment* was edited while it ran:
  every line shifted, and since all 86 `- pattern-not-inside:` first lines in
  `bugfix-java.yml` were identical, the one INERT verdict could not be
  attributed to any clause. (That file is at 49 such lines now — deleting
  `null-safety-map-get-deref` took 42 of them — and the hazard is unchanged.)
- **`paths.scanned == 0` is an exception, not a result.** This repo has five
  recorded ways for Semgrep to scan nothing while printing success and exit 0;
  two of them emit neither `RuleParseError` nor `Invalid YAML`, so matching on
  error strings does not cover the set. The **sixth** mode is not one of these
  and this gate cannot see it: the rule loads, `paths.scanned` is healthy,
  `errors` is empty, and the rule simply matches nothing. Only axis 0 catches
  that one. **Necessary, and not sufficient** — the gate is also blind to a
  scan that opened every file and *finished* only some of them:
  `paths.scanned` counts files opened, and semgrep-core's per-rule timeout
  abandons rules without touching it. That count read 11 800 on both of the
  two `dotnet/runtime` runs that disagreed by five findings. What moved was in
  `errors`, which is why `ScanResult` now carries `abortedFiles`.
  The **seventh** mode is quieter still, and is not in `errors` at all: the
  **taint fixpoint timeout**. When a taint rule's dataflow analysis of one
  function runs past its budget, Semgrep gives that function up and whatever
  it had not yet found is lost; `errors` stays empty and `paths.scanned` full. It is
  reported only under `time.fixpoint_timeouts` — present on Semgrep 1.170+
  with or without `--time`, absent on 1.86 and 1.120 even with it (measured).
  The `llm` pack's second review measured one true positive dropping out of 3
  scans in 17, each with a fixpoint timeout on the function holding it; on
  this repo's `mcp/src` with `p/default`, two consecutive scans reported 77
  and 35 fixpoint timeouts and disagreed on one finding. A timeout marks the
  function *incomplete* rather than empty — one corpus scan timed out on the
  very function holding that true positive and still reported it — so it is
  a file whose result cannot be trusted, not a proof of a loss. The harness
  adds those files to `abortedFiles`, and the product's Semgrep judge
  (`mcp/src/runners/semgrepReport.ts`) reads the field from every run's plain
  report — never `--time`, which only adds profiling (94 MB against 1.7 MB on
  LibreChat): the run is partial with the files named, type `Fixpoint
  timeout`, and on an engine without the field the run carries a named note
  instead. The CI gate does NOT gate on them (3.3.0, review 8): no Semgrep
  setting changes the taint budget, and dev-spec-driven's own tree had them in
  49 files on every run, so no mid-size codebase could reach exit 0 (since
  3.18.0 the product passes `--jobs`, `.guardian/scan.yml`'s `semgrep.jobs` —
  the machine's cores, at most 4, by default — so fewer domains share it;
  this harness passes no `--jobs`, so its runs still spread the budget over
  a domain per core). They are notes there
  (`coverage_notes`, `coverage_gap_details` kind `taint_timeout`, `gating:
  false`), coverage still `partial`; a per-file `Timeout` still gates unless
  the project's committed `.guardian/scan.yml` accepts it (`docs/ci.md`). The exception is a timeout
  whose only rule is one of the plugin's own packs', as the pack's rule is
  spelled in that run (its config-path prefix, or `guardian-packs.` in
  Docker — never a bare id, which a project-root rule of the same name has):
  that is the pack's gap — its JS rules have no literal to prefilter
  on and time out on code with no model call in it — recorded as `Fixpoint
  timeout (plugin pack)`, noted, never the run's partial verdict nor the gate's.
  The **eighth** mode leaves no trace anywhere: semgrep-core tracks a fixed
  number of tainted l-values per function (`Flag_semgrep.max_tainted_vars`;
  its log says "Already tracking too many tainted l-values, will not track
  …"), and past it the flow is dropped — no finding, `errors: []`,
  `fixpoint_timeouts: []`, independent of load. Measured on 1.176.1 and
  1.86.0: a straight chain `v0 = llm.invoke(q); v1 = v0 + 'x'; …; exec(vN)`
  fires at N = 50 and reports nothing at N = 51 (carried through a loop, it
  drops at 50). No report field says so, so the judge cannot see it; the
  `llm` pack's blind spots record the reproduction.
- **A round-trip control runs first.** Removal goes through the YAML AST, so
  the unmodified pack is re-serialised and scanned before anything is ablated;
  if it does not reproduce the on-disk result exactly, the run aborts rather
  than measure the serialiser. The **real** corpus gets the same control and
  does **not** abort on a disagreement — there, a disagreement is the machine's
  timeouts rather than the serialiser, so it becomes the printed noise floor.
  That is the one place the two controls differ, and it is deliberate: aborting
  would make the harness unusable on the large corpora it is most needed for.

Exit code is 1 when any clause is flagged, **is `INCONCLUSIVE`**, or any rule
fires on nothing in `hits/`; 0 when every clause passes axes 1–3 and every rule
passes axis 0. `INCONCLUSIVE` gates on purpose: if the corpus is noisier than
the deltas being measured, the run's *passes* are not evidence either.
Having no ablatable clauses is reported, never counted against a pack: it is a
fact about the rule, not a defect in it.

### `routes.yml` — registered, and the one pack whose corpus is named differently

It was unregistered for a long time on the grounds that it had no `hits/` +
`misses/` fixture pair. It has one; the directories are simply older than the
convention and named for what they hold, and they cannot be renamed because
`mcp/test/e2e/rulePackFixture.test.ts` and the surface tools address them by
name. So the registration in `packs.ts` maps them instead:

| harness role | directory | what it holds |
| --- | --- | --- |
| fixture root | `mcp/test/fixtures/surface/` | everything below, scanned in one pass |
| hits | `apps/`, `annotations/`, `frameworks/` | files that **must** produce routes |
| decoys | `frameworks/fp/` | ordinary code shaped like routes |
| real code | `mcp/src` | axis 3 — see the caveat below |

`hitsSubdir: '.'` makes the fixture **root** the hits corpus and
`decoySubdirs: ['frameworks/fp']` subtracts the decoy tree from it. Both knobs
exist for this pack; `--hits=` and `--decoys=` are their ad-hoc equivalents.

**The decoy baseline is 9 (11 since; see the class-prefix run below), and
pinning it is the point.** Four of those
are `guardian_kind: route` and every one is *undecidable*, not untried:
`Route::get('not/a/leading/slash')` on a class that merely happens to be called
`Route` is indistinguishable from Laravel's facade, and Ruby's
`get 'config/value'` is exactly what a Sinatra route looks like — requiring a
`do … end` block was tried and made every real Sinatra route match twice. The
other five are one real `app.use('/static', express.static(…))` mount and four
ordinary imports in the decoy files. The harness **prints** the number and
never gates on zero: a gate that is permanently red teaches the reader to skip
the line, and what actually matters is that a fifth route would move it.

It read 8 until the five decoys below were written. **None of the five moved
it** — that is what they are for: each is excluded by the guard it exercises,
so it contributes nothing until that guard is ablated. The +1 is one ordinary
`require('cors')` that the `app.use` decoy needs in order to be code someone
would really write.

**Why this pack matters more than its rule count suggests.** It is the only
pack whose errors send HTTP requests to invented paths — the next tool in the
series probes whatever path it is handed, so a fabricated path emitted with
`path_partial: false` reads as one that was verified (`mcp/src/surface/extract.ts`
says so in its own header). A rule that quietly matches nothing is the other
half of the same problem, and this pack has shipped it twice: chi entirely
invisible, and `mux.Handle` never matching.

**First full run** (sha256 `2634d21b…`, 4382 s wall clock, noise floor 0):

| axis | result |
| --- | --- |
| 0 fires on hits/ | **64/64 rules fire.** Nothing silent, in any of the nine languages |
| 1 live | 74/112 pass, **38 DEAD** |
| 2 keeps true positives | 96/112 pass, 16 "suppressing" |
| 3 no rise on `mcp/src` | 110/112 pass, 2 "raising" |

Axis 0 is the headline and it is clean — which is the one result that could
not be got any other way, since a route rule that matches nothing produces no
error anywhere. **Read the other three with their known false-alarm modes in
mind, because on this pack they dominate:**

- **All 16 axis-2 flags are the guard working.** Every one is a verb whitelist
  (`^(get|post|put|patch|delete)$`, `^Map(Get|…)$`) or a disambiguating
  `pattern-not`; removing it *widens* the rule, so new findings appear in
  files that are hits. Not one is a suppressed true positive. Axis 2 was built
  for narrowing clauses in a findings pack, where a reveal means a bug came
  back; in a route pack a reveal usually means a fabrication came back.
- **Both axis-3 flags are working positive branches** — `guardian-import-esm`'s
  named-import alternative (824 of the 830 baseline findings on `mcp/src`) and
  `guardian-env-node`'s `process.env.$NAME` (6 of 6). Removing a branch makes
  the rule match less; the axis reports it, and the report says so.
- **38 DEAD is not 38 dead clauses.** Almost all of them are one of the two
  non-deletable causes: a missing fixture, or redundancy with a sibling. Two
  patterns account for most of the count and neither was known before the run:
  - **Semgrep collapses spellings a reader thinks are distinct.** `$MUX.Handle`
    also matches `http.Handle`; `import { $S } from "m"` also matches a default
    import — the pack's own header had *measured* that and the verdict simply
    confirms it, hand-probed on a file whose only statement is
    `import def from "./m.js"`; `import $MODULE;` covers `import static …` and
    `import … .*`; `#[actix_web::post(…)]` and `#[post(…)]` are the same node
    once the `use` is resolved. `f($X, ...)` covers `f($X)` — which is why
    Flask's bare alternative and Rails' `$METHOD $PATH` read DEAD.
  - **A guard with no adversarial fixture in its own language.** Five were
    hand-probed and **every one turned out load-bearing**, so the fix is a
    fixture and never a deletion. **All five fixtures now exist**, in
    `frameworks/fp/decoys.go` (`F31`–`F33`) and `decoys.js` (`F07`, `F08`), and
    all five clauses read **live**:

    | clause | the decoy the corpus was missing | what it reports without the guard |
    | --- | --- | --- |
    | `go-chi` `pattern-not: $R.$METHOD($PATH)` | `keys.Get("/cache/one-arg")` | chi route `/cache/one-arg` |
    | `go-chi` `pattern-not: $R.$METHOD($PATH, nil)` | `reg.Get("/cache/key", nil)` | chi route `/cache/key` |
    | `go-chi` `$PATH` literal regex | `reg.Get(cacheKey, defaultEntry)` | chi route on a computed path |
    | `mount-express` `$PREFIX` literal regex | `app.use(cors(), apiRouter)` | a mount at prefix `cors()` |
    | `route-express` `pattern-not: $APP.$METHOD($PATH)` | `config.get('/site/title')` | a route at `confidence: high`, `path_partial: false` |

    All three chi guards read DEAD for one reason: the only Go decoy in the
    corpus, `reg.GET(…)`, is SCREAMING-case, so the *gin* rule absorbs it and
    the TitleCase rule's guards are never exercised. The express one is the
    same shape — the three decoys the pack's own header credits to that
    `pattern-not` (`cache.get`, `cache.delete`, `storage.get`) are all on the
    `$APP` denylist too, so the denylist decides first and the guard's unique
    job is invisible. Note the last row: the decoy is **not** `app.get('/title')`,
    the settings getter the rule's own comment names. A near-miss written from
    the clause proves only that the clause matches itself, and nobody names an
    Express setting `/title`; the shape that guard really stands between the
    surface and is an ordinary one-argument `Map` read on a receiver the
    denylist does not cover, so that is what the fixture carries.

    The third chi decoy's second argument is deliberately **not** `nil`: with
    `nil` there the row above it excludes the line first and the `$PATH` regex
    never decides anything, which would have left it DEAD for a second reason
    after being given a fixture for the first.

The pair pass re-ablated **30 same-rule DEAD pairs** and found **5 MOVES** —
four of them the actix `#[verb]` + `#[actix_web::verb]` pair (one per verb
except GET, whose fixture carries both spellings) and one the Go
`import "$MODULE"` + grouped-`import` pair. One pair ERRORed by construction:
removing both `guardian-import-rust` alternatives leaves the rule with no
pattern at all, which is the structural guard doing its job.

**Nothing was deleted.** Every DEAD verdict here is a fixture to write or a
redundancy to document, and the run's own value was axis 0 plus the two
hand-probes above.

**Follow-up** (same pack sha256, five decoys added to `frameworks/fp/`): the
five clauses in the table above go DEAD → **live**, measured by re-running the
two rules they belong to rather than the pack —
`npm run ablate -- routes --filter=go-chi` and `--filter=express`, 4 and 6
clauses, minutes instead of the ~73 a full `routes` run costs. The counts in
the axis table are the first full run's and were not re-measured; on a fresh
full run the DEAD count drops by those five, to 33. Every other verdict in
those two rules is unchanged, and the surface e2e still reports **zero** routes
out of either decoy file — the decoys have to be silent on the shipped pack and
loud only with the guard removed, or they are measuring something else.

**Class-prefix run** (3.7.0, sha256 `6de0cd7f…`, 7570 s wall clock, Semgrep
1.182.0 without login, noise floor 0). The nine `guardian_kind: scope` rules
that let Spring and ASP.NET routes resolve their class-level prefix, and
`guardian-route-spring-request` rewritten to name the method it decorates —
73 rules, 143 clauses, 139 ablated after 4 collapsed as duplicates (a
`pattern-inside` and the `pattern-either` branch that holds nothing else):

| axis | result |
| --- | --- |
| 0 fires on hits/ | **73/73 rules fire** |
| 1 live | 105/139 pass, 34 DEAD — **33** the pre-existing ones (the predicted count, confirmed), 1 new |
| 2 keeps true positives | 115/139 pass, 24 "suppressing" — the 16 above plus 8 new |
| 3 no rise on `mcp/src` | 136/139 pass, 3 "raising" — all working positive branches |

Of the 30 new or rewritten clauses, 29 read live. The one DEAD was
`guardian-scope-spring-inherits`'s `@Controller` branch, for the reason five
clauses above read DEAD: no `@Controller` class in the corpus extended
anything, so nothing reached it. `LegacyPageController` in
`annotations/spring/PrefixForms.java` is that fixture, and
`--filter=guardian-scope-spring-inherits` then read 4/4 live. All 8 new
"suppressing" verdicts are the guard working and are each its own fixture: the
abstract-class `pattern-not`s (an abstract handler is no handler, an abstract
controller has no route or name of its own), `[ControllerName]` and
`[ActionName]`, and the `pattern-inside` that keeps the ASP.NET boundaries
and actions to `[Route]` classes (`JsonHelper` and `NoRouteController` appear
without it). Axis 3 is vacuous for all of them — `mcp/src` holds no Java or
C#. The pair pass found the same 5 MOVES and 1 structural ERROR as the first
run.

The decoy baseline read **11**, not 9, on this run — and on the 3.6.1 pack
too, measured by scanning `frameworks/fp/` with both: the same four undecidable
routes and one mount, and six imports rather than four (`decoys.go`'s grouped
import reports one match per item, and `decoys.py` has one). The class-prefix
rules added none.

**Named-argument run** (3.7.0, sha256 `9a4f3c14…`, 1462 s, Semgrep 1.182.0
without login, noise floor 0): `npm run ablate -- routes
--filter=aspnet-attribute`, the ten ASP.NET attribute rules after the bare ones
gained an all-named alternative (`[HttpGet(Name = "…")]`, which `dotnet new
webapi` emits) and two `pattern-not`s, and the path ones a `template:`
alternative — 40 clauses. Axis 0 73/73, axis 1 **40/40 live, 0 DEAD**, axis 3
40/40 (vacuous: `mcp/src` holds no C#). Axis 2 flags all 15 bare-rule
`pattern-not`s, and each reveal is the near-miss its clause is for — a path
before a named argument, a `template:`, a `[Route]` companion (those five
flags predate this run) — a row of `annotations/aspnet/NamedArguments.cs` or
`OrdersController.cs`, or `frameworks/cs/`'s `C03` / `C06`. Decoy baseline
still 11.
