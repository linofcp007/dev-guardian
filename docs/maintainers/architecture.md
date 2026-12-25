# Architecture — what the repository is

> Maintainer notes, moved from `CLAUDE.md` (the index). Not loaded into sessions: read this file before you
> change its area.

## What this repo is

An all-in-one, 100% open-source Claude Code / Cowork plugin for security, bugfix,
quality, deps, observability, performance and compliance. Two halves:

- **Plugin front-end** — `skills/` (13 skills) + `commands/` (10 slash commands),
  declared in [`.claude-plugin/plugin.json`](../../.claude-plugin/plugin.json).
- **MCP server** — `mcp/` (TypeScript on `node:sqlite`), the real engine: 50 tools (and 16 hidden aliases),
  18 resources, registered by the import list in `mcp/src/registerAll.ts` (the folds,
  `mcp/src/tools/folds.ts`, decide which names `tools/list` shows — see prose.md). Built
  into one bundle, `mcp/dist/engine.js`, which the CLI runs too (`dist/server.js`
  starts the server from it — [build-and-test.md](build-and-test.md));
  [`docs/tools.md`](../../docs/tools.md) is generated from the registry.
  Node ≥ 22.13 is the floor (`engines`), and nothing may need
  `--experimental-sqlite`.
- **Guardrail hooks** — `hooks/hooks.json` (auto-discovered at the plugin root)
  with the `hooks/guardian-hook.mjs` dispatcher. Dependency-free and fail-open:
  SessionStart posture briefing, and the session mark it leaves in the user's
  data directory for `health_status` (`mcp/src/hooks/heartbeat.ts` — the one
  thing a hook writes, and only SessionStart does) — and what ran last on the
  project, read from the records the CLI's gate and the server leave in that
  directory (`mcp/src/hooks/lastScan.ts`, 3.26.0: the gate keeps no row in any
  database, and the hook cannot open one); PostToolUse secret warning on writes;
  PreToolUse on `Bash|PowerShell` — the catastrophic-command block, then
  install-time package vetting (`mcp/src/pkgvet/hookDecision.ts`, 3 s network
  budget, `GUARDIAN_PKG_VET=0` opts out); PreToolUse on writes — an assistant's
  `Write`/`Edit`/`MultiEdit` of the hook configuration is always denied, and
  writing a provider token is denied when `secrets.block` is on. A project's
  `.guardian/hooks.config.json` may only make the protective hooks stricter
  (`projectOverrides` in the dispatcher: its `enabled: false`, `bash.block:
  false` and `bash.warn: false` are ignored, and SessionStart says so) —
  because a shell command can still write that file. Detection lives in
  `mcp/src/hooks/{secretScan,bashGuard}.ts` (pure, unit-tested) and is shared
  with the `dev-guardian check` CLI subcommand; the dispatcher loads it from
  its own bundle, `mcp/dist/hooks.js` (`src/hooksEntry.ts`), and that bundle's
  per-event parts (`hooksBash.js`, `hooksVet.js`, `hooksWrite.js`,
  `hooksSession.js`, `hooksProbe.js` — build-and-test.md). The shell guard's reading of a
  command lives in `mcp/src/hooks/shell/` — the tokenizer (`split.ts`), the
  command word (`command.ts`), cmd.exe's line (`cmd.ts`), paths as the command
  moves (`paths.ts`), where each command of the line runs (`workdir.ts`, which the
  install vetting reads too), what it does to the filesystem (`effects.ts`), the
  program text it hands an interpreter (`interpreters.ts`) — and
  `bashGuard.ts` judges it. Every file a hook reads from
  the project or the user's home goes through `mcp/src/hooks/configFile.ts`:
  open (non-blocking), `fstat` the DESCRIPTOR, read at most cap + 1 bytes —
  only a regular file of at most 64 KiB (1 MiB for registry configuration).
  Never judge the path and then read it: a FIFO swapped in between, or a
  Windows link to a named pipe (which `stat`s as an empty regular file), hangs
  the read, and a hook that hits its 15 s timeout lets the tool call through.
  A path on the network (`\\host\share`) is never asked of the filesystem at
  all (`isNetworkPath`): an unreachable host held a Write 21 s. Every
  `hooks.json` entry is in exec form (`"command": "node"`, the dispatcher and
  the event in `"args"` — Claude Code ≥ 2.1.139; no shell per call, and no
  shell quoting of the plugin path); keep it that way. The write matchers also
  route third-party MCP write tools (`mcp__<server>__<tool>` with a file verb),
  which `describeWrite` in the dispatcher turns into the path and text the
  write guards judge. Each event imports only its own detectors, and the
  install vetting loads only behind `pkgvet/mayInstall.ts` (held to
  `parseInstallCommands` by its test) — the hook runs on every Bash call. The
  shell guard can also return `ask` (`BashAssessment.ask`, an agent-run
  `baseline update`), which the hook sends as `permissionDecision: "ask"`.
  User-facing detail: [`docs/hooks.md`](../../docs/hooks.md). What the guards
  do not cover is data, not prose: one record per limit in
  `mcp/test/fixtures/hooks/known-limits.yml`, each with examples the suite
  runs against the real detector and dispatcher, rendered to
  [`docs/hooks-known-limits.md`](../../docs/hooks-known-limits.md)
  ([build-and-test.md](build-and-test.md)).

## The selftest

`node cli/dev-guardian.mjs selftest` ([`docs/selftest.md`](../selftest.md)) lives in `mcp/src/selftest/` and is a
leaf: nothing under `runners/`, `ci/`, `history/` or the scan tools imports it, and `health_status` and
`check_toolchain` import only its read side (`store.ts`, `paths.ts`) — `controls.test.ts` holds both.

- `controls.ts` — the registry: one control per file of `configs/semgrep/`, gitleaks, the two Trivy scans, five
  hook checks, and the rule each pack's canary must fire. `controlsProblems` fails the suite, by name, on a pack
  with no control or no canary.
- `canaries.ts` — the temporary directory (`mkdtemp`, removed without following a link) and the seeding of
  `configs/selftest/**.canary`; the secret canary is put together there from two halves.
- `run.ts` — the orchestrator. One probe run with the selftest's own Semgrep rule, then one run per pack: a pack
  that does not report a canary the probe read is `silent`, one the probe never read is `unverified`. Everything
  that starts a process is behind `SelftestRunners`; the real ones (`defaultRunners.ts`) are the scan tools' own
  functions, and the dispatcher is started by `hookRunner.ts` with no shell. One hook check, `hooks:install-vet`,
  waits on the network (the registry and OSV, asked by the dispatcher): its launch starts before the other four and
  is awaited at its own turn. It is not launched offline or with package vetting switched off, and it recognises
  the hook's "could not vet" line by the constants `pkgvet/hookDecision.ts` writes it with. A test that starts the
  real dispatcher for a selftest replaces the registry (`registryReplaced` in `test/e2e/selftestCli.test.ts`).
- `verdict.ts`, `report.ts` — pure. `store.ts` — the result, per install, as two JSON files in the data directory,
  validated when read back; never the project's database.

It opens no database and reads no project. A new raw `node:fs` call there goes in `rawRepoFsSites.test.ts` like any
other, and a new rule pack needs a canary (`configs/selftest/README.md`).

## The diff's own passes (`mcp/src/testintegrity/`)

`review_pr`, a diff-scoped `scan_sast` and the CLI's `scan --diff-base` read the change itself in four passes, each
its own `tools_run` name (`history/runNames.ts`), in this order (3.21.0: weakened tests, suppressions, deferral markers,
personal data):

- `guardian-test-integrity` (`detect.ts`, `gitChanges.ts#runTestIntegrityCheck`): weakened tests. Null when the
  change touches no test file, `package.json` or Rust source; a change git cannot read is a failed run, a gap. A
  file whose own `-U0` git cannot give (a timeout) is counted as the 500-file bound counts (3.19.0): the run stays
  `ok` with every finding — the file's texts still compared —, its reason names it, the pass is a gap. The markers
  read `detect.ts#codeReadings` (3.19.0): the line as `isComment` reads it, plus the code after the comments that
  close on it and each piece after a lone CR, U+2028, U+2029 or NEL — readings only ever added; `countAssertions`
  keeps `isComment` (an assertion behind a comment must not refill a removed one's count: two rules, two predicates).
- `guardian-suppressions` (3.17.0, `suppressions.ts`, `gitChanges.ts#runSuppressionCheck`): the suppressions the
  change adds with no reason. Its own name so a reader of the verdict (dev-spec-driven's finish labels every
  `guardian-test-integrity` finding a weakened test) never takes one for the other. Its own findings never gate: none
  is high, a failed listing or a base with no merge base is `skipped`, and its bounds (500 listed files, 500 untracked
  ones, 2 MiB of text) are `ScanStepResult.notes` — the verdict's `coverage_notes`, never `missing_tools`. Since
  3.21.0 the step also carries what a directive the change adds hides (below, "A diff cannot gate itself"): a
  restored finding at the scanner's own severity, and a second run that fails as the step's gap.
- `guardian-deferrals` (3.21.0, `deferrals.ts`, `gitChanges.ts#runDeferralCheck`): a comment the change adds that
  starts with a deferral marker and names no issue or task, medium (3.22.0, DEF-7a: the doc tag `@todo` / `\todo` too,
  tried after the two word readings — its `word` the tag as found, lower-cased, its carry key the word in capitals —
  and two `DEFERRAL_ERE` tokens for it; glibc's git reads them as V8 does, checked on bookworm's 2.39.5). The
  suppressions lexer reads it in the file's
  context; its own `reads` (`DEFERRAL_PASS`: the lexed languages, never `NOT_TESTS` — the same expression as the
  suppressions pass's today, two rules, two predicates); `read.files` only (the extra readings exist to keep a
  security read never below 3.18.0, and a new quality pass has no shipped reading to stay above). Its one accept read
  from git is the BASE's: a file the merge base marks `linguist-generated` / `linguist-vendored`
  (`generatedInBase`, `check-attr --source=<from>`, git 2.40+; a failed call reads every file, with no note — an older
  git among them: the Docker images' 2.39.5 refuses `--source`, so the rows that need the skip branch on
  `gitAtLeast(2, 40)`, `test/helpers/gitVersion.ts`) — never the working tree's, where the change could mark its own
  file. dev-spec-driven reads it by its rule id (`deferral-added`), and
  `ci/report.ts#renderJson` keeps every such finding in a `--compact` report. Its `.guardianignore` is the same property
  (3.22.0, DG-IGN): a path the caller's list leaves out (`TokenPassOptions.ignored`: what `member` drops for the list
  alone, a scope's other limits kept) is read unless the merge base's list leaves it out too — the base's file read by
  `ci/refConfig.ts#readAtRef` at the project's prefix and compiled by `compileIgnore`, only once the tree's list left a
  changed path out (a first read with `member`, recording them; a second with the union only when the base keeps one),
  any outcome but a matcher keeping every path with no note (a note of this pass means "part of the change unread").
  The pass filters its own findings by that rule, so its three callers' result filters leave them alone (the factory's
  skips `DEFERRALS_TOOL`, the CLI applies none to them); every other pass keeps the caller's list.
- `guardian-personal-data` (3.21.0, `personalData.ts`, `gitChanges.ts#runPersonalDataCheck`): this machine's values
  (the home's account under `Users` / `home` and the 8.3 name, git's configured addresses, the private list in the data
  directory) on any added line of any path — generated files included: DEF's skip is DEF's alone. Its pickaxe is built
  from the values (the account anchored on `users` / `home` and a separator, never alone: a short account would list
  every file), at most `ERE_MAX` characters, the home and addresses first. Every reason and note goes through
  `withoutValues` (a value as a token, or its folded form, and a term wherever `termTest` finds one); its findings are
  keyed without their line (`fingerprint/findingIdentity.ts#keyedWithoutLine`). The private list is decoded by its
  byte-order mark alone (`hooks/textEncoding.ts#decodeMarked`, never the hooks' NUL-interleaving guess: a list Windows
  PowerShell 5.1's `>>` extended is two encodings), and its notes (not read, a short line, terms past `ERE_MAX`) are in
  every run's result — a run the pass would not otherwise apply to returns them alone (review 2 of 3.21.0). A UTF-16
  list another tool extended is also read after its last own-order line break the way that tool wrote it
  (`textEncoding.ts#appendedTail`, 3.22.0, PUB-L1): a union — the shipped reading stays whole, the tail adds terms
  (deduplicated, never one `NOT_DECODED` refuses), never notes, and drops a short-line note only on a line it looks for
  a term on; read only after the list's own refusals. A term's finding names its list line in its subcategory
  (`personal-data:term-<k>`, 3.22.0, OCC): its identity holds which term it is, a home path's and an address's are
  3.21's, and SARIF's rule name splits at the `:` as for the suppressions pass.

In the CLI each of the four is a step flagged `ScanStepResult.reads_change` (3.22.0, W-P) — `testIntegrityStep`,
`tokenStep`, and the suppressions step `configChangesStep` makes for its findings or its note when that pass did not apply — and the
verdict's `diff_passes` lists them (`gate.ts`, in step order): dev-spec-driven takes its set of diff passes from there.
The two properties a reader relies on are pinned as properties (`ciDiffPasses.test.ts`), never as a name list: a step
is flagged exactly when it is named `guardian-<name>`, and every note of a flagged step starts with its name, a colon and a space.

The three token passes share ONE change reader, `gitChanges.ts#readTokenChanges(…, pass: TokenPass)` (3.21.0's R-1,
landed alone with a differential against 3.20's results): a `TokenPass` is its only pass-specific input — the `-G`
pattern (`ere`), the same tokens in JS (`holds`), the paths read before `member` (`reads`) and the two words of its
notes (`forPass`, `tokenName`) — and each pass makes its own listing, bound and notes (never a shared cap: 600 files
of one pass's tokens must not push another's past its 500). A pass's merge base is `runners/git.ts#mergeBase`, the
one resolver (`tokenPassFrom`). Cost, stated rather than memoised: about +0.3 s a pass on a commit target, +0.6 s on a
10,000-file working tree.

A diff cannot gate itself (3.21.0; user-facing: docs/ci.md "A diff cannot gate itself"): what the change accepts is
read against that same merge base, each reading only ever adding findings. The baseline (`scan --diff-base` without
`--baseline-ref`): `ci/refConfig.ts#readBaselineAtMergeBase`, then `ci/baseline.ts#newAgainstBoth` (new when either
copy says so, per group of identical lines) and `baseline_source.merge_base` (`ci/gate.ts`); `semgrep.accept_timeouts`
is judged against it in the CLI. With no merge base in a clone git does not call shallow (`runners/git.ts#shallowBoundary`
null), `ci/runScans.ts#noMergeBaseStep` refuses the step `git` with `no_merge_base: …` (3.22.0, -08): a gating gap of
that kind (`ci/gate.ts#kindOfRefusal`); a shallow clone keeps the baseline's note alone. The directives: the suppressions pass hands on every Semgrep / gitleaks / Bandit (3.22.0) directive the
change adds (3.22.0: one a removed directive carries too, `carried` with its file's `newCode` — it covers only there) and
the files it did not judge (`DirectiveHandOff`); `runners/semgrepRestore.ts#restoreSemgrep` repeats
the normal Semgrep run (`PluginContext.semgrepRuns`) with `--disable-nosem`, `runners/banditRestore.ts#restoreBandit` the
normal Bandit run (`PluginContext.banditRuns`: its `--ini` and `-x`; a Bandit finding's `span_start`, never stored, is
its statement's first line) with `--ignore-nosec`, and
`runners/gitleaksScan.ts#gitleaksWithoutAllow` runs gitleaks over a copy with `--ignore-gitleaks-allow`; what only that
run reports, where the scanner honours an added directive, is judged by `testintegrity/hiddenByDirective.ts` (no
reason: the scanner's finding, marked; a reason: one `suppressed-finding-added` per directive (3.23.0), the worst it
hides capped at medium, that carries no text of the directive's line; a file not judged: capped at medium), and
`ci/runScans.ts#restoreStep` joins each run to the suppressions step. The configuration:
`ci/configChanged.ts#scannerConfigChanges`, one `scanner-config-changed` medium per file
`ci/refConfig.ts#configChanges` names against the merge base whose reader ran in this gate (a property of the
run, never a list of files). The files a merge-base `.semgrepignore` includes come from `semgrepIgnoresAt`, and
`--reset-exclusions-from` reads the ref's `.semgrepignore` files the same way: `treePathsMatching`, a `git diff-tree`
from the empty tree limited by a glob pathspec (3.22.0, HD-4; `ls-tree -r` before, whose output grew with the tree).
Its magic is read as git's default whatever the environment says: `platform/gitSafety.ts` sets git's four global
pathspec switches (`GIT_LITERAL_PATHSPECS`, `GIT_GLOB_PATHSPECS`, `GIT_NOGLOB_PATHSPECS`, `GIT_ICASE_PATHSPECS`) to
`0` on every git it hardens, the submodule listing's `:/` included (3.22.0 review 1).

The suppressions pass lists only the paths `.guardianignore` does not ignore: its three callers hand it
`(p) => !exclusions.ignores(p)` as `member`, applied before its bounds, so a left-out tree never fills them — one the
change deletes whole too (scan_sast's with its scope's member; `ci/runScans.ts#declaredPaths` loads the `--rules-ref`
copy's file when given). Not the result filter's rule (`platform/guardianIgnore.ts#keptByExclusions`), which keeps a
path no longer in the project: a git listing holds only project paths. A rename into a listed path is listed by its
old one: the factory's filter drops its finding, and the CLI applies that filter to the step's findings. The
test-integrity pass reads every path: `review_pr`'s and `scan_sast`'s findings go through the factory's filter, the
CLI's do not (as in 3.16.1 — a focused test in a listed path blocks `scan --diff-base`).

That filter's "in the project" is asked of the tree the passes read (3.18.0): the disk at a worktree target
(`projectPathTest`), and head's top-level entries when `review_pr`'s head is not checked out, since the working tree
is then another commit's (`ScannerInvocation.inProject`: `runners/git.ts#headTopLevel`, one `git ls-tree` in the
project directory, read by `guardianIgnore.ts#treePathTest`). The listing is taken whether or not head is checked out
for the scanners: a change that only deletes never is. So a commit-target review gives the same in-the-project answer
as the same review with head checked out: the rename into a listed tree only head holds is dropped, and a deletion in a
listed top-level tree head removed whole is reported (3.17 did the reverse of both whenever the base was checked out).
The patterns are still the working tree's `.guardianignore` (`loadProjectExclusions`, as before), never head's: when
the diff edits that file the two reviews can differ (`review_pr` warns about such a diff), and a head cannot add a
pattern to a commit-target review.
A deeper listed tree deleted whole (`packages/legacy/` with `packages/` kept) is dropped at both targets, since
`packages` is still present: the disk test's own rule. A listing git does not answer (a refusal, a timeout) silently keeps
the working tree's answer, the 3.17 rule, which can hide such a deletion; nothing is relaxed beyond it.

A suppressions-pass finding is keyed like a credential
(`fingerprint/findingIdentity.ts#keyedWithoutLine`: `suppression\n<rule id>\n<subcategory>` — the subcategory is
`suppression:<row id>`, the directive's kind, so no identity moves from one kind to another — the occurrence and the
group's count, never the line: a bare gitleaks allow line holds the secret). Its fingerprint does not hold the kind, so findings of several
kinds at one place share one: `runners/findingMerge.ts#kindsApart` (3.24.0) leaves it to the first kind and gives each other
kind its own, before identities are assigned — in `dedupeFindings` (the CLI) and in `scanToolFactory` (what is stored).

The suppressions table (`ROWS`) is closed: each row is read the way its tool reads it (Semgrep anywhere on the line,
strings included, and on the line above a finding with no blank — its two regexes, case-folded by Unicode as
Semgrep folds them, flags `iu`, 3.22.0; gosec in comments only; Bandit in comments, and — the row's `wide` second
reading, 3.22.0 review 1 — `#`, Python's blanks and `nosec` anywhere on a line where its comment reading finds none, and
— its `wideDeclared` one — the word alone, in a file that declares another encoding (`declaresOtherEncoding`, 3.23.0: no
decoder, as TextDecoder's tables are not Python's), where its comment and line-wide readings find none; neither on a
removed line, so both only add), and a line inside a multi-line literal is not read — the lexer (`readLines`) carries a
block comment, a string that runs on, a heredoc from line to line. Every row's match
holds one of its tokens, and `PICKAXE_ERE` (the tokens, `|`-joined: literals, bracket classes, `!?`, a group of literal
alternatives — POSIX ERE and V8 alike; Semgrep's is `[Nn][Oo]([Ss]|<U+017F>)[Ee][Mm]`, its `s` as Unicode folds it,
U+017F built: git's ERE reads bytes, so a bracket class holding it lists nothing; a row of `suppressions.test.ts`
derives the fold over the BMP, never a hand list) is the one `git diff -G` listing, so a file whose diff holds no
token is never diffed. A new row needs a
case in `test/fixtures/suppressions/examples.json` (bare and reasoned), a token its match always holds, and a
timing row (`suppressionsTiming.test.ts` loops over every row): a row's arguments grammar is the likeliest place
for a superlinear regex. The cases live under `test/fixtures/` because the pass never reads it: a test source that
held a bare `nosemgrep` in a string would be a real Semgrep suppression on dev-guardian's own branches. For the same
reason the table builds the directives read on a whole line (gitleaks' allow, both of Semgrep's readings from
`SEMGREP_SHORT`: the inline one and the line above's) instead of spelling them, and `suppressions.test.ts` holds
every file of `mcp/src` to no hit of those readings (3.22.0: by hits, not tokens — prose holds the word after a
letter) and no finding.
A tracked file git judges binary — `binary` / `-diff` from any attributes file, a diff driver's `binary = true`, a NUL
byte; the bundles in `mcp/dist/` (`.gitattributes`) too — is read (3.19.0). `git diff -G` never searches it, so one
`--numstat` listing of the range (no `-G`, no `--text`, no pathspec) picks the entries git reports `-\t-` in a read
language, and only when it found any a `-G --text` listing of those paths alone (`:(literal)`, 100 entries a call)
gives the ones whose diff holds a token; their `-U0` is `--text`, as test-integrity's always is. git's pickaxe skips a
pair binary on either side — exactly the pairs `--numstat` reports `-\t-` — so no file is in both listings. Such a
file's removed lines are its `SuppressionFile.removedOwn`: they carry only its own added directives, spent before the
change-wide ones. Change-wide, a `-diff` file MODIFIED so its directive goes made the same directive added in any
other file read as moved (the N2b row of `suppressionsGit.test.ts`, which holds on 3.18.0 and after), while a
bundle's directive edited in place stays carried in its own file (N3c). On the working tree, a file git converts on
its way in with a lossy attribute (`gitChanges.ts#LOSSY_ATTRIBUTES`: `ident`, `filter`) is read as its bytes too —
both passes, one `check-attr -z` per 100 changed files —, the bytes' lines merged by count into git's, the lines only
the bytes remove in `removedOwn`; an `ident` file git shows unchanged although its bytes changed (an edit inside the
span: not even listed) is found by `ls-files -s ':(attr:ident)'`, git's own lookup with the id git stores, at most
500 read a run and a note past it — their own bound, never one of the pass's 500 changed files (an imported
history's spans filled it: a false gap). Bytes that are the stored blob up to a checkout's own changes (git's smudge
of `$Id$`, CRLF line ends) are no edit (`storedAs`, the blob id hashed in JS — `platform/gitBlob.ts`, git's blob id
and the CRLF rule defined once: `hash-object --no-filters` cannot see through the checkout). `LOSSY_ATTRIBUTES` is its
own rule, not `ci/changedSince.ts#CONTENT_ATTRIBUTES` (which asks whether a file is what git stores, where any
conversion counts): `working-tree-encoding` is not in it. The same `check-attr` asks for it, and such a file is read as
its bytes by a rule of its own (3.20.0), whatever they are — what git stores and diffs of it can be another text than
what a checkout writes back (a `.only` read by no pass); fix round 1 took out a byte filter (well-formed UTF-8, no
NUL) whose namesakes — a stray byte, a Windows-1252 comment, a NUL pair — hid it again. Its bytes' lines are merged by
count into git's, never into the assertion count (louder only: a Latin-1 file's non-ASCII line reads as added), and
each pass's first reading keeps a finding once (`beyond([], …)`: both texts of one such line can hold the marker). In
the suppressions pass such a file's bytes add lines only, never a line only they remove to `removedOwn` (a stateful
label — ISO-2022-JP's redundant escape, UTF-7's `+ACo-` — makes git's line a directive its bytes are not: that removal
carried a real added directive); one over 2 MiB is a note in both passes (fix round 1, as their other 2 MiB bound).
On the index and commit targets such a file is read as stored (the stated limit). Both passes decode a
text by its UTF-16 byte-order mark only (`gitChanges.ts#decoded`), blobs read as bytes
(`gitChanges.ts#GitBytesRunner`: decoded as UTF-8 first, a UTF-16 blob loses its mark) and bounded in 3.18's unit (a
blob's UTF-8 decoding in code units, the disk in bytes; a file over it named in the reason). Never
`hooks/textEncoding.ts#decodeText`'s NUL-interleaving guess, right for the secrets hooks (a misguess is louder there)
and wrong here, where it decides a count a gate compares: a UTF-8 test file led by a NUL-interleaved `//` comment read
as UTF-16, its assertions the comment's. Never a declared `working-tree-encoding` either (a change can declare UTF-16
for a UTF-8 file its runner reads as UTF-8). A mark is no proof of what the file's tools read (C# decodes it, PHP prints
the bytes before its open tag and runs the UTF-8 after them), so a file decoded by it is read twice and its findings are
both readings': 3.18.0's (the bytes in UTF-8 on both sides, git's lines — 3.18.0's diff, no `--text`, where the decoded
comparison replaces them, so none for a pair git judges binary; the `--text` diff of a `working-tree-encoding` file,
git's conversion, or of one whose base was not read; in the suppressions pass only a file 3.18.0's `-G` listing held:
`Decoded.utf8`, the `asUtf8` sets) and the decoded one, a finding of the same rule, kind, file and line once
(`gitChanges.ts#beyond`), a reading's assertion count compared with its own other side only. 3.18.0's reading is the
floor in every language, by construction, never a list of languages; it brings back 3.18.0's false drops too (a UTF-8
file re-saved in UTF-16, a `working-tree-encoding=UTF-16` file on the working tree). Neither holds the UTF-8 code after a
mark and a UTF-16 lead line (what PHP and a shell run) in a pair git judges binary, so a file whose AFTER side carries
the mark is read a third time (3.19.0 fix round 3, the `asUtf8Lines` sets): its two `Decoded.utf8` texts compared line
by line (`lineChanges`, `numbered` for a file new to git), no git call — lines only in test integrity (its texts are
`asUtf8`'s, counted there: a second count would place 3.18.0's `:-` drop on line 1 too), in the suppressions pass where
the base was read early, the lines it removes own-only. Never for a mark on the base alone: a re-save from UTF-16 to
UTF-8 would read every line of its UTF-8 side as added. The suppressions reason counts each directive once across the
readings (`gitChanges.ts#mergedCounts`): its key the finding's own identity (kind, file, line), its outcome the loudest
reading's (reported, a rule named, a reason, carried); `files` and `unread` are the decoded reading's, every other
reading reading a subset of its files. A fourth reading, `suppressions.ts#inPieces` (3.20.0), only for files holding a
line end git does not split on (a lone CR, U+2028, U+2029, NEL — `detect.ts#LINE_ENDS_BESIDES_LF`, the one set both
passes split on): each piece a line of its own, its findings and directive keys mapped to git's lines before they are
built; a line git's diff and the text disagree on is read whole; a directive met twice keeps its loudest judgement,
and `beyond` keeps each key of a second reading once (two pieces of one git line). A file's removed pieces carry its
own added pieces first where the split makes the carry (a key its pieces hold more often than its unsplit lines:
`inPieces`' `ownFirst`, spent before the change-wide pool); a carry the unsplit line already makes stays change-wide in
path order, as the line reading spends it, so the two readings attribute it alike (spent in path order, a new directive
in an earlier file took a kept one's piece and the merge reported both). Separate, never folded into the
first reading's loop: there a removed piece would carry a directive the first reading reports. For a pair with a UTF-16 side git does not convert,
git's lines are that side's bytes: the decoded texts' `lineChanges` replace them (removed lines at line 1, own-only in
the suppressions pass, which reads a candidate's texts early only when git's diff shows line 1 changed with a U+FFFD —
a mark's two bytes to UTF-8). A line where git's diff and the text disagree is judged by itself (lexed from code, no
leading scope, no reason from above), never skipped. `mcp/dist/engine.js` (5.3 MB) is then a 2 MiB note when its
diff holds a token. A `.guardianignore` line drops that note and the pass's own reads of the tree — its `-U0` diff,
its text, and, for a pair git judges binary (dev-guardian's own `mcp/dist/** -diff`), the `-G --text` listing, whose
`--numstat` picks `member` filters first. git's two whole-change listings (`-G`, `--numstat`) still diff every pair
they read as text, ignored or not: a committed bundle with no `-diff` costs them its diff on every pass. An
untracked file is read from disk like any. An index flag (`assume-unchanged`, `skip-worktree`, every file under
`core.ignoreStat`) is read past (3.20.0): `runners/git.ts#hiddenTracked` — one `ls-files -z -v -s`, the index alone
(no temporary index, no `read-tree`, no filter, no write: none of the four findings that reverted 3.19.0's design can
happen) — gives the flagged regular files a pass reads whose bytes are not the index's blob (`gitBlob.ts#storedAs`),
at most 500 read a pass, past which both passes say how many in a note, never a gap (`core.ignoreStat` flags every
file); `worktreeBytes` asks their attributes in `check-attr` batches of their own, after the changed files' (a failure there is
the flags step's own gap or note, and cuts no other reading short), and reads one git converts (`filter`,
`working-tree-encoding`: never its blob) as git shows it; the staged scope's `notAsStaged` reads the staged ones, drops
the converted ones the same way (`runners/git.ts#convertedOnTheWayIn`) and counts one over the 25 MiB read bound in a
warning (`meta.scope.staged_not_compared`), never in its gap. A rename the `--numstat` listing holds keeps its old path
wherever the suppressions pass reads it as its bytes (the flagged, `ident` and `filter` readers): its base is read there.
The weakened-tests step's note past the bound is also the CI step's `notes` (`coverage_notes`), as the suppressions step's.
The secrets pass's working-tree listing reads a flagged file as git shows it, as an ignored one: git's everyday
commands commit no such edit, and read there a developer's `--skip-worktree` local key would be a high on every scan
(`runners/git.ts#trackedChangedFromHead`, which adds only the files a filter dev-guardian does not run maps, compared
with HEAD by their bytes; a driver is not run, decided per driver in git's order, when it has neither a `process` of
the user's own nor, with no `process` set anywhere, a `clean` of the user's own:
`platform/gitSafety.ts#GitSafety.filtersNotRun`; every secrets pass that reads the working tree also reads the
tracked files under a `working-tree-encoding`, whatever their bytes or index flags, `runners/git.ts#encodedTracked` through the one
helper `gitleaksScan.ts#encodedBeyond` — every one of the project, a range's, a scope's, however many (fix round 3 took
a 2,000-file bound out: a push of several commits left a key past it read by no pass); past the copy's size bounds and
for one not on disk a note, the run's `ToolRun.notes` too, which `runScans.ts#runStep` makes the CI gate's
`coverage_notes` —, a finding the history pass also reports there (the same rule, file and value, read by the gate's
own reader `ci/secretValues.ts` in either form it gives: the gate's, and `secretValueFormsOf`'s cut from the bytes
gitleaks counted, which only the dedupes compare — `runScans.ts#withoutRepeats` too) or accepted there (the gate's two
accepts: `ci/gitleaksIgnore.ts#acceptedByHistoryIgnores`, and, where the history pass read every commit,
`ci/historyHunks.ts#readInHistoryHunks`) left to it by `gitleaksScan.ts#leftToHistory`, 3.20.0; `ci/historyHunks.ts`
takes a line of such a file as read in a hunk only where the hunk held the same match — what the rule matched, the
secret in it, never the secret alone (3.21.0) —, `ci/secretValues.ts#secretsHeldAt`). An edit that keeps a file's size and puts its mtime back, with no flag, is read as git shows it: finding it
takes a read of every tracked file a pass (measured in the 3.20 round: 1.7–8 s on a 10k-file Windows tree), so it
stays a stated limit.

A finding's identity numbers a file's lines as its scanner does where they disagree (3.19.0,
`fingerprint/findingIdentity.ts#LF_COUNTED_TOOLS`): Semgrep counts LF alone (measured, 1.182), so its finding below
a lone CR is keyed on the LF split's line, marked `text-lf` only where that text differs from the universal split's —
no key computed so equals one computed the old way. shellcheck joined in 3.21.0 (measured, 0.11.0): a lone CR in a
string or a heredoc does not stop its parse, one in code or a comment stops it at that line, so its findings on or
below a lone-CR line re-key once. Every other tool keeps the universal split (measured for Bandit and Roslyn); a tool
joins the table only once measured.

A row's scope says when a directive covers the whole file. Beyond `file`, the leading forms are certain by syntax
only before the file's first code: `leading` (mypy's `# type: ignore`), `leading-only` (`@ts-nocheck`),
`leading-bare` (own-line Pylint, RuboCop and ShellCheck forms naming no rule — their region runs on to the file's
end) and `package-bare` (a bare `//nolint` — a `//` comment, never a block one — in the comment group directly above
`package`, at its column, which golangci-lint widens to the file: `packageDocOf`). Anywhere else, or naming its
rules, such a form reads as its line's. The line above a directive is no reason when it is the shebang or a line-1/2
coding or magic comment (`MAGIC_COMMENTS`); a Trivy / tfsec `:exp:<date>` or `:ws:<name>` after the directive is
part of it (the row's match takes them), never a reason; and a byte-order mark is stripped from line 1 — the added line, the text after the change and a
removed line 1 alike — before they are compared or read (git's diff keeps it, `readProjectText` drops it; on any
other line a U+FEFF is that line's own text).

## One rule, lowered where nobody else's input arrives

`mcp/src/runners/localProgram.ts` (3.27.0): `notLocalProgram(root)` says why a project is not told to be a program its own
user runs, or null. The Semgrep parser asks it once per run, only when a finding of `ANY_PARAMETER_RULE` is above info, and
lowers that rule alone; the fingerprint holds no severity, so a baseline is untouched. It reads properties of the project,
never a list of frameworks, and answers "not local" to anything unknown: a new accept there needs a test of the shape it
must still refuse. The user's view: docs/ci.md, "A path rule that asks about every parameter".

## Code nobody needs, tests that cannot fail (3.29.0)

`mcp/src/quality/junk.ts` (names, comments, catches), `weakTests.ts` (tests) and `readSource.ts` (one file, read once), run by
`quality_check` (`qualityCheck.ts#runJunk`), whole project and scope alike: the scope only filters the findings, because "used
nowhere" is a question about everything. Text in, findings out; it runs nothing and every finding is `info`. **The rule behind
every line of it: say nothing of what can't be seen.** Measured on four real projects, 278 open-source packages, the
standard libraries of Python and Go and 123 Rust crates:

- **A name is used when its word is anywhere**, in a string, a template, a document, or a file the scan leaves out (`add(file, quiet)`); or
  begins with text a program puts names together from (`'handle_' + kind`). Nothing is said of what a library offers
  (`Offers`; how many such names there are is in the run's `reason`), of an export of a file nothing imports or that `import * as` hands on (`Imports`), of a decorated definition, of a
  class its folder or its ending finds. A tracked file in a build's
  folder (`listTrackedOutput`; `add(file, 'output')`) is a use but of the names it defines itself. `findings(partial)` with part of the project unread: no name at all, and the run is
  `failed`, so that no older finding is taken for resolved.
- **Where a test ends is its indentation** (`endOfBlock`), on the lexer's code (strings and comments blank) after
  `withoutRegexes`; where that can't be told, the test is left out, and a helper is taken for one that checks (`ends`).
- **"Checks nothing" only when every call in it can be seen**: a function some file of the project defines and that checks
  nothing itself, or one of the language's own (`PLAIN`). An unknown call, a macro of another crate, the test's own argument
  (`t.same`), a tear-down that asserts, a type the compiler checks: silent. A new language needs its `PLAIN` and its `RE_DEFINED`.
- **`test-reads-source` and `test-of-a-deletion` only when the path resolves** (`pathOf`) to a file of the project, in the test's
  own language: a temporary folder, or a Rust list compared with the TypeScript one, is something else.
- **A comment repeats the code only when it is an order** (`RE_ORDER`): "Window events" is a title over a group of lines.
- **Commented code without semicolons** (`RE_CODE_BARE`, JavaScript and Go) needs one line that is more than a formula
  (`RE_NO_FORMULA`): compilers and shaders are full of comments that are only assignments.
- **Its time is linear in the text**: a line past 2 000 characters is blanked before any pattern sees it, a question asked of
  each test is answered from one pass over the file (`firstSet`, `collected`, `ends`: searching the file again for each took 92 s
  on 3 000 short tests), and `runJunk` lets the server breathe every 100 files. A new pattern gets a line in the "made to be
  slow" test, a new question of each test one in "a long file of short tests".

It never says a test is useless: only breaking the code answers that, and nothing here runs code.

## False alarms decided by content (3.28.0)

- `mcp/src/runners/specStateHashes.ts`: gitleaks' generic rule on dev-spec-driven's `.state.json`. The finding names a
  commit, a path and a line; the line is read back and has to be exactly `"<path>": "<sha1>"` or an event's time. Unread,
  another rule, another file: reported.
- `scannerParsers/semgrep.ts#withoutRegistryTwins`: `workflow-remote-script-run` leaves where the registry's own rule
  reported the same line, so what a project already accepted does not come back under another name.
- `runners/psalmRun.ts#testOnlySources`: which PHP only runs with the tests. A folder's name is not enough (a quiz has an
  `includes/tests/`): a file in it has to be a test case, and a script there that reads a request itself is analysed.

## The code says where a defect is (3.28.1)

`mcp/src/runners/lineDirectives.ts`: `//line`, `#line` and `#ExternalSource` move what cppcheck, gosec and the .NET
analyzers report to any file the code names. `lineDirectivesOf(root, files, family)` reads the files the scanner was given;
`placedBy(parser, directives)` wraps the parser. **A scanner of a compiled language that is added must be asked the same
question** (does it honour the language's line directive?), measured with a directive naming a path outside the project,
another file of the scan, and an accepted finding's line. The reading is loose on purpose: an instruction read where there
is none costs a second report, one missed hides a defect. Its unit test holds every form cppcheck 2.22.0 honoured.

## What an attacker tries first (3.25.0)

Five pieces, one idea: what an autonomous attack agent asks a new host for, asked by us first. Each says what it
proves and nothing more.

- `configs/semgrep/server-abuse.yml`: the shapes in the server's code (its header holds the origin, the corpus and the
  gaps). One language per rule: in a rule listing two, a pattern that does not exist in one of them silences the whole
  rule in both, with no error.
- `mcp/src/runners/composeExposure.ts` (pure): which image is a store or a panel, whether its port leaves the machine,
  whether its first login is an obvious one. Known by the image's name, never by the port: an unknown image is silent.
  "Asks for no login" is an accusation: `env_file`, `extends` or a key taken from the shell may hold the login, and then
  it is a `store`. A panel is judged by the keys that open the panel; its others repeat its database's password.
  Every compose finding carries `services.<name>` as its snippet — there is no line, and without it two services with
  one defect were one fingerprint.
- `mcp/src/dast/exposedFiles.ts`: thirteen fixed GETs, anonymous even when a credential is set, beside the inventory
  and outside `max_requests`. A finding needs the file's own content (a single-page app answers 200 to everything),
  and the body never reaches the evidence.
- `mcp/src/dast/crossUser.ts`: user B asks for what A may read. The proof is the same bytes, and every
  verdict that decides has its control. For `read_by_other`: A's answer holds something, a visitor does not get it, and
  the same path with an id that does not exist (`missingSibling`) gives something else. For `refused`: the server is
  seen to know B on some path (it asks a visitor to sign in, and gives B the page or a 404). A 403 alone is not that:
  the usual token check answers 403 to an expired one. The rest is `not_proven`, `open_to_all`, `too_large`… — said in
  words, never `ok` (`crossUserStatus`). The first version had one control for the origin and called any non-2xx
  `refused`: an expired token read as a clean bill (independent review of 3.25.0). GET only.
- `mcp/src/surface/loginCheck.ts`: `login_check` per route of the map. **`auth_hint` stays `unknown`** for every
  route read from code — it is a claim, `login_check` is what a reader would see. The costly error is a false
  `on_route`: `db.session.get(…)` is the database's session, not the user's (tested). So a guard speaks only for
  what `guardAt` can bound: from its line to the end of its block, on its router (`v1 := r.Group(…)` followed), below its
  path; a decorator for the class it is on. A docstring, an import and `only:` give nothing. `handler_elsewhere` keeps a
  Django `urls.py` from reading as a list of open routes.

## The metrics module

`mcp/src/metrics/` (3.17.0) is a leaf: no storage, no runner, no tool module imported. It reads the METRIC
lines of `metric-lines/1` (`metricLine.ts` — the contract is the fixture shared with dev-spec-driven,
[build-and-test.md](build-and-test.md)), judges them (`judge.ts`, exact decimals in `decimal.ts`), compares two
outputs and renders the `metrics` command's report (`compare.ts`; `metricFile.ts` is the one file read, a path
the operator named), and holds `perf_check`'s series rules (`perfSeries.ts`). `tools/perfCheck.ts` reads and
writes the `perf` rows (`scansRepo.listCompletedPerfSeries`, one statement per series); `src/cli.ts` re-exports
what the CLI uses directly — it is light, so `metrics` loads no `load*Modules()`. A `perf` row is `'never'`
(`history/scanRoles.ts`): it reports through `meta`, and as `'state'` it would be `latestStateScan`'s default.
`guardian://scans/history` leaves `perf` rows out (`scansRepo.listScanHistory`, in SQL, so its 50 are the other scans),
and `set_baseline` refuses a `'never'` type by `scan_id` and by `scan_type` alike. A run's samples come from its report:
CLS unrounded (its 0.01 tolerance is the summary's rounding step); the k6 series from its inputs only: the script, its
content and a digest of the `K6_*` settings perf_check hands k6, never a VU count k6 measured (k6 samples `vus_max`
from the start of the VUs' init, so its minimum jitters) — and, since 3.18.0, the local modules the script imports
(`k6Inputs.ts`: the `./`, `../`, `/` and `file://` specifiers of `… from '…'`, `import '…'`, `import('…')` and
`require('…')`, followed from module to module, each keyed by the sha256 of its bytes; at most 64, each under the
project file cap, all read before k6 runs). The formula is chosen by the script's text, never by a read: a module
that cannot be read is keyed as such (`missing`, `unreadable`, `too-large`) and a walk that throws keys a sentinel,
so a failed read can split a series, never join the runs from before the upgrade; a script that names no local
module keeps its 3.17.0 key. What the key leaves out: the files the script `open()`s (its data: one regenerated before
each run would make every run new, and k6 does not document what a relative `open()` resolves against), a module
named at run time (the label then says `inputs partly keyed`), a remote module beyond its URL, a commented-out import
(keyed anyway: comments are not stripped), k6's own config file and the other variables k6 is handed (`CI`, `LANG`,
`TZ`, `NODE_*`, the proxy), which a script can read through `__ENV` to set its load — `k6 run` hands it the system
environment by default, and `test/e2e/k6PerfCheck.test.ts` (E5) pins that `__ENV.CI` changes the load and keeps the
key. The `K6_*` settings are read from the MCP server's environment, so a value that changes between server starts
(a dated `K6_OUT` file) starts a new series at each start, not at each run. `--summary-export` has two shapes: the
legacy one perf_check reads (each metric's thresholds as `{ "<expression>": <failed> }`), and the raw one an option
(`newMachineReadableSummary`, which a `K6_*` setting can turn on) switches it to, with no metric perf_check reads — such
a run is not kept, and says so. A script's `handleSummary` never suppresses the export: k6's `summary-wrapper.js`
writes it whatever `handleSummary` returns. A label shows a query, the local modules and the `K6_*` settings as six
hex digits of a digest (`?…#ab12cd`).

## What a scan of the project's own files leaves out

Only the ROOT `.guardian/`'s generated output — `reports/`, the database,
`dashboard.html`, `last-grill.md`, the CLI's `.gitignore` — listed once in
`mcp/src/platform/guardianOutput.ts` and matched by exact project-relative
path (Semgrep's flags, gitleaks' working tree and in-place config, scopes,
the `.guardianignore` listing, the tree hash). A `.guardian` folder below the
root is the project's code: 3.3.0 left out every folder of that name and a
pull request hid a command injection in `lib/.guardian/` (review 10, finding
1). Never add `.guardian` to an any-depth exclusion; walks that only look for
manifests or languages may keep `PROJECT_WALK_EXCLUDE`, listings that stand
for what a scanner reads use `SCANNED_WALK_EXCLUDE`, and the two walks that
check what Trivy read (its manifests, its IaC-looking files) use
`trivyWalkSkipsDir` — build output left out at the root only, since Trivy
reads a `build/` at any depth (3.6.1). A Semgrep `--exclude`
with a slash is anchored at the GIT ROOT; measure one from Git Bash only with
`MSYS_NO_PATHCONV=1` (MSYS rewrites a leading `/`).

## Async git and the tree kill

`platform/gitSafety.ts` is loaded by the hook bundle, which may hold no npm
package, so it never imports `runners/childProcess.ts`. Its async runs
(`execGit`, `execGitBuffer`, the probes) go through an installable spawner;
`runners/gitExec.ts` installs the one on the shared tree kill, and
`runners/git.ts` (and every module calling `execGit` itself) imports it — a
new direct caller of `execGit` imports `runners/gitExec.js` too. The hooks
(SessionStart's `git status` and probes) keep the default, `spawnGitPlain`,
which stops git's tree with Node and the OS alone — git leads its own process
group on POSIX and the group is killed; on Windows System32's `taskkill /T /F`
runs before git is killed — and answers at most 2 s after a stop, whatever
still holds the pipes (`gitSafetyPlainSpawn.test.ts`). Before 3.4.0's merge it
killed git alone and waited for the pipes, so a helper git had started held
the SessionStart briefing for as long as it lived.
