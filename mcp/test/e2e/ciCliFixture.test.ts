/**
 * End-to-end test of `cli/dev-guardian.mjs`'s `scan` and `baseline update`
 * commands, invoked as a REAL SUBPROCESS (`node cli/dev-guardian.mjs ...`) —
 * the only test that catches a defect in argument dispatch, because that is
 * how a user (or a CI pipeline) actually runs this tool. Everything in
 * `mcp/test/unit/ci/*` and `mcp/test/integration/ciRunScans.test.ts` proves
 * the TypeScript underneath is right; this file proves the shim wires it up.
 *
 * ---- Two tiers ------------------------------------------------------------
 *
 * "usage and safety" tests never reach a real scanner — they assert on
 * argument parsing and the pwn-request guard, and must return in well under
 * a second. If one of these starts taking real scan time, that is itself a
 * sign the implementation validates too late.
 *
 * "against a real fixture" tests run the actual scan pipeline (real Semgrep,
 * real gitleaks, real Trivy) via a real subprocess, once per `describe`
 * block in a shared `beforeAll`, and assert on facets of that one result —
 * same technique as `dastFixture.test.ts`'s `runA`/`runB`, to keep wall
 * clock down. They follow this project's own established skip discipline
 * (`rulePackFixture.test.ts`'s header comment): SKIPPED, not silently
 * passed, when the toolchain is not on PATH, and `GUARDIAN_REQUIRE_SEMGREP=1`
 * turns that absence into a hard failure instead of a quiet skip.
 *
 * ---- Why the fixture is a real git repo ------------------------------------
 *
 * It is what a CI checkout is. `security_scan_full`'s secrets pass reads git
 * history AND the uncommitted files of a repository (a directory that is not
 * one is scanned as plain files — see `runners/gitleaksScan.ts`), so the
 * fixture exercises the history pass a pipeline actually runs.
 */

import { execa } from 'execa';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { type SpawnSyncReturns } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, beforeAll, vi } from 'vitest';
import { spawnSyncCapped, timeoutAbove } from '../helpers/spawnCap.js';

import { detectOs } from '../../src/platform/osDetect.js';
import { rmDirOrDefer } from '../helpers/tempDir.js';
import { isInstalled, PROBE_TIMEOUT_MS } from '../helpers/toolchain.js';

const here = dirname(fileURLToPath(import.meta.url));
// mcp/test/e2e -> mcp/test -> mcp -> repo root
const REPO_ROOT = resolve(here, '..', '..', '..');
const CLI = resolve(REPO_ROOT, 'cli', 'dev-guardian.mjs');

/**
 * Wall-clock ceiling on a CLI SUBPROCESS that is not expected to reach a real
 * scanner — a usage error, a help screen, a refusal. Every such run measures
 * well under two seconds on an idle machine; this is a hang-breaker, and
 * nothing in this file asserts anything by reaching it.
 *
 * It was 10_000, and that was tight enough to be an assertion by accident:
 * with three other vitest suites competing for the CPU, the crash-on-boot
 * test below took 10.03s and `spawnSync` killed the CLI, so `r.status` came
 * back `null` and the test failed on `expect(r.status).toBe(3)` — a load
 * measurement wearing the costume of a behavioural failure. Reproduced
 * deliberately (60 busy processes) before this change. 45s is far past
 * anything these runs legitimately take and still finite.
 */
const FAST_TIMEOUT_MS = 45_000;

/**
 * Wall-clock ceiling on a CLI subprocess that DOES run the real pipeline —
 * semgrep, gitleaks and Trivy over a two-file fixture — and on the vitest
 * hook or test that awaits it. Also a hang-breaker; nothing asserts anything
 * by reaching it.
 *
 * It was 150_000, and that was crossed: with three other vitest files
 * running and 60 busy processes on the box, the shared `beforeAll` scan of
 * the "real, clean fixture" block below was killed by `spawnSync`, and its
 * four dependent tests then failed on an empty stdout, a missing SARIF file
 * and a null exit status — three behavioural-looking failures from one
 * exhausted timer. The same scan measures 17.8s as a lone subprocess on a
 * machine already at 90% CPU, so the honest reading of that 150s is not
 * "the scan got slow" but "eight suites' worth of scanners were queued
 * behind each other".
 *
 * Ten minutes is far past anything a healthy run of this fixture takes. The
 * only cost of it being large is how long a genuinely hung CLI takes to be
 * reported — which is the right side to err on: a ceiling that fires on a
 * busy machine reports the machine, and teaches the reader to disregard the
 * suite.
 */
const SCAN_TIMEOUT_MS = 600_000;

/**
 * Vitest per-test timeout for the `--start-command` block, whose tests each
 * spawn a CLI subprocess that itself spawns an application. Must stay above
 * `FAST_TIMEOUT_MS` so a subprocess that genuinely hangs is reported by
 * `spawnSync`'s own timeout — which names the CLI — rather than by vitest
 * killing the test around it, which names nothing.
 */
const START_COMMAND_SUITE_TIMEOUT_MS = 60_000;

// Every other test in this file runs the CLI under FAST_TIMEOUT_MS too, and
// vitest's 10 s default would fail a slow one after the fact — anonymously —
// long before the 45 s cap could name it (review 3.0, R7-I1).
vi.setConfig({ testTimeout: timeoutAbove(FAST_TIMEOUT_MS) });

/* ------------------------------------------------------------------ */
/* Toolchain availability — same technique as rulePackFixture.test.ts  */
/* ------------------------------------------------------------------ */


/**
 * The directory holding `bin`'s executable, or `null` if it can't be
 * resolved. Used to build a PATH that excludes exactly one tool for the
 * missing-scanner coverage test below — a real, black-box way to force
 * `security_scan_full` to report a tool as not installed, without mocking
 * anything (this is a subprocess e2e; there is nothing in-process to mock).
 */
async function resolveBinDir(bin: string): Promise<string | null> {
  try {
    // Same probe, and the same reason for the same generous ceiling as
    // `isInstalled`: this result gates `it.skipIf(... || !SEMGREP_DIR)`, so a
    // probe that times out on a busy machine silently skips a test that had
    // everything it needed. See `test/helpers/toolchain.ts`.
    const r = await execa(detectOs() === 'win32' ? 'where' : 'which', [bin], {
      reject: false,
      timeout: PROBE_TIMEOUT_MS,
    });
    if (r.exitCode !== 0) return null;
    const first = r.stdout.split(/\r?\n/)[0]?.trim();
    return first ? dirname(first) : null;
  } catch {
    return null;
  }
}

// security_scan_full's children expect semgrep (scan_sast), gitleaks
// (scan_secrets) and trivy (scan_deps, scan_iac) on a project with no
// Python; bandit and the .NET analyzers are conditional. All three genuinely
// installed is what "coverage: full" requires here.
const SEMGREP_INSTALLED = await isInstalled('semgrep');
const GITLEAKS_INSTALLED = await isInstalled('gitleaks');
const TRIVY_INSTALLED = await isInstalled('trivy');
const TOOLCHAIN_AVAILABLE = SEMGREP_INSTALLED && GITLEAKS_INSTALLED && TRIVY_INSTALLED;
const SEMGREP_DIR = SEMGREP_INSTALLED ? await resolveBinDir('semgrep') : null;
// scan_sast falls back to the Semgrep Docker image when semgrep is not on
// PATH, so a run meant to be missing Semgrep must not see docker either.
const DOCKER_DIR = await resolveBinDir('docker');
const REQUIRE_SEMGREP = process.env['GUARDIAN_REQUIRE_SEMGREP'] === '1';

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function runCli(
  args: string[],
  timeout = FAST_TIMEOUT_MS,
  env: NodeJS.ProcessEnv = process.env,
): SpawnSyncReturns<string> {
  // A CLI killed by `timeout` throws SpawnCapError, naming the command.
  return spawnSyncCapped(process.execPath, [CLI, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout,
    env,
  });
}

/**
 * `process.env` with `SEMGREP_DIR` (and `DOCKER_DIR`, which would otherwise
 * run Semgrep from its image) filtered out of PATH — everything else
 * (gitleaks, Trivy, node itself) stays reachable, so the resulting run has a
 * genuine, targeted gap (semgrep specifically), not a wholesale broken
 * environment. `PATH`/`Path` casing: Node normalises env var name lookups
 * case-insensitively on Windows, so `process.env.PATH` is reliable on both
 * platforms without special-casing.
 */
function envWithoutSemgrep(): NodeJS.ProcessEnv {
  if (!SEMGREP_DIR) return process.env;
  const sep = detectOs() === 'win32' ? ';' : ':';
  const targets = new Set([resolve(SEMGREP_DIR), ...(DOCKER_DIR ? [resolve(DOCKER_DIR)] : [])]);
  const currentPath = process.env['PATH'] ?? '';
  const filtered = currentPath
    .split(sep)
    .filter((segment) => segment.length === 0 || !targets.has(resolve(segment)))
    .join(sep);
  return { ...process.env, PATH: filtered };
}

/**
 * A directory that exists but is not scanned — enough for the "usage and
 * safety" tests, which must never reach a real scanner. Kept separate from
 * the real fixture below so a bug that validates too late (falls through to
 * a real scan) turns into a slow/timing-out test rather than a passing one.
 */
function makeBareDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/**
 * A minimal, clean, real git repository: a bare Node package with one
 * inert function, nothing a scanner should ever flag. `git init` + a real
 * commit is load-bearing for gitleaks (see module doc); `map_attack_surface`
 * and `detect_stack` do not require it but are unaffected by it either.
 */
async function makeScannableFixture(prefix: string): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  writeFileSync(
    join(dir, 'package.json'),
    `${JSON.stringify({ name: 'guardian-ci-cli-fixture', version: '1.0.0', private: true }, null, 2)}\n`,
  );
  writeFileSync(
    join(dir, 'index.js'),
    "'use strict';\n\nfunction add(a, b) {\n  return a + b;\n}\n\nmodule.exports = { add };\n",
  );
  await execa('git', ['init'], { cwd: dir });
  await execa('git', ['config', 'user.email', 'guardian-ci-cli-fixture@example.com'], { cwd: dir });
  await execa('git', ['config', 'user.name', 'Guardian CI CLI Fixture'], { cwd: dir });
  await execa('git', ['add', '-A'], { cwd: dir });
  await execa('git', ['commit', '-m', 'initial'], { cwd: dir });
  return dir;
}

function rmDir(dir: string): void {
  // Best-effort: called from `finally` blocks, so a locked file during
  // teardown (e.g. a scanner subprocess that hadn't fully released its
  // handle yet) must never THROW here and mask the test's own assertion
  // result — an exception raised inside `finally` replaces an in-flight
  // failure from the `try` block above it, which would turn a correctly
  // failing assertion into a confusing, unrelated EPERM instead. A directory
  // left behind because cleanup itself failed is removed at the end of the
  // run (`rmDirOrDefer`), never a reason to hide what the test found.
  rmDirOrDefer(dir);
}

/* ------------------------------------------------------------------ */
/* dev-guardian scan — usage and the pwn-request guard (fast)          */
/* ------------------------------------------------------------------ */

describe('dev-guardian scan — usage and safety (no real scanner reached)', () => {
  it('exits 3 on an unknown flag, naming it', () => {
    const r = runCli(['scan', '--nope']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--nope/);
  });

  it.each([
    ['scan', '-h'],
    ['scan', '--help'],
    ['scan', 'help'],
    ['baseline', '--help'],
  ])('answers `%s %s` with the help text, not a usage error', (cmd, flag) => {
    // Found by cloning the published v1.3.0 tag and typing the first thing
    // anyone types. Every one of these used to hit the flag parser and come
    // back `error: Unknown flag: --help` at exit 3, with no pointer to where
    // help actually lived (only the bare `dev-guardian --help` worked).
    const r = runCli([cmd, flag]);
    expect(r.status).toBe(0);
    // Discriminates against "exits 0 having silently done nothing": the help
    // text must actually be the thing on stdout.
    expect(r.stdout).toMatch(/--fail-on/);
    expect(r.stdout).toMatch(/--sarif/);
  });

  it('does NOT treat --help as ours once --start-command has claimed the rest', () => {
    // `--start-command npm start --help` asks npm for help, not us. Printing
    // our usage and exiting 0 would report a scan that never ran as a success
    // — the exact shape this CLI exists to avoid. Exit 3 here is the real
    // refusal (--start-command requires --base-url), which proves the tokens
    // reached the scan parser rather than the help short-circuit.
    const r = runCli(['scan', '--start-command', 'node', '--help']);
    expect(r.status).toBe(3);
    expect(r.stdout).not.toMatch(/--fail-on/);
  });

  it('exits 3, naming the flag, when --sarif is the last token (no value)', () => {
    // Important 1 (final-review.md). Before this fix, `argv[++i]` past the
    // end of argv silently evaluated to `undefined`, `out.sarif` ended up
    // `undefined`, `if (opts.sarif)` read exactly like "the flag was never
    // passed", and the run wrote no SARIF file and exited 0 (PASS) — with
    // nothing anywhere saying so. This is precisely what a pipeline hits
    // parameterising the README's own `--sarif $SARIF_PATH` snippet the
    // moment SARIF_PATH is unset: the shell drops the empty expansion
    // entirely, leaving `--sarif` as the literal last argv token.
    const r = runCli(['scan', '--sarif']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--sarif/);
    expect(r.stderr).toMatch(/requires a value/i);
  });

  it('exits 3, naming the flag, when --sarif is given an explicit empty value (space form: --sarif "")', () => {
    // Coordinator follow-up to Important 1: an unset CI variable in
    // `--sarif $SARIF_PATH` can ALSO expand to an explicit empty argument
    // rather than dropping the token entirely, depending on how the
    // variable is referenced — argv[i + 1] then EXISTS (it's `''`), so the
    // missing-operand guard alone did not catch this: `if (opts.sarif)` was
    // falsy for `''` exactly as it was for `undefined`, so this used to
    // silently write no SARIF and exit whatever the gate said, never a
    // usage error. Confirmed by direct execution before this test was
    // written: exit 0 / PASS / no file, on both Windows and Linux.
    const r = runCli(['scan', '--sarif', '']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--sarif/);
    expect(r.stderr).toMatch(/requires a value/i);
  });

  it('exits 3, naming the flag, when --sarif is given an explicit empty value (equals form: --sarif=)', () => {
    // The other spelling of the identical trigger: `--sarif=$SARIF_PATH`
    // with SARIF_PATH unset expands to exactly this token, the same way
    // `--sarif $SARIF_PATH` expands to the last-token case above. Both
    // spellings must be refused identically, or a user's outcome depends on
    // which one their pipeline happened to write.
    const r = runCli(['scan', '--sarif=']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--sarif/);
    expect(r.stderr).toMatch(/requires a value/i);
  });

  it('does NOT extend the empty-operand refusal to --base-url — an empty target is a real, meaningful value', () => {
    // Guards a future "fix" that over-generalises the --sarif change above:
    // --base-url "" / --base-url= must keep flowing through to scan_dast,
    // which reads it and refuses with a real `unsupported_target` coverage
    // gap (exit 2 in a full run) — a working, tested behaviour the
    // coordinator explicitly measured and flagged as NOT to regress.
    // Paired with a deliberately invalid --fail-on so the run fails FAST on
    // that (before ever reaching runScans, still inside the "no real
    // scanner reached" tier) rather than needing a real scan to prove
    // --base-url's own value was accepted: if the empty --base-url were
    // wrongly treated as a missing operand, parsing would fail on
    // *--base-url*, before --fail-on is ever even checked, and the message
    // would name --base-url instead.
    const spaceForm = runCli(['scan', '--base-url', '', '--fail-on', 'totally-bogus']);
    expect(spaceForm.status).toBe(3);
    expect(spaceForm.stderr).toMatch(/--fail-on/);
    expect(spaceForm.stderr).not.toMatch(/--base-url/);

    const equalsForm = runCli(['scan', '--base-url=', '--fail-on', 'totally-bogus']);
    expect(equalsForm.status).toBe(3);
    expect(equalsForm.stderr).toMatch(/--fail-on/);
    expect(equalsForm.stderr).not.toMatch(/--base-url/);
  });

  it('exits 3, not a false coverage: full, when --base-url is the last token (no value)', () => {
    // Important 2 (final-review.md). Before this fix, the same silent
    // `undefined` reached `runScans.ts#buildSequence`'s
    // `opts.baseUrl !== undefined` check, dropping scan_dast from the
    // pipeline — and because the step never ran at all, it contributed no
    // coverage gap either, so the run reported `coverage: full` and exited
    // 0 despite never DAST-testing anything the caller asked it to.
    const r = runCli(['scan', '--base-url']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--base-url/);
    expect(r.stderr).toMatch(/requires a value/i);
  });

  it('applies the same --base-url guard to `baseline update`, the second call site', () => {
    // The identical bug lived at a second, independent call site
    // (parseBaselineUpdateArgs, cli/dev-guardian.mjs:533) — guards a fix
    // that patches parseScanArgs alone and leaves baseline update's own
    // copy of the same mistake in place.
    const r = runCli(['baseline', 'update', '--base-url']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--base-url/);
    expect(r.stderr).toMatch(/requires a value/i);
  });

  it('gives --project the same clean, flag-naming usage error when it is the last token', () => {
    // Bonus proof the shared helper closes this for EVERY value-taking
    // flag, not only the two that used to fail silently: --project used to
    // reach exit 3 only via `resolve(undefined)` throwing into the generic
    // `fatal()` catch-all ("ugly-but-correct exit 3", per final-review.md) —
    // a message that never named --project at all.
    const r = runCli(['scan', '--project']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--project/);
    expect(r.stderr).not.toMatch(/unexpected error/i);
  });

  it('exits 3 and refuses when --start-command comes from a repo config file, naming the file and the reason', () => {
    // The pwn-request guard. A fork's pull request can edit a repository
    // file; it must never gain code execution on the runner that way. Write
    // .guardian/ci.json declaring start_command, then run WITHOUT
    // --start-command on argv — the mere presence of the key in the file
    // must be refused on its own, not just when argv also names it.
    const dir = makeBareDir('guardian-ci-cli-repoconfig-');
    try {
      mkdirSync(join(dir, '.guardian'), { recursive: true });
      writeFileSync(
        join(dir, '.guardian', 'ci.json'),
        `${JSON.stringify({ start_command: ['node', 'server.js'] })}\n`,
      );

      const r = runCli(['scan', '--project', dir]);

      expect(r.status).toBe(3);
      // Names the FILE...
      expect(r.stderr).toMatch(/\.guardian[\\/]ci\.json/);
      // ...and the REASON (argv-only), not just a generic usage error. A
      // wrong implementation that exits 3 for "config error" without saying
      // why would satisfy a bare `toBe(3)` and a loose /start.command/i but
      // fail these.
      expect(r.stderr).toMatch(/command line|argv/i);
      expect(r.stderr).toMatch(/fork|pull request/i);
      // And it must never have reached the scan pipeline: no baseline, no
      // reports directory — proof the refusal happened before any work.
      expect(existsSync(join(dir, '.guardian', 'baseline.json'))).toBe(false);
      expect(existsSync(join(dir, '.guardian', 'reports'))).toBe(false);
    } finally {
      rmDir(dir);
    }
  });

  it('applies the same repo-config refusal to `baseline update`, not only `scan`', () => {
    // Guards the wrong implementation that wires the guard into cmdScan
    // only: `baseline update` also runs the pipeline and must not become the
    // unguarded back door.
    const dir = makeBareDir('guardian-ci-cli-repoconfig-baseline-');
    try {
      mkdirSync(join(dir, '.guardian'), { recursive: true });
      writeFileSync(
        join(dir, '.guardian', 'ci.json'),
        `${JSON.stringify({ start_command: ['node', 'server.js'] })}\n`,
      );

      const r = runCli(['baseline', 'update', '--project', dir]);

      expect(r.status).toBe(3);
      expect(r.stderr).toMatch(/\.guardian[\\/]ci\.json/);
      expect(existsSync(join(dir, '.guardian', 'baseline.json'))).toBe(false);
    } finally {
      rmDir(dir);
    }
  });

  it('exits 3 when --start-command is given without --base-url, with a message distinct from the repo-config refusal', () => {
    // --start-command and --base-url are the same origin (the task report's
    // resolution): the health URL startApp polls and the scan_dast target
    // are one flag, so --start-command alone is a genuine usage mistake, not
    // a missing capability. This must still read as a clearly DIFFERENT
    // message from the repo-config refusal above, or a reader (and a test)
    // cannot tell "you forgot a flag" apart from "a fork tried to smuggle a
    // command in".
    const dir = makeBareDir('guardian-ci-cli-startcmd-argv-');
    try {
      const r = runCli(['scan', '--project', dir, '--start-command', 'node', 'server.js']);
      expect(r.status).toBe(3);
      expect(r.stderr).toMatch(/start.command/i);
      expect(r.stderr).toMatch(/--base-url/);
      // Must NOT be the repo-config message — different problem, different words.
      expect(r.stderr).not.toMatch(/fork|pull request/i);
      expect(r.stderr).not.toMatch(/\.guardian[\\/]ci\.json/);
      // And it must never have reached the pipeline (no reports directory) —
      // proof this is caught by validation, before any process is started.
      expect(existsSync(join(dir, '.guardian', 'reports'))).toBe(false);
    } finally {
      rmDir(dir);
    }
  });

  it('--start-command consumes the rest of argv as the command, not as more flags', () => {
    // Guards an implementation that stops at the next token starting with
    // "--" instead of treating everything after --start-command as the
    // command's own argv. If it mis-parses, "--project" would be consumed as
    // part of the (rejected) command instead of being read as the flag, and
    // this dir would never be resolved/used at all — either way the test
    // below still expects exit 3 (no --base-url given), so this is really
    // pinned by the companion test above; this one additionally proves
    // passing extra "--looking" tokens after --start-command does not itself
    // produce an "unknown flag" error.
    const dir = makeBareDir('guardian-ci-cli-startcmd-argv2-');
    try {
      const r = runCli(['scan', '--start-command', 'node', 'server.js', '--port', '4000', '--project', dir]);
      expect(r.status).toBe(3);
      // If "--project" had been parsed as a real flag (wrong: it's supposed
      // to be part of the start-command's own argv here), we would still hit
      // the same --base-url-required refusal — so the discriminator is that
      // this must NOT be an "Unknown flag" usage error naming --port.
      expect(r.stderr).not.toMatch(/unknown flag/i);
    } finally {
      rmDir(dir);
    }
  });

  it.each([['scan'], ['baseline', 'update']])(
    'accepts --local-only on `%s` (a flag, not an unknown one) and documents it',
    (...cmd) => {
      // Paired with an invalid --fail-on / an unknown flag so the run stops at
      // validation: if --local-only were not a known flag, parsing would fail
      // on IT first and the message would name it.
      const r =
        cmd[0] === 'scan'
          ? runCli(['scan', '--local-only', '--fail-on', 'totally-bogus'])
          : runCli(['baseline', 'update', '--local-only', '--nope']);
      expect(r.status).toBe(3);
      expect(r.stderr).not.toMatch(/--local-only/);
      expect(runCli(['scan', '--help']).stdout).toMatch(/--local-only/);
    },
    // Two CLI subprocesses; each is bounded by FAST_TIMEOUT_MS itself.
    FAST_TIMEOUT_MS * 2 + 5_000,
  );

  it('exits 3 on an invalid --fail-on value, naming it', () => {
    const r = runCli(['scan', '--fail-on', 'urgent']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--fail-on/);
    expect(r.stderr).toMatch(/urgent/);
  });

  it('exits 3 on an invalid --format value, naming it', () => {
    const r = runCli(['scan', '--format', 'xml']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--format/);
    expect(r.stderr).toMatch(/xml/);
  });

  it('exits 3 when --project does not exist', () => {
    const missing = join(tmpdir(), 'guardian-ci-cli-does-not-exist-xyz');
    const r = runCli(['scan', '--project', missing]);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--project/);
  });

  it('exits 3 on an unknown baseline subcommand, naming it', () => {
    const r = runCli(['baseline', 'bogus']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/bogus/);
  });

  it('exits 3 on an unknown flag to `baseline update`, naming it', () => {
    const r = runCli(['baseline', 'update', '--nope']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--nope/);
  });
});

/* ------------------------------------------------------------------ */
/* dev-guardian scan — starting the application (--start-command)      */
/* ------------------------------------------------------------------ */
//
// The `appRunner.ts` unit suite (`test/unit/ci/appRunner.test.ts`) already
// proves process lifecycle in depth — timeouts, tree-kills, no-shell — real
// child processes, mutation-tested. What THAT suite cannot prove is that
// `cli/dev-guardian.mjs` actually WIRES it in correctly: does the real
// subprocess CLI start the app, does it stop the app on every exit path
// (including a failure), does it require --base-url. That is what these two
// tests are for — the same "argument dispatch" gap this whole file exists to
// close (see the module doc comment) applied to Task 6's own wiring.

async function getFreePort(): Promise<number> {
  const probe: Server = createServer();
  await new Promise<void>((resolvePort, reject) => {
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => resolvePort());
  });
  const addr = probe.address();
  await new Promise<void>((resolveClose) => probe.close(() => resolveClose()));
  if (addr === null || typeof addr === 'string') {
    throw new Error('getFreePort: no address');
  }
  return addr.port;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitUntilDead(pid: number, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (isAlive(pid)) {
    if (Date.now() >= deadline) {
      throw new Error(`pid ${pid} is still alive ${timeoutMs}ms after the CLI exited`);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** Reports its own pid to `argv[2]`, then listens on `argv[1]` and answers
 *  200 to anything — the target `--start-command` starts and `--base-url`
 *  points at. */
const FIXTURE_APP_SCRIPT = `
const { createServer } = require('node:http');
const { writeFileSync } = require('node:fs');
const port = Number(process.argv[1]);
const pidfile = process.argv[2];
writeFileSync(pidfile, String(process.pid));
createServer((req, res) => { res.writeHead(200); res.end('ok'); }).listen(port, '127.0.0.1');
`;

/** Exits immediately with a nonzero code, never listening — simulates a
 *  `--start-command` that is simply wrong (typo, missing dependency). */
const CRASHES_IMMEDIATELY_SCRIPT = `process.exit(9);`;

/**
 * Spawns a grandchild, reports `{ parent, grandchild }` pids to `argv[2]`,
 * then listens on `argv[1]` — for the "scan throws while the app is
 * healthy" test below, where proving the started TREE (not just the
 * direct process) is torn down is the whole point, same reasoning as
 * `appRunner.test.ts`'s own fixtures — including the grandchild ending by
 * itself after ten minutes, so a test that times out cannot leave it running
 * for good.
 */
const FIXTURE_APP_WITH_GRANDCHILD_SCRIPT = `
const { createServer } = require('node:http');
const { spawn } = require('node:child_process');
const { writeFileSync } = require('node:fs');
const port = Number(process.argv[1]);
const pidfile = process.argv[2];
const gc = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 600000);'], { stdio: 'ignore', detached: process.platform === 'win32' });
gc.unref();
gc.on('spawn', () => {
  writeFileSync(pidfile, JSON.stringify({ parent: process.pid, grandchild: gc.pid }));
  createServer((req, res) => { res.writeHead(200); res.end('ok'); }).listen(port, '127.0.0.1');
});
`;

interface PidPair {
  parent: number;
  grandchild: number;
}

function isPidPair(x: unknown): x is PidPair {
  if (typeof x !== 'object' || x === null) return false;
  const rec = x as Record<string, unknown>;
  return typeof rec['parent'] === 'number' && typeof rec['grandchild'] === 'number';
}

function readPidPair(path: string): PidPair {
  const data: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!isPidPair(data)) {
    throw new Error(`${path} did not contain a { parent, grandchild } pid pair`);
  }
  return data;
}

/**
 * `process.env` with every OS-recognised temp-directory variable pointed at
 * a path that does not exist — forces `runScans()`'s own `mkdtemp()` call
 * to fail for REAL, no code mutation needed (confirmed directly: the
 * resulting error is a genuine `ENOENT`, not a simulated one). `os.tmpdir()`
 * reads `TMPDIR` on POSIX and `TEMP`/`TMP` on Windows; overriding all three
 * keeps this meaningful on whichever platform runs it, matching this file's
 * own `PATH`/`Path` cross-platform-casing precedent above.
 *
 * Below a regular FILE, not merely a missing directory (3.3.0): the CLI turns
 * Node's compile cache on at start, and Node creates the cache directory —
 * with every missing parent — under the temp directory, which used to make
 * that `mkdtemp()` succeed. Nothing can create a directory below a file.
 */
const BROKEN_TMP_HOLDERS: string[] = [];
afterAll(() => {
  for (const dir of BROKEN_TMP_HOLDERS) rmDir(dir);
});

function envWithBrokenTmpdir(): NodeJS.ProcessEnv {
  const holder = makeBareDir('guardian-ci-cli-tmpdir-blocker-');
  BROKEN_TMP_HOLDERS.push(holder);
  const blocker = join(holder, 'a-file');
  writeFileSync(blocker, '');
  const bogus = join(blocker, 'nested');
  return { ...process.env, TMPDIR: bogus, TEMP: bogus, TMP: bogus };
}

describe('dev-guardian scan — starting the application (--start-command)', () => {
  it('starts the application for the DAST pass, then stops it once the scan ends', async () => {
    const dir = await makeScannableFixture('guardian-ci-cli-startapp-');
    const pidfile = join(dir, 'app.pid');
    try {
      const port = await getFreePort();
      const r = runCli(
        [
          'scan',
          '--project',
          dir,
          '--base-url',
          `http://127.0.0.1:${port}/`,
          '--authorized-target',
          '--start-command',
          'node',
          '-e',
          FIXTURE_APP_SCRIPT,
          String(port),
          pidfile,
        ],
        SCAN_TIMEOUT_MS,
      );

      // Reached the real pipeline and came back with a genuine CI verdict —
      // not a usage error. A wrong implementation that never actually wires
      // --start-command through (silently ignoring it, or mis-validating a
      // correctly-formed command) would most plausibly show up as exit 3.
      expect(
        r.status,
        `expected a CI verdict (0/1/2), got ${String(r.status)}. stdout:\n${r.stdout}\nstderr:\n${r.stderr}`,
      ).not.toBe(3);

      // The load-bearing assertion: the fixture app genuinely ran (its own
      // pidfile — written from inside that process — proves it started for
      // real, not merely that --start-command was accepted) AND is gone by
      // the time this CLI subprocess has exited. A wrong implementation that
      // starts the app but never stops it would leave this pid alive
      // indefinitely; this is the property the design of record and the brief both
      // call the one that matters most.
      const pid = Number(readFileSync(pidfile, 'utf8').trim());
      expect(Number.isInteger(pid)).toBe(true);
      await waitUntilDead(pid);
    } finally {
      rmDir(dir);
    }
  }, SCAN_TIMEOUT_MS + 10_000);

  it('exits 3 — fast, not hanging — when the started application fails before the health check ever passes', () => {
    // Guards the exact bug the task report's own self-review traced: if
    // `usageError` (which calls `process.exit()`) were ever reached from
    // inside a catch still nested in the try/finally that owns `app.stop()`,
    // JS control flow skips that finally entirely — verified directly with
    // a minimal reproduction (see the report) — so a scan whose app fails to
    // start would exit 3 correctly EVEN IF teardown were silently skipped.
    // This test cannot observe that internal skip directly (there is
    // nothing left running for this particular fixture to prove leaked —
    // process.exit(9) has already exited on its own before the health check
    // even notices), so what it pins is the outward, user-visible contract:
    // a clear, fast exit 3 naming the failure, never a hang and never an
    // unhandled-rejection-shaped crash.
    const dir = makeBareDir('guardian-ci-cli-startapp-crash-');
    try {
      const r = runCli(
        [
          'scan',
          '--project',
          dir,
          '--base-url',
          'http://127.0.0.1:1/',
          '--start-command',
          'node',
          '-e',
          CRASHES_IMMEDIATELY_SCRIPT,
        ],
        FAST_TIMEOUT_MS,
      );
      // "Not hanging" is proven by the two assertions below TOGETHER, and no
      // longer by a stopwatch.
      //
      // The CLI's own health-check budget for a started application is
      // APP_START_TIMEOUT_MS — 60 seconds (`cli/dev-guardian.mjs`). The wrong
      // implementation, the one that polls the health url without ever
      // noticing the process underneath it died, spends all 60 of them. This
      // subprocess is killed at FAST_TIMEOUT_MS (45s) — comfortably short of
      // that — so that implementation cannot produce a status of 3 here at
      // all; `runCli` throws SpawnCapError. And a run that DID wait the budget
      // out would report "timed out after 60000ms", never the exit code,
      // since those two messages come from mutually exclusive branches of
      // `waitForHealthy`.
      //
      // What replaced: `expect(Date.now() - started).toBeLessThan(5_000)`,
      // measured at 1711ms alone and 5772ms under concurrent load — a number
      // that says more about the machine than about the CLI. The 45s/60s gap
      // above carries the same meaning with a margin load cannot close. See
      // appRunner.test.ts's `expectSettlesPromptly` for the same property
      // asserted the same way at the module boundary.
      expect(
        r.status,
        `expected exit 3. (A SpawnCapError instead means the CLI was killed at FAST_TIMEOUT_MS ` +
          `(${FAST_TIMEOUT_MS}ms), which for this fixture means it never noticed the crash and ` +
          `sat on its own 60s health-check budget instead.) stderr:\n${r.stderr}`,
      ).toBe(3);
      expect(r.stderr).toMatch(/exit(ed)? code 9/i);
    } finally {
      rmDir(dir);
    }
  });

  it('stops the started application — including a grandchild — when the scan throws AFTER the app is already healthy', async () => {
    // Coordinator review, Finding 4: §7's teardown clause reads "a scan
    // that CRASHES must not leave the user's application running", and the
    // shipped code handles it with a deliberately unusual stash-then-
    // check-after shape in cmdScan (see its own comment) — but no test
    // exercised that shape until now. The reviewer reverted cmdScan to the
    // obvious `catch { return usageError(...) } finally { app.stop() } `
    // shape and found the started application's grandchild orphaned while
    // the ENTIRE suite, including the other two tests in this block, still
    // passed — because neither of them has an app that is both ALREADY
    // healthy AND still running at the moment runScans() itself throws.
    // This test is built specifically to occupy that gap.
    //
    // Forces a REAL throw with no code mutation: every OS-recognised
    // temp-dir env var is pointed at a path that does not exist, so
    // runScans()'s own `mkdtemp()` fails for real (confirmed directly —
    // the resulting error is a genuine ENOENT) — the failure lands squarely
    // inside `cmdScan`'s try block, after `startApp()` has already
    // resolved.
    const dir = makeBareDir('guardian-ci-cli-throws-mid-scan-');
    const pidfile = join(dir, 'app.pid');
    try {
      const port = await getFreePort();
      const r = runCli(
        [
          'scan',
          '--project',
          dir,
          '--base-url',
          `http://127.0.0.1:${port}/`,
          '--start-command',
          'node',
          '-e',
          FIXTURE_APP_WITH_GRANDCHILD_SCRIPT,
          String(port),
          pidfile,
        ],
        SCAN_TIMEOUT_MS,
        envWithBrokenTmpdir(),
      );

      // Confirms the failure happened where this test means it to — inside
      // runScans(), via mkdtemp — not somewhere earlier that would prove
      // nothing about teardown-on-throw specifically.
      expect(r.status).toBe(3);
      expect(r.stderr).toMatch(/scan failed to run/i);
      expect(r.stderr).toMatch(/mkdtemp/i);

      // The assertion that matters, same shape as appRunner.test.ts's own:
      // the pidfile (written from inside the fixture, proving it genuinely
      // ran and was genuinely healthy — the CLI only reaches runScans()
      // after startApp() resolves) names both a direct process and a
      // grandchild, and BOTH must be gone. A wrong implementation that
      // orphans the grandchild specifically — the exact regression the
      // reviewer demonstrated — passes a check that only inspects the
      // direct process; this is why both are asserted.
      const pids = readPidPair(pidfile);
      await waitUntilDead(pids.parent);
      await waitUntilDead(pids.grandchild);
    } finally {
      rmDir(dir);
    }
  }, SCAN_TIMEOUT_MS + 10_000);
}, START_COMMAND_SUITE_TIMEOUT_MS);

/* ------------------------------------------------------------------ */
/* dev-guardian scan — against a real, clean fixture (real scanners)   */
/* ------------------------------------------------------------------ */

describe('dev-guardian scan — against a real, clean fixture', () => {
  let fixture: string;
  let sarifPath: string;
  let baselinePath: string;
  let result: SpawnSyncReturns<string>;

  beforeAll(async () => {
    fixture = await makeScannableFixture('guardian-ci-cli-scan-');
    sarifPath = join(fixture, 'out', 'results.sarif');
    baselinePath = join(fixture, '.guardian', 'baseline.json');
    result = runCli(['scan', '--project', fixture, '--sarif', sarifPath], SCAN_TIMEOUT_MS);
  }, SCAN_TIMEOUT_MS);

  afterAll(() => {
    if (fixture) rmDir(fixture);
  });

  it('does not write .guardian/baseline.json — scan never mutates the baseline', () => {
    // The wrong implementation this guards against: `scan` silently folding
    // current findings into the baseline, which would turn the gate into
    // decoration (the design of record).
    expect(existsSync(baselinePath)).toBe(false);
  });

  it('emits a SARIF document to the path given by --sarif, and it parses with the expected shape', () => {
    expect(existsSync(sarifPath)).toBe(true);
    const raw = readFileSync(sarifPath, 'utf8');
    const doc = JSON.parse(raw) as { version?: string; runs?: unknown[] };
    expect(doc.version).toBe('2.1.0');
    expect(Array.isArray(doc.runs)).toBe(true);
    expect((doc.runs ?? []).length).toBeGreaterThan(0);
  });

  it('leaves its result for `status` and the next session: the verdict it exited with, on the commit it ran on', () => {
    // It kept no trace anywhere before 3.26.0: `status` answered "No scan yet — run `dev-guardian scan`" after one.
    const status = runCli(['status', '--project', fixture]);
    expect(status.status).toBe(0);
    const head = spawnSyncCapped('git', ['rev-parse', 'HEAD'], { cwd: fixture, encoding: 'utf8', timeout: FAST_TIMEOUT_MS }).stdout.trim();
    const verdict = { 0: 'passed', 1: 'FAILED', 2: 'INCOMPLETE' }[result.status ?? -1];
    expect(verdict).toBeDefined();
    expect(status.stdout).toMatch(new RegExp(`LAST GATE {11}${verdict ?? ''} .*(?:ago|just now)`));
    expect(status.stdout).toContain(` at ${head.slice(0, 8)} · `);
  });

  it('prints nothing to stderr on a normal run', () => {
    // Pristine output: a CI log full of stray warnings trains people to
    // ignore it. This must hold regardless of whether coverage happens to
    // be full in the environment the suite runs in — it is about the
    // ABSENCE of stray console noise, not about the gate's own verdict.
    expect(result.stderr).toBe('');
  });

  it('prints the human report headline and coverage line on stdout', () => {
    expect(result.stdout).toMatch(/^dev-guardian CI: /);
    expect(result.stdout).toMatch(/coverage: (full|partial|none)/);
  });

  it.skipIf(!TOOLCHAIN_AVAILABLE)(
    'exits 0 (PASS) against a clean fixture when semgrep, gitleaks and trivy are all on PATH',
    () => {
      expect(
        result.status,
        `expected exit 0, got ${String(result.status)}. stdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
      ).toBe(0);
      expect(result.stdout).toMatch(/dev-guardian CI: PASS \(exit code 0\)/);
    },
  );

  it.runIf(REQUIRE_SEMGREP)('GUARDIAN_REQUIRE_SEMGREP=1 — this suite must be runnable end to end', () => {
    // Mirrors rulePackFixture.test.ts's own hard-failure companion test:
    // without it, "the toolchain is missing" and "the toolchain ran and
    // disagreed" read identically as a skip.
    expect(
      TOOLCHAIN_AVAILABLE,
      'GUARDIAN_REQUIRE_SEMGREP=1 but semgrep/gitleaks/trivy are not all on PATH.',
    ).toBe(true);
    expect(result.status).toBe(0);
  });
});

// Review of 3.3.0: with a SARIF path that cannot be written, a passing scan
// printed `"exit_code": 0` and then exited 3. The verdict printed and the exit
// agree now — and the verdict is still printed (review 8, finding 19).
describe('dev-guardian scan --format json — a --sarif that cannot be written', () => {
  let fixture: string;
  let result: SpawnSyncReturns<string>;

  beforeAll(async () => {
    fixture = await makeScannableFixture('guardian-ci-cli-sarif-fail-');
    // A path below a regular file: no directory can be made there.
    result = runCli(['scan', '--project', fixture, '--format', 'json', '--sarif', join(fixture, 'index.js', 'results.sarif')], SCAN_TIMEOUT_MS);
  }, SCAN_TIMEOUT_MS);

  afterAll(() => {
    if (fixture) rmDir(fixture);
  });

  it('prints the verdict with the exit code the run ends with, and says the SARIF was not written', () => {
    const verdict = JSON.parse(result.stdout) as { exit_code: number };
    expect(verdict.exit_code).toBe(result.status);
    expect(result.stderr).toMatch(/^error: --sarif .*results\.sarif was not written: /m);
  });

  it.skipIf(!TOOLCHAIN_AVAILABLE)('a clean scan is not a pass without its SARIF: 3, in the JSON too', () => {
    expect(result.status, result.stderr).toBe(3);
  });
});

/* ------------------------------------------------------------------ */
/* dev-guardian baseline update                                        */
/* ------------------------------------------------------------------ */

describe('dev-guardian baseline update — against a real, clean fixture', () => {
  let fixture: string;
  let baselinePath: string;

  beforeAll(async () => {
    fixture = await makeScannableFixture('guardian-ci-cli-baseline-');
    baselinePath = join(fixture, '.guardian', 'baseline.json');
  }, SCAN_TIMEOUT_MS);

  afterAll(() => {
    if (fixture) rmDir(fixture);
  });

  /**
   * `TOOLCHAIN_AVAILABLE` (semgrep+gitleaks+trivy all on PATH) is exactly
   * this describe block's own precondition for `fixture` being genuinely
   * clean, so it is also the precondition for pinning `.toBe(0)` here rather
   * than the looser `0 || 2` this project accepts in less controlled
   * environments. Coordinator review: without this, every check in this file
   * accepted `0` OR `2`, and no assertion anywhere required `0` — an
   * implementation that deleted `exitCodeForCoverage`'s ternary and always
   * returned `INCOMPLETE_SCAN` would have passed every test in this suite,
   * on every machine, unconditionally.
   */
  function expectCleanBaselineExit(status: number | null, stderr: string): void {
    if (TOOLCHAIN_AVAILABLE) {
      expect(status, `expected exit 0 on a clean fixture, got ${String(status)}: ${stderr}`).toBe(0);
    } else {
      expect(status === 0 || status === 2, `unexpected exit ${String(status)}: ${stderr}`).toBe(true);
    }
  }

  it('writes .guardian/baseline.json, valid and versioned', () => {
    const r = runCli(['baseline', 'update', '--project', fixture], SCAN_TIMEOUT_MS);
    expectCleanBaselineExit(r.status, r.stderr);
    expect(existsSync(baselinePath)).toBe(true);
    const doc = JSON.parse(readFileSync(baselinePath, 'utf8')) as { version?: number; entries?: unknown[] };
    expect(doc.version).toBe(1); // identity is an additive field, not a version bump
    expect(Array.isArray(doc.entries)).toBe(true);
  }, SCAN_TIMEOUT_MS);

  it.skipIf(!TOOLCHAIN_AVAILABLE)(
    'running `baseline update` again preserves each entry\'s `added` date rather than resetting it',
    () => {
      // Guards the wrong implementation that stamps `now` unconditionally on
      // every regeneration (baseline.ts#buildBaseline's own contract, now
      // proven through the real CLI rather than only against the pure
      // function directly).
      const before = JSON.parse(readFileSync(baselinePath, 'utf8')) as {
        entries: { fingerprint: string; added: string }[];
      };
      const r = runCli(['baseline', 'update', '--project', fixture], SCAN_TIMEOUT_MS);
      expectCleanBaselineExit(r.status, r.stderr);
      const after = JSON.parse(readFileSync(baselinePath, 'utf8')) as {
        entries: { fingerprint: string; added: string }[];
      };
      const beforeDates = new Map(before.entries.map((e) => [e.fingerprint, e.added]));
      for (const entry of after.entries) {
        const priorDate = beforeDates.get(entry.fingerprint);
        if (priorDate !== undefined) expect(entry.added).toBe(priorDate);
      }
    },
    SCAN_TIMEOUT_MS,
  );

  it.skipIf(!TOOLCHAIN_AVAILABLE || !SEMGREP_DIR)(
    'writes the baseline, warns by name, and exits 2 when a scanner is missing',
    async () => {
      // Coordinator review, resolution #4: a baseline written from an
      // incomplete scan is missing findings a complete scan would have
      // found, and nothing about the file itself says so — the next
      // complete run surfaces those as "new", and whoever's pull request
      // triggers that run gets blamed for debt the baseline never captured.
      // The gate must still WRITE (a user without Semgrep must still be
      // able to adopt a baseline at all), but the exit code has to say
      // "this is not the baseline you think you have" — a CI job that
      // regenerates baselines can choose to tolerate 2; it cannot choose to
      // notice something the tool never told it.
      //
      // Forces a real, targeted gap via PATH (semgrep specifically
      // unreachable, gitleaks/Trivy untouched) rather than a mock — this is
      // a subprocess e2e, there is nothing in-process to mock, and this
      // technique is exactly how `TOOLCHAIN_AVAILABLE` itself is measured
      // two names up.
      const dir = await makeScannableFixture('guardian-ci-cli-baseline-gap-');
      try {
        const gapBaselinePath = join(dir, '.guardian', 'baseline.json');
        const r = runCli(
          ['baseline', 'update', '--project', dir],
          SCAN_TIMEOUT_MS,
          envWithoutSemgrep(),
        );

        // Written despite the gap — the wrong implementation this guards
        // against is refusing to write anything when coverage is short.
        expect(existsSync(gapBaselinePath)).toBe(true);
        const doc = JSON.parse(readFileSync(gapBaselinePath, 'utf8')) as { version?: number };
        expect(doc.version).toBe(1); // identity is an additive field, not a version bump

        // Names what was missing, on stdout — not just a bare "partial".
        expect(r.stdout).toMatch(/semgrep/i);

        // The specific fact the coordinator asked this report to confirm:
        // the human output must read as "written, despite a gap" — a
        // success verb, never language a reader could mistake for "wrote
        // nothing" or "this failed".
        expect(r.stdout).toMatch(/updated/i);
        expect(r.stdout).not.toMatch(/fail(ed)?|refus(ed|ing)|abort(ed)?/i);

        // The fact a CI job actually branches on.
        expect(
          r.status,
          `expected exit 2, got ${String(r.status)}. stdout:\n${r.stdout}\nstderr:\n${r.stderr}`,
        ).toBe(2);
      } finally {
        rmDir(dir);
      }
    },
    SCAN_TIMEOUT_MS,
  );
});
