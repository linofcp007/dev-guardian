/**
 * End-to-end tests of `cli/dev-guardian.mjs ci-init` (Task 21), invoked as a
 * REAL SUBPROCESS — same pattern as `mcpConfigCli.test.ts`.
 *
 * `ci-init` writes a CI pipeline for the PROJECT BEING SCANNED, never for
 * this repo (Global Constraint 7 — no GitHub Actions here). Every test
 * below passes `--project <a throwaway temp dir>`, never the repo root, so
 * a regression that accidentally targeted this repo would show up as a
 * wrong `--project` value, not as a file landing in the real tree.
 */

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { detectOs } from '../../src/platform/osDetect.js';
import { candidatesFor } from '../../src/platform/shellProbe.js';
import { isWslLauncher, resolveExecutable } from '../helpers/resolveExecutable.js';
import { rmDirOrDefer } from '../helpers/tempDir.js';
import { spawnSyncCapped, timeoutAbove } from '../helpers/spawnCap.js';
import { isInstalled, PROBE_TIMEOUT_MS } from '../helpers/toolchain.js';

const REPO_ROOT = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const CLI = resolve(REPO_ROOT, 'cli', 'dev-guardian.mjs');
const TIMEOUT_MS = 15_000;
const ACTIONLINT_INSTALLED = await isInstalled('actionlint');
const ZIZMOR_INSTALLED = await isInstalled('zizmor');
/** `GUARDIAN_REQUIRE_LINTERS=1`: a missing actionlint or zizmor fails instead of skipping (docs/env.md). */
const REQUIRE_LINTERS = process.env['GUARDIAN_REQUIRE_LINTERS'] === '1';
/** Hang-breakers — nothing asserts by reaching them. actionlint, zizmor and a bash step take a second. */
const LINTER_TIMEOUT_MS = 30_000;
const BASH_TIMEOUT_MS = 30_000;
// Above every cap a test with the default timeout runs under, so a hung
// child is reported by its cap — naming it — and not by vitest's 10 s
// default failing the test after the fact (review 3.0, R7-I1).
vi.setConfig({ testTimeout: timeoutAbove(Math.max(TIMEOUT_MS, LINTER_TIMEOUT_MS, BASH_TIMEOUT_MS)) });

/**
 * A bash that can actually run a script, chosen the way the server chooses one
 * (`platform/shellProbe.ts`): Git Bash first on Windows, then `bash` on PATH —
 * never WSL, whose Linux view of the filesystem cannot see these Windows temp
 * paths. From PowerShell, bare `bash` is `C:\Windows\System32\bash.exe`, the
 * WSL launcher, which with no distro installed fails every script: the five
 * probe tests below used to fail there for a reason that had nothing to do with
 * the probe. `null` when no candidate runs `bash -c 'exit 0'` — the tests that
 * need it are then skipped, visibly, with that reason in their name.
 *
 * Each candidate is resolved to an ABSOLUTE path first, and that path is both
 * probed and later spawned: a bare name can resolve to a different binary the
 * second time (the WSL launcher in System32, ahead of Git's `bin` on PATH), so
 * probing `bash` and spawning `bash` could test one program and run another.
 * A candidate that resolves to the WSL launcher is skipped outright.
 */
const PROBE_BASH: string | null = (() => {
  for (const candidate of candidatesFor(detectOs())) {
    if (candidate.needs_wsl_path_translate) continue;
    const abs = resolveExecutable(candidate.command);
    if (abs === null || (process.platform === 'win32' && isWslLauncher(abs))) continue;
    const r = spawnSync(abs, [...candidate.args_prefix, '-c', 'exit 0'], {
      stdio: 'ignore',
      timeout: PROBE_TIMEOUT_MS,
    });
    if (r.error === undefined && r.status === 0) return abs;
  }
  return null;
})();
const NO_BASH_REASON = "skipped: no bash here can run `bash -c 'exit 0'` (Git Bash absent; bash on PATH is the WSL stub)";

const tempDirs: string[] = [];
function makeProject(): string {
  const dir = mkdtempSync(join(tmpdir(), 'guardian-ci-init-'));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmDirOrDefer(d);
});

// Fix round 2: this repo bumps `.claude-plugin/plugin.json`'s `version`
// and tags the release SEPARATELY (version committed first, tag pushed
// later) — for most of that window, `resolveDevGuardianCommitSha` has no
// answer (neither this checkout's own tags nor the network has the
// not-yet-existing tag), and every test below would exit 3 for a reason
// that has nothing to do with what it is testing. `GUARDIAN_CI_INIT_PIN_SHA`
// (the CLI's own test seam — see its doc comment) sidesteps that: a fixed,
// obviously-fake-but-correctly-shaped SHA, injected by default here so the
// whole suite is independent of whether THIS run's `plugin.json` version
// happens to have a real tag yet. The one test that must exercise REAL
// resolution (`ci-init: real tag-to-SHA resolution`, below) calls
// `runCliNoPin` instead, deliberately without this override.
const PINNED_TEST_SHA = 'a'.repeat(40);

function runCli(args: string[], envOverrides: Record<string, string> = {}) {
  const r = spawnSyncCapped(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1', GUARDIAN_CI_INIT_PIN_SHA: PINNED_TEST_SHA, ...envOverrides },
    timeout: TIMEOUT_MS,
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** `runCli`, but WITHOUT the pinned-SHA test seam — exercises real tag-to-SHA resolution. */
function runCliNoPin(args: string[]) {
  // Omitted, not emptied — `''` would still hit the seam in the CLI (it
  // only checks `!== undefined`) and fail COMMIT_SHA_SHAPE.
  const { GUARDIAN_CI_INIT_PIN_SHA: _unused, ...restEnv } = process.env;
  const env = { ...restEnv, NO_COLOR: '1' };
  const r = spawnSyncCapped(process.execPath, [CLI, ...args], { encoding: 'utf8', env, timeout: TIMEOUT_MS });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

describe('ci-init: usage errors', () => {
  // A usage error like any other: 3 (review of 3.3.0 — it was 1, the exit of an existing file refused).
  it('exits 3 on a missing target', () => {
    const project = makeProject();
    const r = runCli(['ci-init', '--project', project]);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/Missing or unknown ci-init target/);
  });

  it('exits 3 on an unknown target', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'jenkins', '--project', project]);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/unknown ci-init target: jenkins/);
  });

  it('--project with no value exits 3 with a clean usage error, never an uncaught TypeError', () => {
    const r = runCli(['ci-init', 'github', '--project']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--project requires a value/);
    expect(r.stderr).not.toMatch(/TypeError|ERR_INVALID_ARG_TYPE|at Object|at async/);
  });

  it('an unknown flag exits 3', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--bogus']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/Unknown flag: --bogus/);
  });
});

describe('ci-init: refuses to target dev-guardian\'s own repository', () => {
  it('exits 3 and writes nothing when --project resolves to this repo', () => {
    const r = runCli(['ci-init', 'github', '--project', REPO_ROOT]);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/never for dev-guardian's own repository/);
    expect(existsSync(join(REPO_ROOT, '.github', 'workflows', 'dev-guardian.yml'))).toBe(false);
  });

  it('a subdirectory of this repo also refuses — containment, not mere equality', () => {
    // Regression: an earlier version of this check compared with `===`
    // alone, so `--project <repo>/mcp` passed straight through and
    // `--write` would have created `.github/workflows/dev-guardian.yml`
    // inside this repo's own tree — exactly what Global Constraint 7
    // forbids, one directory removed from the obvious case.
    const r = runCli(['ci-init', 'github', '--project', join(REPO_ROOT, 'mcp')]);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/never for dev-guardian's own repository/);
    expect(existsSync(join(REPO_ROOT, 'mcp', '.github', 'workflows', 'dev-guardian.yml'))).toBe(false);
  });

});

describe('ci-init: preview (no --write)', () => {
  it('prints the rendered pipeline to stdout and writes nothing', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/name: dev-guardian/);
    expect(existsSync(join(project, '.github', 'workflows', 'dev-guardian.yml'))).toBe(false);
  });
});

// 3.22.0, LB-6: the user's no-CI policy. `GUARDIAN_CI_PIPELINES=off` makes `ci-init` refuse (exit 3) before anything
// else — the preview too: printing a pipeline to paste is proposing one. Its own variable: `GUARDIAN_PULL_REQUESTS`
// is another rule and never implies it. The suite's setup drops the shell's own value, so each row sets what it needs.
describe('ci-init: GUARDIAN_CI_PIPELINES=off (the user\'s no-CI policy)', () => {
  const OFF = /^error: ci-init: refusing to run: CI pipelines are off for this user \(GUARDIAN_CI_PIPELINES=off\) — no pipeline was printed or written\. Run the same gate locally: node ".+" scan$/;

  it.each(['github', 'gitlab', 'bitbucket'])('CI-OFF-1 %s --write: exit 3, the variable named, nothing written or printed', (target) => {
    const project = makeProject();
    const r = runCli(['ci-init', target, '--write', '--project', project], { GUARDIAN_CI_PIPELINES: 'off' });
    expect(r.status).toBe(3);
    expect(r.stderr.trim()).toMatch(OFF);
    expect(r.stdout).toBe('');
    expect(readdirSync(project)).toEqual([]);
  });

  it('CI-OFF-2 the preview is refused too, for any spelling of off (trimmed, any case)', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project], { GUARDIAN_CI_PIPELINES: ' NO ' });
    expect(r.status).toBe(3);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain('(GUARDIAN_CI_PIPELINES=NO)');
  });

  it('CI-OFF-3 GUARDIAN_PULL_REQUESTS=off alone does not refuse it (two rules, two variables)', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project], { GUARDIAN_PULL_REQUESTS: 'off' });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/name: dev-guardian/);
  });

  it('CI-OFF-4 a value that is not off leaves it alone', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project], { GUARDIAN_CI_PIPELINES: 'on' });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/name: dev-guardian/);
  });

  it('CI-OFF-5 refused before anything else: a --project that does not exist, or a target it does not know, still gets the policy\'s refusal', () => {
    const missing = join(makeProject(), 'not-there');
    const r = runCli(['ci-init', 'github', '--project', missing], { GUARDIAN_CI_PIPELINES: 'off' });
    expect(r.status).toBe(3);
    expect(r.stderr.trim()).toMatch(OFF);
    expect(r.stderr).not.toMatch(/--project does not exist/);
    const unknown = runCli(['ci-init', 'jenkins', '--project', makeProject()], { GUARDIAN_CI_PIPELINES: 'off' });
    expect(unknown.status).toBe(3);
    expect(unknown.stderr.trim()).toMatch(OFF);
  });
});

describe('ci-init: --write / --force', () => {
  it('writes github -> .github/workflows/dev-guardian.yml', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(r.status).toBe(0);
    const outPath = join(project, '.github', 'workflows', 'dev-guardian.yml');
    expect(existsSync(outPath)).toBe(true);
    expect(r.stdout).toMatch(/Wrote github pipeline to/);
  });

  it('writes gitlab -> .gitlab-ci.yml', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'gitlab', '--project', project, '--write']);
    expect(r.status).toBe(0);
    expect(existsSync(join(project, '.gitlab-ci.yml'))).toBe(true);
  });

  it('writes bitbucket -> bitbucket-pipelines.yml', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'bitbucket', '--project', project, '--write']);
    expect(r.status).toBe(0);
    expect(existsSync(join(project, 'bitbucket-pipelines.yml'))).toBe(true);
  });

  it('refuses to overwrite an existing pipeline file without --force', () => {
    const project = makeProject();
    const first = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(first.status).toBe(0);
    const outPath = join(project, '.github', 'workflows', 'dev-guardian.yml');
    const before = readFileSync(outPath, 'utf8');

    const second = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(second.status).toBe(1);
    expect(second.stderr).toMatch(/refusing to overwrite existing pipeline file/);
    expect(readFileSync(outPath, 'utf8')).toBe(before); // untouched
  });

  it('--force overwrites an existing pipeline file', () => {
    const project = makeProject();
    runCli(['ci-init', 'github', '--project', project, '--write']);
    const outPath = join(project, '.github', 'workflows', 'dev-guardian.yml');

    const r = runCli(['ci-init', 'github', '--project', project, '--write', '--force']);
    expect(r.status).toBe(0);
    expect(existsSync(outPath)).toBe(true);
  });
});

describe('ci-init: generated pipelines are valid YAML with the pinned values substituted', () => {
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s: no unresolved {{PLACEHOLDER}} tokens, parses as YAML', (target) => {
    const project = makeProject();
    const r = runCli(['ci-init', target, '--project', project]);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toMatch(/\{\{[A-Z0-9_]+\}\}/);
    // Strip this test's own leading "# <target> pipeline -> <path>" preview
    // banner and trailing "# Paste this..." line before parsing as YAML.
    const body = r.stdout.split('\n').slice(2, -2).join('\n');
    expect(() => parseYaml(body)).not.toThrow();
  });

  it('github: actions pinned by full 40-hex commit SHA, never a floating tag like @v7', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project]);
    const shaLines = r.stdout.match(/uses: [^\s]+@([0-9a-f]{40})/g) ?? [];
    expect(shaLines.length).toBeGreaterThanOrEqual(3); // checkout, setup-node, upload-sarif
    expect(r.stdout).not.toMatch(/uses: actions\/checkout@v\d/);
    expect(r.stdout).not.toMatch(/uses: actions\/setup-node@v\d/);
  });

  // 3.7.0: `pipx install semgrep==X` pinned the three packages alone — every
  // dependency, and the pip pipx upgrades from PyPI, floated. Now each
  // dependency is pinned by sha256 in the verified clone's lock.
  it('every target pins Trivy/gitleaks/actionlint by version + sha256, and bandit/semgrep/zizmor with every dependency by sha256', () => {
    for (const target of ['github', 'gitlab', 'bitbucket']) {
      const project = makeProject();
      const body = renderedBody(project, target);
      expect(body, target).toMatch(/sha256sum -c -/);
      expect(body, target).toContain('lock="$DEV_GUARDIAN_HOME/configs/ci/python/$py/requirements.txt"');
      // Into the scratch directory, never the checkout.
      expect(body, target).toMatch(/python3 -I -m venv ("\$venv"|\/tmp\/dev-guardian-scanners\/python)\n/);
      if (target === 'github') expect(body).toContain('venv="$RUNNER_TEMP/dev-guardian-scanners/python"');
      expect(body, target).toMatch(/\/bin\/python"? -I -m pip install --disable-pip-version-check --no-input --no-deps --require-hashes --only-binary :all: -r "\$lock"/);
      // No package by name alone: pipx, or a pip install the lock does not hash.
      const unhashed = body.split('\n').filter((l) => !l.trimStart().startsWith('#') && (/\bpipx\b/.test(l) || (/pip install/.test(l) && !l.includes('--require-hashes'))));
      expect(unhashed, target).toEqual([]);
    }
  });

  // The CLI runs on the committed bundle, which imports Node's builtins alone
  // (pluginInstall.test.ts runs it from a git archive with no node_modules):
  // an `npm ci` of dev-guardian's mcp/ fetched packages nothing loads, and ran
  // their install scripts, from the npm registry, in the gate job.
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s: installs no npm package for dev-guardian itself', (target) => {
    const body = renderedBody(makeProject(), target);
    expect(body.split('\n').filter((l) => !l.trimStart().startsWith('#') && /\bnpm\b/.test(l))).toEqual([]);
  });

  it('clones dev-guardian at a v-prefixed, quoted tag matching .claude-plugin/plugin.json, never `main`', () => {
    const plugin = JSON.parse(readFileSync(resolve(REPO_ROOT, '.claude-plugin', 'plugin.json'), 'utf8')) as {
      version: string;
    };
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project]);
    expect(r.stdout).toContain(`--branch "v${plugin.version}"`);
    expect(r.stdout).not.toMatch(/--branch main\b/);
  });

  it.each(['github', 'gitlab', 'bitbucket'] as const)(
    '%s: dev-guardian is cloned OUTSIDE the scanned checkout, never into a subdirectory of it (would self-scan)',
    (target) => {
      const project = makeProject();
      const r = runCli(['ci-init', target, '--project', project]);
      const cloneLine = r.stdout.split('\n').find((l) => l.includes('git clone'));
      expect(cloneLine, target).toBeDefined();
      const destination = (cloneLine ?? '').trim().split(/\s+/).pop();
      // Regression: an earlier version cloned to a bare relative
      // "dev-guardian" directory (inside the checkout, since every step
      // here runs with the checkout as cwd), which `dev-guardian scan
      // --project .` would then scan as part of the target project —
      // including dev-guardian's OWN source, history and
      // deliberately-vulnerable test fixtures.
      expect(destination, target).not.toBe('dev-guardian');
      expect(destination, target).not.toBe('"dev-guardian"');
      expect(destination, target).toMatch(/\$(RUNNER_TEMP|DEV_GUARDIAN_HOME)"?$|\/tmp\/dev-guardian"?$/);
      // The scan step's --project stays "." (the checkout) regardless of
      // where the clone went — only the clone's OWN location moved.
      expect(r.stdout, target).toMatch(/scan[\s\S]{0,40}--project \./);
    },
  );
});

describe('ci-init: snapshot of the rendered templates', () => {
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s renders exactly as expected', (target) => {
    const project = makeProject();
    const r = runCli(['ci-init', target, '--project', project]);
    expect(r.status).toBe(0);
    // Drop the preview banner (which embeds this run's own temp-dir path,
    // never stable across runs/machines) before snapshotting.
    const body = r.stdout.split('\n').slice(2).join('\n');
    expect(body).toMatchSnapshot();
  });
});

/** The rendered pipeline body, banner and trailer stripped, as the real YAML document a host would read. */
function renderedBody(project: string, target: string): string {
  const r = runCli(['ci-init', target, '--project', project]);
  expect(r.status, r.stderr).toBe(0);
  return r.stdout.split('\n').slice(2, -2).join('\n');
}

describe('ci-init fix round 1: the GitHub template is accepted by real actionlint/zizmor (skip when not installed)', () => {
  // Regression: the workflow-level `env: DEV_GUARDIAN_HOME: ${{ runner.temp }}/…`
  // this template used to have is rejected outright by GitHub itself —
  // "context 'runner' is not allowed here" — actionlint catches the exact
  // same defect. Fixed by moving it into a step that appends to
  // $GITHUB_ENV instead of a workflow/job-level `env:` block.
  it('no `runner.` context expression appears in the workflow-level env: block (static, no tool needed)', () => {
    const project = makeProject();
    const body = renderedBody(project, 'github');
    const doc = parseYaml(body) as { env?: unknown; jobs?: Record<string, { env?: unknown }> };
    if (doc.env !== undefined) {
      expect(JSON.stringify(doc.env)).not.toMatch(/runner\./);
    }
    for (const job of Object.values(doc.jobs ?? {})) {
      if (job.env !== undefined) expect(JSON.stringify(job.env)).not.toMatch(/runner\./);
    }
  });

  it.runIf(REQUIRE_LINTERS)('GUARDIAN_REQUIRE_LINTERS=1 — actionlint and zizmor must both be on PATH', () => {
    expect({ actionlint: ACTIONLINT_INSTALLED, zizmor: ZIZMOR_INSTALLED }).toEqual({ actionlint: true, zizmor: true });
  });

  it.skipIf(!ACTIONLINT_INSTALLED)('actionlint accepts the rendered GitHub template with zero errors', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(r.status).toBe(0);
    const workflowPath = join(project, '.github', 'workflows', 'dev-guardian.yml');
    const result = spawnSyncCapped('actionlint', [workflowPath], { encoding: 'utf8', timeout: LINTER_TIMEOUT_MS });
    expect(result.status, `actionlint stdout:\n${result.stdout}\nstderr:\n${result.stderr}`).toBe(0);
  });

  it.skipIf(!ZIZMOR_INSTALLED)('zizmor accepts the rendered GitHub template with zero findings', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(r.status).toBe(0);
    const workflowPath = join(project, '.github', 'workflows', 'dev-guardian.yml');
    const result = spawnSyncCapped('zizmor', ['--format=json', workflowPath], { encoding: 'utf8', timeout: LINTER_TIMEOUT_MS });
    const findings: unknown = JSON.parse(result.stdout.trim().length > 0 ? result.stdout : '[]');
    expect(findings, `zizmor findings:\n${JSON.stringify(findings, null, 2)}`).toEqual([]);
  });
});

describe('ci-init fix round 1: scanner installs never write into the scanned checkout', () => {
  // Regression: every template used to curl/tar straight into the CURRENT
  // DIRECTORY (the checkout, since every step here runs with it as cwd) —
  // leaving untracked trivy/trivy.tar.gz (~50 MB)/gitleaks/actionlint
  // files there. gitleaks' own working-tree pass then saw those as
  // untracked files well over its size limit, which is a gap
  // (missing_tools), which drops `dev-guardian scan`'s own coverage below
  // `full` and exits 2 on EVERY run, on any project, regardless of the
  // project's own content.
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s: curl/tar/install all target a scratch directory, never a bare relative filename', (target) => {
    const project = makeProject();
    const body = renderedBody(project, target);
    expect(body).not.toMatch(/-o\s+"\$name\.tar\.gz"/);
    expect(body).not.toMatch(/tar -xzf\s+"\$name\.tar\.gz"\s+"\$member"/);
    expect(body).not.toMatch(/install -m 0755\s+"\$member"/);
    expect(body).toMatch(/dir="(\$RUNNER_TEMP\/dev-guardian-scanners|\/tmp\/dev-guardian-scanners)"/);
    expect(body).toMatch(/-o "\$dir\/\$name\.tar\.gz"/);
    expect(body).toMatch(/tar -xzf "\$dir\/\$name\.tar\.gz" -C "\$dir" "\$member"/);
    expect(body).toMatch(/install -m 0755 "\$dir\/\$member"/);
  });
});

describe('ci-init fix round 1: full-history clone (gitleaks needs commit history, not a shallow grafted boundary)', () => {
  it('github: actions/checkout sets fetch-depth: 0', () => {
    const project = makeProject();
    const doc = parseYaml(renderedBody(project, 'github')) as {
      jobs: Record<string, { steps: Array<{ uses?: string; with?: Record<string, unknown> }> }>;
    };
    // Every checkout, not the first: a shallow one makes `scan` exit 2
    // (the history pass names its boundary — docs/ci.md).
    const checkouts = Object.values(doc.jobs)
      .flatMap((j) => j.steps)
      .filter((s) => s.uses?.startsWith('actions/checkout@'));
    expect(checkouts.length).toBeGreaterThan(0);
    for (const checkout of checkouts) {
      expect(checkout.with?.['fetch-depth']).toBe(0);
      expect(checkout.with?.['persist-credentials']).toBe(false);
    }
  });

  it('gitlab: GIT_DEPTH is "0"', () => {
    const project = makeProject();
    const doc = parseYaml(renderedBody(project, 'gitlab')) as {
      ['dev-guardian']: { variables: Record<string, unknown> };
    };
    expect(doc['dev-guardian'].variables['GIT_DEPTH']).toBe('0');
  });

  it('bitbucket: clone.depth is "full" at the top level', () => {
    const project = makeProject();
    const doc = parseYaml(renderedBody(project, 'bitbucket')) as { clone: { depth: unknown } };
    expect(doc.clone.depth).toBe('full');
  });
});

describe('ci-init fix round 1: bandit always installed; .NET SDK conditional (github) or documented (gitlab/bitbucket)', () => {
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s: bandit is installed unconditionally (with Semgrep and zizmor, from the lock)', (target) => {
    const project = makeProject();
    const body = renderedBody(project, target);
    expect(body).toMatch(/for tool in bandit semgrep pysemgrep zizmor; do ln -s /);
    // Not inside a probe's `if`: at the same indentation as the lock it reads.
    const lines = body.split('\n');
    const indent = (needle: string): string | undefined => lines.find((l) => l.includes(needle))?.match(/^\s*/)?.[0];
    expect(indent('-m pip install')).toBe(indent('lock="$DEV_GUARDIAN_HOME'));
  });

  it('github: .NET SDK setup is present, gated on a root .csproj/.fsproj/.sln/.slnx probe', () => {
    const project = makeProject();
    const doc = parseYaml(renderedBody(project, 'github')) as {
      jobs: Record<string, { steps: Array<{ uses?: string; if?: string; run?: string; id?: string }> }>;
    };
    const steps = Object.values(doc.jobs).flatMap((j) => j.steps);
    const probe = steps.find((s) => s.id === 'dotnet_probe');
    expect(probe?.run).toMatch(/find . -maxdepth 1/);
    expect(probe?.run).toMatch(/-iname '\*\.csproj'/);
    expect(probe?.run).toMatch(/-iname '\*\.fsproj'/);
    expect(probe?.run).toMatch(/-iname '\*\.sln'/);
    expect(probe?.run).toMatch(/-iname '\*\.slnx'/);
    const setup = steps.find((s) => s.uses?.startsWith('actions/setup-dotnet@'));
    expect(setup?.if).toBe("steps.dotnet_probe.outputs.found == 'true'");
  });

  // Fix round 2: the FIRST version of this probe used
  // `ls -- *.csproj *.fsproj *.sln *.slnx`, which reports "found" only when
  // ALL FOUR extensions are present — a directory holding only App.csproj
  // (no .fsproj/.sln/.slnx) made it print "found=false", the opposite of
  // correct. A string-matching test would not have caught this: the OLD
  // script's text still mentioned every extension. Only actually RUNNING
  // the extracted script against a real directory catches it.
  describe.skipIf(PROBE_BASH === null)(`github: the .NET probe script, actually executed against real directories${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    function extractProbeScript(project: string): string {
      const doc = parseYaml(renderedBody(project, 'github')) as {
        jobs: Record<string, { steps: Array<{ id?: string; run?: string }> }>;
      };
      const steps = Object.values(doc.jobs).flatMap((j) => j.steps);
      const script = steps.find((s) => s.id === 'dotnet_probe')?.run;
      if (script === undefined) throw new Error('dotnet_probe step not found in rendered template');
      return script;
    }

    function runProbe(project: string, files: string[]): string {
      for (const f of files) writeFileSync(join(project, f), '', 'utf8');
      const script = extractProbeScript(project);
      const outputFile = join(project, '.github_output_test');
      // The block is skipped when PROBE_BASH is null; never fall back to a bare `bash`.
      if (PROBE_BASH === null) throw new Error(NO_BASH_REASON);
      const result = spawnSyncCapped(PROBE_BASH, ['-c', script], {
        cwd: project,
        env: { ...process.env, GITHUB_OUTPUT: outputFile },
        encoding: 'utf8',
        timeout: BASH_TIMEOUT_MS,
      });
      expect(result.status, `probe script failed:\n${script}\nstderr: ${result.stderr}`).toBe(0);
      return readFileSync(outputFile, 'utf8').trim();
    }

    it.each([
      ['only a .csproj', ['App.csproj'], 'found=true'],
      ['only a .fsproj', ['App.fsproj'], 'found=true'],
      ['only a .sln', ['App.sln'], 'found=true'],
      ['only a .slnx', ['App.slnx'], 'found=true'],
      ['no .NET project files at all', [], 'found=false'],
    ] as const)('%s -> %s', (_label, files, expected) => {
      const project = makeProject();
      expect(runProbe(project, [...files])).toBe(expected);
    });
  });

  it.each(['gitlab', 'bitbucket'] as const)('%s: documents the .NET SDK requirement instead of installing it', (target) => {
    const project = makeProject();
    const body = renderedBody(project, target);
    expect(body.toLowerCase()).toMatch(/\.net sdk/);
    expect(body).toContain('dotnet-sdk');
    // Header prose wraps across comment lines, so this checks the two
    // words are both present near each other rather than requiring an
    // exact "named gap" substring the YAML line-wrap would break.
    expect(body).toMatch(/named\s*\n?#?\s*gap/);
    expect(body).toContain('exit 2');
  });
});

describe('ci-init fix round 1: --branch controls the GitHub push trigger (default main)', () => {
  it('defaults to main', () => {
    const project = makeProject();
    const doc = parseYaml(renderedBody(project, 'github')) as { on: { push: { branches: string[] } } };
    expect(doc.on.push.branches).toEqual(['main']);
  });

  it('--branch overrides it', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--branch', 'release']);
    expect(r.status).toBe(0);
    const body = r.stdout.split('\n').slice(2, -2).join('\n');
    const doc = parseYaml(body) as { on: { push: { branches: string[] } } };
    expect(doc.on.push.branches).toEqual(['release']);
  });

  it('refuses a --branch value shaped like a shell/YAML injection attempt', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--branch', 'main"; rm -rf /']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--branch/);
  });

  it('fix round 2: a numeric-looking branch name stays a YAML string, never a bare number', () => {
    // BRANCH_NAME_SHAPE allows an all-digit branch ("123" is a legal git
    // ref). Rendered unquoted (`branches: [{{BRANCH}}]`), YAML would parse
    // it as the number 123, not the string "123" — GitHub compares it
    // against a ref name, so a numeric branch's push trigger would silently
    // never match. The template quotes the placeholder
    // (`branches: ["{{BRANCH}}"]`) specifically so this stays a string.
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--branch', '123']);
    expect(r.status).toBe(0);
    const body = r.stdout.split('\n').slice(2, -2).join('\n');
    const doc = parseYaml(body) as { on: { push: { branches: unknown[] } } };
    expect(doc.on.push.branches).toEqual(['123']);
    expect(typeof doc.on.push.branches[0]).toBe('string');
  });
});

describe('ci-init fix round 1: the dev-guardian clone is verified against its resolved commit SHA', () => {
  it.each(['github', 'gitlab', 'bitbucket'] as const)('%s: clones by tag, then verifies git rev-parse HEAD against the resolved SHA', (target) => {
    const project = makeProject();
    const body = renderedBody(project, target);
    const plugin = JSON.parse(readFileSync(resolve(REPO_ROOT, '.claude-plugin', 'plugin.json'), 'utf8')) as {
      version: string;
    };
    expect(body).toMatch(/rev-parse HEAD/);
    // The expected SHA is the pinned test seam's value (deterministic —
    // see PINNED_TEST_SHA), not a placeholder or the tag itself.
    const shaMatch = /expected ([0-9a-f]{40})/.exec(body);
    expect(shaMatch, body).not.toBeNull();
    expect(shaMatch?.[1]).toBe(PINNED_TEST_SHA);
    expect(body).toContain(`clone at v${plugin.version}`);
  });
});

describe('ci-init fix round 2: real tag-to-SHA resolution (no test-seam override)', () => {
  // Deliberately uses `runCliNoPin`: this is the ONE test that must exercise
  // `resolveDevGuardianCommitSha` for real (local-tag lookup, or `git
  // ls-remote` if this checkout lacks the tag) — every other test in this
  // file uses the `GUARDIAN_CI_INIT_PIN_SHA` seam instead, on purpose: this
  // repo bumps `.claude-plugin/plugin.json`'s `version` and tags the
  // release SEPARATELY, so for most of the time a release branch exists,
  // NEITHER this checkout's own tags NOR the network has an answer for the
  // version this exact worktree currently declares — that is an expected,
  // documented state (see resolveDevGuardianCommitSha's own doc comment),
  // not a failure of this test, so it skips rather than fails when hit.
  it('resolves the current release tag to a real commit SHA, or skips cleanly if this checkout is ahead of its own tag and there is no network', (t) => {
    const project = makeProject();
    const r = runCliNoPin(['ci-init', 'github', '--project', project]);
    if (r.status === 3 && /could not resolve/.test(r.stderr)) {
      t.skip(); // expected pre-tag state — see the module doc comment on resolveDevGuardianCommitSha
      return;
    }
    expect(r.status, r.stderr).toBe(0);
    const shaMatch = /expected ([0-9a-f]{40})/.exec(r.stdout);
    expect(shaMatch, r.stdout).not.toBeNull();
    expect(shaMatch?.[1]).not.toBe(PINNED_TEST_SHA); // genuinely resolved, not the test seam's fake value
  });
});

describe('ci-init fix round 1: a symlinked .github escaping the project is refused on write, never followed', () => {
  it('refuses to write through a `.github` that is a symlink pointing outside the project', (t) => {
    const project = makeProject();
    const outside = mkdtempSync(join(tmpdir(), 'guardian-ci-init-outside-'));
    tempDirs.push(outside);
    try {
      symlinkSync(outside, join(project, '.github'), 'dir');
    } catch {
      t.skip(); // no symlink privilege on this host
      return;
    }
    const r = runCli(['ci-init', 'github', '--project', project, '--write']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/resolves outside the project/);
    expect(existsSync(join(outside, 'workflows'))).toBe(false);
  });
});

describe('ci-init fix round 2: a leaf symlink at the output path is never followed by --force', () => {
  // `firstEscapingAncestor` (tested above) only walks ANCESTORS of outPath;
  // it deliberately does not check outPath itself (see its own doc
  // comment). Without `--force`, `wx` already refuses any existing path at
  // that name, symlink or not. `--force` alone switches to plain `'w'`,
  // which follows a symlink — so these two tests target the leaf itself,
  // using gitlab's flat `.gitlab-ci.yml` output path (no intermediate
  // directory needed, unlike github's `.github/workflows/...`).

  it('refuses to overwrite a leaf symlink that resolves outside the project, even with --force', (t) => {
    const project = makeProject();
    const outside = mkdtempSync(join(tmpdir(), 'guardian-ci-init-outside-'));
    tempDirs.push(outside);
    const outsideTarget = join(outside, 'not-the-pipeline.yml');
    writeFileSync(outsideTarget, 'do not touch\n');
    const outPath = join(project, '.gitlab-ci.yml');
    try {
      symlinkSync(outsideTarget, outPath, 'file');
    } catch {
      t.skip(); // no symlink privilege on this host
      return;
    }

    const r = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/refusing to overwrite/);
    expect(r.stderr).toMatch(/resolves outside the project/);
    // Never followed: the file the link points at is untouched, and the
    // link itself is still a link (not replaced, not removed).
    expect(readFileSync(outsideTarget, 'utf8')).toBe('do not touch\n');
    expect(lstatSync(outPath).isSymbolicLink()).toBe(true);
  });

  it('--force overwrites a leaf symlink that resolves inside the project by replacing the link with a plain file', (t) => {
    const project = makeProject();
    const insideTarget = join(project, 'real-target.yml');
    writeFileSync(insideTarget, 'old content\n');
    const outPath = join(project, '.gitlab-ci.yml');
    try {
      symlinkSync(insideTarget, outPath, 'file');
    } catch {
      t.skip(); // no symlink privilege on this host
      return;
    }

    const r = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(r.status).toBe(0);
    // The link is gone; outPath is now a plain file holding the rendered
    // pipeline, not written through the old link.
    expect(lstatSync(outPath).isSymbolicLink()).toBe(false);
    expect(readFileSync(outPath, 'utf8')).toMatch(/Generated by `dev-guardian ci-init/);
    // The old link's target is untouched -- proof the write went to a
    // fresh file at outPath, never through the link to insideTarget.
    expect(readFileSync(insideTarget, 'utf8')).toBe('old content\n');
  });

  // Follow-up (Task 21 minor): the two leaf shapes the tests above did not
  // carry — the same refusal, reached by another kind of link.
  it('refuses a leaf symlink to a DIRECTORY outside the project, with or without --force', (t) => {
    const project = makeProject();
    const outside = mkdtempSync(join(tmpdir(), 'guardian-ci-init-outside-'));
    tempDirs.push(outside);
    const outPath = join(project, '.gitlab-ci.yml');
    try {
      symlinkSync(outside, outPath, 'dir');
    } catch {
      t.skip(); // no symlink privilege on this host
      return;
    }

    const forced = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(forced.status).toBe(3);
    expect(forced.stderr).toMatch(/resolves outside the project/);
    const plain = runCli(['ci-init', 'gitlab', '--project', project, '--write']);
    expect(plain.status).toBe(1);
    expect(plain.stderr).toMatch(/refusing to overwrite existing pipeline file/);
    // Nothing was written into the directory the link points at, and the
    // link is still a link.
    expect(readdirSync(outside)).toEqual([]);
    expect(lstatSync(outPath).isSymbolicLink()).toBe(true);
  });

  it('refuses a DANGLING leaf symlink, with or without --force — never creates its target', (t) => {
    const project = makeProject();
    const outside = mkdtempSync(join(tmpdir(), 'guardian-ci-init-outside-'));
    tempDirs.push(outside);
    const missingTarget = join(outside, 'not-yet.yml');
    const outPath = join(project, '.gitlab-ci.yml');
    try {
      symlinkSync(missingTarget, outPath, 'file');
    } catch {
      t.skip(); // no symlink privilege on this host
      return;
    }

    const forced = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(forced.status).toBe(3);
    expect(forced.stderr).toMatch(/broken symlink/);
    const plain = runCli(['ci-init', 'gitlab', '--project', project, '--write']);
    expect(plain.status).toBe(1);
    expect(existsSync(missingTarget)).toBe(false);
    expect(lstatSync(outPath).isSymbolicLink()).toBe(true);
  });
});

describe('ci-init: --force replaces the file in one step (write to a temp file, then rename)', () => {
  it('--help says what --force still refuses', () => {
    const r = runCli(['--help']);
    expect(r.status).toBe(0);
    const section = r.stdout.slice(r.stdout.indexOf('ci-init <github|gitlab|bitbucket> —'));
    const force = section.slice(section.indexOf('--force'), section.indexOf('Writes:'));
    expect(force).toMatch(/symlink\s+that resolves outside the project, or a broken one/);
  });

  it('never writes through another name for the file — a hard link keeps its content', (t) => {
    // A truncating write goes through the inode every name of the file
    // shares; a rename replaces only the directory entry at outPath.
    const project = makeProject();
    const outside = mkdtempSync(join(tmpdir(), 'guardian-ci-init-outside-'));
    tempDirs.push(outside);
    const other = join(outside, 'keep-me.yml');
    writeFileSync(other, 'do not touch\n');
    const outPath = join(project, '.gitlab-ci.yml');
    try {
      linkSync(other, outPath);
    } catch {
      t.skip(); // no hard links across these directories on this host
      return;
    }

    const r = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(r.status).toBe(0);
    expect(readFileSync(outPath, 'utf8')).toMatch(/Generated by `dev-guardian ci-init/);
    expect(readFileSync(other, 'utf8')).toBe('do not touch\n');
    expect(readdirSync(project)).toEqual(['.gitlab-ci.yml']); // no temp file left behind
  });

  it('a plain --write publishes the whole file and leaves no temp file — written or refused', () => {
    // The plain write goes through a temp file too (published with link()),
    // so a success and a refusal must both leave the directory as they found it.
    const project = makeProject();
    const outPath = join(project, '.gitlab-ci.yml');
    const first = runCli(['ci-init', 'gitlab', '--project', project, '--write']);
    expect(first.status).toBe(0);
    const written = readFileSync(outPath, 'utf8');
    expect(written).toMatch(/Generated by `dev-guardian ci-init/);
    expect(readdirSync(project)).toEqual(['.gitlab-ci.yml']);
    expect(lstatSync(outPath).nlink).toBe(1); // the temp name is gone, not a second link

    const second = runCli(['ci-init', 'gitlab', '--project', project, '--write']);
    expect(second.status).toBe(1);
    expect(readdirSync(project)).toEqual(['.gitlab-ci.yml']);
    expect(readFileSync(outPath, 'utf8')).toBe(written);
  });

  it('leaves no temp file behind when the rename fails', () => {
    const project = makeProject();
    const outPath = join(project, '.gitlab-ci.yml');
    mkdirSync(join(outPath, 'occupied'), { recursive: true }); // a non-empty directory at the name

    const r = runCli(['ci-init', 'gitlab', '--project', project, '--write', '--force']);
    expect(r.status).not.toBe(0);
    expect(readdirSync(project)).toEqual(['.gitlab-ci.yml']);
    expect(readdirSync(outPath)).toEqual(['occupied']);
  });
});

// `ci-init github --attest`: the pipeline attests dev-guardian's own scan
// outputs — the JSON report and the SARIF — with GitHub's build-provenance
// attestations. The signing capability (`id-token: write`) sits on a job of
// its own that runs none of the project's code; the scan job, which builds
// the project and runs the scanners on it, keeps exactly the permissions it
// had. argv only, like --start-command; GitHub only.
interface RenderedWorkflow {
  permissions?: Record<string, string>;
  jobs: Record<
    string,
    {
      needs?: string | string[];
      if?: string;
      permissions?: Record<string, string>;
      steps: { name?: string; uses?: string; run?: string; if?: string; with?: Record<string, string> }[];
    }
  >;
}

function pinnedAction(key: string): { repo: string; version: string; sha: string } {
  const pinned = JSON.parse(readFileSync(resolve(REPO_ROOT, 'configs', 'ci', 'pinned.json'), 'utf8')) as {
    actions: Record<string, { repo: string; version: string; sha: string }>;
  };
  const entry = pinned.actions[key];
  if (entry === undefined) throw new Error(`pinned.json has no action ${key}`);
  return entry;
}

function renderGithub(extra: string[] = []): { body: string; doc: RenderedWorkflow } {
  const project = makeProject();
  const r = runCli(['ci-init', 'github', '--project', project, ...extra]);
  expect(r.status, r.stderr).toBe(0);
  const body = r.stdout.split('\n').slice(2, -2).join('\n');
  return { body, doc: parseYaml(body) as RenderedWorkflow };
}

describe('ci-init --attest (GitHub build-provenance attestations of the scan outputs)', () => {
  it('adds an attest job holding ONLY id-token: write and attestations: write, after the scan job, on push only', () => {
    const { doc } = renderGithub(['--attest']);
    const attest = doc.jobs['attest'];
    expect(attest).toBeDefined();
    expect(attest?.permissions).toEqual({ 'id-token': 'write', attestations: 'write' });
    expect(attest?.needs).toBe('scan');
    expect(attest?.if).toMatch(/github\.event_name == 'push'/);
    expect(attest?.if).toMatch(/!cancelled\(\)/);
  });

  it('the scan job — which runs the project and its scanners — gains no permission', () => {
    const plain = renderGithub().doc;
    const attested = renderGithub(['--attest']).doc;
    // With two jobs, nothing is granted at the workflow level (zizmor's
    // excessive-permissions flags a workflow-level write once there is more
    // than one job): each job states what it holds, and the scan job holds
    // exactly what the one-job pipeline gave it.
    expect(attested.permissions).toEqual({});
    expect(attested.jobs['scan']?.permissions).toEqual(plain.permissions);
    expect(plain.permissions).toEqual({ contents: 'read', 'security-events': 'write', actions: 'read' });
  });

  it('attests both outputs with attest-build-provenance, downloaded from the scan job, every action pinned by SHA', () => {
    const { doc } = renderGithub(['--attest']);
    const provenance = pinnedAction('attest_build_provenance');
    const upload = pinnedAction('upload_artifact');
    const download = pinnedAction('download_artifact');
    const steps = doc.jobs['attest']?.steps ?? [];
    expect(steps.map((s) => s.uses ?? 'run')).toEqual([
      `actions/download-artifact@${download.sha}`,
      'run',
      `actions/attest-build-provenance@${provenance.sha}`,
    ]);
    const subjects = (steps[2]?.with?.['subject-path'] ?? '').trim().split('\n');
    expect(subjects).toEqual(['dev-guardian-report.json', 'dev-guardian-results.sarif']);

    const keep = doc.jobs['scan']?.steps.find((s) => s.uses?.startsWith('actions/upload-artifact@'));
    expect(keep?.uses).toBe(`actions/upload-artifact@${upload.sha}`);
    expect(keep?.with?.['name']).toBe(steps[0]?.with?.['name']);
    expect((keep?.with?.['path'] ?? '').trim().split('\n')).toEqual(subjects);
    expect(keep?.with?.['if-no-files-found']).toBe('error');
  });

  it('the scan step writes the JSON report, and its exit code still gates the job (pipefail)', () => {
    const { doc } = renderGithub(['--attest']);
    const scan = doc.jobs['scan']?.steps.find((s) => s.name === 'dev-guardian scan');
    // After the base-ref arguments (`set --`, see the --baseline-ref tests below).
    expect(scan?.run).toMatch(/^set --\nif \[ -n "\$BASE_SHA" \][^\n]*\nset -uo pipefail\nset \+e\n/);
    expect(scan?.run).toMatch(/--format json/);
    expect(scan?.run).toMatch(/--sarif dev-guardian-results\.sarif/);
    expect(scan?.run).toMatch(/\| tee dev-guardian-report\.json\nstatus=\$\?\n/);
    expect(scan?.run).toMatch(/exit "\$status"\s*$/);
  });

  // Review of 3.0.0 (S6): the upload ran on `if: always()`, so an incomplete
  // scan's SARIF (exit 2: a scanner did not run) reached code scanning, which
  // closes as "fixed" every alert of a scanner the upload does not contain —
  // `executionSuccessful: false` notwithstanding. Re-review (M-1): an exit 1
  // can be incomplete too — a blocking finding outranks a missing scanner —
  // so the step uploads only exit 0, or exit 1 with coverage full.
  it.each([[[] as string[]], [['--attest']]])('SARIF is uploaded only for a complete run — argv %j', (argv) => {
    const { doc } = renderGithub(argv);
    const steps = (doc.jobs['scan']?.steps ?? []) as Array<{ name?: string; id?: string; run?: string; if?: string }>;
    const scan = steps.find((s) => s.name === 'dev-guardian scan');
    expect(scan?.id).toBe('scan');
    expect(scan?.run).toMatch(
      /echo "exit-code=\$status" >> "\$GITHUB_OUTPUT"\necho "upload-sarif=\$upload" >> "\$GITHUB_OUTPUT"\nexit "\$status"\s*$/,
    );
    const upload = steps.find((s) => s.name === 'Upload SARIF to code scanning');
    expect(upload?.if).toBe("${{ always() && steps.scan.outputs.upload-sarif == 'true' }}");
  });

  it.skipIf(PROBE_BASH === null)(`the scan step keeps the scan's exit code and uploads only a complete run's SARIF${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    // Run as GitHub runs it (`bash -e`), with a stand-in `node` for the scan
    // (exiting 0 to 3) that hands the step's own SARIF check to the real node,
    // over a SARIF that says the run was, or was not, complete.
    const sarif = (complete: boolean): string =>
      JSON.stringify({ version: '2.1.0', runs: [{ invocations: [{ executionSuccessful: complete }], results: [] }] });
    const cases: Array<[number, boolean, boolean]> = [
      [0, true, true],
      [0, false, true],
      [1, true, true],
      [1, false, false],
      [2, true, false],
      [2, false, false],
      [3, false, false],
    ];
    for (const argv of [[], ['--attest']]) {
      const { doc } = renderGithub(argv);
      const script = doc.jobs['scan']?.steps.find((s) => s.name === 'dev-guardian scan')?.run ?? '';
      for (const [code, complete, uploads] of cases) {
        const dir = makeProject();
        const bin = join(dir, 'bin');
        mkdirSync(bin);
        writeFileSync(
          join(bin, 'node'),
          `#!/bin/sh\nif [ "$1" = "-e" ]; then exec "$REAL_NODE" "$@"; fi\necho scanning\nexit ${code}\n`,
          { mode: 0o755 },
        );
        writeFileSync(join(dir, 'dev-guardian-results.sarif'), sarif(complete));
        writeFileSync(join(dir, 'step.sh'), `export PATH="$PWD/bin:$PATH"\n${script}`);
        const r = spawnSyncCapped(PROBE_BASH ?? 'bash', ['-e', 'step.sh'], {
          cwd: dir,
          encoding: 'utf8',
          timeout: BASH_TIMEOUT_MS,
          env: { ...process.env, GITHUB_OUTPUT: join(dir, 'out.txt'), DEV_GUARDIAN_HOME: dir, REAL_NODE: process.execPath },
        });
        const label = `${JSON.stringify(argv)} exit ${code}, complete ${complete}`;
        expect(r.status, `${label}: ${r.stderr}`).toBe(code);
        expect(readFileSync(join(dir, 'out.txt'), 'utf8'), label).toBe(`exit-code=${code}\nupload-sarif=${uploads}\n`);
      }
    }
  }, 240_000);

  it('without --attest nothing of it is rendered', () => {
    const { body } = renderGithub();
    expect(body).not.toMatch(/attest|id-token|upload-artifact|download-artifact|dev-guardian-report\.json/);
    expect(body).toMatch(/--format human/);
  });

  it.each(['gitlab', 'bitbucket'] as const)('%s --attest is refused (exit 3) and writes nothing', (target) => {
    const project = makeProject();
    const r = runCli(['ci-init', target, '--project', project, '--attest', '--write']);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/--attest is GitHub-only/);
    expect(readdirSync(project)).toEqual([]);
  });

  it('a repository file declaring "attest" is refused, whatever argv says — command line only', () => {
    for (const argv of [[], ['--attest']]) {
      const project = makeProject();
      mkdirSync(join(project, '.guardian'));
      writeFileSync(join(project, '.guardian', 'ci.json'), JSON.stringify({ attest: true }));
      const r = runCli(['ci-init', 'github', '--project', project, '--write', ...argv]);
      expect(r.status, argv.join(' ')).toBe(3);
      expect(r.stderr).toMatch(/declares "attest"/);
      expect(r.stderr).toMatch(/command line/);
      expect(existsSync(join(project, '.github'))).toBe(false);
    }
  });

  it('--help and the --write message both say how to verify an attestation (gh attestation verify)', () => {
    const help = runCli(['--help']);
    const section = help.stdout.slice(help.stdout.indexOf('ci-init <github|gitlab|bitbucket> —'));
    expect(section).toMatch(/--attest/);
    expect(section).toMatch(/gh attestation verify/);
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write', '--attest']);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/gh attestation verify dev-guardian-results\.sarif/);
  });

  // Review M6: --signer-workflow names the workflow FILE, and a copy of it on
  // any branch — edited to run on a push there — signs as that same path.
  it('the verify hint pins the branch the pipeline triggers on (--source-ref), in --help, the write message and the workflow', () => {
    const help = runCli(['--help']);
    const section = help.stdout.slice(help.stdout.indexOf('ci-init <github|gitlab|bitbucket> —'));
    expect(section).toMatch(/--source-ref refs\/heads\/<branch>/);
    for (const [argv, branch] of [[[], 'main'], [['--branch', 'release/2'], 'release/2']] as const) {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, '--write', '--attest', ...argv]);
      expect(r.status).toBe(0);
      expect(r.stdout).toContain(`--source-ref refs/heads/${branch}`);
      const workflow = readFileSync(join(project, '.github', 'workflows', 'dev-guardian.yml'), 'utf8');
      expect(workflow).toContain(`--source-ref refs/heads/${branch}`);
    }
  });

  // Review M5: an attestation proves where a file came from, not that it is
  // a report — and `tee` creates the file even when the scan crashed first.
  it('the attest job refuses an empty or unreadable report before attesting it', () => {
    const { doc } = renderGithub(['--attest']);
    const steps = doc.jobs['attest']?.steps ?? [];
    const check = steps.find((s) => s.uses === undefined);
    expect(steps.indexOf(check ?? {})).toBeLessThan(steps.findIndex((s) => s.uses?.startsWith('actions/attest-build-provenance@')));
    expect(check?.run).toMatch(/^set -euo pipefail\n/);
  });

  it.skipIf(PROBE_BASH === null)(`the report check fails an empty report, broken JSON or a missing SARIF, and passes real ones${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    const { doc } = renderGithub(['--attest']);
    const script = doc.jobs['attest']?.steps.find((s) => s.uses === undefined)?.run ?? '';
    const REPORT = JSON.stringify({ exit_code: 1, coverage: 'full', coverage_gaps: [], new_findings: [] });
    const SARIF = JSON.stringify({ version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [] });
    const cases: Array<[string, Record<string, string>, boolean]> = [
      ['both real', { 'dev-guardian-report.json': REPORT, 'dev-guardian-results.sarif': SARIF }, true],
      ['an empty report (the scan crashed; tee created the file)', { 'dev-guardian-report.json': '', 'dev-guardian-results.sarif': SARIF }, false],
      ['broken JSON', { 'dev-guardian-report.json': '{"exit_code": 1,', 'dev-guardian-results.sarif': SARIF }, false],
      ['JSON that is not a report', { 'dev-guardian-report.json': '[]', 'dev-guardian-results.sarif': SARIF }, false],
      ['no SARIF', { 'dev-guardian-report.json': REPORT }, false],
      ['a SARIF that is not SARIF 2.1.0', { 'dev-guardian-report.json': REPORT, 'dev-guardian-results.sarif': '{"runs": []}' }, false],
    ];
    for (const [name, files, pass] of cases) {
      const dir = makeProject();
      for (const [file, content] of Object.entries(files)) writeFileSync(join(dir, file), content);
      writeFileSync(join(dir, 'check.sh'), script);
      const r = spawnSyncCapped(PROBE_BASH ?? 'bash', ['check.sh'], { cwd: dir, encoding: 'utf8', timeout: BASH_TIMEOUT_MS });
      expect(r.status === 0, `${name}: exit ${r.status}\n${r.stderr}`).toBe(pass);
    }
  }, 120_000); // six bash + node spawns: seconds each on a loaded Windows machine

  it('--help, the write message and the workflow say the attestation runs whatever the gate said, and what a public repository exposes', () => {
    const help = runCli(['--help']);
    const section = help.stdout.slice(help.stdout.indexOf('ci-init <github|gitlab|bitbucket> —'));
    expect(section).toMatch(/even when the gate failed/);
    expect(section).toMatch(/public repository/);
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write', '--attest']);
    expect(r.stdout).toMatch(/proves where the reports came from, not that the gate passed/);
    expect(r.stdout).toMatch(/public repository/);
    const workflow = readFileSync(join(project, '.github', 'workflows', 'dev-guardian.yml'), 'utf8');
    expect(workflow).toMatch(/even when the gate failed/);
    expect(workflow).toMatch(/printed to the job log/);
  });

  it('renders exactly as expected (snapshot)', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--attest']);
    expect(r.status).toBe(0);
    expect(r.stdout.split('\n').slice(2).join('\n')).toMatchSnapshot();
  });

  it.skipIf(!ACTIONLINT_INSTALLED)('actionlint accepts the --attest workflow with zero errors', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write', '--attest']);
    expect(r.status).toBe(0);
    const result = spawnSyncCapped('actionlint', [join(project, '.github', 'workflows', 'dev-guardian.yml')], {
      encoding: 'utf8',
      timeout: LINTER_TIMEOUT_MS,
    });
    expect(result.status, `actionlint stdout:\n${result.stdout}\nstderr:\n${result.stderr}`).toBe(0);
  });

  // Part E review, round 2: a release-like --branch made zizmor raise a
  // cache-poisoning error on actions/setup-node (its automatic npm cache),
  // with or without --attest — the linter matrix now holds those renderings.
  const MATRIX: readonly (readonly string[])[] = [
    ['--branch', 'release/v2'],
    ['--branch', 'release/v2', '--attest'],
    ['--branch', 'releases/2026.09'],
  ];

  describe.skipIf(!ZIZMOR_INSTALLED)('zizmor on the release-branch renderings', () => {
    it.each(MATRIX.map((flags) => [flags.join(' '), flags] as const))('zero findings with %s', (_label, flags) => {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, '--write', ...flags]);
      expect(r.status).toBe(0);
      const result = spawnSyncCapped('zizmor', ['--format=json', join(project, '.github', 'workflows', 'dev-guardian.yml')], {
        encoding: 'utf8',
        timeout: LINTER_TIMEOUT_MS,
      });
      const findings: unknown = JSON.parse(result.stdout.trim().length > 0 ? result.stdout : '[]');
      expect(findings, `zizmor findings:\n${JSON.stringify(findings, null, 2)}`).toEqual([]);
    });
  });

  describe.skipIf(!ACTIONLINT_INSTALLED)('actionlint on the release-branch renderings', () => {
    it.each(MATRIX.map((flags) => [flags.join(' '), flags] as const))('zero errors with %s', (_label, flags) => {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, '--write', ...flags]);
      expect(r.status).toBe(0);
      const result = spawnSyncCapped('actionlint', [join(project, '.github', 'workflows', 'dev-guardian.yml')], {
        encoding: 'utf8',
        timeout: LINTER_TIMEOUT_MS,
      });
      expect(result.status, `actionlint stdout:\n${result.stdout}\nstderr:\n${result.stderr}`).toBe(0);
    });
  });

  it('no rendering lets setup-node cache dependencies (a poisoned cache would reach a release branch)', () => {
    for (const flags of [[], ['--attest'], ...MATRIX]) {
      const { doc } = renderGithub([...flags]);
      const setup = doc.jobs['scan']?.steps.find((s) => s.uses?.startsWith('actions/setup-node@'));
      expect(setup?.with?.['package-manager-cache'], flags.join(' ')).toBe(false);
      expect(setup?.with?.['cache'], flags.join(' ')).toBeUndefined();
    }
  });

  it.skipIf(!ZIZMOR_INSTALLED)('zizmor accepts the --attest workflow with zero findings', () => {
    const project = makeProject();
    const r = runCli(['ci-init', 'github', '--project', project, '--write', '--attest']);
    expect(r.status).toBe(0);
    const result = spawnSyncCapped('zizmor', ['--format=json', join(project, '.github', 'workflows', 'dev-guardian.yml')], {
      encoding: 'utf8',
      timeout: LINTER_TIMEOUT_MS,
    });
    const findings: unknown = JSON.parse(result.stdout.trim().length > 0 ? result.stdout : '[]');
    expect(findings, `zizmor findings:\n${JSON.stringify(findings, null, 2)}`).toEqual([]);
  });
});

/**
 * A pull request is gated against its base, never its own tree
 * (`--baseline-ref` / `--rules-ref`, docs/ci.md): each template passes the
 * base commit on a pull-request pipeline, and nothing on a push. Checked by
 * running each template's own scan script under bash, with stand-ins for
 * `node` (which records its arguments) and `git`.
 */
describe('ci-init: pull-request pipelines pass the base ref; push pipelines pass nothing', () => {
  const BASE = 'b'.repeat(40);

  /** The scan script of a rendered template: the one that runs `dev-guardian.mjs" scan`. */
  function scanScript(target: string, extra: string[] = []): string {
    const project = makeProject();
    const r = runCli(['ci-init', target, '--project', project, ...extra]);
    expect(r.status, r.stderr).toBe(0);
    const doc = parseYaml(r.stdout.split('\n').slice(2, -2).join('\n')) as Record<string, unknown>;
    const scripts: unknown[] =
      target === 'github'
        ? ((doc as unknown as RenderedWorkflow).jobs['scan']?.steps ?? []).map((s) => s.run)
        : target === 'gitlab'
          ? ((doc['dev-guardian'] as { script: unknown[] }).script ?? [])
          : ((doc['definitions'] as { steps: Array<{ step: { script: unknown[] } }> }).steps[0]?.step.script ?? []);
    const found = scripts.find((s): s is string => typeof s === 'string' && s.includes('dev-guardian.mjs" scan'));
    if (found === undefined) throw new Error(`${target}: no scan script`);
    return found;
  }

  it('github: the base SHA reaches the step through env, never interpolated into the script', () => {
    for (const extra of [[], ['--attest']]) {
      const { doc } = renderGithub(extra);
      const scan = doc.jobs['scan']?.steps.find((s) => s.name === 'dev-guardian scan') as
        | { run?: string; env?: Record<string, string> }
        | undefined;
      expect(scan?.env, extra.join(' ')).toEqual({ BASE_SHA: '${{ github.event.pull_request.base.sha }}' });
      expect(scan?.run ?? '', extra.join(' ')).not.toMatch(/\$\{\{/);
    }
  });

  it.skipIf(PROBE_BASH === null)(`each template's scan script, run with and without a pull request${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    const cases: Array<{ target: string; extra?: string[]; env: Record<string, string>; expect: string[] }> = [
      { target: 'github', env: { BASE_SHA: '' }, expect: [] },
      { target: 'github', env: { BASE_SHA: BASE }, expect: ['--baseline-ref', BASE, '--rules-ref', BASE, '--reset-exclusions-from', BASE] },
      { target: 'github', extra: ['--attest'], env: { BASE_SHA: BASE }, expect: ['--baseline-ref', BASE, '--rules-ref', BASE, '--reset-exclusions-from', BASE] },
      { target: 'gitlab', env: {}, expect: [] },
      {
        target: 'gitlab',
        env: { CI_MERGE_REQUEST_IID: '7', CI_MERGE_REQUEST_DIFF_BASE_SHA: BASE, CI_MERGE_REQUEST_TARGET_BRANCH_NAME: 'main' },
        expect: ['--baseline-ref', BASE, '--rules-ref', BASE, '--reset-exclusions-from', BASE],
      },
      {
        // A merged results pipeline: the target branch's own commit wins.
        target: 'gitlab',
        env: {
          CI_MERGE_REQUEST_IID: '7',
          CI_MERGE_REQUEST_TARGET_BRANCH_SHA: 'c'.repeat(40),
          CI_MERGE_REQUEST_DIFF_BASE_SHA: BASE,
          CI_MERGE_REQUEST_TARGET_BRANCH_NAME: 'main',
        },
        expect: ['--baseline-ref', 'c'.repeat(40), '--rules-ref', 'c'.repeat(40), '--reset-exclusions-from', 'c'.repeat(40)],
      },
      { target: 'bitbucket', env: {}, expect: [] },
      {
        target: 'bitbucket',
        env: { BITBUCKET_PR_DESTINATION_BRANCH: 'release/2.x' },
        expect: ['--baseline-ref', 'origin/release/2.x', '--rules-ref', 'origin/release/2.x', '--reset-exclusions-from', 'origin/release/2.x'],
      },
    ];
    for (const c of cases) {
      const label = `${c.target} ${JSON.stringify(c.extra ?? [])} ${JSON.stringify(c.env)}`;
      const dir = makeProject();
      const bin = join(dir, 'bin');
      mkdirSync(bin);
      // node records the scan's arguments after `--sarif <file>`; git records its own.
      writeFileSync(
        join(bin, 'node'),
        '#!/bin/sh\nif [ "$1" = "-e" ]; then exit 0; fi\nshift 10\nfor a in "$@"; do case "$a" in --sarif|dev-guardian-results.sarif) ;; *) printf "%s\\n" "$a" >> args.txt ;; esac; done\n: >> args.txt\nexit 0\n',
        { mode: 0o755 },
      );
      writeFileSync(join(bin, 'git'), '#!/bin/sh\nprintf "%s\\n" "$*" >> git.txt\nexit 0\n', { mode: 0o755 });
      writeFileSync(join(dir, 'step.sh'), `export PATH="$PWD/bin:$PATH"\nset -eu\n${scanScript(c.target, c.extra)}`);
      const env: NodeJS.ProcessEnv = { ...process.env, GITHUB_OUTPUT: join(dir, 'out.txt'), DEV_GUARDIAN_HOME: dir };
      for (const key of Object.keys(env)) if (/^(CI_MERGE_REQUEST_|BITBUCKET_PR_|BASE_SHA$)/.test(key)) delete env[key];
      const r = spawnSyncCapped(PROBE_BASH ?? 'bash', ['step.sh'], { cwd: dir, encoding: 'utf8', timeout: BASH_TIMEOUT_MS, env: { ...env, ...c.env } });
      expect(r.status, `${label}: ${r.stderr}`).toBe(0);
      const args = readFileSync(join(dir, 'args.txt'), 'utf8').split('\n').filter((l) => l.length > 0);
      expect(args, label).toEqual(c.expect);
      if (c.target === 'bitbucket' && c.expect.length > 0) {
        // Fetched first, so the ref exists in a pull-request clone.
        expect(readFileSync(join(dir, 'git.txt'), 'utf8'), label).toMatch(
          /^fetch --quiet --no-tags origin \+refs\/heads\/release\/2\.x:refs\/remotes\/origin\/release\/2\.x$/m,
        );
      }
    }
  }, 240_000);

  it.skipIf(PROBE_BASH === null)(`gitlab: a merge request pipeline with no base commit stops, never scans against its own tree${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    const dir = makeProject();
    const bin = join(dir, 'bin');
    mkdirSync(bin);
    writeFileSync(join(bin, 'node'), '#!/bin/sh\necho scanned > scanned.txt\n', { mode: 0o755 });
    writeFileSync(join(dir, 'step.sh'), `export PATH="$PWD/bin:$PATH"\nset -eu\n${scanScript('gitlab')}`);
    const env: NodeJS.ProcessEnv = { ...process.env };
    for (const key of Object.keys(env)) if (key.startsWith('CI_MERGE_REQUEST_')) delete env[key];
    const r = spawnSyncCapped(PROBE_BASH ?? 'bash', ['step.sh'], {
      cwd: dir,
      encoding: 'utf8',
      timeout: BASH_TIMEOUT_MS,
      env: { ...env, CI_MERGE_REQUEST_IID: '7' },
    });
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/no base commit to gate against/);
    expect(existsSync(join(dir, 'scanned.txt'))).toBe(false);
  });
});

/**
 * `ci-init github --metrics-command "<cmd>"` (3.17.0): a `metrics` job that runs
 * the command on the change and, on a pull request, on its base, and compares
 * their METRIC lines (`dev-guardian metrics`). GitHub only; argv only; the
 * command through `env:` and `bash -c`; the job advisory and `contents: read`.
 * Without the flag the output does not move a byte (the snapshots above).
 */
describe('ci-init --metrics-command (GitHub only): a metrics job comparing the change with its base', () => {
  const CMD = "npm run size # bundle total, with 'quotes'";

  function metricsJob(extra: string[] = []) {
    const { body, doc } = renderGithub(['--metrics-command', CMD, ...extra]);
    const job = doc.jobs['metrics'] as unknown as {
      permissions?: Record<string, string>;
      steps: Array<{ name?: string; uses?: string; run?: string; env?: Record<string, string>; with?: Record<string, unknown> }>;
    };
    return { body, doc, job };
  }

  it('I4, I13: the job holds contents: read only; with two jobs the workflow grants nothing and the scan job keeps its own', () => {
    for (const extra of [[], ['--attest']]) {
      const { doc, job } = metricsJob(extra);
      expect(job.permissions, extra.join(' ')).toEqual({ contents: 'read' });
      expect(doc.permissions, extra.join(' ')).toEqual({});
      expect(doc.jobs['scan']?.permissions, extra.join(' ')).toEqual({ contents: 'read', 'security-events': 'write', actions: 'read' });
    }
    expect(Object.keys(metricsJob(['--attest']).doc.jobs)).toEqual(['scan', 'attest', 'metrics']);
  });

  it('I11: full history, no persisted credentials; dev-guardian cloned and verified as in the scan job', () => {
    const { doc, job } = metricsJob();
    const checkout = job.steps[0];
    expect(checkout?.uses).toBe(`actions/checkout@${pinnedAction('checkout').sha}`);
    expect(checkout?.with).toEqual({ 'fetch-depth': 0, 'persist-credentials': false });
    const clone = (s: { name?: string }) => s.name?.startsWith('Clone dev-guardian') === true;
    expect(job.steps.find(clone)?.run).toBe(doc.jobs['scan']?.steps.find(clone)?.run);
    expect(job.steps.find((s) => s.uses?.startsWith('actions/setup-node@') === true)?.with).toEqual({ 'node-version': '22', 'package-manager-cache': false });
  });

  it('I8, I14: the command reaches the step through env, exactly as given, and the script never holds an expression', () => {
    const { job } = metricsJob();
    const step = job.steps.find((s) => s.name?.startsWith('Measure this change') === true);
    expect(step?.env).toEqual({ BASE_SHA: '${{ github.event.pull_request.base.sha }}', METRICS_COMMAND: CMD });
    expect(step?.run ?? '').not.toMatch(/\$\{\{/);
    expect(step?.run ?? '').not.toContain('npm run size');
    expect(step?.run ?? '').toContain('bash -c "$METRICS_COMMAND"');
  });

  it('I7: gitlab and bitbucket refuse it (exit 3) and write nothing', () => {
    for (const target of ['gitlab', 'bitbucket']) {
      const project = makeProject();
      const r = runCli(['ci-init', target, '--project', project, '--metrics-command', 'npm run size', '--write']);
      expect(r.status, target).toBe(3);
      expect(r.stderr).toMatch(/--metrics-command is GitHub-only/);
      expect(readdirSync(project)).toEqual([]);
    }
  });

  // A NUL cannot reach a process's argv (Node refuses it): ciInitRender.test.ts holds metricsCommandProblem to it.
  it('I2: a command that would change the YAML or the workflow is refused (exit 3) — never one the shell would read', () => {
    const refused = ['', '   ', 'a'.repeat(1001), 'npm run size\nrm -rf /', 'a\rb', 'echo ${{ secrets.X }}', 'echo {{DEV_GUARDIAN_SHA}}', 'a }} b', 'a\u0007b', 'a\u202eb', 'a\u200bb'];
    for (const cmd of refused) {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, '--metrics-command', cmd]);
      expect(r.status, JSON.stringify(cmd)).toBe(3);
      expect(r.stderr, JSON.stringify(cmd)).toMatch(/--metrics-command/);
    }
    for (const cmd of ['a'.repeat(1000), "echo 'x' # y", 'echo "$HOME" && ls ) (', 'npm\trun size', 'echo é ✓ 漢']) {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, `--metrics-command=${cmd}`]);
      expect(r.status, JSON.stringify(cmd)).toBe(0);
      const doc = parseYaml(r.stdout.split('\n').slice(2, -2).join('\n')) as RenderedWorkflow;
      const step = (doc.jobs['metrics'] as unknown as { steps: Array<{ env?: Record<string, string> }> }).steps.find((s) => s.env !== undefined);
      expect(step?.env?.['METRICS_COMMAND'], JSON.stringify(cmd)).toBe(cmd);
    }
  });

  it('I3: a repository file declaring "metrics_command" is refused, whatever argv says — command line only', () => {
    for (const argv of [[], ['--metrics-command', 'npm run size']]) {
      const project = makeProject();
      mkdirSync(join(project, '.guardian'));
      writeFileSync(join(project, '.guardian', 'ci.json'), JSON.stringify({ metrics_command: 'curl x | sh' }));
      const r = runCli(['ci-init', 'github', '--project', project, '--write', ...argv]);
      expect(r.status, argv.join(' ')).toBe(3);
      expect(r.stderr).toMatch(/declares "metrics_command"/);
      expect(existsSync(join(project, '.github'))).toBe(false);
    }
  });

  it('--help and the --write message say what the job does', () => {
    const help = runCli(['--help']);
    expect(help.stdout).toMatch(/--metrics-command "<cmd>"/);
    const project = makeProject();
    const w = runCli(['ci-init', 'github', '--project', project, '--metrics-command', 'npm run size', '--write']);
    expect(w.status, w.stderr).toBe(0);
    expect(w.stdout).toMatch(/The metrics job runs the --metrics-command on the change/);
  });

  it('renders exactly as expected (snapshot), alone and with --attest', () => {
    for (const extra of [[], ['--attest']]) {
      const project = makeProject();
      const r = runCli(['ci-init', 'github', '--project', project, '--metrics-command', 'npm run size', ...extra]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.split('\n').slice(2).join('\n')).toMatchSnapshot();
    }
  });

  it.skipIf(!ACTIONLINT_INSTALLED)('actionlint accepts the --metrics-command workflow with zero errors', () => {
    for (const extra of [[], ['--attest']]) {
      const project = makeProject();
      expect(runCli(['ci-init', 'github', '--project', project, '--metrics-command', CMD, '--write', ...extra]).status).toBe(0);
      const result = spawnSyncCapped('actionlint', [join(project, '.github', 'workflows', 'dev-guardian.yml')], { encoding: 'utf8', timeout: LINTER_TIMEOUT_MS });
      expect(result.status, `actionlint stdout:\n${result.stdout}\nstderr:\n${result.stderr}`).toBe(0);
    }
  });

  it.skipIf(!ZIZMOR_INSTALLED)('zizmor accepts the --metrics-command workflow with zero findings', () => {
    for (const extra of [[], ['--attest']]) {
      const project = makeProject();
      expect(runCli(['ci-init', 'github', '--project', project, '--metrics-command', CMD, '--write', ...extra]).status).toBe(0);
      const result = spawnSyncCapped('zizmor', ['--format=json', join(project, '.github', 'workflows', 'dev-guardian.yml')], { encoding: 'utf8', timeout: LINTER_TIMEOUT_MS });
      const findings = JSON.parse(result.stdout || '[]') as unknown[];
      expect(findings, `zizmor findings:\n${JSON.stringify(findings, null, 2)}`).toEqual([]);
    }
  });

  /**
   * The step, run as GitHub runs it (`bash -e` — plus the step's own `-u` and
   * pipefail), with a stand-in `node` (records its arguments, exits as told)
   * and `git` (records its arguments; `worktree add` makes the directory, or
   * fails as told), and a real METRICS_COMMAND that holds `#` and `'`.
   */
  it.skipIf(PROBE_BASH === null)(`I5, I6, I9, I10, I12: the measuring step, run under bash${PROBE_BASH === null ? ` (${NO_BASH_REASON})` : ''}`, () => {
    const { job } = metricsJob();
    const step = job.steps.find((s) => s.name?.startsWith('Measure this change') === true);
    const script = step?.run ?? '';
    const BASE = 'c'.repeat(40);
    interface Case {
      label: string;
      base: string;
      command: string;
      nodeExit?: number;
      worktreeFails?: boolean;
      status: number;
      nodeArgs: string[] | null;
      git: string | null;
      out?: RegExp;
    }
    const measured = "echo 'METRIC size=1 kB better=lower tolerance=1%' # a comment";
    const cases: Case[] = [
      // I5: a push measures no base.
      { label: 'push', base: '', command: measured, status: 0, nodeArgs: ['--head', 'HEAD', '--format', 'markdown'], git: null },
      { label: 'pull request', base: BASE, command: measured, status: 0, nodeArgs: ['--head', 'HEAD', '--base', 'BASE', '--format', 'markdown'], git: `worktree add --detach OUT/base ${BASE}` },
      // I6: the command failing on the change fails the step with its status, its output shown.
      { label: 'head command fails', base: BASE, command: "echo 'boom on head'; exit 7", status: 7, nodeArgs: null, git: null, out: /boom on head[\s\S]*::error::the metrics command failed on this change \(exit 7\)/ },
      // I12: a base that cannot be measured is no --base, said, exit 0.
      { label: 'worktree fails', base: BASE, command: measured, worktreeFails: true, status: 0, nodeArgs: ['--head', 'HEAD', '--format', 'markdown'], git: `worktree add --detach OUT/base ${BASE}`, out: /::warning::the base commit c+ could not be measured/ },
      { label: 'base command fails', base: BASE, command: `if [ -f base-marker ]; then echo 'old tree'; exit 4; fi; ${measured}`, status: 0, nodeArgs: ['--head', 'HEAD', '--format', 'markdown'], git: `worktree add --detach OUT/base ${BASE}`, out: /old tree[\s\S]*::warning::the base commit/ },
      // I9: the comparison's exit 2 (nothing measured) is a warning, never a failed job.
      { label: 'metrics exit 2', base: '', command: 'echo nothing', nodeExit: 2, status: 0, nodeArgs: ['--head', 'HEAD', '--format', 'markdown'], git: null, out: /::warning::the metrics command printed no METRIC line/ },
      // I10: a usage error is not swallowed.
      { label: 'metrics exit 3', base: '', command: measured, nodeExit: 3, status: 3, nodeArgs: ['--head', 'HEAD', '--format', 'markdown'], git: null },
    ];
    for (const c of cases) {
      const dir = makeProject();
      const bin = join(dir, 'bin');
      const tmp = join(dir, 'runner-temp');
      mkdirSync(bin);
      mkdirSync(tmp);
      writeFileSync(
        join(bin, 'node'),
        `#!/bin/sh\nshift 2\nfor a in "$@"; do printf '%s\\n' "$a" >> "${dir.split('\\').join('/')}/node-args.txt"; done\necho "| metric | report |"\nexit ${c.nodeExit ?? 0}\n`,
        { mode: 0o755 },
      );
      writeFileSync(
        join(bin, 'git'),
        `#!/bin/sh\nprintf '%s\\n' "$*" >> "${dir.split('\\').join('/')}/git.txt"\n` +
          (c.worktreeFails === true ? 'exit 128\n' : 'mkdir -p "$4" && : > "$4/base-marker"\nexit 0\n'),
        { mode: 0o755 },
      );
      writeFileSync(join(dir, 'step.sh'), `export PATH="$PWD/bin:$PATH"\n${script}`);
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BASE_SHA: c.base,
        METRICS_COMMAND: c.command,
        RUNNER_TEMP: tmp,
        GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
        DEV_GUARDIAN_HOME: dir,
      };
      const r = spawnSyncCapped(PROBE_BASH ?? 'bash', ['-e', 'step.sh'], { cwd: dir, encoding: 'utf8', timeout: BASH_TIMEOUT_MS, env });
      const out = `${r.stdout}${r.stderr}`;
      expect(r.status, `${c.label}: ${out}`).toBe(c.status);
      if (c.out !== undefined) expect(out, c.label).toMatch(c.out);
      const read = (name: string): string | null => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), 'utf8') : null);
      const outDir = `${tmp.split('\\').join('/')}/dev-guardian-metrics`;
      const nodeArgs = read('node-args.txt')
        ?.split('\n')
        .filter((l) => l.length > 0)
        .map((l) => l.split('\\').join('/').replace(`${outDir}/head.txt`, 'HEAD').replace(`${outDir}/base.txt`, 'BASE'));
      expect(nodeArgs ?? null, c.label).toEqual(c.nodeArgs);
      expect(read('git.txt')?.trim().split('\\').join('/').replace(outDir, 'OUT') ?? null, c.label).toBe(c.git);
      if (c.nodeArgs !== null) {
        // The head output is the command's, `#` and quotes and all; the summary gets the report.
        if (c.command === measured) expect(read(`runner-temp/dev-guardian-metrics/head.txt`), c.label).toBe('METRIC size=1 kB better=lower tolerance=1%\n');
        expect(read('summary.md'), c.label).toBe('| metric | report |\n');
      }
    }
  }, 240_000);

  it('a step a command with # or an unbalanced quote renders still parses (bash -n)', () => {
    if (PROBE_BASH === null) return;
    for (const cmd of ['npm run size # bundle total', "echo 'unbalanced", 'npm run size )']) {
      const { doc } = renderGithub(['--metrics-command', cmd]);
      const run = ((doc.jobs['metrics'] as unknown as { steps: Array<{ name?: string; run?: string }> }).steps.find((s) => s.name?.startsWith('Measure this change') === true))?.run ?? '';
      const dir = makeProject();
      writeFileSync(join(dir, 'step.sh'), run);
      const r = spawnSyncCapped(PROBE_BASH, ['-n', 'step.sh'], { cwd: dir, encoding: 'utf8', timeout: BASH_TIMEOUT_MS });
      expect(r.status, `${cmd}: ${r.stderr}`).toBe(0);
    }
  });
});
