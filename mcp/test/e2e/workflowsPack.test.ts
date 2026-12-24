/**
 * Runs `configs/semgrep/workflows.yml` -- a downloaded script run at once in a
 * GitHub Actions `run:` step -- against `mcp/test/fixtures/workflows/`:
 *
 *   hits/    every step marked `# BUG` on its `run:` line is one finding: beside
 *            an unquoted `${{ … }}` (what Semgrep's shell parser stopped reading
 *            in 1.183), before and after it, on the same line and inside the
 *            address, through a filter, `sudo` and `env`, `bash <(curl …)`,
 *            `source <(curl …)`, `sh -c "$(wget …)"`, `eval "$(curl …)"`;
 *   misses/  a script checked before it runs, data piped into `jq`, `python3 -c`
 *            or a script of the project, `||`, a comment, an `echo` of the text.
 *
 * It reads a workflow and a composite action, never another `.yml`, and leaves
 * the line the registry's own rule reported (`scannerParsers/semgrep.ts`).
 * That scan_sast passes it is `integration/scanSastProjectRules.test.ts`.
 *
 * SKIPPED, not silently passed, when Semgrep is absent;
 * `GUARDIAN_REQUIRE_SEMGREP=1` turns that absence into a hard failure.
 */

import { cpSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { semgrepParserFor } from '../../src/runners/scannerParsers/semgrep.js';
import { semgrepAvailable, semgrepStdout } from '../helpers/semgrep.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 180_000 });
afterAll(cleanupTempDirs);

const REPO_ROOT = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const PACK = resolve(REPO_ROOT, 'configs', 'semgrep', 'workflows.yml');
const FIXTURES = resolve(REPO_ROOT, 'mcp', 'test', 'fixtures', 'workflows');
const HITS = join(FIXTURES, 'hits', 'action.yml');
const AVAILABLE = semgrepAvailable();
const RULE = 'workflow-remote-script-run';

const bugLines = readFileSync(HITS, 'utf8').split(/\r?\n/).flatMap((line, i) => (/# BUG$/.test(line) ? [i + 1] : []));

describe('configs/semgrep/workflows.yml', () => {
  it.runIf(process.env['GUARDIAN_REQUIRE_SEMGREP'] === '1')('GUARDIAN_REQUIRE_SEMGREP=1: semgrep must be on PATH', () => {
    expect(AVAILABLE, 'semgrep is not on PATH').toBe(true);
  });

  it.skipIf(!AVAILABLE)('every marked step of an action and of a workflow, nothing in the safe one, no other .yml read', () => {
    expect(bugLines).toHaveLength(14);
    const work = makeTempDir('guardian-workflows-');
    const at = { 'hits/action.yml': HITS, '.github/workflows/ci.yaml': HITS, 'deploy/other.yml': HITS, 'misses/action.yml': join(FIXTURES, 'misses', 'action.yml') };
    for (const [to, from] of Object.entries(at)) {
      mkdirSync(join(work, to, '..'), { recursive: true });
      cpSync(from, join(work, to));
    }
    const out = semgrepStdout([`--config=${PACK}`, '--json', '--quiet', '--no-git-ignore', '--metrics=off', work], { cwd: work });
    const report = JSON.parse(out) as { errors: unknown[]; paths: { scanned: string[] } };
    expect(report.errors).toEqual([]);
    expect(report.paths.scanned).toHaveLength(3);
    const { findings } = semgrepParserFor([PACK]).parse(out, { project_path: work });
    const expected = ['.github/workflows/ci.yaml', 'hits/action.yml'].flatMap((file) => bugLines.map((line) => `${file}:${String(line)}`));
    expect(findings.map((f) => `${String(f.file_path)}:${String(f.line_start)}`).sort()).toEqual(expected.sort());
    for (const f of findings) expect(f).toMatchObject({ rule_id: RULE, severity: 'high', category: 'security' });
  });
});

describe('one step, one finding', () => {
  const result = (check_id: string, line: number, path = '.github/workflows/ci.yml'): unknown => ({
    check_id,
    path,
    start: { line, col: 9, offset: 0 },
    end: { line: line + 2, col: 1, offset: 9 },
    extra: { message: 'm', severity: 'ERROR', metadata: { category: 'security' } },
  });
  const REGISTRY = 'yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell';

  it('the registry\'s finding stays and the pack\'s on the same line goes, whichever comes first', () => {
    const results = [
      result(RULE, 7),
      result(REGISTRY, 7),
      result('yaml.github-actions.security.curl-eval.curl-eval', 12),
      result(RULE, 12),
      result(RULE, 20),
      result(RULE, 7, 'action.yml'),
      result('yaml.github-actions.security.run-shell-injection.run-shell-injection', 20),
    ];
    const { findings } = semgrepParserFor([]).parse({ results });
    expect(findings.map((f) => `${String(f.file_path)}:${String(f.line_start)} ${String(f.rule_id).split('.').pop() ?? ''}`)).toEqual([
      '.github/workflows/ci.yml:7 gha-curl-pipe-shell',
      '.github/workflows/ci.yml:12 curl-eval',
      `.github/workflows/ci.yml:20 ${RULE}`,
      `action.yml:7 ${RULE}`,
      '.github/workflows/ci.yml:20 run-shell-injection',
    ]);
  });
});
