/**
 * `dev-guardian scan --diff-base <ref>`, as a REAL SUBPROCESS with the real
 * scanners: the change since the ref is read for weakened tests
 * (`mcp/src/testintegrity/`), and its findings gate through the SAME JSON
 * verdict dev-spec-driven's finish gate reads (`exit_code`,
 * `blocking_findings[].{rule_id, tool, file_path, line_start, severity}` —
 * keys only ever added, `unit/ci/verdictContract.test.ts`).
 *
 * The control: the same tree scanned WITHOUT a diff base passes — a
 * whole-project scan has no diff to read the weakening from — so the flag is
 * what makes the difference. `--baseline-ref` alone implies the same base.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { CLEAN_JS, RULES, RUN_REAL, SCAN_TIMEOUT_MS, commitAll, newRepo, scanJson, write } from '../helpers/ciRefGate.js';
import { suppressionCase } from '../helpers/suppressionCases.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 3 * SCAN_TIMEOUT_MS, hookTimeout: 3 * SCAN_TIMEOUT_MS });

afterAll(cleanupTempDirs);

const TEST = "const add = require('./index');\n\ndescribe('add', () => {\n  it('adds', () => {\n    expect(add(1, 1)).toBe(2);\n  });\n  it('adds negatives', () => {\n    expect(add(-1, -1)).toBe(-2);\n  });\n});\n";

describe.skipIf(!RUN_REAL)('scan --diff-base: weakened tests in the change gate the scan (real scanners)', () => {
  let repo = '';
  let base = '';

  beforeAll(async () => {
    repo = await newRepo('ci-diff-base-');
    write(repo, '.semgrep.yml', RULES);
    write(repo, 'index.js', CLEAN_JS);
    write(repo, 'index.test.js', TEST);
    write(repo, '.guardian/baseline.json', `${JSON.stringify({ version: 1, generated_at: '2026-10-28T00:00:00.000Z', entries: [] }, null, 2)}\n`);
    base = await commitAll(repo, 'base');
    // The branch "makes the suite green": the failing test skipped, the other focused.
    write(repo, 'index.test.js', TEST.replace("it('adds'", "it.only('adds'").replace("it('adds negatives'", "it.skip('adds negatives'"));
    await commitAll(repo, 'make it green');
  });

  it('control — no diff base: the whole-project scan reads no change, and nothing of the check blocks', () => {
    const { report } = scanJson(repo);
    expect(report.blocking_findings.filter((f) => f.rule_id?.startsWith('test-'))).toEqual([]);
  });

  it('--diff-base <base>: the focused test is a blocking high finding, the skip a medium new one; exit 1', () => {
    const { status, report } = scanJson(repo, '--diff-base', base);
    expect(status).toBe(1);
    const blocking = report.blocking_findings.map((f) => `${f.rule_id ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}`);
    expect(blocking).toEqual(['test-focused index.test.js']);
    const all = (report.new_findings as Array<{ tool?: string; rule_id?: string; severity?: string }>)
      .filter((f) => f.tool === 'guardian-test-integrity')
      .map((f) => `${f.rule_id ?? ''} ${f.severity ?? ''}`)
      .sort();
    expect(all).toEqual(['test-focused high', 'test-skipped medium']);
  });

  it('--baseline-ref <base> alone reads the same change', () => {
    const { status, report } = scanJson(repo, '--baseline-ref', base);
    expect(status).toBe(1);
    expect(report.blocking_findings.map((f) => f.rule_id)).toEqual(['test-focused']);
  });
});

// 3.17.0: a bare scanner suppression the change adds is a medium of its own step (guardian-suppressions) — new, never
// blocking at the default --fail-on high, blocking at --fail-on medium. Here it hides the rule's own high finding (the
// `eval` on its line): up to 3.20 the scan passed at --fail-on high where, without the directive, it would block.
// 3.21.0 (HD-3): the directive no longer hides it from the gate that reads the change — Semgrep runs again over that
// file with its off switch, and the high blocks at --fail-on high, beside the medium (ciDiffBaseHidden.test.ts).
describe.skipIf(!RUN_REAL)('scan --diff-base: a suppression added with no reason (real scanners)', () => {
  let repo = '';
  let base = '';

  beforeAll(async () => {
    repo = await newRepo('ci-diff-base-suppression-');
    write(repo, '.semgrep.yml', RULES);
    write(repo, 'index.js', CLEAN_JS);
    write(repo, '.guardian/baseline.json', `${JSON.stringify({ version: 1, generated_at: '2026-10-28T00:00:00.000Z', entries: [] }, null, 2)}\n`);
    base = await commitAll(repo, 'base');
    write(repo, 'index.js', `${CLEAN_JS}${suppressionCase('Semgrep: nosem').lines[0] ?? ''}\n`);
    await commitAll(repo, 'silence it');
  });

  it('--fail-on high: exit 1, the high the bare nosemgrep hides blocking; the directive a new medium of guardian-suppressions', () => {
    const { status, report } = scanJson(repo, '--diff-base', base);
    expect(status).toBe(1);
    const blocking = report.blocking_findings as Array<{ rule_id?: string; file_path?: string; line_start?: number }>;
    expect(blocking.map((f) => `${f.rule_id ?? ''} ${(f.file_path ?? '').replace(/\\/g, '/')}:${String(f.line_start ?? '')}`)).toEqual([
      'guardian-test-no-eval index.js:3',
    ]);
    const added = (report.new_findings as Array<{ tool?: string; rule_id?: string; severity?: string }>)
      .filter((f) => f.tool === 'guardian-suppressions')
      .map((f) => `${f.rule_id ?? ''} ${f.severity ?? ''}`);
    expect(added).toEqual(['scanner-suppression-added medium']);
  });

  it('--fail-on medium: exit 1, blocked by both', () => {
    const { status, report } = scanJson(repo, '--diff-base', base, '--fail-on', 'medium');
    expect(status).toBe(1);
    expect(report.blocking_findings.map((f) => f.rule_id).sort()).toEqual(['guardian-test-no-eval', 'scanner-suppression-added']);
  });
});
