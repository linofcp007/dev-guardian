/**
 * Runs `configs/semgrep/server-abuse.yml` -- what an autonomous attack agent
 * tries first on a web application -- against
 * `mcp/test/fixtures/server-abuse/`:
 *
 *   hits/     every `BUG: <rule-id>` line fires that rule exactly once, and no
 *             rule fires anywhere else.
 *   misses/   the safe shape of every rule; nothing fires.
 *
 * One more thing is asserted than for the other packs: every rule fires on a
 * hit. A rule for `[python, javascript]` with one pattern that parses in only
 * one of the two was switched off in BOTH, with no error in the report (found
 * while writing this pack), so "0 errors" says nothing about a rule being
 * alive. Only a hit does.
 *
 * Fixtures are copied to a temp dir before scanning: their in-repo path holds
 * a `test/` segment, which Semgrep's default ignore list -- and three of these
 * rules' own `paths.exclude` -- skip.
 *
 * SKIPPED, not silently passed, when Semgrep is absent;
 * `GUARDIAN_REQUIRE_SEMGREP=1` turns that absence into a hard failure.
 */

import { afterAll, describe, expect, it, vi } from 'vitest';

vi.setConfig({ testTimeout: 180_000 });
import { cpSync, readdirSync, readFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { PLUGIN_PACK_FILES } from '../../src/runners/semgrepConfigs.js';
import { semgrepAvailable, semgrepStdout } from '../helpers/semgrep.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

afterAll(cleanupTempDirs);

const REPO_ROOT = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const PACK = resolve(REPO_ROOT, 'configs', 'semgrep', 'server-abuse.yml');
const FIXTURES = resolve(REPO_ROOT, 'mcp', 'test', 'fixtures', 'server-abuse');
const HITS = resolve(FIXTURES, 'hits');
const MISSES = resolve(FIXTURES, 'misses');
const REQUIRE_SEMGREP = process.env['GUARDIAN_REQUIRE_SEMGREP'] === '1';
const AVAILABLE = semgrepAvailable();

interface PackRule {
  readonly id: string;
  readonly languages: readonly string[];
  readonly metadata: { readonly cwe: readonly string[]; readonly subcategory: string; readonly guardian_severity: string };
}
const RULES = (parse(readFileSync(PACK, 'utf8')) as { rules: PackRule[] }).rules;

interface Row {
  readonly key: string;
  readonly rule: string;
  readonly severity: string;
}
interface Scan {
  readonly rows: readonly Row[];
  readonly scanned: number;
  readonly errors: readonly unknown[];
}
interface RawResult {
  readonly check_id?: unknown;
  readonly path?: unknown;
  readonly start?: { readonly line?: unknown };
  readonly extra?: { readonly metadata?: { readonly guardian_severity?: unknown } };
}

const scans = new Map<string, Scan>();
function scanOf(dir: string): Scan {
  const cached = scans.get(dir);
  if (cached !== undefined) return cached;
  const work = makeTempDir('guardian-abuse-');
  cpSync(dir, work, { recursive: true });
  const report = JSON.parse(
    semgrepStdout([`--config=${PACK}`, '--json', '--quiet', '--no-git-ignore', '--metrics=off', work], { cwd: work }),
  ) as { results?: RawResult[]; errors?: unknown[]; paths?: { scanned?: unknown[] } };
  const rows = (report.results ?? []).map((r): Row => {
    // Semgrep prefixes the config's path onto the id; the rule is the last segment.
    const rule = String(r.check_id ?? '').split('.').pop() ?? '';
    const file = basename(String(r.path ?? '').replace(/\\/g, '/'));
    return {
      rule,
      key: `${file}:${String(r.start?.line)} ${rule}`,
      severity: String(r.extra?.metadata?.guardian_severity ?? ''),
    };
  });
  const scan = { rows, scanned: (report.paths?.scanned ?? []).length, errors: report.errors ?? [] };
  scans.set(dir, scan);
  return scan;
}

/** Every `BUG: <rule-id>` marker of hits/, as `file:line rule`. The comment sign is the language's. */
function marked(): string[] {
  return readdirSync(HITS).flatMap((file) =>
    readFileSync(join(HITS, file), 'utf8')
      .split('\n')
      .flatMap((text, i) => {
        const rule = /(?:#|\/\/|--) BUG: ([a-z0-9-]+)/.exec(text)?.[1];
        return rule === undefined ? [] : [`${file}:${String(i + 1)} ${rule}`];
      }),
  ).sort();
}

/** No rule failed to load and every file was read -- or "nothing fired" means nothing. */
function expectComplete(scan: Scan, dir: string): void {
  expect(scan.errors).toEqual([]);
  expect(scan.scanned).toBe(readdirSync(dir).length);
}

describe('server-abuse pack', () => {
  it.runIf(REQUIRE_SEMGREP)('the toolchain must be usable when the flag is set', () => {
    expect(AVAILABLE).toBe(true);
  });

  it('is one of the packs scan_sast adds to every Semgrep run', () => {
    expect(PLUGIN_PACK_FILES).toContain('server-abuse.yml');
  });

  it('every rule names a CWE, one subcategory and a guardian severity, and belongs to one language family', () => {
    for (const rule of RULES) {
      expect(rule.metadata.cwe.length, rule.id).toBeGreaterThan(0);
      for (const cwe of rule.metadata.cwe) expect(cwe, rule.id).toMatch(/^CWE-\d+: \S/);
      expect(rule.metadata.subcategory, rule.id).toBe('server-abuse');
      expect(rule.metadata.guardian_severity, rule.id).toMatch(/^(high|medium|low)$/);
      // See the header: a pattern one language cannot parse silences the rule in all of them.
      expect(['python', 'php', 'generic', 'javascript,typescript'], rule.id).toContain(rule.languages.join(','));
    }
  });

  it('hits/ carries a marker for every rule, and none for an unknown one', () => {
    const named = [...new Set(marked().map((key) => key.split(' ')[1] ?? ''))].sort();
    expect(named).toEqual(RULES.map((r) => r.id).sort());
  });

  it.skipIf(!AVAILABLE)('fires on exactly the marked lines, each once', () => {
    const run = scanOf(HITS);
    expectComplete(run, HITS);
    expect(run.rows.map((r) => r.key).sort()).toEqual(marked());
  });

  it.skipIf(!AVAILABLE)('fires nothing on the safe shapes', () => {
    const run = scanOf(MISSES);
    expectComplete(run, MISSES);
    expect(run.rows.map((r) => r.key)).toEqual([]);
  });

  it.skipIf(!AVAILABLE)('a record read by the request id is a question (low), never a high', () => {
    const asked = scanOf(HITS).rows.filter((r) => r.rule.startsWith('server-record-by-request-id-'));
    expect(asked.length).toBeGreaterThan(0);
    expect([...new Set(asked.map((r) => r.severity))]).toEqual(['low']);
  });

  it('the pack says what it does not see', () => {
    expect(readFileSync(PACK, 'utf8')).toMatch(/O QUE NÃO VÊ/);
  });
});
