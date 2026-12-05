/**
 * Unit tests for `report/sarif.ts` — the `artifactLocation.uri` encoding
 * and `region.startLine`/`endLine` pairing rules (task 4 brief, item 5).
 *
 * `ci/report.test.ts` already validates full SARIF documents against the
 * OASIS schema with `ajv-formats` enabled; these tests pin `toUri`'s exact
 * output and the region-pairing rule directly, independent of that harness.
 */
import { describe, expect, it } from 'vitest';
import { computeFingerprint } from '../../../src/fingerprint/findingFingerprint.js';
import { REDACTED_SECRET_SNIPPET } from '../../../src/redaction/secretFindingRedaction.js';
import { toSarif } from '../../../src/report/sarif.js';
import type { Finding } from '../../../src/types.js';

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: 'fp1',
    tool: 'semgrep',
    severity: 'high',
    category: 'security',
    title: 'SQL injection',
    file_path: 'src/db.ts',
    fix_available: false,
    ...over,
  };
}

function uriOf(doc: unknown): string | undefined {
  const results = (doc as { runs: [{ results: Array<{
    locations?: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
  }> }] }).runs[0].results;
  return results[0]?.locations?.[0]?.physicalLocation.artifactLocation.uri;
}

describe('toSarif — artifact URI encoding', () => {
  // Measured defect (task 4 brief, item 5): a raw space or `%` in
  // `artifactLocation.uri` fails the SARIF schema's `uri-reference` format
  // (confirmed against `ajv-formats`, which is what actually enforces
  // `format` — the base `ajv`/`ajv-draft-04` combination this repo already
  // carries does NOT, so this gap shipped unnoticed under the existing
  // schema test).
  it('percent-encodes a space in the file path', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src/my file.ts' })]));
    expect(uriOf(doc)).toBe('src/my%20file.ts');
  });

  it('percent-encodes a bare percent sign', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src/100%.ts' })]));
    expect(uriOf(doc)).toBe('src/100%25.ts');
  });

  // `#` is syntactically LEGAL in a uri-reference (it starts the fragment),
  // so this is not a format-validation failure — it is silent corruption: a
  // file literally named `notes#3.md` would read back to any SARIF consumer
  // as artifact `notes` with fragment `3.md`.
  it('percent-encodes # so it is never read as a fragment delimiter', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src/notes#3.md' })]));
    const uri = uriOf(doc);
    expect(uri).not.toContain('#');
    expect(uri).toBe('src/notes%233.md');
  });

  it('keeps the `/` separators literal — encoding is per segment, not of the whole string', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src/a b/c d.ts' })]));
    expect(uriOf(doc)).toBe('src/a%20b/c%20d.ts');
  });

  it('leaves an already-safe path unchanged', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src/db.ts' })]));
    expect(uriOf(doc)).toBe('src/db.ts');
  });

  it('still converts backslashes to forward slashes ahead of encoding', () => {
    const doc = JSON.parse(toSarif([finding({ file_path: 'src\\db.ts' })]));
    expect(uriOf(doc)).toBe('src/db.ts');
  });
});

describe('toSarif — region pairing', () => {
  // Measured defect (task 4 brief, item 5): a `Finding` can carry `line_end`
  // without `line_start` (both are independently optional on the type) —
  // emitting a bare `endLine` produced a region the SARIF schema rejects
  // (`region` requires `startLine` before `endLine` is meaningful).
  it('never emits endLine without startLine', () => {
    const doc = JSON.parse(toSarif([finding({ line_start: undefined, line_end: 9 })]));
    const region = (doc.runs[0].results[0].locations[0].physicalLocation as {
      region?: { startLine?: number; endLine?: number };
    }).region;
    expect(region?.endLine).toBeUndefined();
    expect(region?.startLine).toBeUndefined();
  });

  it('emits both when startLine is present', () => {
    const doc = JSON.parse(toSarif([finding({ line_start: 5, line_end: 9 })]));
    const region = doc.runs[0].results[0].locations[0].physicalLocation.region;
    expect(region.startLine).toBe(5);
    expect(region.endLine).toBe(9);
  });

  it('emits startLine alone when there is no endLine', () => {
    const doc = JSON.parse(toSarif([finding({ line_start: 5, line_end: undefined })]));
    const region = doc.runs[0].results[0].locations[0].physicalLocation.region;
    expect(region.startLine).toBe(5);
    expect(region.endLine).toBeUndefined();
  });
});

describe('toSarif — CWE and OWASP Top 10:2025 tags', () => {
  interface Doc {
    runs: Array<{
      tool: { driver: { rules: Array<{ id: string; properties?: { tags?: string[] } }> } };
      results: Array<{ ruleId: string; properties: { tags?: string[] } }>;
    }>;
  }
  const parse = (findings: Finding[]): Doc => JSON.parse(toSarif(findings)) as Doc;

  // GitHub code scanning reads `external/cwe/cwe-<n>` off the rule; the
  // OWASP tag follows the same lower-case, dash-separated convention.
  it('tags the result and its rule with external/cwe/cwe-<n> and owasp-2025-a<nn>', () => {
    const doc = parse([finding({ rule_id: 'sqli', cwe: ['CWE-89'], owasp: ['A05:2025'] })]);
    const run = doc.runs[0];
    expect(run?.results[0]?.properties.tags).toEqual(['external/cwe/cwe-89', 'owasp-2025-a05']);
    expect(run?.tool.driver.rules[0]?.properties?.tags).toEqual(['external/cwe/cwe-89', 'owasp-2025-a05']);
  });

  it("a rule's tags are the union of its findings' tags", () => {
    const doc = parse([
      finding({ fingerprint: 'a', rule_id: 'r', cwe: ['CWE-79'], owasp: ['A05:2025'] }),
      finding({ fingerprint: 'b', rule_id: 'r', cwe: ['CWE-1395', 'CWE-79'], owasp: ['A03:2025', 'A05:2025'] }),
    ]);
    expect(doc.runs[0]?.tool.driver.rules[0]?.properties?.tags).toEqual([
      'external/cwe/cwe-1395',
      'external/cwe/cwe-79',
      'owasp-2025-a03',
      'owasp-2025-a05',
    ]);
  });

  // Findings with no rule_id share one synthetic `tool/category` rule:
  // unioning their tags would tag that "rule" with every CWE of every one.
  it('a synthetic rule id (no rule_id) carries no tags; each result keeps its own', () => {
    const doc = parse([
      finding({ fingerprint: 'a', tool: 'semgrep', category: 'compliance', rule_id: undefined, cwe: ['CWE-22'], owasp: ['A01:2025'] }),
      finding({ fingerprint: 'b', tool: 'semgrep', category: 'compliance', rule_id: undefined, cwe: ['CWE-89'], owasp: ['A05:2025'] }),
    ]);
    const run = doc.runs[0];
    expect(run?.tool.driver.rules).toHaveLength(1);
    expect(run?.tool.driver.rules[0]).not.toHaveProperty('properties');
    expect(run?.results.map((r) => r.properties.tags)).toEqual([
      ['external/cwe/cwe-22', 'owasp-2025-a01'],
      ['external/cwe/cwe-89', 'owasp-2025-a05'],
    ]);
  });

  it('a finding without a taxonomy gets no tags at all — never an empty guess', () => {
    const doc = parse([finding({ rule_id: 'r' })]);
    expect(doc.runs[0]?.results[0]?.properties).not.toHaveProperty('tags');
    expect(doc.runs[0]?.tool.driver.rules[0]).not.toHaveProperty('properties');
  });
});

describe('toSarif — a credential finding\'s fingerprint', () => {
  // A row stored before credential fingerprints were taken over the redacted
  // snippet holds one hashed over the plaintext: exported as is, the SARIF
  // log was an offline oracle for the value.
  it('is exported as the fingerprint over the redacted snippet, never one hashed over the plaintext', () => {
    const at = { tool: 'bandit', rule_id: 'B105', file_path: 'app.py', line_start: 12, line_end: 12 };
    const plaintextDerived = computeFingerprint({ ...at, snippet: '12 password = "x"' });
    const doc = toSarif([
      finding({ ...at, subcategory: 'hardcoded_password_string', snippet: REDACTED_SECRET_SNIPPET, fingerprint: plaintextDerived }),
    ]);
    expect(doc).not.toContain(plaintextDerived);
    expect(doc).toContain(computeFingerprint({ ...at, snippet: REDACTED_SECRET_SNIPPET }));
  });
});

describe("toSarif — a rule's name", () => {
  interface Doc {
    runs: Array<{
      tool: { driver: { rules: Array<{ id: string; name?: string }> } };
      results: Array<{ ruleId: string; properties: { subcategory?: string } }>;
    }>;
  }
  const parse = (findings: Finding[]): Doc => JSON.parse(toSarif(findings)) as Doc;
  const suppression = (fingerprint: string, kind: string): Finding =>
    finding({ fingerprint, tool: 'guardian-suppressions', rule_id: 'suppression-added', severity: 'medium', category: 'quality', subcategory: `suppression:${kind}` });

  // Review 3 of 3.17.0, R3-DG-2: the suppressions pass's subcategory is `suppression:<kind>`, each finding's own
  // directive kind, while its rule is one of two whatever the kind — the name was the first finding's kind.
  it('a suppressions-pass rule is named `suppression` in either order of its kinds; each result keeps its kind', () => {
    for (const kinds of [['noqa', 'eslint-disable'], ['eslint-disable', 'noqa']]) {
      const doc = parse(kinds.map((k, i) => suppression(`fp${String(i)}`, k)));
      const run = doc.runs[0];
      expect(run?.tool.driver.rules.map((r) => [r.id, r.name])).toEqual([['suppression-added', 'suppression']]);
      expect(run?.results.map((r) => r.properties.subcategory)).toEqual(kinds.map((k) => `suppression:${k}`));
    }
  });

  // 3.22.0 (OCC): a private-term finding's subcategory says which term (`personal-data:term-<k>`); its rule is named
  // `personal-data` whichever term comes first, each result keeping its own.
  it('a personal-data rule is named `personal-data` whichever term comes first; each result keeps its term', () => {
    const term = (fingerprint: string, k: number): Finding =>
      finding({ fingerprint, tool: 'guardian-personal-data', rule_id: 'private-term-added', severity: 'medium', category: 'compliance', subcategory: `personal-data:term-${String(k)}` });
    for (const ks of [[3, 5], [5, 3]]) {
      const run = parse(ks.map((k, i) => term(`fp${String(i)}`, k))).runs[0];
      expect(run?.tool.driver.rules.map((r) => [r.id, r.name])).toEqual([['private-term-added', 'personal-data']]);
      expect(run?.results.map((r) => r.properties.subcategory)).toEqual(ks.map((k) => `personal-data:term-${String(k)}`));
    }
  });

  // Still-pass: another tool's subcategory is its rule's name as it is, a `:` in it included.
  it("another tool's subcategory is its rule's name unchanged", () => {
    const doc = parse([finding({ tool: 'codeql', rule_id: 'js/sql-injection', subcategory: 'A03:2021' }), finding({ fingerprint: 'fp2', rule_id: 'B602', tool: 'bandit', subcategory: 'subprocess_popen_with_shell_equals_true' })]);
    expect(doc.runs[0]?.tool.driver.rules.map((r) => [r.id, r.name])).toEqual([
      ['js/sql-injection', 'A03:2021'],
      ['B602', 'subprocess_popen_with_shell_equals_true'],
    ]);
  });
});
