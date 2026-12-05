import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { banditParser } from '../../../../src/runners/scannerParsers/bandit.js';

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = resolve(here, '../../../fixtures/scanners/bandit.json');

describe('banditParser', () => {
  it('emits one Finding per result with category=security', () => {
    const { findings } = banditParser.parse(readFileSync(FIXTURE, 'utf8'));
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.category === 'security')).toBe(true);
  });

  it('maps issue_severity HIGH→high, MEDIUM→medium', () => {
    const { findings } = banditParser.parse(readFileSync(FIXTURE, 'utf8'));
    const b605 = findings.find((f) => f.rule_id === 'B605');
    const b301 = findings.find((f) => f.rule_id === 'B301');
    expect(b605?.severity).toBe('high');
    expect(b301?.severity).toBe('medium');
  });

  it('includes confidence in the message', () => {
    const { findings } = banditParser.parse(readFileSync(FIXTURE, 'utf8'));
    const b605 = findings.find((f) => f.rule_id === 'B605');
    expect(b605?.message?.toLowerCase()).toContain('confidence: medium');
  });

  it('uses line_range when line_number is absent', () => {
    const json = JSON.stringify({
      results: [
        {
          test_id: 'B999',
          test_name: 'made_up',
          issue_severity: 'LOW',
          issue_text: 'made-up issue',
          filename: 'a.py',
          line_range: [10, 12],
        },
      ],
    });
    const { findings } = banditParser.parse(json);
    expect(findings[0]?.line_start).toBe(10);
    expect(findings[0]?.line_end).toBe(12);
    expect(findings[0]?.span_start).toBeUndefined();
  });

  it("3.22.0: a statement starting above the reported line keeps its first line as span_start, beside the finding's lines", () => {
    const result = { test_id: 'B602', test_name: 'subprocess_popen_with_shell_equals_true', issue_severity: 'HIGH', issue_text: 'shell=True', filename: 'app/b08.py' };
    const spanned = banditParser.parse(JSON.stringify({ results: [{ ...result, line_number: 5, line_range: [4, 5] }] })).findings[0];
    const single = banditParser.parse(JSON.stringify({ results: [{ ...result, line_number: 5, line_range: [5] }] })).findings[0];
    expect([spanned?.line_start, spanned?.line_end, spanned?.span_start]).toEqual([5, 5, 4]);
    expect(single?.span_start).toBeUndefined();
    // Beside the lines: the identity is the one the single-line report has.
    expect(single?.fingerprint).toMatch(/\w/);
    expect(spanned?.fingerprint).toBe(single?.fingerprint);
  });

  it('3.22.0 review 1: a check of the whole file (end_col_offset 0: no node, B613) is marked file_check, beside the lines', () => {
    const result = { test_id: 'B613', test_name: 'trojansource', issue_severity: 'HIGH', issue_text: 'bidi', filename: 'app/t.py', line_number: 4, line_range: [4] };
    const file = banditParser.parse(JSON.stringify({ results: [{ ...result, col_offset: 9, end_col_offset: 0 }] })).findings[0];
    const node = banditParser.parse(JSON.stringify({ results: [{ ...result, col_offset: 0, end_col_offset: 12 }] })).findings[0];
    const none = banditParser.parse(JSON.stringify({ results: [result] })).findings[0];
    expect([file?.file_check, node?.file_check, none?.file_check]).toEqual([true, undefined, undefined]);
    // Beside the lines: the identity is the node report's.
    expect(file?.fingerprint).toBe(node?.fingerprint);
  });

  it('3.22.0 review 2 (R2-DG-02): a node finding that ends at column 0 (Python 3.12 f-string, B608 / B108) over two lines or more is no file check', () => {
    // As Bandit 1.9.4 reports them on Python 3.12.10 (review 2's probes): an f-string's literal part ending at a line start.
    const at = (test_id: string, line_number: number, line_range: number[], col_offset: number): Record<string, unknown> => ({
      test_id,
      test_name: 'string_check',
      issue_severity: 'MEDIUM',
      issue_text: 'a string check',
      filename: 'app/sql.py',
      line_number,
      line_range,
      col_offset,
      end_col_offset: 0,
    });
    const parsed = banditParser.parse(JSON.stringify({ results: [at('B608', 15, [15, 16], 15), at('B108', 10, [10, 11], 23), at('B608', 20, [20, 21, 22], 15), at('B613', 22, [22], 36)] })).findings;
    expect(parsed.map((f) => [f.rule_id, f.line_start, f.line_end, f.file_check])).toEqual([
      ['B608', 15, 16, undefined],
      ['B108', 10, 11, undefined],
      ['B608', 20, 22, undefined],
      ['B613', 22, 22, true],
    ]);
  });

  it('redacts the plaintext-password snippet of B105 (hardcoded_password_string)', () => {
    const json = JSON.stringify({
      results: [
        {
          test_id: 'B105',
          test_name: 'hardcoded_password_string',
          issue_severity: 'LOW',
          issue_confidence: 'MEDIUM',
          issue_text: 'Possible hardcoded password',
          filename: 'app.py',
          line_number: 12,
          code: '12 password = "hunter2"\n',
        },
      ],
    });
    const { findings } = banditParser.parse(json);
    expect(findings[0]?.snippet).toBeDefined();
    expect(findings[0]?.snippet).not.toContain('hunter2');
  });

  it('redacts B106 (hardcoded_password_funcarg) and B107 (hardcoded_password_default) the same way', () => {
    const json = JSON.stringify({
      results: [
        {
          test_id: 'B106',
          test_name: 'hardcoded_password_funcarg',
          issue_severity: 'LOW',
          issue_text: 'Possible hardcoded password',
          filename: 'app.py',
          line_number: 3,
          code: '3 connect(password="hunter2")\n',
        },
        {
          test_id: 'B107',
          test_name: 'hardcoded_password_default',
          issue_severity: 'LOW',
          issue_text: 'Possible hardcoded password',
          filename: 'app.py',
          line_number: 7,
          code: '7 def f(password="hunter2"):\n',
        },
      ],
    });
    const { findings } = banditParser.parse(json);
    for (const f of findings) {
      expect(f.snippet).not.toContain('hunter2');
    }
  });

  it('does not redact a non-credential finding snippet', () => {
    const { findings } = banditParser.parse(readFileSync(FIXTURE, 'utf8'));
    const b605 = findings.find((f) => f.rule_id === 'B605');
    expect(b605?.snippet).toBeDefined();
    expect(b605?.snippet).not.toContain('redacted');
  });
});
