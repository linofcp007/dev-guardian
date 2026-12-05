/**
 * Bandit (`-f json`) output parser.
 *
 * Bandit scans Python source for security issues. The top-level JSON
 * carries a `results` array of issues, each with `issue_severity` and
 * `issue_confidence` (both LOW/MEDIUM/HIGH). Our severity mapping uses
 * `issue_severity` directly; `issue_confidence` lands in the message so
 * the model can weigh confidence when reasoning.
 */

import type { Finding } from '../../types.js';
import { redactCredentialSnippet } from '../../redaction/secretFindingRedaction.js';
import {
  asArray,
  getNumber,
  getProp,
  getString,
  makeFinding,
  normalizeSeverity,
  parseInputAsJson,
  toRelativeIfPossible,
  type ParserContext,
  type ParserOutput,
  type ScannerParser,
} from './index.js';

export const BANDIT_TOOL_NAME = 'bandit';

export const banditParser: ScannerParser = {
  name: BANDIT_TOOL_NAME,
  parse(input: unknown, ctx: ParserContext = {}): ParserOutput {
    const root = parseInputAsJson(input);
    const results = asArray(getProp(root, 'results'));
    const findings: Finding[] = [];

    for (const raw of results) {
      const finding = mapResult(raw, ctx);
      if (finding) findings.push(finding);
    }

    return { findings, cves: [] };
  },
};

function mapResult(raw: unknown, ctx: ParserContext): Finding | null {
  const testId = getString(raw, 'test_id');
  const file = getString(raw, 'filename');
  if (!testId || !file) return null;

  const testName = getString(raw, 'test_name');
  const issueText = getString(raw, 'issue_text');
  const confidence = getString(raw, 'issue_confidence');
  const line = getNumber(raw, 'line_number');
  const lineRange = asArray(getProp(raw, 'line_range'));
  const code = getString(raw, 'code');
  const severity = normalizeSeverity(getString(raw, 'issue_severity'));

  const lineStart = line ?? (typeof lineRange[0] === 'number' ? lineRange[0] : undefined);
  const lastRange = lineRange.at(-1);
  const lineEnd = typeof lastRange === 'number' ? lastRange : lineStart;

  const message =
    confidence && issueText
      ? `${issueText} (confidence: ${confidence.toLowerCase()})`
      : issueText;

  const input: Parameters<typeof makeFinding>[0] = {
    tool: BANDIT_TOOL_NAME,
    rule_id: testId,
    severity,
    category: 'security',
    subcategory: testName,
    title: issueText ?? `Bandit ${testId}: ${testName ?? 'issue'}`,
    file_path: toRelativeIfPossible(file, ctx.project_path),
    fix_available: false,
    // `issue_cwe` is `{id, link}`, or `{}` when Bandit assigns none.
    taxonomy: { cwe: getProp(getProp(raw, 'issue_cwe'), 'id') },
  };
  if (message !== undefined) input.message = message;
  if (lineStart !== undefined) input.line_start = lineStart;
  if (lineEnd !== undefined) input.line_end = lineEnd;
  if (code !== undefined) input.snippet = code;
  // B105-B107 (hardcoded_password_*) put the plaintext default/compared
  // password straight into `code`, line-number prefix and all — redacted at
  // the source rather than trusted to a later step, the same defence in
  // depth `gitleaks.ts` already applies to its own snippet.
  const finding = redactCredentialSnippet(makeFinding(input));
  // 3.22.0: the statement's first line, when above the reported one — a `# nosec` there hides it too (measured on
  // 1.9.4: `subprocess.call(  # nosec` over two lines, reported at its second). Beside the lines, never in them: no
  // key, fingerprint or baseline changes.
  const first = lineRange[0];
  if (typeof first === 'number' && lineStart !== undefined && first < lineStart) finding.span_start = first;
  // 3.22.0 review 1: a check Bandit runs over the whole file (`@test.checks("File")`: B613 in 1.9.4) runs with no node,
  // so its finding has no end column — `end_col_offset` 0 — and Bandit honours a `# nosec` on line 1 for it too (its
  // context's lines are [0, 1]). Beside the lines, as span_start. Review 2: on a one-line `line_range` only (B613's is
  // [its line]) — a node can end at column 0 too (Python 3.12: an f-string's literal part ending at a line start, B608 /
  // B108), but then on a later line than it starts, so its range holds two lines or more.
  if (getNumber(raw, 'end_col_offset') === 0 && lineRange.length === 1) finding.file_check = true;
  return finding;
}
