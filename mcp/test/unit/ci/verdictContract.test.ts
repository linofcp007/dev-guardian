/**
 * The JSON verdict `scan --format json` prints is a CONTRACT with
 * dev-spec-driven: its finish gate (`finish --run`, `/spec-finish`) runs the
 * scan and parses the verdict. A key renamed here degraded there to
 * `parsed: false` and lost the list of blocking findings, with nothing
 * failing on either side — the two plugins' tests each used their own fake
 * of the other (review 8, C12).
 *
 * What dev-spec-driven reads (its reader, `guardianRecord` in
 * `mcp/lib/engine/guardian.js`; 1.30.0 and 1.30.1 read the first two groups,
 * 1.30.2 the third too):
 *
 *   - since 1.29 — `exit_code` (0 pass · 1 blocked · 2 incomplete · 3
 *     config/usage; a report that contradicts the process's exit is refused),
 *     `coverage_gaps` (a STRING array, its first three lines), `new_findings`
 *     (its length), `blocking_findings[].{file_path, line_start, severity,
 *     rule_id, title, tool}` (`tool` labels a finding with neither rule nor
 *     title);
 *   - since 1.30, when present (dev-guardian 3.3.0 and later) —
 *     `tool_version`, `baseline_absent` or `baseline_status` (`absent`: every
 *     existing finding counted as new), `new_findings_count` (before
 *     `new_findings`, so a `--compact` report counts right) and the gating
 *     `coverage_gap_details[].{tool, kind, remedy}` (`gating: false` entries
 *     skipped);
 *   - since 1.30.2 — `accepted_gaps` with `accepted_gap_details[].{tool, kind,
 *     file, reason}` (one per `accepted_gaps` line, same order, every accepted
 *     line naming one file — so the reader counts accepted files without
 *     parsing the lines; it parses them only for a report without the details),
 *     `unused_timeout_acceptances` (a warning), `coverage_notes` (a count) and
 *     a gating `coverage_gap_details[].cause` — `"accepted_file_changed"`: a
 *     `file_timeout` on a file `semgrep.accept_timeouts` lists, refused because
 *     it changed since the acceptance was reviewed, whose fix is not "list it"
 *     (only a report without `cause` is read for that by its `detail`).
 *
 * dev-spec-driven reads neither `coverage` nor `new_findings_by_severity` nor
 * `compact`: it takes the verdict from `exit_code` and the gaps from
 * `coverage_gaps` / `coverage_gap_details`. This file freezes those keys too —
 * they are the documented verdict (docs/ci.md) other callers read — so it
 * holds more than dev-spec-driven needs, never less. Keys are only ever added.
 * Change one of these and this test fails before dev-spec-driven's gate
 * quietly stops reading the verdict.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { evaluateGate } from '../../../src/ci/gate.js';
import { renderJson } from '../../../src/ci/report.js';
import { CI_EXIT, GAP_KINDS, type ScanStepResult } from '../../../src/ci/types.js';
import { SEVERITIES, type Finding } from '../../../src/types.js';
import { REPO_ROOT } from '../pluginSurface/pluginDocs.js';

/** The GapKind set of the contract: dev-spec-driven 1.30.x's `GUARDIAN_GAP_KINDS` (an unknown kind reads `other` there). */
const CONTRACT_GAP_KINDS = [
  'missing_tool',
  'no_lockfile',
  'partial_parse',
  'file_timeout',
  'taint_timeout',
  'path_too_long',
  'scanner_failed',
  'skipped',
  'other',
];
/** Kinds dev-guardian adds that the contract does not list (3.22.0): `other` there, their remedy relayed. */
const BEYOND_CONTRACT_GAP_KINDS = ['no_merge_base'];

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: 'fp-1',
    tool: 'semgrep',
    category: 'security',
    severity: 'high',
    title: 'SQL built by interpolation',
    rule_id: 'web-js-sql-template',
    file_path: 'src/checkout.js',
    line_start: 4,
    ...over,
  } as Finding;
}

function verdictOf(): ReturnType<typeof evaluateGate> {
  const steps: ScanStepResult[] = [
    {
      tool: 'security_scan_full',
      ran: true,
      tools_run: [
        { name: 'semgrep', status: 'ok', partially_parsed: [{ file: 'a.js', type: 'Fixpoint timeout', message: 'x' }] },
        { name: 'trivy', status: 'skipped', reason: 'no_supported_manifest' },
      ],
      missing_tools: ['semgrep', 'trivy'],
      partial_parses: { semgrep: [{ file: 'a.js', type: 'Fixpoint timeout' }] },
    },
    { tool: 'map_attack_surface', ran: false, reason: 'missing_scanner: semgrep is not installed', tools_run: [], missing_tools: [] },
  ];
  return evaluateGate({
    findings: [finding(), finding({ fingerprint: 'fp-2', severity: 'medium', title: 'old debt', file_path: 'src/legacy.js' })],
    baseline: null,
    failOn: 'high',
    steps,
    droppedBaselineEntries: 0,
  });
}

describe('the JSON verdict dev-spec-driven parses (contract)', () => {
  const json = JSON.parse(renderJson(verdictOf(), { toolVersion: '3.3.0' })) as Record<string, unknown>;

  it('keeps every key dev-spec-driven 1.29 reads, and coverage, baseline_absent and accepted_gaps, with their types', () => {
    expect(json['exit_code']).toBe(CI_EXIT.GATE_FAILED);
    expect([0, 1, 2, 3]).toContain(json['exit_code']);
    expect(['full', 'partial', 'none']).toContain(json['coverage']);
    expect(Array.isArray(json['coverage_gaps'])).toBe(true);
    for (const gap of json['coverage_gaps'] as unknown[]) expect(typeof gap).toBe('string');
    expect(Array.isArray(json['new_findings'])).toBe(true);
    expect(typeof json['baseline_absent']).toBe('boolean');
    expect(Array.isArray(json['accepted_gaps'])).toBe(true);
    const blocking = json['blocking_findings'] as Array<Record<string, unknown>>;
    expect(blocking).toHaveLength(1);
    expect(blocking[0]).toMatchObject({
      file_path: 'src/checkout.js',
      line_start: 4,
      severity: 'high',
      rule_id: 'web-js-sql-template',
      title: 'SQL built by interpolation',
      tool: 'semgrep',
    });
  });

  it('carries tool_version and baseline_status (present | absent)', () => {
    expect(json['tool_version']).toBe('3.3.0');
    expect(json['baseline_status']).toBe('absent');
    const present = JSON.parse(
      renderJson(evaluateGate({ findings: [], baseline: { version: 1, generated_at: 'x', entries: [] }, failOn: 'high', steps: [], droppedBaselineEntries: 0 })),
    ) as Record<string, unknown>;
    expect(present['baseline_status']).toBe('present');
    // A caller that cannot tell its version still gets the key.
    expect(typeof present['tool_version']).toBe('string');
  });

  it('coverage_gap_details: one per coverage_gaps line in order, then the non-gating notes, each fully shaped', () => {
    const gaps = json['coverage_gaps'] as string[];
    const details = json['coverage_gap_details'] as Array<Record<string, unknown>>;
    expect(details.length).toBeGreaterThanOrEqual(gaps.length);
    gaps.forEach((gap, i) => expect(details[i]?.['detail']).toBe(gap));
    for (const d of details) {
      expect(Object.keys(d).sort()).toEqual(['detail', 'gating', 'kind', 'remedy', 'tool']);
      expect(typeof d['tool']).toBe('string');
      expect(CONTRACT_GAP_KINDS).toContain(d['kind']);
      expect(typeof d['remedy']).toBe('string');
      expect((d['remedy'] as string).length).toBeGreaterThan(0);
      expect(typeof d['gating']).toBe('boolean');
    }
    // The notes are not in coverage_gaps and never gate.
    for (const d of details.slice(gaps.length)) expect(d['gating']).toBe(false);
    const kinds = details.map((d) => d['kind']);
    expect(kinds).toContain('no_lockfile');
    expect(kinds).toContain('missing_tool');
    expect(kinds).toContain('taint_timeout');
    // Only a missing tool is "install something".
    for (const d of details) {
      if (d['kind'] !== 'missing_tool') expect(d['remedy']).not.toMatch(/^Install /);
    }
  });

  it('accepted_gap_details: one per accepted_gaps line, same order — tool, kind, file, reason (3.4.0)', () => {
    expect(json['accepted_gap_details']).toEqual([]);
    const step: ScanStepResult = {
      tool: 'security_scan_full',
      ran: true,
      tools_run: [{ name: 'semgrep', status: 'ok' }],
      missing_tools: ['semgrep'],
      partial_parses: {
        semgrep: [
          { file: 'src/big.js', type: 'Timeout' },
          { file: 'src/gen.js', type: 'Timeout' },
          { file: 'wp/a.php', type: 'PartialParsing' },
        ],
      },
    };
    const accepted = JSON.parse(
      renderJson(
        evaluateGate({
          findings: [],
          baseline: null,
          failOn: 'high',
          steps: [step],
          droppedBaselineEntries: 0,
          acceptedTimeouts: ['src/big.js', 'src/gen.js'],
          acceptedPartialParses: ['wp/a.php'],
        }),
      ),
    ) as Record<string, unknown>;
    expect(accepted['exit_code']).toBe(CI_EXIT.PASS);
    const lines = accepted['accepted_gaps'] as string[];
    const details = accepted['accepted_gap_details'] as Array<Record<string, unknown>>;
    expect(lines).toHaveLength(3);
    expect(details).toHaveLength(lines.length);
    for (const [i, d] of details.entries()) {
      expect(Object.keys(d).sort()).toEqual(['file', 'kind', 'reason', 'tool']);
      expect(d['tool']).toBe('semgrep');
      expect(['file_timeout', 'partial_parse']).toContain(d['kind']);
      expect(typeof d['reason']).toBe('string');
      // Same order: each line names its entry's file.
      expect(lines[i]).toContain(d['file'] as string);
    }
    expect(details.map((d) => [d['kind'], d['file']])).toEqual([
      ['partial_parse', 'wp/a.php'],
      ['file_timeout', 'src/big.js'],
      ['file_timeout', 'src/gen.js'],
    ]);
  });

  it('what dev-spec-driven 1.30.2 reads besides: coverage_notes, unused_timeout_acceptances, cause "accepted_file_changed" (3.4.0)', () => {
    // Notes and stale acceptances: string arrays, always there.
    expect((json['coverage_notes'] as unknown[]).every((n) => typeof n === 'string')).toBe(true);
    expect(json['coverage_notes']).not.toEqual([]);
    expect(json['unused_timeout_acceptances']).toEqual([]);
    const timedOut: ScanStepResult = {
      tool: 'security_scan_full',
      ran: true,
      tools_run: [{ name: 'semgrep', status: 'ok' }],
      missing_tools: ['semgrep'],
      partial_parses: { semgrep: [{ file: 'src/big.js', type: 'Timeout' }] },
    };
    const changed = JSON.parse(
      renderJson(
        evaluateGate({
          findings: [],
          baseline: null,
          failOn: 'high',
          steps: [timedOut],
          droppedBaselineEntries: 0,
          acceptedTimeouts: ['src/big.js', 'src/gone.js'],
          timeoutAcceptanceRef: { ref: 'BASE', changed: new Set(['src/big.js']) },
        }),
      ),
    ) as Record<string, unknown>;
    // A listed file that changed since its acceptance: a gap that gates, with its cause — never accepted.
    expect(changed['exit_code']).toBe(CI_EXIT.INCOMPLETE_SCAN);
    expect(changed['accepted_gap_details']).toEqual([]);
    const gating = (changed['coverage_gap_details'] as Array<Record<string, unknown>>).filter((d) => d['gating'] === true);
    expect(gating).toHaveLength(1);
    expect(Object.keys(gating[0] ?? {}).sort()).toEqual(['cause', 'detail', 'gating', 'kind', 'remedy', 'tool']);
    expect(gating[0]).toMatchObject({ tool: 'semgrep', kind: 'file_timeout', cause: 'accepted_file_changed' });
    // The other listed file had no timeout to accept: named, a warning there.
    expect(changed['unused_timeout_acceptances']).toEqual(['src/gone.js']);
  });

  // 3.18.0 (ci/taintIncomplete.ts): added keys, always there. dev-spec-driven reads neither — the findings not counted
  // as new leave `new_findings_count`, and their one note is counted among `coverage_notes` (kind `other`, not gating).
  it('taint_incomplete_at_baseline (a finding array) and taint_incomplete_at_baseline_count, always there (3.18.0)', () => {
    expect(json['taint_incomplete_at_baseline']).toEqual([]);
    expect(json['taint_incomplete_at_baseline_count']).toBe(0);
    const late = finding({ fingerprint: 'fp-late', file_path: 'src/heavy.js' });
    const relaxed = JSON.parse(
      renderJson(
        evaluateGate({
          findings: [late],
          baseline: { version: 1, generated_at: 'x', entries: [] },
          failOn: 'high',
          steps: [],
          droppedBaselineEntries: 0,
          taintIncomplete: { unchanged: [{ file: 'src/heavy.js', packOnly: false }], packRuleIds: new Set() },
        }),
      ),
    ) as Record<string, unknown>;
    expect(relaxed['exit_code']).toBe(CI_EXIT.PASS);
    expect(relaxed['new_findings_count']).toBe(0);
    expect(relaxed['blocking_findings']).toEqual([]);
    expect(relaxed['taint_incomplete_at_baseline_count']).toBe(1);
    expect((relaxed['taint_incomplete_at_baseline'] as Array<Record<string, unknown>>)[0]).toMatchObject({ file_path: 'src/heavy.js', tool: 'semgrep' });
    expect(relaxed['coverage_notes']).toHaveLength(1);
    const note = (relaxed['coverage_gap_details'] as Array<Record<string, unknown>>)[0];
    expect(note).toMatchObject({ tool: 'semgrep', kind: 'other', gating: false });
    expect(CONTRACT_GAP_KINDS).toContain(note?.['kind']);
  });

  // 3.21.0 (HD-1): `scan --diff-base` with the tree's baseline reads it at the merge base too — keys only added to the
  // tree's `baseline_source`: dev-spec-driven reads none of them (its finish blocks on the findings it already reads),
  // and a report without them is the shipped one.
  // 3.21.0 (HD-3): a finding a directive the change added had hidden carries `hidden_by_added_directive` — a key added
  // to that finding only; it blocks through `blocking_findings` as any other (dev-spec-driven reads that).
  it('a restored finding carries hidden_by_added_directive {file, line, kind} in new_findings and blocking_findings (3.21.0)', () => {
    const restored = finding({ hidden_by_added_directive: { file: 'src/checkout.js', line: 4, kind: 'nosemgrep' } });
    const out = JSON.parse(renderJson(evaluateGate({ findings: [restored], baseline: null, failOn: 'high', steps: [], droppedBaselineEntries: 0 }))) as Record<string, unknown>;
    expect(out['exit_code']).toBe(CI_EXIT.GATE_FAILED);
    for (const key of ['new_findings', 'blocking_findings']) {
      expect((out[key] as Array<Record<string, unknown>>)[0]?.['hidden_by_added_directive']).toEqual({ file: 'src/checkout.js', line: 4, kind: 'nosemgrep' });
    }
  });

  it('baseline_source.merge_base {ref, commit, present, not_applied} (+ error when not read), the tree source keys kept (3.21.0)', () => {
    expect(json['baseline_source']).toEqual({ from: 'tree', path: '.guardian/baseline.json' });
    const f = finding();
    const read = (mergeBaseBaseline: Parameters<typeof evaluateGate>[0]['mergeBaseBaseline']) =>
      JSON.parse(
        renderJson(
          evaluateGate({
            findings: [f],
            baseline: { version: 1, generated_at: 'x', entries: [{ fingerprint: 'fp-1', severity: 'high', title: f.title, added: 'x' }] },
            failOn: 'high',
            steps: [],
            droppedBaselineEntries: 0,
            ...(mergeBaseBaseline !== undefined ? { mergeBaseBaseline } : {}),
          }),
        ),
      ) as Record<string, unknown>;
    const commit = 'a'.repeat(40);
    const applied = read({ ref: 'main', commit, baseline: { version: 1, generated_at: 'x', entries: [] }, dropped: 0 });
    expect(applied['exit_code']).toBe(CI_EXIT.GATE_FAILED);
    const source = applied['baseline_source'] as Record<string, unknown>;
    expect(Object.keys(source).sort()).toEqual(['from', 'merge_base', 'path']);
    expect(source['merge_base']).toEqual({ ref: 'main', commit, present: true, not_applied: 1 });
    const unread = (read({ ref: 'main', commit: null, error: 'no merge base' })['baseline_source'] as Record<string, unknown>)['merge_base'];
    expect(Object.keys(unread as object).sort()).toEqual(['commit', 'error', 'not_applied', 'present', 'ref']);
    expect(unread).toMatchObject({ commit: null, present: false, not_applied: 0 });
  });

  // 3.22.0 (W-P): the passes that read the change, by their steps' flag — dev-spec-driven takes its set of diff passes
  // from here (ciDiffPasses.test.ts runs them for real). A key only added: `[]` when no step reads the change.
  it('diff_passes: the steps flagged reads_change, in step order; [] when none is', () => {
    expect(json['diff_passes']).toEqual([]);
    const pass = (tool: string): ScanStepResult => ({ tool, ran: true, reads_change: true, tools_run: [], missing_tools: [] });
    const steps: ScanStepResult[] = [pass('guardian-suppressions'), { tool: 'security_scan_full', ran: true, tools_run: [], missing_tools: [] }, pass('guardian-new-pass')];
    const flagged = JSON.parse(renderJson(evaluateGate({ findings: [], baseline: null, failOn: 'high', steps, droppedBaselineEntries: 0 }))) as Record<string, unknown>;
    expect(flagged['diff_passes']).toEqual(['guardian-suppressions', 'guardian-new-pass']);
  });

  // 3.22.0 (-08): `no_merge_base` is a kind the contract does not list. dev-spec-driven reads a kind it does not know as
  // `other` and relays the gap's remedy (its guardian.js), which says what to do — the gap still gates through the exit.
  it('the GapKind set is the contract’s, plus the kinds dev-spec-driven reads as other', () => {
    expect([...GAP_KINDS].sort()).toEqual([...CONTRACT_GAP_KINDS, ...BEYOND_CONTRACT_GAP_KINDS].sort());
  });

  it('--compact: the same keys, new_findings cut to the blocking ones, with the full count and per-severity counts', () => {
    const compact = JSON.parse(renderJson(verdictOf(), { toolVersion: '3.3.0', compact: true })) as Record<string, unknown>;
    expect(Object.keys(compact).sort()).toEqual(Object.keys(json).sort());
    expect(compact['new_findings']).toEqual(compact['blocking_findings']);
    expect(compact['new_findings_count']).toBe(2);
    expect(json['new_findings_count']).toBe(2);
    const bySeverity = compact['new_findings_by_severity'] as Record<string, number>;
    expect(Object.keys(bySeverity).sort()).toEqual([...SEVERITIES].sort());
    expect(bySeverity['high']).toBe(1);
    expect(bySeverity['medium']).toBe(1);
    expect(compact['compact']).toBe(true);
    expect(json['compact']).toBe(false);
  });

  // 3.21.0 (INTEGRATION §3.9): dev-spec-driven 1.45's finish blocks on dev-guardian's deferral-marker findings by their
  // rule id (`deferral-added`) whatever --fail-on is, and reads them in `new_findings`: a compact report keeps every one
  // of them beside the blocking findings — and no other finding under the gate.
  it('--compact keeps every deferral-added finding under the gate, in the report’s order, and no other one', () => {
    const v = evaluateGate({
      findings: [
        finding({ fingerprint: 'fp-d1', tool: 'guardian-deferrals', rule_id: 'deferral-added', severity: 'medium', file_path: 'src/a.ts', line_start: 3 }),
        finding(),
        finding({ fingerprint: 'fp-m', severity: 'medium', rule_id: 'other-medium', file_path: 'src/b.ts' }),
        finding({ fingerprint: 'fp-d2', tool: 'guardian-deferrals', rule_id: 'deferral-added', severity: 'medium', file_path: 'src/c.ts', line_start: 9 }),
      ],
      baseline: null,
      failOn: 'high',
      steps: [],
      droppedBaselineEntries: 0,
    });
    const compact = JSON.parse(renderJson(v, { toolVersion: '3.21.0', compact: true })) as { new_findings: Finding[]; blocking_findings: Finding[]; new_findings_count: number };
    expect(compact.blocking_findings.map((f) => f.rule_id)).toEqual(['web-js-sql-template']);
    expect(compact.new_findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}`)).toEqual(['deferral-added src/a.ts', 'web-js-sql-template src/checkout.js', 'deferral-added src/c.ts']);
    expect(compact.new_findings_count).toBe(4);
    // At --fail-on medium the same findings block: listed once each.
    const atMedium = evaluateGate({ findings: v.newFindings, baseline: null, failOn: 'medium', steps: [], droppedBaselineEntries: 0 });
    const both = JSON.parse(renderJson(atMedium, { toolVersion: '3.21.0', compact: true })) as { new_findings: Finding[] };
    expect(both.new_findings).toHaveLength(4);
  });
});

// The cross-plugin review of 1.41 × 3.17.0 (RX-8): the CHANGELOG's upgrade note put `tools_run` among what the verdict
// JSON carries, and it has none — `review_pr` and `scan_sast` results do. The note is held to a verdict rendered here.
describe("the CHANGELOG's note on the suppressions pass names what the verdict JSON holds", () => {
  const note = 'guardian-suppressions: 1 changed file(s) over 2 MiB or unreadable were not read for suppressions';
  const step: ScanStepResult = {
    tool: 'guardian-suppressions',
    ran: true,
    tools_run: [{ name: 'guardian-suppressions', status: 'ok' }],
    missing_tools: [],
    notes: [note],
  };
  const verdict = JSON.parse(
    renderJson(evaluateGate({ findings: [], baseline: null, failOn: 'high', steps: [step], droppedBaselineEntries: 0 })),
  ) as Record<string, unknown>;
  const log = readFileSync(resolve(REPO_ROOT, 'CHANGELOG.md'), 'utf8').replace(/\r\n/g, '\n');
  const entry = log.slice(log.indexOf('## [3.17.0]'), log.indexOf('## [3.16.1]'));
  const bullet = (entry.split(/\n(?=- )/).find((b) => b.startsWith('- **The verdict JSON can carry `coverage_notes`')) ?? '').replace(/\s+/g, ' ');
  const sentences = bullet.split(/(?<=[.!?])\s+(?=[A-Z`])/);

  it('RX-8 the verdict: the note in coverage_notes and in coverage_gap_details with gating false, and no tools_run', () => {
    expect(verdict['coverage_notes']).toEqual([note]);
    const detail = (verdict['coverage_gap_details'] as Array<Record<string, unknown>>).find((d) => d['tool'] === 'guardian-suppressions');
    expect(detail).toMatchObject({ kind: 'other', gating: false, detail: note });
    expect(String(detail?.['remedy'])).toMatch(/^Nothing to do for the gate \(not gating\)/);
    expect('tools_run' in verdict).toBe(false);
  });

  it('RX-8 the note says so: coverage_gap_details with gating false and the remedy; tools_run only of review_pr / scan_sast', () => {
    expect(bullet, 'the 3.17.0 bullet on the verdict JSON').not.toBe('');
    expect(bullet).toContain('each also in `coverage_gap_details` with `gating: false` and the remedy "Nothing to do for the gate (not gating)…"');
    const withToolsRun = sentences.filter((s) => s.includes('`tools_run`'));
    expect(withToolsRun.length).toBeGreaterThan(0);
    for (const s of withToolsRun) {
      expect(s).toContain('`review_pr`');
      expect(s).not.toMatch(/verdict JSON can carry/);
    }
  });
});
