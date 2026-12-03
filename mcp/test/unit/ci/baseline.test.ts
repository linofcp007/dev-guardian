import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  parseBaseline, serialiseBaseline, buildBaseline, newFindings, newAgainstBoth,
} from '../../../src/ci/baseline.js';
import type { BaselineFile } from '../../../src/ci/types.js';
import { evaluateGate } from '../../../src/ci/gate.js';
import { CI_EXIT } from '../../../src/ci/types.js';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import { banditParser } from '../../../src/runners/scannerParsers/bandit.js';
import { gitleaksParser } from '../../../src/runners/scannerParsers/gitleaks.js';
import { semgrepParser } from '../../../src/runners/scannerParsers/semgrep.js';
import { trivyParser } from '../../../src/runners/scannerParsers/trivy.js';
import type { Finding } from '../../../src/types.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures');

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: 'fp1', tool: 'semgrep', severity: 'high', category: 'security',
    title: 'SQL injection', file_path: 'src/db.ts', fix_available: false, ...over,
  };
}

describe('parseBaseline', () => {
  it('returns null for an absent file, which is NOT an empty baseline', () => {
    // The distinction is the whole point: treating "no file" as "no known
    // findings" would fail the first build of every existing repository.
    expect(parseBaseline(null)).toBeNull();
  });

  it('returns an empty baseline for a file that genuinely holds none', () => {
    const parsed = parseBaseline('{"version":1,"generated_at":"x","entries":[]}');
    expect(parsed).not.toBeNull();
    expect(parsed?.file.entries).toEqual([]);
    expect(parsed?.dropped).toBe(0);
  });

  it('returns null for unparseable content rather than throwing', () => {
    expect(parseBaseline('{ not json')).toBeNull();
  });

  it('returns null for a JSON document of the wrong shape', () => {
    // A wrong-shaped DOCUMENT (bad version, not an object at all) is not the
    // same failure as a wrong-shaped ENTRY inside an otherwise-good document
    // — see the two tests below. There is no file to salvage here, so this
    // stays `null`.
    expect(parseBaseline('{"version":99}')).toBeNull();
    expect(parseBaseline('[]')).toBeNull();
  });

  it('drops an entry with an unrecognised severity but keeps its valid siblings, and reports the count', () => {
    // A baseline written by a FUTURE version of this tool may carry a
    // severity this build's SEVERITIES does not know about yet. Rejecting
    // the whole document over that one entry would make parseBaseline
    // return null — indistinguishable from "no baseline exists" — and
    // un-baseline every OTHER, perfectly valid entry in the same file.
    const text = JSON.stringify({
      version: 1,
      generated_at: 'x',
      entries: [
        { fingerprint: 'a', severity: 'high', title: 'A', added: 'd' },
        { fingerprint: 'b', severity: 'urgent', title: 'B', added: 'd' },
        { fingerprint: 'c', severity: 'low', title: 'C', added: 'd' },
      ],
    });
    const parsed = parseBaseline(text);
    expect(parsed).not.toBeNull();
    expect(parsed?.file.entries.map((e) => e.fingerprint)).toEqual(['a', 'c']);
    expect(parsed?.dropped).toBe(1);
  });

  it('returns a present file with zero entries, not null, when every entry is invalid', () => {
    // Distinct from an absent file: the document exists and parses, so the
    // caller must be able to tell that apart, even though nothing inside it
    // could be trusted.
    const text = JSON.stringify({
      version: 1,
      generated_at: 'x',
      entries: [
        { fingerprint: 'a', severity: 'urgent', title: 'A', added: 'd' },
        { fingerprint: 'b', severity: 'extreme', title: 'B', added: 'd' },
      ],
    });
    const parsed = parseBaseline(text);
    expect(parsed).not.toBeNull();
    expect(parsed?.file.entries).toEqual([]);
    expect(parsed?.dropped).toBe(2);
  });
});

describe('newFindings', () => {
  it('returns everything when the baseline is absent', () => {
    expect(newFindings([finding()], null)).toHaveLength(1);
  });

  it('returns nothing when every fingerprint is baselined', () => {
    const b = buildBaseline([finding()], null, '2026-08-14');
    expect(newFindings([finding()], b)).toEqual([]);
  });

  it('returns only the fingerprints absent from the baseline', () => {
    const b = buildBaseline([finding({ fingerprint: 'old' })], null, '2026-08-14');
    const out = newFindings([finding({ fingerprint: 'old' }), finding({ fingerprint: 'new' })], b);
    expect(out.map((f) => f.fingerprint)).toEqual(['new']);
  });

  it('matches on fingerprint alone, not on severity or title', () => {
    // Guards the wrong implementation that compares whole objects: a scanner
    // re-wording a message would then resurface every baselined finding.
    const b = buildBaseline([finding({ title: 'old wording' })], null, '2026-08-14');
    expect(newFindings([finding({ title: 'new wording', severity: 'critical' })], b)).toEqual([]);
  });
});

describe('buildBaseline', () => {
  it('preserves the original `added` date for a fingerprint already present', () => {
    // A regeneration must not reset the clock on an old suppression — that
    // date is how a reviewer sees how long something has been carried.
    const first = buildBaseline([finding()], null, '2026-01-01');
    const second = buildBaseline([finding()], first, '2026-08-14');
    expect(second.entries[0]?.added).toBe('2026-01-01');
  });

  it('stamps a new fingerprint with the current date', () => {
    const first = buildBaseline([finding({ fingerprint: 'a' })], null, '2026-01-01');
    const second = buildBaseline(
      [finding({ fingerprint: 'a' }), finding({ fingerprint: 'b' })], first, '2026-08-14',
    );
    expect(second.entries.find((e) => e.fingerprint === 'b')?.added).toBe('2026-08-14');
  });

  it('drops entries whose finding no longer exists', () => {
    const first = buildBaseline([finding({ fingerprint: 'gone' })], null, '2026-01-01');
    const second = buildBaseline([finding({ fingerprint: 'kept' })], first, '2026-08-14');
    expect(second.entries.map((e) => e.fingerprint)).toEqual(['kept']);
  });

  it('sorts entries by fingerprint so the file does not churn between runs', () => {
    // A file whose line order moves on every regeneration produces noise
    // diffs and nobody reviews it any more.
    const b = buildBaseline(
      [finding({ fingerprint: 'c' }), finding({ fingerprint: 'a' }), finding({ fingerprint: 'b' })],
      null, '2026-08-14',
    );
    expect(b.entries.map((e) => e.fingerprint)).toEqual(['a', 'b', 'c']);
  });
});

describe('serialiseBaseline', () => {
  it('round-trips through parseBaseline', () => {
    const b = buildBaseline([finding()], null, '2026-08-14');
    expect(parseBaseline(serialiseBaseline(b))).toEqual({ file: b, dropped: 0 });
  });

  it('round-trips a file whose entries carry identities', () => {
    const b = buildBaseline([finding({ identity: 'id-1' })], null, '2026-08-14');
    expect(parseBaseline(serialiseBaseline(b))).toEqual({ file: b, dropped: 0 });
  });

  it('ends with a newline so the file is POSIX-clean in a diff', () => {
    expect(serialiseBaseline(buildBaseline([], null, 'x')).endsWith('\n')).toBe(true);
  });
});

// ------------------------------------------------------------ identity

describe('line-independent identity — an additive field on version-1 entries', () => {
  it('writes version 1, with each finding\'s identity as an extra field', () => {
    // Version stays 1 on purpose: 2.0.x rejects any other version outright
    // (its reader returns null, which is "no baseline" — every finding new),
    // while it ignores keys it does not know. See the interop block below.
    const b = buildBaseline([finding({ identity: 'id-1' }), finding({ fingerprint: 'fp2' })], null, 'd');
    expect(b.version).toBe(1);
    expect(b.entries.find((e) => e.fingerprint === 'fp1')?.identity).toBe('id-1');
    // A finding from a tool that computes no identity is still baselined, by fingerprint.
    expect(b.entries.find((e) => e.fingerprint === 'fp2')?.identity).toBeUndefined();
  });

  it('does not report a finding as new when only its fingerprint moved (a line inserted above it)', () => {
    const b = buildBaseline([finding({ fingerprint: 'at-line-10', identity: 'same' })], null, 'd');
    expect(newFindings([finding({ fingerprint: 'at-line-11', identity: 'same' })], b)).toEqual([]);
  });

  it('keeps the `added` date across that shift', () => {
    const first = buildBaseline([finding({ fingerprint: 'at-line-10', identity: 'same' })], null, '2026-01-01');
    const second = buildBaseline([finding({ fingerprint: 'at-line-11', identity: 'same' })], first, '2026-08-14');
    expect(second.entries).toHaveLength(1);
    expect(second.entries[0]).toMatchObject({ fingerprint: 'at-line-11', identity: 'same', added: '2026-01-01' });
  });

  it('reports a finding whose identity is unknown to the baseline, even if a fingerprint collides', () => {
    // Same rule, same line, redacted snippet — different code on that line.
    const b = buildBaseline([finding({ fingerprint: 'fp', identity: 'old-code' })], null, 'd');
    expect(newFindings([finding({ fingerprint: 'fp', identity: 'new-code' })], b)).toHaveLength(1);
  });

  it('writes one entry for one identity, and sorts by it so a line shift does not reorder the file', () => {
    const b = buildBaseline(
      [
        finding({ fingerprint: 'zz', identity: 'a-id' }),
        finding({ fingerprint: 'aa', identity: 'b-id' }),
        finding({ fingerprint: 'mm', identity: 'a-id' }),
      ],
      null,
      'd',
    );
    expect(b.entries.map((e) => e.identity)).toEqual(['a-id', 'b-id']);
  });

  it('still reads a version-2 file (written by a development build of this change)', () => {
    const parsed = parseBaseline(
      JSON.stringify({
        version: 2,
        generated_at: 'x',
        entries: [{ identity: 'i', fingerprint: 'a', severity: 'high', title: 'A', added: 'd' }],
      }),
    );
    expect(parsed?.file.version).toBe(2);
    expect(newFindings([finding({ fingerprint: 'moved', identity: 'i' })], parsed?.file ?? null)).toEqual([]);
    // Rewritten as version 1, dates kept.
    const rewritten = buildBaseline([finding({ fingerprint: 'moved', identity: 'i' })], parsed?.file ?? null, 'now');
    expect(rewritten).toMatchObject({ version: 1, entries: [{ identity: 'i', added: 'd' }] });
  });

  it('rejects an unknown document version and an entry whose identity is not a string', () => {
    expect(parseBaseline('{"version":3,"generated_at":"x","entries":[]}')).toBeNull();
    const parsed = parseBaseline(
      JSON.stringify({
        version: 2,
        generated_at: 'x',
        entries: [
          { identity: 'i', fingerprint: 'a', severity: 'high', title: 'A', added: 'd' },
          { identity: 7, fingerprint: 'b', severity: 'high', title: 'B', added: 'd' },
        ],
      }),
    );
    expect(parsed?.file.entries.map((e) => e.fingerprint)).toEqual(['a']);
    expect(parsed?.dropped).toBe(1);
  });
});

// ------------------------------------------------------------ a real 2.0.0 file

/**
 * `fixtures/baseline/v1-from-2.0.0.json` was written by dev-guardian 2.0.0
 * itself — its own compiled `ci/baseline.js`, `fingerprint/` and scanner
 * parsers, taken from the `v2.0.0` tag's `mcp/dist` — over the committed
 * scanner fixtures in `fixtures/scanners/` (semgrep, trivy-fs, gitleaks,
 * bandit), exactly as `dev-guardian baseline update` would have. Nothing in
 * it was typed by hand. It is what a repository that adopted the CI gate on
 * 2.0.0 has committed today, and it must keep gating.
 */
describe('a v1 baseline written by 2.0.0', () => {
  const v1Text = readFileSync(join(FIXTURES, 'baseline', 'v1-from-2.0.0.json'), 'utf8');
  const scanner = (name: string) => readFileSync(join(FIXTURES, 'scanners', name), 'utf8');

  /** The same scanner output, through today's parsers and identity. */
  function currentFindings(): Finding[] {
    return assignIdentities([
      ...semgrepParser.parse(scanner('semgrep.json')).findings,
      ...trivyParser.parse(scanner('trivy-fs.json')).findings,
      ...gitleaksParser.parse(scanner('gitleaks.json')).findings,
      ...banditParser.parse(scanner('bandit.json')).findings,
    ]);
  }

  it('still parses, as version 1, with nothing dropped', () => {
    const parsed = parseBaseline(v1Text);
    expect(parsed?.file.version).toBe(1);
    expect(parsed?.file.entries).toHaveLength(10);
    expect(parsed?.dropped).toBe(0);
  });

  it('still recognises every finding it recorded — no finding is new, and the gate passes', () => {
    const baseline = parseBaseline(v1Text)?.file ?? null;
    const findings = currentFindings();
    expect(findings).toHaveLength(10);
    expect(newFindings(findings, baseline)).toEqual([]);

    const verdict = evaluateGate({
      findings,
      baseline,
      failOn: 'info',
      steps: [{ tool: 'security_scan_full', ran: true, tools_run: [{ name: 'semgrep', status: 'ok' }], missing_tools: [] }],
      droppedBaselineEntries: 0,
    });
    expect(verdict.exitCode).toBe(CI_EXIT.PASS);
  });

  it('still reports a finding it never recorded', () => {
    const baseline = parseBaseline(v1Text)?.file ?? null;
    const extra = { ...finding({ fingerprint: 'f'.repeat(64) }), identity: 'e'.repeat(64) };
    expect(newFindings([...currentFindings(), extra], baseline)).toEqual([extra]);
  });

  it('`baseline update` adds identities, stays version 1, and keeps every `added` date', () => {
    const previous = parseBaseline(v1Text)?.file ?? null;
    const updated = buildBaseline(currentFindings(), previous, '2026-09-25T12:00:00.000Z');
    expect(updated.version).toBe(1);
    expect(updated.entries).toHaveLength(10);
    for (const entry of updated.entries) {
      expect(entry.identity).toMatch(/^[0-9a-f]{64}$/);
      expect(entry.added).toBe('2026-09-01T10:00:00.000Z');
    }
    // And the fingerprints it carries are the v1 file's, unchanged.
    expect(updated.entries.map((e) => e.fingerprint).sort()).toEqual(
      (previous?.entries ?? []).map((e) => e.fingerprint).sort(),
    );
  });

  it('once updated, survives the line shift the 2.0.0 file could not', () => {
    const withIdentities = buildBaseline(currentFindings(), parseBaseline(v1Text)?.file ?? null, 'now');
    // Every finding on a source line moves down one line; the snippets (the
    // fixtures carry real text, as `semgrep login` would) move with them.
    const shifted = assignIdentities(
      [
        ...semgrepParser.parse(shiftLines(scanner('semgrep.json'))).findings,
        ...trivyParser.parse(scanner('trivy-fs.json')).findings,
        ...gitleaksParser.parse(shiftLines(scanner('gitleaks.json'))).findings,
        ...banditParser.parse(shiftLines(scanner('bandit.json'))).findings,
      ],
    );
    const fingerprintsOnly = parseBaseline(v1Text)?.file ?? null;
    expect(newFindings(shifted, fingerprintsOnly).length).toBeGreaterThan(0); // why identity exists
    expect(newFindings(shifted, withIdentities)).toEqual([]);
  });
});

// ------------------------------------------------------------ mixed-version teams

/**
 * The shipped 2.0.0 reader, byte for byte: `fixtures/baseline/v2.0.0/` holds
 * `mcp/dist/ci/baseline.js` and `mcp/dist/types.js` exactly as the `v2.0.0`
 * tag has them (blob ids 5fb6c63 and b982268). A teammate — or a CI image —
 * still on 2.0.x runs THIS code against the file the current build writes.
 * It must read it as a baseline (not as "no baseline", which reports every
 * finding as new) and, when it regenerates the file, keep every `added` date.
 */
interface V200Entry { fingerprint: string; added: string; identity?: unknown }
interface V200File { version: number; generated_at: string; entries: V200Entry[] }
interface V200BaselineModule {
  parseBaseline(text: string | null): { file: V200File; dropped: number } | null;
  buildBaseline(findings: readonly Finding[], previous: V200File | null, now: string): V200File;
  newFindings(findings: readonly Finding[], baseline: V200File | null): Finding[];
  serialiseBaseline(file: V200File): string;
}

async function load200(): Promise<V200BaselineModule> {
  // A filesystem path, not a file:// URL: the repo path holds a space, and
  // vitest's loader does not decode the `%20` a URL would carry.
  const path = join(FIXTURES, 'baseline', 'v2.0.0', 'ci', 'baseline.js').replace(/\\/g, '/');
  return (await import(path)) as V200BaselineModule;
}

describe('a file this build writes, read by 2.0.0', () => {
  const scanner = (name: string) => readFileSync(join(FIXTURES, 'scanners', name), 'utf8');
  const findings = (): Finding[] =>
    assignIdentities([
      ...semgrepParser.parse(scanner('semgrep.json')).findings,
      ...trivyParser.parse(scanner('trivy-fs.json')).findings,
      ...gitleaksParser.parse(scanner('gitleaks.json')).findings,
      ...banditParser.parse(scanner('bandit.json')).findings,
    ]);
  const written = serialiseBaseline(buildBaseline(findings(), null, '2026-09-25T10:00:00.000Z'));

  it('is accepted by 2.0.0\'s parser, whole: nothing dropped, identities carried along', async () => {
    const v200 = await load200();
    const parsed = v200.parseBaseline(written);
    expect(parsed).not.toBeNull();
    expect(parsed?.dropped).toBe(0);
    expect(parsed?.file.entries).toHaveLength(10);
    for (const e of parsed?.file.entries ?? []) expect(e.identity).toMatch(/^[0-9a-f]{64}$/);
  });

  it('gates in 2.0.0 exactly as before: the same findings are not new', async () => {
    const v200 = await load200();
    expect(v200.newFindings(findings(), v200.parseBaseline(written)?.file ?? null)).toEqual([]);
  });

  it('2.0.0\'s `baseline update` keeps every `added` date, and this build reads the result back', async () => {
    const v200 = await load200();
    const rewrittenBy200 = v200.buildBaseline(
      findings(),
      v200.parseBaseline(written)?.file ?? null,
      '2026-10-01T00:00:00.000Z',
    );
    for (const e of rewrittenBy200.entries) expect(e.added).toBe('2026-09-25T10:00:00.000Z');

    // 2.0.0 dropped the identities it did not know; this build still matches
    // by fingerprint, keeps the dates, and puts the identities back.
    const back = parseBaseline(v200.serialiseBaseline(rewrittenBy200));
    expect(back?.dropped).toBe(0);
    expect(newFindings(findings(), back?.file ?? null)).toEqual([]);
    const restored = buildBaseline(findings(), back?.file ?? null, '2026-10-02T00:00:00.000Z');
    for (const e of restored.entries) {
      expect(e.added).toBe('2026-09-25T10:00:00.000Z');
      expect(e.identity).toMatch(/^[0-9a-f]{64}$/);
    }
  });
});

/** +1 on every line number a scanner fixture reports, and on bandit's `code` prefixes. */
function shiftLines(json: string): string {
  return json
    .replace(/"(line|StartLine|EndLine|line_number)": (\d+)/g, (_m, key: string, n: string) => `"${key}": ${Number(n) + 1}`)
    .replace(/"line_range": \[([\d, ]+)\]/g, (_m, list: string) =>
      `"line_range": [${list.split(',').map((n) => Number(n.trim()) + 1).join(', ')}]`,
    )
    .replace(/(\\n|")(\d+) /g, (_m, lead: string, n: string) => `${lead}${Number(n) + 1} `);
}

// ------------------------------------------------------------ taint_incomplete (3.18.0)

/**
 * The files whose taint analysis the baseline's run gave up on
 * (`ci/taintIncomplete.ts`): an additive top-level key, `version: 1` kept,
 * read strictly — a record that is not exactly one only takes a relaxation
 * away — and never carried from one `baseline update` to the next.
 */
describe('taint_incomplete records in the baseline', () => {
  const BLOB = 'a'.repeat(40);
  const record = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ tool: 'semgrep', file: 'src/heavy.js', blob: BLOB, ...over });
  const doc = (records: unknown): string =>
    JSON.stringify({ version: 1, generated_at: 'x', entries: [], taint_incomplete: records });
  const scanner = (name: string) => readFileSync(join(FIXTURES, 'scanners', name), 'utf8');
  const findings = (): Finding[] => assignIdentities(semgrepParser.parse(scanner('semgrep.json')).findings);

  it('round trip: written sorted by file after the entries, read back the same; SHA-256 repositories too', () => {
    const records = [
      { tool: 'semgrep' as const, file: 'src/z.js', blob: BLOB },
      { tool: 'semgrep' as const, file: 'src/chat.ts', blob: 'b'.repeat(64), pack_only: true as const },
    ];
    const built = buildBaseline(findings(), null, '2026-11-27T00:00:00.000Z', undefined, records);
    expect(Object.keys(built)).toEqual(['version', 'generated_at', 'entries', 'taint_incomplete']);
    expect(built.version).toBe(1);
    expect(built.taint_incomplete?.map((r) => r.file)).toEqual(['src/chat.ts', 'src/z.js']);
    const back = parseBaseline(serialiseBaseline(built));
    expect(back?.dropped).toBe(0);
    expect(back?.file.taint_incomplete).toEqual([records[1], records[0]]);
    expect(back?.file.entries).toEqual(built.entries);
  });

  it('each record that is not exactly one is left out — never the document, never counted as a dropped entry', () => {
    const bad = [
      record({ tool: 'bandit' }),
      record({ tool: undefined }),
      record({ file: '../x.js' }),
      record({ file: 'src/../x.js' }),
      record({ file: 'C:/x.js' }),
      record({ file: '/x.js' }),
      record({ file: './src/heavy.js' }),
      record({ file: 'src\\heavy.js' }),
      record({ file: 'src//heavy.js' }),
      record({ file: 'src/' }),
      record({ file: '' }),
      record({ file: 7 }),
      record({ blob: 'a'.repeat(39) }),
      record({ blob: 'a'.repeat(41) }),
      record({ blob: 'A'.repeat(40) }),
      record({ blob: `${'a'.repeat(39)}g` }),
      record({ blob: undefined }),
      record({ pack_only: false }),
      record({ pack_only: 'true' }),
      'src/heavy.js',
      null,
    ];
    for (const r of bad) {
      const parsed = parseBaseline(doc([r]));
      expect(parsed, JSON.stringify(r)).not.toBeNull();
      expect(parsed?.dropped, JSON.stringify(r)).toBe(0);
      expect(parsed?.file.taint_incomplete, JSON.stringify(r)).toBeUndefined();
    }
    // The good one beside the bad ones survives, once (a second record of a file is left out), unknown keys ignored.
    const mixed = parseBaseline(doc([...bad, record({ functions: 3 }), record({ blob: 'c'.repeat(40) })]));
    expect(mixed?.file.taint_incomplete).toEqual([{ tool: 'semgrep', file: 'src/heavy.js', blob: BLOB }]);
    expect(parseBaseline(doc('src/heavy.js'))?.file.taint_incomplete).toBeUndefined();
  });

  it('absent: no key, and a file with none serialises as before — no taint_incomplete written', () => {
    expect(parseBaseline('{"version":1,"generated_at":"x","entries":[]}')?.file).toEqual({ version: 1, generated_at: 'x', entries: [] });
    for (const built of [
      buildBaseline(findings(), null, '2026-11-27T00:00:00.000Z'),
      buildBaseline(findings(), null, '2026-11-27T00:00:00.000Z', undefined, []),
    ]) {
      expect(Object.keys(built)).toEqual(['version', 'generated_at', 'entries']);
      expect(serialiseBaseline(built)).not.toContain('taint_incomplete');
    }
  });

  it('never carried: an update writes its own run’s records, and none when its run had none', () => {
    const previous = buildBaseline(findings(), null, '2026-11-01T00:00:00.000Z', undefined, [{ tool: 'semgrep', file: 'src/old.js', blob: BLOB }]);
    expect(buildBaseline(findings(), previous, '2026-11-27T00:00:00.000Z').taint_incomplete).toBeUndefined();
    const next = buildBaseline(findings(), previous, '2026-11-27T00:00:00.000Z', undefined, [{ tool: 'semgrep', file: 'src/new.js', blob: BLOB }]);
    expect(next.taint_incomplete).toEqual([{ tool: 'semgrep', file: 'src/new.js', blob: BLOB }]);
  });

  it('2.0.0 reads a file with records as the baseline it is — the unknown key ignored — and gates as before', async () => {
    const v200 = await load200();
    const written = serialiseBaseline(
      buildBaseline(findings(), null, '2026-11-27T00:00:00.000Z', undefined, [{ tool: 'semgrep', file: 'src/app.js', blob: BLOB }]),
    );
    const parsed = v200.parseBaseline(written);
    expect(parsed).not.toBeNull();
    expect(parsed?.dropped).toBe(0);
    expect(parsed?.file.entries).toHaveLength(findings().length);
    expect(v200.newFindings(findings(), parsed?.file ?? null)).toEqual([]);
  });
});

// 3.21.0 (HD-1): `scan --diff-base` reads the baseline at the merge base too — a finding is new when either reading says
// so, counted per group of findings the identity tells apart by their order alone.
describe('newAgainstBoth — the tree\'s reading and the merge base\'s', () => {
  /** Entries matching `fs` by identity alone (a fingerprint of their own) — by fingerprint for a finding with no identity. */
  const entriesOf = (fs: readonly Finding[]): BaselineFile => ({
    version: 1,
    generated_at: 'x',
    entries: fs.map((f, i) =>
      f.identity !== undefined
        ? { identity: f.identity, fingerprint: `entry-${i}-${f.fingerprint}`, severity: f.severity, title: f.title, added: 'd' }
        : { fingerprint: f.fingerprint, severity: f.severity, title: f.title, added: 'd' },
    ),
  });
  /** Both readings over `fs`: the findings each baseline does not accept, then the union. */
  const both = (fs: Finding[], tree: readonly Finding[], base: readonly Finding[]) =>
    newAgainstBoth(fs, newFindings(fs, entriesOf(tree)), newFindings(fs, entriesOf(base)));
  /** `n` identical `eval(a);` lines of one file: one group, told apart by their order alone. */
  const identicalLines = (n: number): Finding[] => {
    const fs = assignIdentities(
      Array.from({ length: n }, (_, i) => finding({ fingerprint: `fp-L${i + 1}`, rule_id: 'no-eval', file_path: 'src/x.js', line_start: i + 1, line_end: i + 1 })),
      { readSource: () => 'eval(a);\n'.repeat(n) },
    );
    // The fixture's own premise: one content key (the line's text), n identities (the order).
    expect(new Set(fs.map((f) => f.content_key)).size).toBe(1);
    expect(new Set(fs.map((f) => f.identity)).size).toBe(n);
    return fs;
  };
  const lines = (fs: readonly Finding[]) => fs.map((f) => f.line_start);

  it('accepted by the tree only → new (the entry the change added is not applied); by both → not; by the base only → new', () => {
    const [f] = assignIdentities([finding({ rule_id: 'no-eval', line_start: 1 })], { readSource: () => 'eval(a);\n' });
    if (f === undefined) throw new Error('no finding');
    expect(both([f], [f], [])).toEqual({ newFindings: [f], notApplied: [f] });
    expect(both([f], [f], [f])).toEqual({ newFindings: [], notApplied: [] });
    // The change removed the entry, the finding still there: new, as the shipped reading says — and the tree's own.
    expect(both([f], [], [f])).toEqual({ newFindings: [f], notApplied: [] });
  });

  it('three identical lines, the merge base\'s baseline two of them, the tree\'s three → exactly one new', () => {
    const fs = identicalLines(3);
    const r = both(fs, fs, fs.slice(0, 2));
    expect(lines(r.newFindings)).toEqual([3]);
    expect(r.notApplied).toHaveLength(1);
  });

  it('the two readings name different members of one group (tree {1,2}, base {2,3}) → one new, the tree\'s — never two', () => {
    const fs = identicalLines(3);
    const r = both(fs, [fs[0], fs[1]].flatMap((f) => (f ? [f] : [])), [fs[1], fs[2]].flatMap((f) => (f ? [f] : [])));
    expect(lines(r.newFindings)).toEqual([3]);
    expect(r.notApplied).toEqual([]);
  });

  it('the base names more of a group than the tree: the tree\'s, then the base\'s others up to its count', () => {
    const fs = identicalLines(3);
    // tree {2,3} names line 1; base {2} names lines 1 and 3: two new, line 3 the merge base's alone.
    const r = both(fs, [fs[1], fs[2]].flatMap((f) => (f ? [f] : [])), [fs[1]].flatMap((f) => (f ? [f] : [])));
    expect(lines(r.newFindings)).toEqual([1, 3]);
    expect(lines(r.notApplied)).toEqual([3]);
  });

  it('the base names fewer of a group than the tree: the tree\'s count, none of the base\'s added', () => {
    const fs = identicalLines(5);
    // tree {1,2} names lines 3, 4, 5; base {3,4,5} names lines 1 and 2: three new, the tree's.
    const r = both(fs, fs.slice(0, 2), fs.slice(2));
    expect(lines(r.newFindings)).toEqual([3, 4, 5]);
    expect(r.notApplied).toEqual([]);
  });

  it('two secrets of one rule in one file are not copies: tree names one, base the other → both new', () => {
    const secrets = assignIdentities(
      ['A', 'B'].map((v, i) =>
        finding({ fingerprint: `fp-${v}`, tool: 'gitleaks', rule_id: 'generic-api-key', subcategory: 'secret', file_path: 'src/config.js', line_start: i + 1, line_end: i + 1 }),
      ),
    );
    const [a, b] = secrets;
    if (a === undefined || b === undefined) throw new Error('no secrets');
    // The premise: one content key (nothing of the line) — as one group, a count would let B stand for A.
    expect(a.content_key).toBe(b.content_key);
    // The base accepted A; the change removed A's entry and added B's.
    const r = both(secrets, [b], [a]);
    expect(r.newFindings).toEqual([a, b]);
    expect(r.notApplied).toEqual([b]);
  });

  it('two directives of one kind the suppressions pass reports in one file are not copies either → both new', () => {
    const fs = assignIdentities(
      [1, 2].map((line) => finding({ fingerprint: `fp-d${line}`, tool: 'guardian-suppressions', rule_id: 'scanner-suppression-added', subcategory: 'nosemgrep', severity: 'medium', file_path: 'src/x.js', line_start: line, line_end: line })),
      { readSource: () => 'a(); // nosemgrep\nb(); // nosemgrep\n' },
    );
    const [a, b] = fs;
    if (a === undefined || b === undefined) throw new Error('no findings');
    expect(a.content_key).toBe(b.content_key);
    expect(both(fs, [b], [a]).newFindings).toEqual([a, b]);
  });

  it('two findings keyed on nothing (no file, no snippet) are not copies → both new', () => {
    const fs = assignIdentities([1, 2].map((n) => finding({ fingerprint: `fp-none-${n}`, tool: 'zap', rule_id: 'dast-header', file_path: undefined, snippet: undefined, line_start: n })));
    const [a, b] = fs;
    if (a === undefined || b === undefined) throw new Error('no findings');
    expect(a.content_key).toBe(b.content_key);
    expect(both(fs, [b], [a]).newFindings).toEqual([a, b]);
  });

  it('two findings stored without a content key are not one group → both new', () => {
    const a = finding({ fingerprint: 'fp-a', rule_id: 'no-eval', line_start: 1 });
    const b = finding({ fingerprint: 'fp-b', rule_id: 'no-eval', line_start: 2 });
    expect(both([a, b], [b], [a]).newFindings).toEqual([a, b]);
  });

  it('a dependency finding is keyed on its package and version even when its rule names a credential: copies, one group', () => {
    const fs = assignIdentities(
      [1, 2].map((n) =>
        finding({ fingerprint: `fp-dep-${n}`, tool: 'trivy', rule_id: 'api-key-exposure', subcategory: 'cve', file_path: 'package-lock.json', snippet: 'lodash@4.17.20->4.17.21' }),
      ),
    );
    const [a, b] = fs;
    if (a === undefined || b === undefined) throw new Error('no findings');
    expect(a.content_key).toBe(b.content_key);
    expect(a.identity).not.toBe(b.identity);
    // One package at one version in one manifest, twice: which is "the one more" cannot be told — one new.
    expect(both(fs, [b], [a]).newFindings).toHaveLength(1);
  });
});
