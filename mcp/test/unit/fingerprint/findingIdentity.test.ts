/**
 * `findingIdentity.ts` — the line-independent identity a finding keeps when
 * the code around it moves.
 *
 * Every case builds the findings the way a scanner does (`makeFinding`, so the
 * fingerprint is the real one) and feeds the source through a real file on
 * disk wherever the identity is meant to come from it, because "read from
 * disk" is the path modern Semgrep forces: without login its `extra.lines` is
 * the literal string "requires login".
 */

import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  assignIdentities,
  dependencyCoordinates,
  indexFindings,
  isCredentialFinding,
  makeSourceReader,
  REDACTED_SNIPPET,
  resolutionKey,
} from '../../../src/fingerprint/findingIdentity.js';
import { toSarif } from '../../../src/report/sarif.js';
import { makeFinding } from '../../../src/runners/scannerParsers/index.js';
import { detectSuppressions, SUPPRESSIONS_TOOL } from '../../../src/testintegrity/suppressions.js';
import type { Finding } from '../../../src/types.js';
import { suppressionCase } from '../../helpers/suppressionCases.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

afterAll(cleanupTempDirs);

function project(files: Record<string, string>): string {
  const dir = makeTempDir('finding-identity-');
  writeFiles(dir, files);
  return dir;
}

function writeFiles(dir: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
}

/** What modern Semgrep reports without login: real lines, redacted text. */
function semgrepHit(rule: string, path: string, line: number, lineEnd = line): Finding {
  return makeFinding({
    tool: 'semgrep',
    rule_id: rule,
    severity: 'high',
    category: 'security',
    title: rule,
    file_path: path,
    line_start: line,
    line_end: lineEnd,
    snippet: REDACTED_SNIPPET,
  });
}

function identify(dir: string, findings: Finding[]): Finding[] {
  return assignIdentities(findings, { projectPath: dir, readSource: makeSourceReader(dir) });
}

function only(findings: readonly Finding[]): Finding {
  const [first, ...rest] = findings;
  if (first === undefined || rest.length > 0) throw new Error(`expected one finding, got ${findings.length}`);
  return first;
}

const APP = ['const a = 1;', 'eval(userInput);', 'const b = 2;', ''].join('\n');
const APP_SHIFTED = ['// a comment someone added', APP].join('\n');

describe('assignIdentities — the reproduction: one line inserted above', () => {
  it('keeps the identity when the finding moves down a line, although the fingerprint changes', () => {
    const dir = project({ 'src/app.js': APP });
    const before = only(identify(dir, [semgrepHit('js.eval', 'src/app.js', 2)]));

    writeFiles(dir, { 'src/app.js': APP_SHIFTED });
    const after = only(identify(dir, [semgrepHit('js.eval', 'src/app.js', 3)]));

    expect(after.fingerprint).not.toBe(before.fingerprint); // the old key breaks…
    expect(before.identity).toMatch(/^[0-9a-f]{64}$/);
    expect(after.identity).toBe(before.identity); // …the new one does not
    expect(after.content_key).toBe(before.content_key);
  });

  it('ignores indentation and line-ending changes on the flagged line', () => {
    const dir = project({ 'a.js': 'x;\n    eval(userInput);\n' });
    const before = only(identify(dir, [semgrepHit('js.eval', 'a.js', 2)]));
    writeFiles(dir, { 'a.js': 'x;\r\n\teval(userInput);   \r\n' });
    const after = only(identify(dir, [semgrepHit('js.eval', 'a.js', 2)]));
    expect(after.identity).toBe(before.identity);
  });

  it('changes the identity when the flagged code itself changes', () => {
    const dir = project({ 'a.js': 'eval(userInput);\n' });
    const before = only(identify(dir, [semgrepHit('js.eval', 'a.js', 1)]));
    writeFiles(dir, { 'a.js': 'eval(otherInput);\n' });
    const after = only(identify(dir, [semgrepHit('js.eval', 'a.js', 1)]));
    expect(after.fingerprint).toBe(before.fingerprint); // redacted snippet, same line
    expect(after.identity).not.toBe(before.identity);
  });
});

describe('assignIdentities — occurrence', () => {
  it('tells identical lines apart by their order, and keeps both across a shift', () => {
    const body = 'eval(userInput);\nnoop();\neval(userInput);\n';
    const dir = project({ 'a.js': body });
    const before = identify(dir, [semgrepHit('js.eval', 'a.js', 3), semgrepHit('js.eval', 'a.js', 1)]);
    expect(new Set(before.map((f) => f.identity)).size).toBe(2);
    expect(before[0]?.content_key).toBe(before[1]?.content_key);

    writeFiles(dir, { 'a.js': `// header\n${body}` });
    const after = identify(dir, [semgrepHit('js.eval', 'a.js', 2), semgrepHit('js.eval', 'a.js', 4)]);
    // Order of the input does not matter; the line order does.
    expect(after.find((f) => f.line_start === 2)?.identity).toBe(
      before.find((f) => f.line_start === 1)?.identity,
    );
    expect(after.find((f) => f.line_start === 4)?.identity).toBe(
      before.find((f) => f.line_start === 3)?.identity,
    );
  });

  it('gives a repeated fingerprint the identity of its first copy (the DB keeps one row)', () => {
    const dir = project({ 'a.js': 'eval(userInput);\neval(userInput);\n' });
    const dup = semgrepHit('js.eval', 'a.js', 1);
    const out = identify(dir, [dup, { ...dup }, semgrepHit('js.eval', 'a.js', 2)]);
    expect(out[0]?.identity).toBe(out[1]?.identity);
    // The second real instance is occurrence 1, not 2: the duplicate did not count.
    const lone = identify(dir, [dup, semgrepHit('js.eval', 'a.js', 2)]);
    expect(out[2]?.identity).toBe(lone[1]?.identity);
  });

  it('is part of the identity only within one (tool, rule, path, content)', () => {
    const dir = project({ 'a.js': 'eval(userInput);\n', 'b.js': 'eval(userInput);\n' });
    const out = identify(dir, [semgrepHit('js.eval', 'a.js', 1), semgrepHit('js.eval', 'b.js', 1)]);
    expect(out[0]?.identity).not.toBe(out[1]?.identity);
  });
});

describe('assignIdentities — where the content comes from', () => {
  it('reads the lines from disk even when the snippet is present, so a snippet that embeds line numbers (bandit) does not leak them into the identity', () => {
    const dir = project({ 'x.py': 'import pickle\ndata = pickle.loads(user_input)\n' });
    const bandit = (line: number, code: string): Finding =>
      makeFinding({
        tool: 'bandit', rule_id: 'B301', severity: 'medium', category: 'security', title: 'pickle',
        file_path: 'x.py', line_start: line, line_end: line, snippet: code,
      });
    const before = only(identify(dir, [bandit(2, '1 import pickle\n2 data = pickle.loads(user_input)\n')]));
    writeFiles(dir, { 'x.py': '# header\nimport pickle\ndata = pickle.loads(user_input)\n' });
    const after = only(identify(dir, [bandit(3, '2 import pickle\n3 data = pickle.loads(user_input)\n')]));
    expect(after.identity).toBe(before.identity);
  });

  it('a gosec snippet read without its file: the `N: ` prefixes of its lines are not part of the identity', () => {
    const gosec = (line: number, code: string): Finding =>
      makeFinding({
        tool: 'gosec', rule_id: 'G701', severity: 'high', category: 'security', title: 'SQL injection',
        file_path: 'gone.go', line_start: line, line_end: line, snippet: code,
      });
    const before = only(assignIdentities([gosec(15, '14: \tid := q.Get("id")\n15: \trows, _ := db.Query(s + id)\n')], {}));
    const after = only(assignIdentities([gosec(16, '15: \tid := q.Get("id")\n16: \trows, _ := db.Query(s + id)\n')], {}));
    expect(after.content_key).toBe(before.content_key);
    expect(after.identity).toBe(before.identity);
  });

  it('falls back to the snippet when the file cannot be read, and hashes the same text the same way', () => {
    const dir = project({ 'a.js': 'x;\neval(userInput);\n' });
    const fromDisk = only(identify(dir, [semgrepHit('js.eval', 'a.js', 2)]));
    const withSnippet = makeFinding({
      tool: 'semgrep', rule_id: 'js.eval', severity: 'high', category: 'security', title: 'js.eval',
      file_path: 'a.js', line_start: 2, line_end: 2, snippet: 'eval(userInput);',
    });
    // No reader at all: the only source of the text is Semgrep's own snippet
    // (a machine with `semgrep login`).
    const fromSnippet = only(assignIdentities([withSnippet], { projectPath: dir }));
    expect(fromSnippet.content_key).toBe(fromDisk.content_key);
    expect(fromSnippet.identity).toBe(fromDisk.identity);
  });

  it('never uses the "requires login" placeholder as content', () => {
    const a = only(assignIdentities([semgrepHit('js.eval', 'gone.js', 1)], {}));
    const b = only(assignIdentities([
      makeFinding({
        tool: 'semgrep', rule_id: 'js.eval', severity: 'high', category: 'security', title: 'js.eval',
        file_path: 'gone.js', line_start: 1, line_end: 1, snippet: 'requires login',
      }),
    ], {}));
    const withText = only(assignIdentities([
      makeFinding({
        tool: 'semgrep', rule_id: 'js.eval', severity: 'high', category: 'security', title: 'js.eval',
        file_path: 'gone.js', line_start: 1, line_end: 1, snippet: 'requires login ',
      }),
    ], {}));
    expect(a.content_key).toBe(b.content_key);
    // Trailing whitespace collapses: still the placeholder, still not content.
    expect(withText.content_key).toBe(a.content_key);
  });

  it('reads each file once however many findings it holds, whatever order they arrive in', () => {
    const files: Record<string, string> = { 'a.js': 'eval(1);\neval(2);\n', 'b.js': 'eval(3);\n' };
    const calls: string[] = [];
    const out = assignIdentities(
      [
        semgrepHit('js.eval', 'a.js', 1),
        semgrepHit('js.eval', 'b.js', 1),
        semgrepHit('js.eval', 'a.js', 2),
      ],
      {
        readSource: (p) => {
          calls.push(p);
          return files[p] ?? null;
        },
      },
    );
    expect(calls.sort()).toEqual(['a.js', 'b.js']);
    expect(new Set(out.map((f) => f.content_key)).size).toBe(3);
  });

  it('never reads outside the project', () => {
    const outside = project({ 'private.txt': 'outside the project\n' });
    const dir = project({ 'a.js': 'x\n' });
    const read = makeSourceReader(dir);
    expect(read(join(outside, 'private.txt'))).toBeNull();
    expect(read('../' + 'private.txt')).toBeNull();
    expect(read('a.js')).toBe('x\n');
  });

  it('uses a gitleaks commit locator, not the working tree, for a finding that lives in history', () => {
    const dir = project({ 'cfg.js': 'const k = "redacted-by-gitleaks";\n' });
    const leak = (line: number): Finding =>
      makeFinding({
        tool: 'gitleaks', rule_id: 'aws-access-token', severity: 'high', category: 'security',
        subcategory: 'secret', title: 'AWS', file_path: 'cfg.js', line_start: line, line_end: line,
        snippet: 'rule=aws-access-token;commit=0123456789abcdef0123456789abcdef01234567',
      });
    const before = only(identify(dir, [leak(1)]));
    // The working tree moves on; the commit gitleaks reported does not.
    writeFiles(dir, { 'cfg.js': 'const unrelated = 1;\n' });
    const after = only(identify(dir, [leak(1)]));
    expect(after.identity).toBe(before.identity);
  });

  it('never returns or stores the text of a secret\'s line', () => {
    // Not a real credential shape on purpose — this file must not trip the
    // repo's own secret scanners; what matters is that the text never escapes.
    const sensitive = ['plaintext', 'never', 'stored'].join('-');
    const dir = project({ 'cfg.js': `x;\nconnect("${sensitive}");\n` });
    const leak = makeFinding({
      tool: 'trivy', rule_id: 'aws-access-key-id', severity: 'critical', category: 'security',
      subcategory: 'secret', title: 'AWS', file_path: 'cfg.js', line_start: 2, line_end: 2,
    });
    const out = only(identify(dir, [leak]));
    expect(out.content_key).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(out)).not.toContain(sensitive);
    expect(out.snippet).toBeUndefined();
  });
});

/**
 * A secret's identity lands in the committed `.guardian/baseline.json`. A
 * fast unsalted hash of the line there is an offline oracle: for a
 * low-entropy value (`DB_PASSWORD=<guess>` in a scanned .env), guess, hash,
 * compare. So a credential finding's content is keyed on its rule — never on
 * the line — and its identity stays line-independent through the occurrence.
 */
describe('assignIdentities — credential findings are never keyed on their line', () => {
  const sha = (text: string): string => createHash('sha256').update(text).digest('hex');
  /** Every hash of the line a content key could plausibly have been. */
  const lineHashes = (line: string): string[] => [
    sha(line), sha(`${line}\n`), sha(`text\n${line}`), sha(`text\n${line.replace(/\s+/g, ' ').trim()}`),
  ];

  const value = (n: number): string => ['guessable', 'value', String(n)].join('-');
  const cases: Array<{ label: string; line: (v: string) => string; finding: (line: number) => Finding }> = [
    {
      label: 'trivy secret',
      line: (v) => `DB_PASSWORD=${v}`,
      finding: (line) => makeFinding({
        tool: 'trivy', rule_id: 'generic-password', severity: 'high', category: 'security',
        subcategory: 'secret', title: 's', file_path: '.env', line_start: line, line_end: line,
      }),
    },
    {
      label: 'gitleaks, working tree (no commit)',
      line: (v) => `DB_PASSWORD=${v}`,
      finding: (line) => makeFinding({
        tool: 'gitleaks', rule_id: 'generic-api-key', severity: 'high', category: 'security',
        subcategory: 'secret', title: 's', file_path: '.env', line_start: line, line_end: line,
        snippet: 'rule=generic-api-key',
      }),
    },
    {
      label: 'bandit hardcoded password (subcategory is not "secret")',
      line: (v) => `password = "${v}"`,
      finding: (line) => makeFinding({
        tool: 'bandit', rule_id: 'B105', severity: 'low', category: 'security',
        subcategory: 'hardcoded_password_string', title: 's', file_path: '.env',
        line_start: line, line_end: line, snippet: `${line} password = "x"`,
      }),
    },
    {
      label: 'gosec G101 (its parser names the subcategory)',
      line: (v) => `var dbPassword = "${v}"`,
      finding: (line) => makeFinding({
        tool: 'gosec', rule_id: 'G101', severity: 'high', category: 'security',
        subcategory: 'hardcoded_credentials', title: 's', file_path: '.env',
        line_start: line, line_end: line, snippet: `${line}: var dbPassword = "x"`,
      }),
    },
    {
      label: 'the shipped base.yml credential rule (semgrep, snippet redacted)',
      line: (v) => `const key = "${v}";`,
      finding: (line) => makeFinding({
        tool: 'semgrep', rule_id: 'hardcoded-aws-key', severity: 'high', category: 'security',
        subcategory: 'hardcoded-aws-key', title: 's', file_path: '.env',
        line_start: line, line_end: line, snippet: REDACTED_SNIPPET,
      }),
    },
  ];

  for (const c of cases) {
    it(`${c.label}: same identity when the VALUE changes and when the line moves; no hash of the line`, () => {
      const dir = project({ '.env': `A=1\n${c.line(value(1))}\n` });
      const first = only(identify(dir, [c.finding(2)]));

      writeFiles(dir, { '.env': `A=1\n${c.line(value(2))}\n` }); // rotated in place
      const rotated = only(identify(dir, [c.finding(2)]));
      writeFiles(dir, { '.env': `# header\nA=1\n${c.line(value(2))}\n` }); // and moved
      const moved = only(identify(dir, [c.finding(3)]));

      expect(rotated.identity).toBe(first.identity);
      expect(rotated.content_key).toBe(first.content_key);
      expect(moved.identity).toBe(first.identity);

      const persisted = JSON.stringify([first, rotated, moved]);
      for (const v of [value(1), value(2)]) {
        for (const h of lineHashes(c.line(v))) expect(persisted).not.toContain(h);
      }
    });
  }

  it('still tells two secrets of one rule in one file apart, by order', () => {
    const dir = project({ '.env': 'A=x\nB=y\n' });
    const secret = (line: number): Finding => makeFinding({
      tool: 'trivy', rule_id: 'generic-password', severity: 'high', category: 'security',
      subcategory: 'secret', title: 's', file_path: '.env', line_start: line, line_end: line,
    });
    const out = identify(dir, [secret(1), secret(2)]);
    expect(new Set(out.map((f) => f.identity)).size).toBe(2);
  });

  // The value is not in the identity, so the occurrence alone tells two
  // secrets of one rule in one file apart. Counted by line alone, a real key
  // added ABOVE a suppressed fixture key took occurrence 0 — the identity the
  // suppression named — and was hidden, the suppression moving onto it.
  it('a secret added above another of its rule in its file never takes that one\'s identity', () => {
    const dir = project({ '.env': 'A=1\nFAKE=x\n' });
    const secret = (line: number): Finding => makeFinding({
      tool: 'trivy', rule_id: 'generic-password', severity: 'high', category: 'security',
      subcategory: 'secret', title: 's', file_path: '.env', line_start: line, line_end: line,
    });
    const suppressed = only(identify(dir, [secret(2)]));
    writeFiles(dir, { '.env': '# header\nA=1\nFAKE=x\n' });
    // Alone, it keeps its identity when it moves.
    expect(only(identify(dir, [secret(3)])).identity).toBe(suppressed.identity);
    writeFiles(dir, { '.env': 'REAL=y\nA=1\nFAKE=x\n' });
    const [real, fake] = identify(dir, [secret(1), secret(3)]);
    expect(real?.identity).not.toBe(suppressed.identity);
    expect(fake?.identity).not.toBe(suppressed.identity);
    expect(real?.identity).not.toBe(fake?.identity);
  });

  it('keeps the identities of the secrets one commit holds: no secret can join that commit later', () => {
    const dir = project({});
    const locator = 'rule=generic-api-key;commit=0123456789abcdef0123456789abcdef01234567';
    const leak = (line: number): Finding => makeFinding({
      tool: 'gitleaks', rule_id: 'generic-api-key', severity: 'high', category: 'security',
      subcategory: 'secret', title: 's', file_path: '.env', line_start: line, line_end: line, snippet: locator,
    });
    const contentKey = sha(`secret\ngeneric-api-key\n${locator}`);
    const recipe = (occurrence: number): string =>
      sha(JSON.stringify([1, 'gitleaks', 'generic-api-key', '.env', contentKey, occurrence]));
    expect(identify(dir, [leak(1), leak(2)]).map((f) => f.identity)).toEqual([recipe(0), recipe(1)]);
  });

  it('recognises credential rules by name, and not rules that merely mention a token', () => {
    for (const f of [
      { subcategory: 'secret' },
      { rule_id: 'B105', subcategory: 'hardcoded_password_string' },
      { rule_id: 'hardcoded-private-key' },
      { rule_id: 'generic.secrets.security.detected-generic-api-key.detected-generic-api-key' },
      { rule_id: 'javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret' },
    ]) expect(isCredentialFinding(f), JSON.stringify(f)).toBe(true);
    for (const f of [
      { rule_id: 'javascript.jsonwebtoken.security.jwt-none-alg.jwt-none-alg' },
      { rule_id: 'python.django.security.audit.csrf-exempt.no-csrf-exempt', subcategory: 'csrf-token' },
      { rule_id: 'javascript.express.security.audit.express-xss', subcategory: 'vuln' },
      { rule_id: 'CVE-2022-25883', subcategory: 'cve' },
    ]) expect(isCredentialFinding(f), JSON.stringify(f)).toBe(false);
  });

  it('keeps keying an ordinary finding on its line', () => {
    const dir = project({ 'a.js': 'eval(userInput);\n' });
    const out = only(identify(dir, [semgrepHit('js.eval', 'a.js', 1)]));
    expect(out.content_key).toBe(sha('text\neval(userInput);'));
  });
});

/**
 * Review 1 of 3.17.0, R1-DG-D-2: a finding of the diff's suppressions pass sits
 * on the directive's line, and gitleaks' bare allow directive sits on the
 * secret's own line — so its identity, exported as SARIF's `devGuardianIdentity` and as the
 * `[guardian:<12 hex>]` tag of an issue's title, is keyed like a credential's:
 * on its rule, the occurrence and the group's count, never on the line. The
 * directive lines come from the suppression cases (no test source holds one).
 */
describe("assignIdentities — the suppressions pass's findings are never keyed on their line", () => {
  const sha = (text: string): string => createHash('sha256').update(text).digest('hex');
  const value = (n: number): string => ['guessable', 'value', String(n)].join('-');
  const allowLine = (v: string): string => (suppressionCase('gitleaks: a comment').lines[0] ?? '').replace('not-a-real-token', v);
  const semgrepLine = suppressionCase('Semgrep: a comment').lines[0] ?? '';
  /** The pass's findings over `cfg/a.py` (every line added), with their identities from the file on disk. */
  const passOver = (dir: string, lines: readonly string[]): Finding[] => {
    const text = `${lines.join('\n')}\n`;
    writeFiles(dir, { 'cfg/a.py': text });
    const { findings } = detectSuppressions([{ path: 'cfg/a.py', added: lines.map((t, i) => ({ line: i + 1, text: t })), removed: [], after: text }]);
    return identify(dir, findings);
  };
  const exported = (f: Finding): unknown =>
    (JSON.parse(toSarif([f])) as { runs: Array<{ results: Array<{ partialFingerprints?: Record<string, string> }> }> }).runs[0]?.results[0]?.partialFingerprints?.['devGuardianIdentity'];

  it('the secret on the line changed: the same identity, SARIF devGuardianIdentity and issue tag; no hash of the line', () => {
    const dir = project({});
    const first = only(passOver(dir, ['x = 1', allowLine(value(1))]));
    expect(first).toMatchObject({ tool: SUPPRESSIONS_TOOL, rule_id: 'scanner-suppression-added', line_start: 2 });
    const rotated = only(passOver(dir, ['x = 1', allowLine(value(2))]));
    expect(rotated.identity).toBe(first.identity);
    expect(rotated.content_key).toBe(first.content_key);
    expect(exported(rotated)).toBe(exported(first));
    expect(exported(first)).toBe(first.identity);
    // The issue's tag is the identity's first 12 hex (createGithubIssues.ts#tagOf).
    expect(rotated.identity?.slice(0, 12)).toBe(first.identity?.slice(0, 12));
    // Alone in its file, it keeps its identity when it moves.
    expect(only(passOver(dir, ['# a header', 'x = 1', allowLine(value(2))])).identity).toBe(first.identity);
    const persisted = JSON.stringify([first, rotated, toSarif([first, rotated])]);
    for (const v of [value(1), value(2)]) {
      const line = allowLine(v);
      for (const h of [sha(line), sha(`text\n${line.replace(/\s+/g, ' ').trim()}`)]) expect(persisted).not.toContain(h);
      expect(persisted).not.toContain(v);
    }
  });

  it('two findings in one file keep two identities', () => {
    const out = passOver(project({}), [semgrepLine, allowLine(value(1))]);
    expect(out.map((f) => f.rule_id)).toEqual(['scanner-suppression-added', 'scanner-suppression-added']);
    expect(new Set(out.map((f) => f.identity)).size).toBe(2);
  });

  // Keyed without its line, a directive is told from another of its kind in its file by its place alone: one added
  // ABOVE must never take the identity a suppression of the other names (the credentials' rule, sharedSecretCount).
  it('a bare directive added above another of its kind never takes its identity', () => {
    const dir = project({});
    const kept = only(passOver(dir, ['x = 1', allowLine(value(1))]));
    const [added, old] = passOver(dir, [allowLine(value(2)), 'x = 1', allowLine(value(1))]);
    expect(added?.identity).not.toBe(kept.identity);
    // The group re-keyed, the old one too: a suppression of it lapses and it is shown again — the safe direction.
    expect(old?.identity).not.toBe(kept.identity);
    expect(added?.identity).not.toBe(old?.identity);
  });

  // Review 2 of 3.17.0, R2-DG-D-4: the key also holds the directive's row of the table (its kind — never the line,
  // never its text), so identities never move across kinds. One finding of a rule leaves a file and one of another
  // kind arrives: the one that stays keeps its identity, and the newcomer takes none an earlier finding had.
  it("a directive of another kind going or arriving leaves the others' identities; none moves across kinds", () => {
    const dir = project({});
    const reasoned = suppressionCase('Semgrep: a reason').lines[0] ?? '';
    const bandit = suppressionCase('Bandit: bare').lines[0] ?? '';
    const [a1, b1] = passOver(dir, [semgrepLine, 'x = 1', allowLine(value(1))]);
    // A is given a reason (no finding now), C is added below B.
    const [b2, c2] = passOver(dir, [reasoned, 'x = 1', allowLine(value(1)), 'y = 2', bandit]);
    expect(b2?.line_start).toBe(3);
    expect(b2?.identity).toBe(b1?.identity);
    expect(c2?.line_start).toBe(5);
    expect([a1?.identity, b1?.identity]).not.toContain(c2?.identity);
    // C added above both: neither moves.
    const [c3, a3, b3] = passOver(dir, [bandit, semgrepLine, 'x = 1', allowLine(value(1))]);
    expect([a3?.identity, b3?.identity]).toEqual([a1?.identity, b1?.identity]);
    expect(c3?.identity).toBe(c2?.identity);
    // The key holds the kind, never the line: still nothing of either value.
    const persisted = JSON.stringify([a1, b1, b2, c2, a3, b3, c3]);
    expect(persisted).not.toContain(value(1));
    expect(persisted).not.toContain(sha(allowLine(value(1))));
  });

  // Review 2 of 3.17.0, R2-DG-D-7 (mutant MI1): a linter's directive is keyed without its line too — `# noqa` on a
  // token's line, the value rotated in place, keeps its identity.
  it("a linter's suppression-added on a secret's line is keyed without it too", () => {
    const dir = project({});
    const noqaLine = (v: string): string => (suppressionCase('noqa: every code').lines[0] ?? '').replace('import os', `TOKEN = "${v}"`);
    const first = only(passOver(dir, ['x = 1', noqaLine(value(1))]));
    expect(first).toMatchObject({ tool: SUPPRESSIONS_TOOL, rule_id: 'suppression-added', severity: 'low', line_start: 2 });
    const rotated = only(passOver(dir, ['x = 1', noqaLine(value(2))]));
    expect(rotated.identity).toBe(first.identity);
    expect(rotated.content_key).toBe(first.content_key);
    expect(JSON.stringify([first, rotated])).not.toContain(sha(noqaLine(value(1))));
  });
});

describe('assignIdentities — occurrence tie-break', () => {
  it('does not let two findings on the same line range swap identities when the line moves', () => {
    // Same rule, same file, same line range, so the same content from disk —
    // told apart only by their snippets. The fingerprint hashes the line
    // number, so ordering ties by fingerprint reshuffles them on a shift.
    const hit = (line: number, snippet: string): Finding => makeFinding({
      tool: 'semgrep', rule_id: 'js.eval', severity: 'high', category: 'security', title: 't',
      file_path: 'a.js', line_start: line, line_end: line, snippet,
    });
    for (let line = 1; line <= 24; line += 1) {
      const dir = project({ 'a.js': `${'\n'.repeat(line - 1)}eval(a); eval(b);\n` });
      const before = identify(dir, [hit(line, 'eval(a)'), hit(line, 'eval(b)')]);
      writeFiles(dir, { 'a.js': `${'\n'.repeat(line)}eval(a); eval(b);\n` });
      const after = identify(dir, [hit(line + 1, 'eval(a)'), hit(line + 1, 'eval(b)')]);
      const bySnippet = (fs: Finding[], s: string) => fs.find((f) => f.snippet === s)?.identity;
      expect(bySnippet(after, 'eval(a)'), `line ${line}`).toBe(bySnippet(before, 'eval(a)'));
      expect(bySnippet(after, 'eval(b)'), `line ${line}`).toBe(bySnippet(before, 'eval(b)'));
    }
  });
});

// 3.19.0: a lone carriage return (a CR not followed by LF). Semgrep numbers lines by LF alone (measured, 1.182: in
// `a<CR>b<LF>c`, `b` is on line 1), Bandit and Roslyn count the CR. Keyed by the universal split, a Semgrep finding on
// or below a lone CR was keyed on another line's text. The fixture is the 18-finding baseline the round's critic
// measured; MAIN holds each one's identity as 3.18.0 computed it (recorded on 4f90c1db), the baseline a project wrote
// before the upgrade: exactly the 3 keyed on the wrong line move, every other one keeps it.
describe('assignIdentities — a lone carriage return: a finding keyed on the line its scanner numbers', () => {
  const CR = String.fromCharCode(13);
  const FILES: Record<string, string> = {
    'lf.js': 'var a = 1;\nvar b = eval(x);\nvar c = eval(y);\n',
    'crlf.js': `var a = 1;${CR}\nvar b = eval(x);${CR}\nvar c = eval(y);${CR}\n`,
    // One lone CR on (LF) line 3: findings above it, on it, below it.
    'lonecr.js': `var a = eval(p);\nvar b = eval(q);\nvar c = 1;${CR}var d = eval(x);\nvar e = eval(y);\n`,
    // CR CR LF line endings (a doubled conversion): every line holds a lone CR.
    'crcrlf.js': `var a = eval(p);${CR}${CR}\nvar b = eval(q);${CR}${CR}\n`,
    // A lone CR only as the last byte.
    'trailcr.js': `var a = eval(p);\nvar b = eval(q);${CR}`,
    'lonecr.py': `a = 1${CR}b = eval(x)\nc = eval(y)\n`,
    'lonecr.cs': `class A {${CR}void M() { int x; }\n}\n`,
  };
  const hit = (tool: string, path: string, line: number, extra: Partial<Parameters<typeof makeFinding>[0]> = {}): Finding =>
    makeFinding({ tool, rule_id: `${tool}.eval`, severity: 'high', category: 'security', title: 't', file_path: path, line_start: line, line_end: line, ...extra });
  // Each with the line its own tool reports (Semgrep's LF count; the others count the CR).
  const FINDINGS: Array<{ f: Finding; why: string }> = [
    { f: hit('semgrep', 'lf.js', 2), why: 'an LF file' },
    { f: hit('semgrep', 'lf.js', 3), why: 'an LF file' },
    { f: hit('semgrep', 'crlf.js', 2), why: 'a CRLF file' },
    { f: hit('semgrep', 'crlf.js', 3), why: 'a CRLF file' },
    { f: hit('semgrep', 'lonecr.js', 1), why: 'above the lone CR' },
    { f: hit('semgrep', 'lonecr.js', 2), why: 'above the lone CR' },
    { f: hit('semgrep', 'lonecr.js', 3), why: 'on the lone-CR line: eval(x), after the CR' },
    { f: hit('semgrep', 'lonecr.js', 4), why: 'below the lone CR: eval(y)' },
    { f: hit('semgrep', 'crcrlf.js', 1), why: 'CR CR LF, line 1' },
    { f: hit('semgrep', 'crcrlf.js', 2), why: 'CR CR LF, line 2' },
    { f: hit('semgrep', 'trailcr.js', 1), why: 'a trailing CR, line 1' },
    { f: hit('semgrep', 'trailcr.js', 2), why: 'a trailing CR, line 2' },
    { f: hit('bandit', 'lonecr.py', 2), why: 'Bandit counts the CR' },
    { f: hit('ruff', 'lonecr.py', 2), why: "ruff (Python's universal newlines)" },
    { f: hit('eslint', 'lonecr.js', 4), why: "ESLint (ECMAScript's LineTerminator): eval(x) is its line 4" },
    { f: hit('dotnet-build', 'lonecr.cs', 2), why: "Roslyn (C#'s new-line), measured" },
    { f: hit('gitleaks', 'lonecr.js', 4, { rule_id: 'generic-api-key', subcategory: 'secret' }), why: 'a credential: no line' },
    { f: hit('guardian-suppressions', 'lonecr.js', 4, { rule_id: 'suppression-added', subcategory: 'suppression:eslint-disable' }), why: 'the suppressions pass: no line' },
  ];
  const MAIN: readonly string[] = [
    'a8c404cd0ffc05780819967c6e42cdb93f91400e32d6d2560ce66b2d73625a4d',
    '46ec8ad7895233085006a087faf46215fa7cb6088c90b008c9c414718f3544e2',
    'bbe4f9a2740b53ea340c0fb57fcce43463efc1f4f23863981bf45c36f81748ae',
    '97318aa1fa1e77135d81f9d2ef16931b08631620bcb2ec266938cea5fa4a5dc8',
    '3e8a8748ab72c70380f3c213154566080e0e2cdcf0f01a1b735074024475e0d1',
    '452cbbc65e237a5a2567c9cb6262c4b3ec6275ec12d33e52810d1f9371a9e548',
    '56ff9ccf95e16c261725774073bc798472698396adced735408f4ff19f8fc25a',
    'aecee9fe5a9da2f4e7055f90fb0444d8c11250d40522bb2ef293b3f1e799d06e',
    'd5c30a8326e28e3de6aa25f65af478e129a4404c8df21ffe548281ec3e2ea9c9',
    '2301705126acf7724160d1405d9edd6a9ede722c465dbaabc6014cd8ccce216d',
    '16fa3d2c6d265f245f601f632e92d0be4acb2763fd32daaeb700f6174a63494a',
    '193544791827c0052cea68270ed98c60a61115c43d93fc4dbdd41fe8a9fd0982',
    '0101fbe69a691e656e83bd0b69d5118aa7c0e5957e3ea2d3cbfacd30325f2f93',
    '32f3b6bd713c62fad1b85042efb426ace085b71590c5d27a3cd58bc0eca4c5ad',
    'b530c0876fa015bd85dce2aab32be7db4defc982022dd3e49698d1485e9179a2',
    'a0104870400613d8e5b1e018c54d2e152bf0060d39d17bdb7f235b8405394fb0',
    'b3e88503199b7401c8383f298216e97a0606056c68b3c8202741d95cd333c5ef',
    'f4d94c6ba69a4c73930cc8a69f5d426c71cd06faa48e55b6559bbe7a86186e21',
  ];
  /** 3.18.0's identities of the two findings of the takeover row (`twice.js`, lines 1 and 2). */
  const MAIN_TWICE: readonly string[] = [
    'c72750b5902e0e5abe153bbfaae9febef63c18cab358637f4eddccce5f4c621d',
    'ddd8af6b0946eac450032c574326add96c5d525e320b0d85aa042c2b5b95a6a3',
  ];
  const key =(text: string): string => createHash('sha256').update(text).digest('hex');
  const ids = (): Finding[] => identify(project(FILES), FINDINGS.map((x) => x.f));

  it('the Semgrep findings keyed on another line move to their own, marked text-lf; nothing else moves', () => {
    const out = ids();
    expect(MAIN).toHaveLength(FINDINGS.length);
    const moved = FINDINGS.flatMap((x, i) => (out[i]?.identity !== MAIN[i] ? [`${x.f.file_path ?? ''}:${String(x.f.line_start)} ${x.why}`] : []));
    expect(moved).toEqual(['lonecr.js:3 on the lone-CR line: eval(x), after the CR', 'lonecr.js:4 below the lone CR: eval(y)', 'crcrlf.js:2 CR CR LF, line 2']);
    expect(out[6]?.content_key).toBe(key('text-lf\nvar c = 1; var d = eval(x);'));
    expect(out[7]?.content_key).toBe(key('text-lf\nvar e = eval(y);'));
    expect(out[9]?.content_key).toBe(key('text-lf\nvar b = eval(q);'));
    // The ones it keeps: Semgrep above the CR, the CR-counting tools on their own line.
    expect(out[5]?.content_key).toBe(key('text\nvar b = eval(q);'));
    expect(out[14]?.content_key).toBe(key('text\nvar d = eval(x);'));
    expect(out[15]?.content_key).toBe(key('text\nvoid M() { int x; }'));
  });

  it('no finding takes another one’s baselined identity', () => {
    const out = ids();
    const taken = out.flatMap((f, i) => (MAIN.includes(f.identity ?? '') && MAIN[i] !== f.identity ? [`${f.file_path ?? ''}:${String(f.line_start)}`] : []));
    expect(taken).toEqual([]);
    // Where the LF text of one finding is the text 3.18.0 keyed another on: 3.18.0 keyed line 1 here on `eval(a);`
    // (the universal line 1), and line 2's own text is `eval(a);` too — unmarked, line 2 would take line 1's identity.
    const twice = identify(project({ 'twice.js': `eval(a);${CR}pad;\neval(a);\n` }), [hit('semgrep', 'twice.js', 1), hit('semgrep', 'twice.js', 2)]);
    expect(twice.map((f) => f.content_key)).toEqual([key('text-lf\neval(a); pad;'), key('text-lf\neval(a);')]);
    expect(MAIN_TWICE).toHaveLength(2);
    expect(twice[1]?.identity).not.toBe(MAIN_TWICE[0]);
    expect(twice[0]?.identity).not.toBe(MAIN_TWICE[1]);
  });

  // 3.21.0: shellcheck numbers lines by LF alone (measured, 0.11.0, `-f json1`). A lone CR inside a quoted string or a
  // heredoc does not stop its parse, and the lines below it are numbered by LF: `echo $x` below `echo "a<CR>b"` is its
  // line 3, the universal split's `b"`. A lone CR in code or a comment stops the parse at that line, where it reports
  // SC1017 / SC1072 on the whole LF line. Each finding on or below such a line was keyed on another line's text; it is
  // keyed on the line shellcheck flags now (`text-lf`) — shown as new once. A file with CRLF ends and no lone CR is not
  // re-keyed: SHELL_MAIN holds its identities as 3.20.0 computed them (recorded on release/3.21.0, a293bea4).
  const SHELL: Record<string, string> = {
    'lonecr.sh': `#!/bin/sh\necho "a${CR}b"\necho $x\n`,
    'lonecr-comment.sh': `#!/bin/sh\n# note${CR}more\necho $x\n`,
    'crlf.sh': `#!/bin/sh${CR}\necho $x${CR}\necho $y${CR}\n`,
  };
  const sc = (path: string, line: number, code: string): Finding => hit('shellcheck', path, line, { rule_id: code, category: 'quality' });
  const SHELL_FINDINGS: Finding[] = [
    sc('lonecr.sh', 3, 'SC2086'),
    sc('lonecr-comment.sh', 2, 'SC1017'),
    sc('crlf.sh', 1, 'SC1017'),
    sc('crlf.sh', 2, 'SC2086'),
    sc('crlf.sh', 3, 'SC2154'),
  ];
  const SHELL_MAIN: readonly string[] = [
    '0d9db7c5e3d8cd962f9dccab65ca4f3b7b4c12e86e160b22b4833386f3f41a20',
    'f386133096d49616641a38c2e07c58373cf77db7a7094496f701d232cd71cf9a',
    '9b5e23b8a18edc92833fe2a302bcd15211ff208d81801c815fe96b16588f129b',
    'c661e508e6f29b40ffc28a55f060e86f8c423350e2763e2647ca9c461724568e',
    'cb9790c8f9c1c0d1b2984ea808006e217f233ed0ef7d9c446b6a2b9ec1fdf06b',
  ];

  const shellIds = (): Finding[] => identify(project(SHELL), SHELL_FINDINGS);

  it('shellcheck below a lone CR in a string: SC2086 on line 3 is keyed on `echo $x`, the line it flags (text-lf)', () => {
    const out = shellIds();
    expect(out[0]?.content_key).toBe(key('text-lf\necho $x'));
    expect(out[0]?.identity).not.toBe(SHELL_MAIN[0]);
  });

  it("shellcheck on a lone CR's own line in a comment (its parse stops there): SC1017 is keyed on the whole LF line (text-lf)", () => {
    const out = shellIds();
    expect(out[1]?.content_key).toBe(key('text-lf\n# note more'));
    expect(out[1]?.identity).not.toBe(SHELL_MAIN[1]);
  });

  it('shellcheck in a CRLF file with no lone CR: every identity is the one 3.20.0 computed', () => {
    expect(SHELL_MAIN).toHaveLength(SHELL_FINDINGS.length);
    expect(shellIds().slice(2).map((f) => f.identity)).toEqual(SHELL_MAIN.slice(2));
  });
});

describe('assignIdentities — paths', () => {

  it('normalises the path: Windows separators and an absolute path inside the project agree with the relative one', () => {
    const dir = project({ 'src/app.js': APP });
    const rel = only(identify(dir, [semgrepHit('js.eval', 'src/app.js', 2)]));
    const win = only(identify(dir, [semgrepHit('js.eval', 'src\\app.js', 2)]));
    const abs = only(identify(dir, [semgrepHit('js.eval', join(dir, 'src', 'app.js'), 2)]));
    expect(win.identity).toBe(rel.identity);
    expect(abs.identity).toBe(rel.identity);
  });
});

describe('assignIdentities — dependency findings', () => {
  const trivyCve = (installed: string, fixed: string): Finding =>
    makeFinding({
      tool: 'trivy', rule_id: 'CVE-2022-25883', severity: 'high', category: 'security',
      subcategory: 'cve', title: 'semver ReDoS', file_path: 'package-lock.json',
      snippet: `semver@${installed}->${fixed}`,
    });

  it('keys on package@installed_version, never on the fixed version', () => {
    const before = only(assignIdentities([trivyCve('5.7.1', '')], {}));
    // The advisory database learned about a fix: Trivy's snippet — and so the
    // fingerprint — change, the finding does not.
    const after = only(assignIdentities([trivyCve('5.7.1', '5.7.2, 6.3.1')], {}));
    expect(after.fingerprint).not.toBe(before.fingerprint);
    expect(after.identity).toBe(before.identity);
  });

  it('changes when the installed version changes', () => {
    const a = only(assignIdentities([trivyCve('5.7.1', '5.7.2')], {}));
    const b = only(assignIdentities([trivyCve('5.7.2', '5.7.2')], {}));
    expect(b.identity).not.toBe(a.identity);
  });

  it('recovers scoped package names and each scanner\'s own encoding', () => {
    expect(dependencyCoordinates({ tool: 'trivy', subcategory: 'cve', snippet: '@babel/core@7.0.0->7.1.0' }))
      .toEqual({ name: '@babel/core', version: '7.0.0' });
    expect(dependencyCoordinates({ tool: 'npm-audit', subcategory: 'dependency', snippet: 'lodash@<4.17.21' }))
      .toEqual({ name: 'lodash', version: '<4.17.21' });
    expect(dependencyCoordinates({ tool: 'wpscan', subcategory: 'wordpress-plugin', snippet: 'component:akismet@4.1' }))
      .toEqual({ name: 'akismet', version: '4.1' });
    // A finding with a line is source code, whatever its snippet looks like.
    expect(dependencyCoordinates({ tool: 'trivy', subcategory: 'cve', snippet: 'a@1', line_start: 3 })).toBeNull();
    expect(dependencyCoordinates({ tool: 'semgrep', subcategory: 'vuln', snippet: 'user@example.com' })).toBeNull();
  });

  it('gives a finding with no file an identity from (target, package)', () => {
    const imageVuln = (target: string): Finding =>
      makeFinding({
        tool: 'trivy', rule_id: 'CVE-2023-0001', severity: 'high', category: 'security',
        subcategory: 'cve', title: 'openssl', file_path: target, snippet: 'openssl@3.0.1->3.0.2',
      });
    const a = only(assignIdentities([imageVuln('app:1 (debian 12.1)')], {}));
    const b = only(assignIdentities([imageVuln('app:1 (debian 12.1)')], {}));
    const c = only(assignIdentities([imageVuln('worker:1 (debian 12.1)')], {}));
    expect(b.identity).toBe(a.identity);
    expect(c.identity).not.toBe(a.identity);
  });
});

describe('resolutionKey — what create_fix_pr asks "is it still there?" by', () => {
  it('ignores the occurrence and the line for source findings', () => {
    const dir = project({ 'a.js': 'eval(userInput);\nnoop();\neval(userInput);\n' });
    const [first, second] = identify(dir, [semgrepHit('js.eval', 'a.js', 1), semgrepHit('js.eval', 'a.js', 3)]);
    if (first === undefined || second === undefined) throw new Error('two findings expected');
    expect(resolutionKey(first)).not.toBeNull();
    expect(resolutionKey(first)).toBe(resolutionKey(second));
  });

  it('is (rule, package) for a dependency finding — the installed version is what a fix changes', () => {
    const cve = (installed: string, tool = 'trivy'): Finding =>
      makeFinding({
        tool, rule_id: 'CVE-2022-25883', severity: 'high', category: 'security',
        subcategory: 'cve', title: 'semver', file_path: 'package-lock.json',
        snippet: `semver@${installed}->7.5.2`,
      });
    const [a] = assignIdentities([cve('5.7.1')], {});
    const [b] = assignIdentities([cve('7.5.1')], {});
    if (a === undefined || b === undefined) throw new Error('findings expected');
    expect(resolutionKey(a)).toBe(resolutionKey(b));
  });

  it('is null for a row written before identities existed', () => {
    expect(resolutionKey(semgrepHit('js.eval', 'a.js', 1))).toBeNull();
  });
});

describe('indexFindings — identity first, fingerprint only as the fallback', () => {
  const f = (fingerprint: string, identity?: string): Finding => ({
    fingerprint, tool: 't', severity: 'low', category: 'quality', title: 't', fix_available: false,
    ...(identity !== undefined ? { identity } : {}),
  });

  it('matches by identity even when the fingerprint moved', () => {
    expect(indexFindings([f('fp1', 'id1')]).find(f('fp2', 'id1'))?.fingerprint).toBe('fp1');
  });

  it('falls back to the fingerprint when either side has no identity (a legacy row or a v1 baseline entry)', () => {
    expect(indexFindings([f('fp1')]).has(f('fp1', 'id1'))).toBe(true);
    expect(indexFindings([f('fp1', 'id1')]).has(f('fp1'))).toBe(true);
  });

  it('does not let an equal fingerprint override two different identities', () => {
    // Same rule, same line, redacted snippet — but the code on that line changed.
    expect(indexFindings([f('fp1', 'id1')]).has(f('fp1', 'id2'))).toBe(false);
  });
});
