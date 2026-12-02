/**
 * Review 10, finding 5 (MEDIUM, a 3.3.0 regression): replacing a baselined
 * secret IN PLACE passed the gate. The tolerant `match_id` keys a secret by
 * (rule, path, occurrence), and the base commit's secret and the pull
 * request's, on the same line of history, were one occurrence — so the
 * baseline's key matched the new secret. The gate now reads each finding's
 * value in memory (`ci/secretValues.ts`, an HMAC under a per-process key)
 * and keys a slot holding two values by nothing.
 *
 * Real git repositories; the findings are what gitleaks reports for them
 * (locators `rule=…;commit=…`), so no gitleaks is needed.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildBaseline, newFindings } from '../../../src/ci/baseline.js';
import { hunkStartsByPath, rememberSecretValues, secretFromLine, secretValueFormsOf, secretValueOf, secretValuesRead } from '../../../src/ci/secretValues.js';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import { resolveProjectPath } from '../../../src/platform/projectPath.js';
import type { Finding } from '../../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

// Real git subprocesses (each history read now runs the commits' pass and the
// merges' pass, `runners/historyView.ts`): ~1.5 s a test alone, past vitest's
// 10 s default under a loaded full suite.
vi.setConfig({ testTimeout: 60_000 });

afterAll(cleanupTempDirs);

const OLD = `AKIA${'QWERTYUIOPASDFGH'}`;
const NEW = `AKIA${'ZXCVBNMLKJHGFDSA'}`;
const FILE = 'config/app.js';

function git(dir: string, ...args: string[]): string {
  return execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim();
}

function write(dir: string, body: string): void {
  writeFileSync(join(dir, ...FILE.split('/')), body);
}

function commit(dir: string, body: string, message: string): string {
  write(dir, body);
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', message);
  return git(dir, 'rev-parse', 'HEAD');
}

const body = (key: string, pad = ''): string => `module.exports = {\n  a: 1,\n  key:${pad} "${key}",\n};\n`;

function repo(): { dir: string; base: string } {
  const dir = resolveProjectPath(makeTempDir('secret-values-')).path;
  git(dir, 'init', '-q');
  git(dir, 'config', 'user.email', 't@example.com');
  git(dir, 'config', 'user.name', 'T');
  git(dir, 'config', 'commit.gpgsign', 'false');
  git(dir, 'config', 'core.autocrlf', 'false');
  mkdirSync(join(dir, 'config'));
  return { dir, base: commit(dir, body(OLD), 'base') };
}

/** A gitleaks finding on line 3 of FILE: in history at `sha`, or in the working tree. */
function leak(fingerprint: string, sha: string | null): Finding {
  return {
    fingerprint,
    tool: 'gitleaks',
    rule_id: 'aws-access-token',
    subcategory: 'secret',
    severity: 'high',
    category: 'security',
    title: 'AWS',
    file_path: FILE,
    line_start: 3,
    line_end: 3,
    snippet: sha === null ? 'rule=aws-access-token' : `rule=aws-access-token;commit=${sha}`,
    fix_available: false,
  };
}

async function judged(dir: string, findings: Finding[]): Promise<Finding[]> {
  const all = assignIdentities(findings);
  await rememberSecretValues(dir, all);
  return all;
}

describe('review 10, finding 5: a secret replaced in place is new', () => {
  it('a commit replacing the baselined secret on its line: the new one is new (the old commit still known)', async () => {
    const { dir, base } = repo();
    const baseline = buildBaseline(await judged(dir, [leak('h-old', base)]), null, '2026-01-01');
    const next = commit(dir, body(NEW), 'replace the key');
    const after = await judged(dir, [leak('h-old', base), leak('h-new', next)]);
    expect(newFindings(after, baseline).map((f) => f.fingerprint)).toEqual(['h-new']);
  });

  it('an uncommitted replacement: the working-tree copy is new', async () => {
    const { dir, base } = repo();
    const baseline = buildBaseline(await judged(dir, [leak('h-old', base)]), null, '2026-01-01');
    write(dir, body(NEW));
    const after = await judged(dir, [leak('h-old', base), leak('w-new', null)]);
    expect(newFindings(after, baseline).map((f) => f.fingerprint)).toEqual(['w-new']);
  });

  it('what the tolerance is for still holds: a whitespace commit and an unrelated edit, the same value', async () => {
    const { dir, base } = repo();
    const baseline = buildBaseline(await judged(dir, [leak('h-old', base)]), null, '2026-01-01');
    const spaced = commit(dir, body(OLD, '   '), 'whitespace');
    // An uncommitted edit elsewhere in the file: the files pass sees it too.
    write(dir, `${body(OLD, '   ')}// note\n`);
    const after = await judged(dir, [leak('h-old', base), leak('h-ws', spaced), leak('w-same', null)]);
    expect(newFindings(after, baseline)).toEqual([]);
  });

  it('a 3.3 baseline (keys written without values) still matches the unchanged secret', async () => {
    const { dir, base } = repo();
    const old = buildBaseline(assignIdentities([leak('h-old', base)]), null, '2026-01-01');
    // A squash merge: the same secret, in a commit the baseline never saw.
    git(dir, 'checkout', '-q', '--orphan', 'squashed');
    const squashed = commit(dir, body(OLD), 'squashed');
    expect(newFindings(await judged(dir, [leak('h-squash', squashed)]), old)).toEqual([]);
  });

  it('a value that cannot be read never matches through the tolerant key', async () => {
    const { dir, base } = repo();
    const baseline = buildBaseline(await judged(dir, [leak('h-old', base)]), null, '2026-01-01');
    const gone = 'c'.repeat(40);
    const after = await judged(dir, [leak('h-old', base), leak('h-gone', gone)]);
    expect(secretValueOf(after[1] as Finding)).toBeUndefined();
    expect(newFindings(after, baseline).map((f) => f.fingerprint)).toEqual(['h-gone']);
  });

  it('values are an HMAC of the whitespace-free line, never the secret; nothing read means nothing compared', async () => {
    const { dir, base } = repo();
    const [f] = await judged(dir, [leak('h-old', base)]);
    const value = f === undefined ? undefined : secretValueOf(f);
    expect(value).toMatch(/^[0-9a-f]{64}$/);
    expect(value).not.toContain(OLD);
    expect(readFileSync(join(dir, ...FILE.split('/')), 'utf8')).toContain(OLD);
    expect(secretValuesRead(assignIdentities([leak('x', base)]))).toBe(false);
  });
});

/**
 * Review 11, finding 2: the value is the secret gitleaks matched, cut from the
 * line where its report says (`secretFromLine`) — so a comment appended to the
 * line, or the same value on another line, is the same value. gitleaks counts
 * columns from the newline before a line: exact on the first line of what it
 * scanned as one piece, one late on every other.
 */
describe('secretFromLine: the secret, cut where the redacted report says', () => {
  const entropy = (s: string): number => {
    const counts = new Map<string, number>();
    for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
    let e = 0;
    for (const n of counts.values()) e -= (n / s.length) * Math.log2(n / s.length);
    return Math.fround(e);
  };
  // Its last character occurs twice in it, so the cut one byte to its left
  // (the quote in that character's place) has another entropy.
  const TWICE = `AKIA${'QWERTYUIOPASDFGA'}`;
  const LINE = `const KEY = "${TWICE}"; // note`;
  const at = LINE.indexOf(TWICE);

  it('exact and one column late: the entropy picks the cut', () => {
    const exact = { startColumn: at + 1, endColumn: at + TWICE.length, match: 'REDACTED', entropy: entropy(TWICE) };
    const late = { ...exact, startColumn: at + 2, endColumn: at + TWICE.length + 1 };
    expect(secretFromLine(LINE, exact)).toBe(TWICE);
    expect(secretFromLine(LINE, late)).toBe(TWICE);
    expect(secretFromLine(`${LINE} // and more`, late)).toBe(TWICE);
  });

  it('a redacted match with its context: the context must be on the line', () => {
    const line = `api_key = "${NEW}"`;
    const m = { startColumn: 1, endColumn: line.length, match: 'api_key = "REDACTED"', entropy: entropy(NEW) };
    expect(secretFromLine(line, m)).toBe(NEW);
    expect(secretFromLine(line.replace('api_key', 'api_kez'), m)).toBeNull();
  });

  it('both cuts read as a secret: the fragment decides, and unknown is no cut', () => {
    // A last character that occurs once: the one-left cut (quote first) has the same entropy.
    const key = 'AKIA' + 'BCDEFGHIJKLMNOPQ';
    const line = `k = "${key}";`;
    const start = line.indexOf(key);
    const m = { startColumn: start + 1, endColumn: start + key.length, match: 'REDACTED', entropy: entropy(key) };
    expect(secretFromLine(line, m, true)).toBe(key);
    expect(secretFromLine(line, m, false)).toBe(`"${key.slice(0, -1)}`);
    expect(secretFromLine(line, m)).toBeNull();
  });

  it('a wrong entropy, or a column off the line, is no cut', () => {
    expect(secretFromLine(LINE, { startColumn: at + 1, endColumn: at + TWICE.length, match: "REDACTED", entropy: 0.5 })).toBeNull();
    expect(secretFromLine(LINE, { startColumn: 500, endColumn: 519, match: 'REDACTED' })).toBeNull();
  });
});

describe('hunkStartsByPath: where each hunk of a commit begins, per file it adds to', () => {
  it('a rename with an edit is its new path, with the edited line a hunk start — not a new file whose only start is 1', () => {
    const patch = [
      'diff --git a/config.js b/settings.js',
      'similarity index 80%',
      'rename from config.js',
      'rename to settings.js',
      'index 1111111..2222222 100644',
      '--- a/config.js',
      '+++ b/settings.js',
      '@@ -2 +2 @@ const X = 1;',
      '-const A = 1;',
      '+const A = 1; // c',
      '@@ -5,0 +6,2 @@',
      '+a',
      '+b',
      'diff --git a/gone.js b/gone.js',
      'deleted file mode 100644',
      '--- a/gone.js',
      '+++ /dev/null',
      '@@ -1,2 +0,0 @@',
      '-x',
      '-y',
      'diff --git a/with space.js b/with space.js',
      '--- a/with space.js\t',
      '+++ b/with space.js\t',
      '@@ -3,2 +3,0 @@',
      '-p',
      '-q',
      '@@ -9 +7,3 @@',
      '+r',
    ].join('\n');
    const starts = hunkStartsByPath(patch);
    expect([...(starts.get('settings.js') ?? [])]).toEqual([2, 6]);
    expect(starts.has('config.js')).toBe(false);
    expect(starts.has('gone.js')).toBe(false);
    // A hunk that only removes adds no line: no start.
    expect([...(starts.get('with space.js') ?? [])]).toEqual([7]);
  });

  it('CRLF output reads the same', () => {
    const starts = hunkStartsByPath(['diff --git a/a.js b/a.js', '--- a/a.js', '+++ b/a.js', '@@ -1 +1 @@', '+k', ''].join('\r\n'));
    expect([...(starts.get('a.js') ?? [])]).toEqual([1]);
  });
});

/**
 * 3.20.0, fix round 2 (R2-SEC-02): the dedupes compare a second form, the secret cut from the bytes gitleaks counted —
 * a working-tree file's own bytes, a line's CR where the match took it. One key whose two readings the gate's form
 * reads apart (the whole line on one side) shares that form; the gate's own values stay 3.19.0's. The reports are
 * written as gitleaks 8.30.1 wrote them for these lines (columns one late past a fragment's first line, measured).
 * Every repository isolated: an empty global configuration, no system one, HOME in the row's folder, no inherited GIT_*.
 */
describe('secretValueFormsOf: the form gitleaks counted, for the dedupes', () => {
  /** A generated 32-character token (no provider's shape). */
  const TOKEN = ['Qm7tKx2v', 'N9rB4wL8', 'pZ3hC6jF', '5dG1sYaE'].join('');
  beforeEach(() => {
    const home = makeTempDir('secret-forms-home-');
    const global = join(home, 'global.gitconfig');
    writeFileSync(global, '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  /** `file` committed as `committed` (bytes as given: no attribute), then `onDisk` written over it; the commit. */
  function twoReadings(file: string, committed: Buffer, onDisk: Buffer): { dir: string; sha: string } {
    const dir = resolveProjectPath(makeTempDir('secret-forms-')).path;
    git(dir, 'init', '-q');
    git(dir, 'config', 'user.email', 't@example.com');
    git(dir, 'config', 'user.name', 'T');
    git(dir, 'config', 'commit.gpgsign', 'false');
    git(dir, 'config', 'core.autocrlf', 'false');
    mkdirSync(join(dir, file, '..'), { recursive: true });
    writeFileSync(join(dir, file), committed);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'add');
    writeFileSync(join(dir, file), onDisk);
    return { dir, sha: git(dir, 'rev-parse', 'HEAD') };
  }
  const leakOf = (file: string, sha: string | null): Finding => ({
    fingerprint: `${file}:${sha ?? 'working'}`,
    tool: 'gitleaks',
    rule_id: 'generic-api-key',
    subcategory: 'secret',
    severity: 'high',
    category: 'security',
    title: 'fixture',
    file_path: file,
    line_start: 2,
    line_end: 2,
    snippet: sha === null ? 'rule=generic-api-key' : `rule=generic-api-key;commit=${sha}`,
    fix_available: false,
  });
  /** The two reports of a scan: line 2 of `file`, at the commit and in the working tree, with their columns and match. */
  function reports(file: string, sha: string, history: [number, number, string], working: [number, number, string]): string {
    const dir = makeTempDir('secret-forms-reports-');
    const entry = ([start, end, match]: [number, number, string], commit?: string): Record<string, unknown> => ({
      RuleID: 'generic-api-key',
      File: file,
      StartLine: 2,
      EndLine: 2,
      StartColumn: start,
      EndColumn: end,
      Match: match,
      ...(commit !== undefined ? { Commit: commit } : {}),
    });
    writeFileSync(join(dir, 'secrets-history.json'), JSON.stringify([entry(history, sha)]));
    writeFileSync(join(dir, 'secrets-working-tree.json'), JSON.stringify([entry(working)]));
    return dir;
  }
  const shared = (a: Finding, b: Finding): boolean => secretValueFormsOf(a).some((v) => secretValueFormsOf(b).includes(v));

  it("U-B2 a CRLF checkout, the key unquoted at the line end (the working tree's match took the CR): one form shared, the gate's values apart", async () => {
    const lf = `# app\napi.token=${TOKEN}\nport=1\n`;
    const { dir, sha } = twoReadings('app.properties', Buffer.from(lf), Buffer.from(lf.replace(/\n/g, '\r\n')));
    const rd = reports('app.properties', sha, [2, 43, 'api.token=REDACTED'], [2, 44, 'api.token=REDACTED\r']);
    const h = leakOf('app.properties', sha);
    const w = leakOf('app.properties', null);
    await rememberSecretValues(dir, [h, w], { reportDirs: [rd] });
    expect(shared(h, w)).toBe(true);
    // The gate's own values: 3.19.0's (the working tree's is its whole line) — the gate is not made quieter.
    expect(secretValueOf(w)).toBeDefined();
    expect(secretValueOf(h)).not.toBe(secretValueOf(w));
    // A finding with no report entry has the gate's form alone.
    const other = { ...leakOf('app.properties', null), fingerprint: 'unlocated', line_start: 3, line_end: 3 };
    await rememberSecretValues(dir, [other], { reportDirs: [rd] });
    expect(secretValueFormsOf(other)).toHaveLength(1);
  });

  it('U-B1 a Latin-1 line on disk, an accent before the key (gitleaks counts its bytes, git stores UTF-8): one form shared, the gate\'s values apart', async () => {
    const text = `class Config {\n  /* configura${String.fromCharCode(0xe7, 0xe3)}o */ String apiToken = "${TOKEN}";\n}\n`;
    const { dir, sha } = twoReadings('src/Config.java', Buffer.from(text, 'utf8'), Buffer.from(text, 'latin1'));
    const rd = reports('src/Config.java', sha, [32, 76, 'apiToken = "REDACTED"'], [30, 74, 'apiToken = "REDACTED"']);
    const h = leakOf('src/Config.java', sha);
    const w = leakOf('src/Config.java', null);
    await rememberSecretValues(dir, [h, w], { reportDirs: [rd] });
    expect(shared(h, w)).toBe(true);
    expect(secretValueOf(h)).not.toBe(secretValueOf(w));
  });

  it("U-H a CRLF blob (the history's match took the CR), its LF working copy: shared through the history's form", async () => {
    const lf = `# app\napi.token=${TOKEN}\nport=1\n`;
    const { dir, sha } = twoReadings('app.cfg', Buffer.from(lf.replace(/\n/g, '\r\n')), Buffer.from(lf));
    const rd = reports('app.cfg', sha, [2, 44, 'api.token=REDACTED\r'], [2, 43, 'api.token=REDACTED']);
    const h = leakOf('app.cfg', sha);
    const w = leakOf('app.cfg', null);
    await rememberSecretValues(dir, [h, w], { reportDirs: [rd] });
    expect(shared(h, w)).toBe(true);
    expect(secretValueOf(h)).not.toBe(secretValueOf(w));
  });
});
