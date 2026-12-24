/**
 * dev-spec-driven's `.state.json` against the REAL gitleaks
 * (`runners/specStateHashes.ts`, 3.28.0): the content hash of a file whose
 * path says `auth` or `api`, and the time after it, are no finding — in a
 * commit, for a project at the repository's root or below it, and in a scope
 * that names the file (the other passes leave `.specs/` out). Everything else
 * on those lines, and in that file, still is.
 *
 * The values are generated: no credential-shaped literal in this file.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { runGitleaksScan, type SecretScanScope } from '../../src/runners/gitleaksScan.js';
import { gitleaksParser } from '../../src/runners/scannerParsers/gitleaks.js';
import { withoutSpecStateHashes } from '../../src/runners/specStateHashes.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

afterAll(cleanupTempDirs);
vi.setConfig({ testTimeout: 120_000 });
const GITLEAKS = await isInstalled('gitleaks');

it.runIf(process.env['GUARDIAN_REQUIRE_GITLEAKS'] === '1')('GUARDIAN_REQUIRE_GITLEAKS=1 — gitleaks must be on PATH', () => {
  expect(GITLEAKS).toBe(true);
});

const sha1 = (seed: string): string => createHash('sha1').update(seed).digest('hex');
/** 32 characters gitleaks' generic rule takes for a key, and no sha1. */
const secret = (seed: string): string => createHash('sha256').update(seed).digest('base64url').slice(0, 32);

const HASHES = [
  '{',
  '  "ticks": { "1": {',
  '    "file": "src/api/auth.service.ts",',
  '    "lastTickAt": "2026-12-20T10:11:12.123Z"',
  '  } },',
  '  "finished": { "files": {',
  `    "src/api/auth.service.ts": "${sha1('a')}",`,
  `    "src/lib/api.ts": "${sha1('b')}",`,
  `    "e2e/refresh-tokens.mjs": "${sha1('c')}"`,
  '  } }',
  '}',
];
/** Line 7 holds a key under a path; line 8 a sha1 under a name that is no path. */
const KEYS = HASHES.map((l, i) => (i === 6 ? `    "src/api/auth.service.ts": "${secret('d')}",` : i === 7 ? `    "api_key": "${sha1('e')}",` : l));

function put(dir: string, file: string, lines: readonly string[]): void {
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), `${lines.join('\n')}\n`);
}
const git = (dir: string, ...args: string[]): void => {
  execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: 'ignore' });
};

/** Every finding of a scan, `<file>:<line>`, sorted; and how many gitleaks itself gave. */
async function scan(projectPath: string, scope: SecretScanScope = { kind: 'project' }): Promise<{ kept: string[]; raw: number }> {
  const r = await runGitleaksScan({ projectPath, reportDir: makeTempDir('spec-state-reports-'), scope, env: process.env, signal: new AbortController().signal });
  expect(r.tools_run.filter((t) => t.status === 'failed')).toEqual([]);
  const kept = r.parser_inputs.flatMap((e) => e.parser.parse(e.input, { project_path: projectPath }).findings);
  const raw = r.parser_inputs.flatMap((e) => gitleaksParser.parse(e.input, { project_path: projectPath }).findings);
  return { kept: kept.map((f) => `${String(f.file_path)}:${String(f.line_start)}`).sort(), raw: raw.length };
}

describe.skipIf(!GITLEAKS)('dev-spec-driven\'s content hashes are no secret; a key among them is (real gitleaks)', () => {
  it('in commits, for the repository and for a project below its root', async () => {
    const root = resolveProjectPath(makeTempDir('spec-state-')).path;
    git(root, 'init', '-q', '-b', 'main');
    put(root, 'web/.specs/login/.state.json', HASHES);
    put(root, 'web/.specs/archive/old/.state.json', KEYS);
    put(root, 'web/other.json', HASHES);
    git(root, 'add', '-A');
    git(root, 'commit', '-q', '-m', 'x');
    for (const at of ['', 'web/']) {
      const { kept, raw } = await scan(join(root, at));
      const file = at === '' ? 'web/' : '';
      // Another file's own hashes stay reported, and gitleaks did report the four left out.
      expect(kept).toEqual([`${file}.specs/archive/old/.state.json:7`, `${file}.specs/archive/old/.state.json:8`, ...[7, 8, 9].map((n) => `${file}other.json:${String(n)}`)]);
      expect(raw).toBe(kept.length + 4);
    }
  });

  it('in a scope that names the file', async () => {
    const root = resolveProjectPath(makeTempDir('spec-state-scope-')).path;
    git(root, 'init', '-q', '-b', 'main');
    const files = ['.specs/login/.state.json', '.specs/pay/.state.json'];
    put(root, files[0] ?? '', HASHES);
    put(root, files[1] ?? '', KEYS);
    expect((await scan(root, { kind: 'scoped', history: null, files, scopeFiles: files })).kept).toEqual(['.specs/pay/.state.json:7', '.specs/pay/.state.json:8']);
  });
});

describe('withoutSpecStateHashes, by itself', () => {
  const finding = (over: Record<string, unknown> = {}) =>
    ({ tool: 'gitleaks', rule_id: 'generic-api-key', severity: 'high', category: 'security', title: 't', fingerprint: 'f', file_path: '.specs/a/.state.json', line_start: 7, line_end: 7, snippet: 'rule=generic-api-key', ...over }) as never;

  it('keeps another rule\'s finding, one it cannot read back, and one of a file that is not the state', () => {
    const root = makeTempDir('spec-state-unit-');
    put(root, '.specs/a/.state.json', HASHES);
    put(root, 'specs/a/.state.json', HASHES);
    expect(withoutSpecStateHashes([finding()], root)).toEqual([]);
    const kept = [
      finding({ rule_id: 'aws-access-token' }),
      finding({ file_path: 'specs/a/.state.json' }),
      finding({ file_path: '.specs/gone/.state.json' }),
      finding({ line_start: 6, line_end: 7 }),
      finding({ line_start: 99, line_end: 99 }),
      finding({ line_start: undefined }),
      finding({ snippet: 'rule=generic-api-key;commit=0123456789abcdef0123456789abcdef01234567' }),
    ];
    expect(withoutSpecStateHashes(kept, root)).toEqual(kept);
    expect(withoutSpecStateHashes([finding()], undefined)).toHaveLength(1);
  });
});
