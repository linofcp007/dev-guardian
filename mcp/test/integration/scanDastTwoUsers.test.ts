/**
 * `scan_dast`'s two-user test, end to end against a server that answers in
 * the ways a real one does: a page drawn in the browser, a login page with
 * status 200, an expired token, a rate limit. Each of them once read as
 * "refused" or as a leak; what must hold is that a clean verdict is never
 * given where nothing was proved, and that each gap is said in words.
 */

import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import type { PluginContext } from '../../src/context.js';
import { GuardianDatabase as Database } from '../../src/storage/db.js';
import { Storage } from '../../src/storage/index.js';
import { runMigrations } from '../../src/storage/migrations/runner.js';
import { TOOLS } from '../../src/tools/index.js';
import '../../src/tools/scanDast.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

const SHELL = '<!doctype html><title>Shop</title><div id="root"></div>';
const BIG = 'x'.repeat(300 * 1024);
const ANA = 'Bearer ana-token-123';
const BRUNO = 'Cookie: sid=bruno%3A77-session';

/** Status and body of `path` for a user; null is a visitor. */
function answer(path: string, user: string | null): [number, string] {
  const signedIn = (body: string): [number, string] => (user === null ? [401, 'sign in'] : [200, body]);
  const only = (status: number): [number, string] => (user === 'ana' ? [200, '{"owner":"ana"}'] : [status, 'no']);
  switch (path) {
    case '/page/17': return [200, SHELL];
    case '/page/999999999': return [200, SHELL];
    case '/account': return [200, user === null ? 'sign in' : `<p>${user}</p>`];
    case '/api/leak/1': return signedIn('{"owner":"ana","card":"4111"}');
    case '/api/echo/1': return signedIn('{"seen":"bruno:77-session"}');
    case '/api/kept/1': return user === null ? [401, ''] : only(403);
    case '/api/list/1': return signedIn('{"data":[],"total":0}');
    case '/api/limited/1': return only(429);
    case '/api/broken/1': return only(503);
    case '/api/public/1': return [200, '{"name":"chair"}'];
    case '/api/big/1': return signedIn(BIG);
    case '/me': return signedIn(`{"me":"${user}"}`);
    default: return [404, 'not found'];
  }
}

let server: Server;
let origin = '';
let ctx: PluginContext;
let project = '';

beforeAll(async () => {
  server = createServer((req, res) => {
    const user = req.headers.authorization === ANA ? 'ana' : req.headers.cookie === 'sid=bruno%3A77-session' ? 'bruno' : null;
    const [status, body] = answer(req.url ?? '', user);
    res.writeHead(status, { 'content-type': 'text/plain' });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  cleanupTempDirs();
});

beforeEach(() => {
  const db = new Database(':memory:');
  runMigrations(db);
  ctx = {
    storage: new Storage(db),
    shell: null,
    scriptsDir: join(process.cwd(), '..', 'scripts'),
    progressNotifier: { notify: async () => {} } as unknown as PluginContext['progressNotifier'],
  };
  project = makeTempDir('dast-two-users-');
  ctx.storage.surface.insert({
    project_path: project,
    tree_hash: 'h',
    snapshot: { routes: [], env_vars: [], ports: [], webhooks: [], coverage: [], tools_run: [], missing_tools: [], spec_files: [], spec_diff: null, imports: [] },
  });
});

afterEach(() => vi.unstubAllEnvs());

interface Outcome {
  status: string;
  verdicts: Record<string, string>;
  leaks: string[];
  warnings: string;
  text: string;
}

async function scan(paths: string[], first = ANA, second = BRUNO): Promise<Outcome> {
  vi.stubEnv('GUARDIAN_TEST_TWO_A', first);
  vi.stubEnv('GUARDIAN_TEST_TWO_B', second);
  const tool = TOOLS.find((t) => t.name === 'scan_dast');
  const r = (await tool?.handler(
    { project_path: project, base_url: origin, auth_header_env: 'GUARDIAN_TEST_TWO_A', second_auth_header_env: 'GUARDIAN_TEST_TWO_B', owner_paths: paths },
    ctx,
  )) as unknown as { summary: { checks: Record<string, string>; cross_user: Array<{ path: string; verdict: string }> }; findings: Array<{ subcategory: string; message: string }>; warnings: string[] };
  return {
    status: r.summary.checks['cross_user_access'] ?? '',
    verdicts: Object.fromEntries(r.summary.cross_user.map((p) => [p.path, p.verdict])),
    leaks: r.findings.filter((f) => f.subcategory === 'cross_user_access').map((f) => f.message),
    warnings: r.warnings.join('\n'),
    text: JSON.stringify(r),
  };
}

it('finds the record another user reads, and proves the refusal of the one kept', async () => {
  const r = await scan(['/api/leak/1', '/api/kept/1', '/me']);
  expect(r.verdicts).toEqual({ '/api/leak/1': 'read_by_other', '/api/kept/1': 'refused', '/me': 'different_body' });
  expect(r.leaks).toHaveLength(1);
  expect(r.leaks[0]).toContain('/api/leak/1');
  expect(r.status).toBe('ok');
});

it('accuses nobody of a page drawn in the browser, a public one, an empty list or one too large to compare', async () => {
  const r = await scan(['/page/17', '/api/public/1', '/api/list/1', '/api/big/1']);
  expect(r.verdicts).toEqual({ '/page/17': 'control_failed', '/api/public/1': 'open_to_all', '/api/list/1': 'control_failed', '/api/big/1': 'too_large' });
  expect(r.leaks).toEqual([]);
  expect(r.status).toBe('no_candidate');
  expect(r.warnings).toMatch(/could not read \/page\/17, \/api\/list\/1 .*nothing was proved/);
  expect(r.warnings).toMatch(/no credentials gets the first user's answer at \/api\/public\/1/);
  expect(r.warnings).toMatch(/answer at \/api\/big\/1 is too large to compare/);
});

it('takes no refusal for proof while nothing shows that the second user is signed in', async () => {
  const limited = await scan(['/api/limited/1', '/api/broken/1']);
  expect(limited.verdicts).toEqual({ '/api/limited/1': 'not_proven', '/api/broken/1': 'not_proven' });
  const expired = await scan(['/api/leak/1', '/api/kept/1', '/me', '/account'], ANA, 'Bearer expired');
  expect(Object.values(expired.verdicts)).toEqual(['not_proven', 'not_proven', 'not_proven', 'not_proven']);
  expect([limited.status, expired.status]).toEqual(['no_candidate', 'no_candidate']);
  expect(expired.warnings).toMatch(/nothing shows that the server knew who they were.*such as \/me/);
  // Both expired: a login page answered with 200 is the same page for all three.
  expect((await scan(['/account'], 'Bearer old', 'Bearer older')).verdicts).toEqual({ '/account': 'open_to_all' });
});

it('hands back neither credential, nor the session an application echoes decoded', async () => {
  const r = await scan(['/api/echo/1', '/me']);
  expect(r.leaks).toHaveLength(1);
  for (const secret of ['ana-token-123', 'bruno%3A77', 'bruno:77']) expect(r.text).not.toContain(secret);
});
