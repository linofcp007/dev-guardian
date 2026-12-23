/**
 * `dast/crossUser.ts`: one user reading another's record. Every verdict but
 * `read_by_other` is a way of NOT accusing, so each has its own case here.
 */

import { describe, expect, it } from 'vitest';
import { analyzeCrossUser, crossUserStatus, MAX_OWNER_PATHS, planCrossUser } from '../../../src/dast/crossUser.js';
import type { ProbeResult } from '../../../src/dast/types.js';
import { route } from './helpers.js';

const ORIGIN = 'http://localhost:3000';
const A = { authorization: 'Bearer a' };
const B = { cookie: 'sid=b' };

interface Answers {
  owner?: [number, string] | 'timeout';
  other?: [number, string] | 'timeout';
  nobody?: [number, string];
  missing?: [number, string];
}

/** The results of probing `paths`, every path answered alike. */
function results(paths: readonly string[], a: Answers): ProbeResult[] {
  const by = { owner: a.owner ?? [200, 'A'], other_user: a.other ?? [404, ''], no_user: a.nobody ?? [401, ''], missing_path: a.missing ?? [404, 'nothing'] };
  return planCrossUser(ORIGIN, paths, A, B).requests.map((request) => {
    const got = by[request.variant as keyof typeof by];
    const [status, body] = got === 'timeout' ? [null, ''] : got;
    return { request, outcome: got === 'timeout' ? 'timeout' : 'completed', status, headers: {}, body_prefix: body, body_hash: body, elapsed_ms: 1, error: null };
  });
}

const verdict = (a: Answers): string | undefined => analyzeCrossUser(results(['/orders/17'], a), []).paths[0]?.verdict;

describe('planCrossUser', () => {
  it('reads each path as its owner, as the other user and as nobody, always by GET, plus one control', () => {
    const { requests, rejected } = planCrossUser(ORIGIN, ['/orders/17', 'orders/17?full=1', '/orders/17'], A, B);
    expect(requests.map((r) => [r.variant, r.path, r.headers])).toEqual([
      ['owner', '/orders/17', { accept: '*/*', ...A }],
      ['other_user', '/orders/17', { accept: '*/*', ...B }],
      ['no_user', '/orders/17', { accept: '*/*' }],
      ['owner', '/orders/17?full=1', { accept: '*/*', ...A }],
      ['other_user', '/orders/17?full=1', { accept: '*/*', ...B }],
      ['no_user', '/orders/17?full=1', { accept: '*/*' }],
      ['missing_path', '/dev-guardian-no-such-path', { accept: '*/*', ...A }],
    ]);
    expect(requests.every((r) => r.method === 'GET' && r.url.startsWith(`${ORIGIN}/`))).toBe(true);
    expect(rejected).toEqual([]);
  });

  it('never sends a credential off the origin, and says which paths it left out', () => {
    const off = planCrossUser(ORIGIN, ['//evil.example/x'], A, B);
    expect(off).toEqual({ requests: [], rejected: ['//evil.example/x'] });
    const many = Array.from({ length: MAX_OWNER_PATHS + 2 }, (_, i) => `/orders/${i}`);
    expect(planCrossUser(ORIGIN, many, A, B).rejected).toEqual(many.slice(-2));
  });
});

describe('analyzeCrossUser', () => {
  it.each([
    ['read_by_other', { other: [200, 'A'] }],
    ['refused', { other: [404, ''] }],
    ['refused', { other: [403, 'A'] }],
    ['refused', { other: [302, ''] }],
    ['different_body', { other: [200, 'B'] }],
    ['control_failed', { owner: [401, ''], other: [401, ''] }],
    ['control_failed', { owner: [204, ''], other: [204, ''] }],
    ['control_failed', { owner: [200, ''], other: [200, ''] }],
    ['control_failed', { owner: [200, 'app shell'], other: [200, 'app shell'], missing: [200, 'app shell'] }],
    ['no_answer', { owner: 'timeout', other: [200, 'A'] }],
    ['no_answer', { other: 'timeout' }],
  ] as Array<[string, Answers]>)('is %s for %j', (expected, answers) => {
    expect(verdict(answers)).toBe(expected);
    const { findings } = analyzeCrossUser(results(['/orders/17'], answers), []);
    expect(findings).toHaveLength(expected === 'read_by_other' ? 1 : 0);
  });

  it('says so when the record needs no login at all', () => {
    const leak = (nobody: [number, string]) => analyzeCrossUser(results(['/orders/17'], { other: [200, 'A'], nobody }), []).findings[0]?.title;
    expect(leak([401, ''])).toBe("One user can read another user's record");
    expect(leak([200, 'login page'])).toBe("One user can read another user's record");
    expect(leak([200, 'A'])).toBe("A user's record is served to anyone");
  });

  it('points at the code of the route, the literal one before the one with a parameter', () => {
    const routes = [
      route({ path_resolved: '/orders/:id', file: 'orders.ts', line: 3 }),
      route({ path_resolved: 'orders/latest/', file: 'latest.ts', line: 4 }),
      route({ path_resolved: '/orders/:id', method: 'DELETE', file: 'delete.ts', line: 5 }),
      route({ path_resolved: '/orders/{id}/lines', file: 'lines.ts', line: 6 }),
      route({ path_resolved: '/<path>', path_partial: true, file: 'partial.ts', line: 7 }),
    ];
    const fileOf = (path: string) => analyzeCrossUser(results([path], { other: [200, 'A'] }), routes).findings[0]?.file_path;
    expect(fileOf('/orders/17?full=1')).toBe('orders.ts');
    expect(fileOf('/orders/latest')).toBe('latest.ts');
    expect(fileOf('/orders/17/lines')).toBe('lines.ts');
    expect(fileOf('/invoices/17')).toBeUndefined();
  });

  it('is one finding for two records of one route, and the same finding whichever the record', () => {
    const routes = [route({ path_resolved: '/orders/:id' })];
    const two = analyzeCrossUser(results(['/orders/17', '/orders/18'], { other: [200, 'A'] }), routes);
    expect(two.paths.map((p) => p.verdict)).toEqual(['read_by_other', 'read_by_other']);
    expect(two.findings).toHaveLength(1);
    const other = analyzeCrossUser(results(['/orders/99'], { other: [200, 'A'] }), routes);
    expect(other.findings[0]?.fingerprint).toBe(two.findings[0]?.fingerprint);
  });
});

describe('crossUserStatus', () => {
  const status = (hasBothUsers: boolean, planned: number, ...verdicts: string[]) =>
    crossUserStatus({ hasBothUsers, planned, paths: verdicts.map((v) => ({ path: '/x', verdict: v as never })) });
  it('is ok only when some path reached a verdict', () => {
    expect(status(false, 0)).toBe('needs_credentials');
    expect(status(true, 0)).toBe('no_candidate');
    expect(status(true, 4, 'control_failed', 'no_answer')).toBe('no_candidate');
    expect(status(true, 4, 'no_answer')).toBe('target_error');
    for (const v of ['refused', 'read_by_other', 'different_body']) expect(status(true, 4, 'control_failed', v)).toBe('ok');
  });
});
