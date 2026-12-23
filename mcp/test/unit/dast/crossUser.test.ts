/**
 * `dast/crossUser.ts`: one user reading another's record. Every verdict but
 * `read_by_other` is a way of NOT accusing, so each has its own case here.
 */

import { describe, expect, it } from 'vitest';
import { analyzeCrossUser, crossUserStatus, MAX_OWNER_PATHS, missingSibling, planCrossUser } from '../../../src/dast/crossUser.js';
import type { ProbeResult } from '../../../src/dast/types.js';
import { route } from './helpers.js';

const ORIGIN = 'http://localhost:3000';
const A = { authorization: 'Bearer a' };
const B = { cookie: 'sid=b' };

type Answer = [status: number, body: string, truncated?: true] | 'timeout';
interface Answers {
  owner?: Answer;
  other?: Answer;
  nobody?: Answer;
  missing?: Answer;
}

/** The results of probing `paths`, every path answered alike — or by `at`, one path in its own way. */
function results(paths: readonly string[], same: Answers, at: Record<string, Answers> = {}): ProbeResult[] {
  return planCrossUser(ORIGIN, paths, A, B).requests.map((request) => {
    const a = at[request.path] ?? same;
    const by = { owner: a.owner ?? [200, 'A'], other_user: a.other ?? [404, ''], no_user: a.nobody ?? [401, ''], missing_path: a.missing ?? [404, 'nothing'] };
    const got = by[request.variant as keyof typeof by];
    const [status, body, truncated] = got === 'timeout' ? [null, ''] : got;
    return { request, outcome: got === 'timeout' ? 'timeout' : 'completed', status, headers: {}, body_prefix: body, body_hash: body, ...(truncated ? { truncated } : {}), elapsed_ms: 1, error: null };
  });
}

const verdict = (a: Answers): string | undefined => analyzeCrossUser(results(['/orders/17'], a), []).paths[0]?.verdict;

describe('planCrossUser', () => {
  it('reads each path as its owner, as the other user and as nobody, always by GET, plus the same path with an id that does not exist', () => {
    const { requests, rejected } = planCrossUser(ORIGIN, ['/orders/17', 'orders/17?full=1', '/orders/17'], A, B);
    expect(requests.map((r) => [r.variant, r.path, r.headers])).toEqual([
      ['owner', '/orders/17', { accept: '*/*', ...A }],
      ['other_user', '/orders/17', { accept: '*/*', ...B }],
      ['no_user', '/orders/17', { accept: '*/*' }],
      ['missing_path', '/orders/999999999', { accept: '*/*', ...A }],
      ['owner', '/orders/17?full=1', { accept: '*/*', ...A }],
      ['other_user', '/orders/17?full=1', { accept: '*/*', ...B }],
      ['no_user', '/orders/17?full=1', { accept: '*/*' }],
      ['missing_path', '/orders/999999999?full=1', { accept: '*/*', ...A }],
    ]);
    expect(requests.every((r) => r.method === 'GET' && r.url.startsWith(`${ORIGIN}/`))).toBe(true);
    expect(rejected).toEqual([]);
  });

  it.each([
    ['/orders/17', '/orders/999999999'],
    ['/invoices/7.pdf', '/invoices/999999999.pdf'],
    ['/orders/17/lines?page=2', '/orders/999999999/lines?page=2'],
    ['/orders/17/lines', '/orders/999999999/lines'],
    ['/order?lang=pt&id=17', '/order?lang=pt&id=999999999'],
    ['/order?id=17&at=18&x', '/order?id=17&at=999999999&x'],
    ['/order?id=17&lang=pt', '/order?id=999999999&lang=pt'],
    ['/users/9b2f0c1e-1111-4222-8333-444455556666', '/users/00000000-0000-4000-8000-000000000000'],
    ['/files/a81bc92f.png', '/files/dev-guardian-no-such-path.png'],
    ['/api/v2/me', '/api/v2/dev-guardian-no-such-path'],
    ['/me/', '/dev-guardian-no-such-path/'],
    ['/', '/dev-guardian-no-such-path'],
  ])('asks for a record that does not exist beside %s', (path, sibling) => {
    expect(missingSibling(path)).toBe(sibling);
  });

  it('sends the control of two records of one route once', () => {
    const { requests } = planCrossUser(ORIGIN, ['/orders/17', '/orders/18'], A, B);
    expect(requests.filter((q) => q.variant === 'missing_path').map((q) => q.path)).toEqual(['/orders/999999999']);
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
    ['refused', { other: [410, ''], nobody: [302, ''] }],
    ['not_proven', { other: [401, ''] }],
    ['not_proven', { other: [403, 'A'] }],
    ['not_proven', { other: [429, ''] }],
    ['not_proven', { other: [503, ''] }],
    ['not_proven', { other: [302, ''], nobody: [302, ''] }],
    ['not_proven', { other: [404, ''], nobody: [404, ''] }],
    ['not_proven', { other: [404, ''], nobody: [429, ''] }],
    ['not_proven', { other: [200, 'sign in'], nobody: [200, 'sign in'] }],
    ['read_by_other', { other: [200, 'A'], nobody: [200, 'sign in'] }],
    ['open_to_all', { other: [200, 'A'], nobody: [200, 'A'] }],
    ['open_to_all', { other: [200, 'B'], nobody: [200, 'A'] }],
    ['too_large', { owner: [200, 'A', true], other: [200, 'A', true] }],
    ['too_large', { other: [200, 'A', true] }],
    ['refused', { owner: [200, 'A', true] }],
    ['different_body', { other: [200, 'B'] }],
    ['control_failed', { owner: [401, ''], other: [401, ''] }],
    ['control_failed', { owner: [204, ''], other: [204, ''] }],
    ...['', ' ', '[]', '{}', 'null', '""', '{"data":[],"total":0,"page":1}', '{"data":{"orders":[]},"error":""}'].map((body): [string, Answers] => ['control_failed', { owner: [200, body], other: [200, body] }]),
    ...['{"id":17,"total":30}', '{"totals":[3,5]}', '[{}]', '{"data":[],"of":"Ana"}', '17'].map((body): [string, Answers] => ['read_by_other', { owner: [200, body], other: [200, body] }]),
    ['control_failed', { owner: [200, 'app shell'], other: [200, 'app shell'], missing: [200, 'app shell'] }],
    ['no_answer', { owner: 'timeout', other: [200, 'A'] }],
    ['no_answer', { other: 'timeout' }],
    ['no_answer', { other: [200, 'A'], nobody: 'timeout' }],
    ['read_by_other', { other: [200, 'A'], missing: 'timeout' }],
    ['read_by_other', { other: [200, 'A'], missing: [404, 'A'] }],
  ] as Array<[string, Answers]>)('is %s for %j', (expected, answers) => {
    expect(verdict(answers)).toBe(expected);
    const { findings } = analyzeCrossUser(results(['/orders/17'], answers), []);
    expect(findings).toHaveLength(expected === 'read_by_other' ? 1 : 0);
  });

  it('takes a 403 as a refusal once another path shows that the second user is signed in', () => {
    const paths = ['/orders/17', '/me'];
    const verdicts = (me: Answers) => analyzeCrossUser(results(paths, { other: [403, ''] }, { '/me': me }), []).paths.map((p) => p.verdict);
    expect(verdicts({ other: [200, 'B'] })).toEqual(['refused', 'different_body']);
    // The usual check of a token: 401 to none, 403 to an expired one, on every path.
    expect(verdicts({ other: [403, ''] })).toEqual(['not_proven', 'not_proven']);
    // A page that asks nobody to sign in shows nothing about the second user.
    expect(verdicts({ other: [200, 'B'], nobody: [200, 'C'] })).toEqual(['not_proven', 'different_body']);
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
  it('is ok only when some path was decided, refused or read', () => {
    expect(status(false, 0)).toBe('needs_credentials');
    expect(status(true, 0)).toBe('no_candidate');
    expect(status(true, 4, 'control_failed', 'no_answer')).toBe('no_candidate');
    expect(status(true, 4, 'no_answer')).toBe('target_error');
    for (const v of ['refused', 'read_by_other']) expect(status(true, 4, 'control_failed', v)).toBe('ok');
    for (const v of ['different_body', 'not_proven', 'open_to_all', 'too_large']) expect(status(true, 4, 'no_answer', v)).toBe('no_candidate');
  });
});
