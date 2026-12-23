/**
 * Can one user read another user's record? The most common flaw of an API,
 * and the one no scanner of code confirms: whether a comparison is missing is
 * only visible with two accounts.
 *
 * The caller names the paths (`owner_paths`) that belong to user A — only
 * they can know it — and gives two credentials. Each path is read as A, as B
 * and with no credential at all, always by GET.
 *
 * **What counts as proof is the same bytes.** B receiving exactly what A
 * receives is A's record. A different body is not judged: it may be B's own
 * view of the page, or a page with a token that changes every time. It is
 * reported as `different_body` for the reader to open, never as a finding.
 *
 * Two controls come first, because without them a clean answer means nothing
 * and a match accuses the wrong thing:
 *   - A must get a 2xx with a body. If A cannot read the path, B's refusal
 *     proves nothing; two empty answers are always equal, and show no record.
 *   - A's answer must not be what the server gives for a path that does not
 *     exist. A single-page application answers everything with the same page.
 */

import { PARAM_SYNTAX } from '../surface/specDiff.js';
import type { RouteRecord } from '../types.js';
import { buildFinding, type DastFinding } from './analyze.js';
import { buildProbeUrl } from './plan.js';
import type { CheckStatus, ProbeRequest, ProbeResult, ProbeVariant } from './types.js';

/** Enough to cover the record types of an application; a list, not a crawl. */
export const MAX_OWNER_PATHS = 20;

/** A path no application serves, for the second control. */
const NO_SUCH_PATH = '/dev-guardian-no-such-path';

/**
 *   - `read_by_other`   B got A's record: a finding.
 *   - `refused`         B got 401, 403, 404 or another non-2xx. What it should be.
 *   - `different_body`  B got a 2xx with other bytes: not judged, open it.
 *   - `control_failed`  A did not get it, got an empty answer, or got what a
 *     missing path gets.
 *   - `no_answer`       A or B's request was not answered.
 */
type CrossUserVerdict = 'read_by_other' | 'refused' | 'different_body' | 'control_failed' | 'no_answer';

export interface CrossUserPath {
  path: string;
  verdict: CrossUserVerdict;
}

interface CrossUserPlan {
  requests: ProbeRequest[];
  /** Paths that were not used, for the warning. */
  rejected: string[];
}

function read(origin: string, path: string, variant: ProbeVariant, headers: Record<string, string>): ProbeRequest | null {
  const built = buildProbeUrl(origin, path);
  if (!built.ok) return null;
  return {
    id: `${variant} GET ${built.path}`,
    method: 'GET',
    path: built.path,
    url: built.url,
    headers: { accept: '*/*', ...headers },
    variant,
    synthetic_params: false,
    route_index: null,
  };
}

export function planCrossUser(
  origin: string,
  ownerPaths: readonly string[],
  owner: Record<string, string>,
  other: Record<string, string>,
): CrossUserPlan {
  const requests: ProbeRequest[] = [];
  const rejected: string[] = [];
  const paths = [...new Set(ownerPaths)];
  rejected.push(...paths.slice(MAX_OWNER_PATHS));
  for (const path of paths.slice(0, MAX_OWNER_PATHS)) {
    const three = [
      read(origin, path, 'owner', owner),
      read(origin, path, 'other_user', other),
      read(origin, path, 'no_user', {}),
    ];
    if (three.some((r) => r === null)) rejected.push(path);
    else requests.push(...three.filter((r): r is ProbeRequest => r !== null));
  }
  const control = read(origin, NO_SUCH_PATH, 'missing_path', owner);
  if (requests.length > 0 && control !== null) requests.push(control);
  return { requests, rejected };
}

const is2xx = (r: ProbeResult): boolean => r.status !== null && r.status >= 200 && r.status < 300;

/**
 * The inventory route `path` belongs to, so the finding names the code to
 * open. A literal route wins over one with a parameter, as a router does.
 */
function routeOf(path: string, routes: readonly RouteRecord[]): RouteRecord | undefined {
  const wanted = (path.split('?')[0] ?? '').replace(/\/+$/, '').split('/');
  let best: RouteRecord | undefined;
  let bestParams = Number.POSITIVE_INFINITY;
  for (const route of routes) {
    if (route.path_partial || (route.method !== 'GET' && route.method !== 'ANY')) continue;
    const parts = `/${route.path_resolved.replace(/^\/+|\/+$/g, '')}`.split('/');
    if (parts.length !== wanted.length) continue;
    const isParam = parts.map((part) => PARAM_SYNTAX.some((re) => new RegExp(re.source).test(part)));
    if (!parts.every((part, i) => isParam[i] === true || part === wanted[i])) continue;
    const params = isParam.filter(Boolean).length;
    if (params < bestParams) {
      best = route;
      bestParams = params;
    }
  }
  return best;
}

export function analyzeCrossUser(
  results: readonly ProbeResult[],
  routes: readonly RouteRecord[],
): { findings: DastFinding[]; paths: CrossUserPath[] } {
  const by = (variant: ProbeVariant, path: string): ProbeResult | undefined =>
    results.find((r) => r.request.variant === variant && r.request.path === path);
  const missing = by('missing_path', NO_SUCH_PATH);
  const findings: DastFinding[] = [];
  const paths: CrossUserPath[] = [];
  // Two records of one route are one flaw: `/orders/1` and `/orders/2`.
  const reported = new Set<string>();

  for (const owner of results) {
    if (owner.request.variant !== 'owner') continue;
    const path = owner.request.path;
    const other = by('other_user', path);
    const verdict = judge(owner, other, missing);
    paths.push({ path, verdict });
    if (verdict !== 'read_by_other' || other === undefined) continue;

    const nobody = by('no_user', path);
    const open = nobody !== undefined && nobody.outcome === 'completed' && is2xx(nobody) && nobody.body_hash === owner.body_hash;
    const route = routeOf(path, routes);
    const finding = buildFinding({
      check: 'cross_user_access',
      severity: 'high',
      title: open ? 'A user\'s record is served to anyone' : 'One user can read another user\'s record',
      message:
        `GET ${path} belongs to the first user, and ${open ? 'the second user and a request with no credentials both' : 'the second user'} ` +
        `received exactly the same ${owner.status} answer (CWE-639). Being signed in is not being the owner: put the owner ` +
        'in the query (where id = … and user_id = the signed-in user) and answer 404 when nothing matches. Then look for ' +
        'every other route that reads a record by the id of the request.',
      route,
      request: other.request,
    });
    if (reported.has(finding.fingerprint)) continue;
    reported.add(finding.fingerprint);
    findings.push(finding);
  }
  return { findings, paths };
}

function judge(owner: ProbeResult, other: ProbeResult | undefined, missing: ProbeResult | undefined): CrossUserVerdict {
  if (owner.outcome !== 'completed') return 'no_answer';
  if (!is2xx(owner) || owner.body_prefix === '') return 'control_failed';
  if (missing?.outcome === 'completed' && missing.body_hash === owner.body_hash) return 'control_failed';
  if (other === undefined || other.outcome !== 'completed') return 'no_answer';
  if (!is2xx(other)) return 'refused';
  return other.body_hash === owner.body_hash ? 'read_by_other' : 'different_body';
}

/**
 * `ok` needs at least one path that reached a verdict: a run in which every
 * control failed tested nothing, and must not read as "no such flaw". It is
 * `no_candidate`, not `target_error`: the target answered, and what it said is
 * that these paths prove nothing.
 */
export function crossUserStatus(input: {
  hasBothUsers: boolean;
  planned: number;
  paths: readonly CrossUserPath[];
}): CheckStatus {
  if (!input.hasBothUsers) return 'needs_credentials';
  if (input.planned === 0) return 'no_candidate';
  if (input.paths.some((p) => p.verdict !== 'control_failed' && p.verdict !== 'no_answer')) return 'ok';
  return input.paths.some((p) => p.verdict === 'control_failed') ? 'no_candidate' : 'target_error';
}
