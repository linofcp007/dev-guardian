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
 * receives, where a visitor does not, is A's record. A different body is not
 * judged: it may be B's own view of the page, or a page with a token that
 * changes every time. It is reported for the reader to open, never as a
 * finding.
 *
 * Without a control a clean answer means nothing and a match accuses the
 * wrong thing, so each side has its own:
 *   - A must get a 2xx that holds something. Two empty answers are always
 *     equal, and show no record.
 *   - A's answer must not be what the server gives for the same path with an
 *     id that does not exist. A page drawn in the browser is the same for
 *     every id.
 *   - A visitor must not get those bytes too: that is a public page, or a
 *     credential the server ignores.
 *   - **B's refusal counts only when B is known to be signed in.** An expired
 *     token, a rate limit and an error all look like a refusal, and "refused"
 *     is the one verdict that reads as safe.
 */

import { PARAM_SYNTAX } from '../surface/specDiff.js';
import type { RouteRecord } from '../types.js';
import { buildFinding, type DastFinding } from './analyze.js';
import { buildProbeUrl } from './plan.js';
import type { CheckStatus, ProbeRequest, ProbeResult, ProbeVariant } from './types.js';

/** Enough to cover the record types of an application; a list, not a crawl. */
export const MAX_OWNER_PATHS = 20;

/**
 *   - `read_by_other`   B got A's record, and a visitor did not: a finding.
 *   - `refused`         B, seen as signed in, got 403, 404 or 410. What it should be.
 *   - `not_proven`      B got no record, and nothing shows that the server knew B.
 *   - `different_body`  B got a 2xx with other bytes: not judged, open it.
 *   - `open_to_all`     A visitor gets A's bytes too: a public page, or a credential the server ignores.
 *   - `control_failed`  A did not get it, got an empty answer, or got what an id that does not exist gets.
 *   - `too_large`       The answer was cut before its end, so its bytes were not compared.
 *   - `no_answer`       One of the three requests was not answered.
 */
type CrossUserVerdict =
  | 'read_by_other'
  | 'refused'
  | 'not_proven'
  | 'different_body'
  | 'open_to_all'
  | 'control_failed'
  | 'too_large'
  | 'no_answer';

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

const MISSING_ID = '999999999';
const MISSING_UUID = '00000000-0000-4000-8000-000000000000';
const MISSING_NAME = 'dev-guardian-no-such-path';
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** The value that stands where `value` was: the same kind of id, its extension kept, of nothing that exists. */
function missingValue(value: string): string {
  const [, name = value, extension = ''] = /^(.+?)(\.[a-z]\w{0,7})?$/i.exec(value) ?? [];
  if (/^\d+$/.test(name)) return MISSING_ID + extension;
  return (UUID.test(name) ? MISSING_UUID : MISSING_NAME) + extension;
}

/** A value that names one record, not a page of the application: a number, a uuid, or a code with a digit in it. */
const looksLikeId = (value: string): boolean => /^\d+(?:\.[a-z]\w{0,7})?$/i.test(value) || (value.length >= 6 && /\d/.test(value));

/**
 * The same path, asking for a record that does not exist: the last id in the
 * path (`/orders/17/lines`), else the last one in the query, else the last
 * segment as it is.
 */
export function missingSibling(path: string): string {
  const at = path.indexOf('?');
  const segments = (at < 0 ? path : path.slice(0, at)).split('/');
  const query = at < 0 ? '' : path.slice(at);
  const id = segments.map(looksLikeId).lastIndexOf(true);
  if (id < 0) {
    let found = false;
    const pairs = query.split('&').reverse().map((pair) => {
      const value = pair.slice(pair.indexOf('=') + 1);
      if (found || !pair.includes('=') || !looksLikeId(value)) return pair;
      found = true;
      return pair.slice(0, pair.indexOf('=') + 1) + missingValue(value);
    });
    if (found) return segments.join('/') + pairs.reverse().join('&');
  }
  const target = id >= 0 ? id : Math.max(segments.map((s) => s !== '').lastIndexOf(true), 1);
  segments[target] = missingValue(segments[target] ?? '');
  return segments.join('/') + query;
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
    ].filter((r): r is ProbeRequest => r !== null);
    const control = read(origin, missingSibling(three[0]?.path ?? path), 'missing_path', owner);
    if (three.length < 3 || control === null) {
      rejected.push(path);
      continue;
    }
    requests.push(...three);
    if (!requests.some((r) => r.id === control.id)) requests.push(control);
  }
  return { requests, rejected };
}

const is2xx = (r: ProbeResult): boolean => r.status !== null && r.status >= 200 && r.status < 300;
const isGone = (r: ProbeResult): boolean => r.status === 404 || r.status === 410;
const sameBytes = (a: ProbeResult, b: ProbeResult): boolean => is2xx(b) && a.body_hash === b.body_hash;

/** Nothing in it that could be anyone's: no text, or a JSON answer whose lists are empty and which holds no word. */
function isEmpty(body: string): boolean {
  const text = body.trim();
  if (text === '') return true;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return false;
  }
  if (value === null || typeof value !== 'object') return value === null || value === '';
  let lists = 0;
  const holds = (v: unknown): boolean => {
    if (typeof v === 'string') return v !== '';
    if (Array.isArray(v)) lists += 1;
    return v !== null && typeof v === 'object' && Object.values(v).some(holds);
  };
  return !holds(value) && (lists > 0 ? !hasItem(value) : Object.keys(value).length === 0);
}

/** A list with something in it, anywhere: `{"totals":[3,5]}` is somebody's. */
function hasItem(value: unknown): boolean {
  if (value === null || typeof value !== 'object') return false;
  return (Array.isArray(value) && value.length > 0) || Object.values(value).some(hasItem);
}

/**
 * Did the server know B on this path? Where it asks a visitor to sign in, B
 * got the page, or was told that there is nothing there. A 403 is not enough:
 * the usual check of a token answers 401 to none and 403 to an expired one.
 */
function knewTheOther(other: ProbeResult | undefined, nobody: ProbeResult | undefined): boolean {
  if (other?.outcome !== 'completed' || nobody?.outcome !== 'completed' || nobody.status === null) return false;
  const asksToSignIn = nobody.status === 401 || nobody.status === 403 || (nobody.status >= 300 && nobody.status < 400);
  return asksToSignIn && (is2xx(other) || isGone(other));
}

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
  const owners = results.filter((r) => r.request.variant === 'owner');
  const signedIn = owners.some(({ request: { path } }) => knewTheOther(by('other_user', path), by('no_user', path)));
  const findings: DastFinding[] = [];
  const paths: CrossUserPath[] = [];
  // Two records of one route are one flaw: `/orders/1` and `/orders/2`.
  const reported = new Set<string>();

  for (const owner of owners) {
    const path = owner.request.path;
    const other = by('other_user', path);
    const verdict = judge({ owner, other, nobody: by('no_user', path), missing: by('missing_path', missingSibling(path)), signedIn });
    paths.push({ path, verdict });
    if (verdict !== 'read_by_other' || other === undefined) continue;

    const route = routeOf(path, routes);
    const finding = buildFinding({
      check: 'cross_user_access',
      severity: 'high',
      title: 'One user can read another user\'s record',
      message:
        `GET ${path} belongs to the first user, and the second user ` +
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

function judge(r: {
  owner: ProbeResult;
  other: ProbeResult | undefined;
  nobody: ProbeResult | undefined;
  missing: ProbeResult | undefined;
  signedIn: boolean;
}): CrossUserVerdict {
  const { owner, other, nobody, missing } = r;
  if (owner.outcome !== 'completed') return 'no_answer';
  if (!is2xx(owner) || isEmpty(owner.body_prefix)) return 'control_failed';
  if (other?.outcome !== 'completed' || nobody?.outcome !== 'completed') return 'no_answer';
  if (!is2xx(other)) return r.signedIn && (other.status === 403 || isGone(other)) ? 'refused' : 'not_proven';
  if (owner.truncated === true || other.truncated === true) return 'too_large';
  if (missing?.outcome === 'completed' && sameBytes(owner, missing)) return 'control_failed';
  if (sameBytes(owner, nobody)) return 'open_to_all';
  if (sameBytes(owner, other)) return 'read_by_other';
  return sameBytes(other, nobody) ? 'not_proven' : 'different_body';
}

/**
 * `ok` needs one path that was decided, refused or read: a run in which no
 * path was tested nothing, and must not read as "no such flaw". It is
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
  if (input.paths.some((p) => p.verdict === 'refused' || p.verdict === 'read_by_other')) return 'ok';
  return input.paths.every((p) => p.verdict === 'no_answer') ? 'target_error' : 'no_candidate';
}
