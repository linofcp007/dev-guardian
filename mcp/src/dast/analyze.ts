/**
 * Turn probe results into findings. Pure — no I/O, no clock, no randomness.
 *
 * Severity is a property of the check, not of the response: an auth-required
 * route served anonymously is critical whether it returned 200 or 206.
 *
 * Every check here is written to under-report rather than over-report. A DAST
 * finding is an accusation about a running system; a fabricated one costs the
 * reader more than a missed one, and the two previous features in this
 * sub-project were spent removing values that had acquired the appearance of
 * being known.
 */

import { computeFingerprint } from '../fingerprint/findingFingerprint.js';
import type { Finding, RouteRecord, Severity } from '../types.js';
import { CORS_PROBE_ORIGIN, REDIRECT_PROBE_PARAMS, REDIRECT_PROBE_TARGET, substituteParams } from './plan.js';
import type { DastCheck, PlanOutcome, ProbeRequest, ProbeResult } from './types.js';

export interface AnalyzeInput {
  plan: PlanOutcome;
  /**
   * The WHOLE route inventory from the surface snapshot — every route the
   * static extractor and any spec import produced, including the ones the
   * safety envelope refused to probe.
   *
   * Deliberately not the same array as `plan.routes`, which holds only the
   * routes that SURVIVED the envelope (`plan.ts` `continue`s on
   * `method_envelope` before `kept.push`). Under the default read-only
   * envelope every POST/PUT/PATCH/DELETE route a project has written down is
   * missing from `plan.routes` — so any check asking "does the inventory know
   * about this?" must read THIS field, or it accuses the user of routes their
   * own inventory contains and that the same scan just read.
   *
   * `route_index` on a `ProbeRequest` indexes `plan.routes` and nothing else.
   * This array is never a substitute for it: only `knownMethodsForPath`
   * consumes it.
   */
  inventoryRoutes: readonly RouteRecord[];
  results: readonly ProbeResult[];
  origin: string;
  /** From the surface snapshot's spec diff: paths the code has and no spec documents. */
  shadowPaths: ReadonlySet<string>;
  /** Paths a spec declares and the code does not implement. */
  deadDocPaths: ReadonlySet<string>;
  hasCredentials: boolean;
}

export interface DastFinding extends Finding {
  check: DastCheck;
  evidence_id: string;
}

/**
 * The canonical `rule_id` shape for every DAST finding. Shared by
 * `dastFingerprint` and `buildFinding` so the string stored on the `Finding`
 * and the one fed to the hash can never drift apart.
 *
 * Exported for `rateLimitFinding.ts`, the one check whose finding is built
 * outside this module (its burst runs outside the main probe plan). Building
 * that `rule_id` from a second copy of this format string is precisely the
 * drift this function exists to prevent.
 */
export function dastRuleId(check: DastCheck, method: string, path: string): string {
  return `${check}:${method}:${path}`;
}

/**
 * Fingerprint for a DAST finding. Stable over (check, method, path, file) —
 * the design of record — and deliberately excludes the HTTP status and response
 * body: a fixed app restarting and flipping 500 -> 200 must not spawn a "new"
 * finding, and surviving exactly that is this function's whole job.
 *
 * `line_start` is deliberately excluded too, even though the route it comes
 * from always has one (see `buildFinding`, which still puts it on the
 * `Finding` for display). Hashing it in means inserting one blank line above
 * a route registration — no behaviour change at all — makes every finding on
 * that route look brand new on the next scan. That destroys the diffability
 * the fingerprint exists to provide, the same reason the status code is
 * excluded. Do not "improve" this by adding it back in.
 */
export function dastFingerprint(
  check: DastCheck,
  method: string,
  path: string,
  file?: string,
): string {
  const fp: Parameters<typeof computeFingerprint>[0] = {
    tool: 'dast',
    rule_id: dastRuleId(check, method, path),
  };
  if (file !== undefined) fp.file_path = file;
  return computeFingerprint(fp);
}

/**
 * The canonical `rule_id` shape for a finding whose identity is the origin
 * itself — no method, no path, because an origin-level fact has neither.
 * Shared by `originFingerprint` and `buildFinding` for the same reason
 * `dastRuleId` is: the string on the `Finding` and the one fed to the hash
 * must never drift apart.
 */
function originRuleId(check: DastCheck, origin: string, parts: readonly string[] = []): string {
  return [check, origin, ...parts].join(':');
}

/**
 * Fingerprint for an origin-scoped finding. `security_headers` is the first
 * consumer: which of a scan's completed probes ends up first in `results`
 * (and so gets attached to the finding for `evidence_id`) is a race in a
 * live scan, not a property of the target — a per-request timeout means the
 * literal first request can complete on one run and time out on the next,
 * promoting a different request with nothing about the target having
 * changed. Hashing that request's method or path into this fingerprint the
 * way `dastFingerprint` does for a route-scoped finding would make the SAME
 * "this origin never returns header Y" fact fingerprint differently run to
 * run — silently breaking `diff_scans` / `regression_alert` / `set_baseline`
 * / `suppress_finding`, all of which key on this value. So this hashes only
 * `(check, origin)` and nothing else, deliberately excluding both method and
 * path — the same discipline `dastFingerprint` applies to status and
 * `line_start`, for the same reason.
 *
 * A side effect worth keeping deliberately: for `security_headers`, which
 * passes no `parts`, no per-header detail is hashed either — so an origin
 * going from "2 headers missing" to "1 missing" between scans still reads as
 * the same evolving finding rather than a new one each time, the right
 * behaviour for a coarse, origin-wide signal.
 *
 * `parts` exists for the second consumer, the version banner, whose scope is
 * origin-wide but which is NOT one fact per origin: an origin can genuinely
 * serve two banners (two backends behind one load balancer), and those are
 * two findings that must survive as two. So it hashes
 * `(check, origin, header, value)`. Bare `(check, origin)` would collapse
 * them into one identity; anything derived from the winning probe's method or
 * path would reintroduce exactly the race this function exists to remove.
 * Whatever goes in `parts` must therefore be a property of the OBSERVED FACT,
 * never of the request that happened to observe it first.
 */
function originFingerprint(
  check: DastCheck,
  origin: string,
  parts: readonly string[] = [],
): string {
  return computeFingerprint({ tool: 'dast', rule_id: originRuleId(check, origin, parts) });
}

interface BuildFindingArgs {
  check: DastCheck;
  severity: Severity;
  title: string;
  message: string;
  route: RouteRecord | undefined;
  request: ProbeRequest;
  /**
   * Present only for a finding whose identity is the origin itself, not any
   * one route or request: routes `fingerprint`/`rule_id` through
   * `originFingerprint`/`originRuleId` instead of the (method, path) pair
   * otherwise derived from `request`. `evidence_id` is unaffected by this —
   * it always names the real request that happened to produce this finding
   * instance, which is deliberately allowed to float even when the identity
   * must not (see `originFingerprint`'s doc comment).
   */
  origin?: string;
  /**
   * Extra identity components for an origin-scoped finding, hashed after
   * `origin`. Only meaningful alongside `origin`. Every element must be a
   * property of the observed FACT (a header name and its value, say), never
   * of the request that happened to observe it — see `originFingerprint`.
   */
  identityParts?: readonly string[];
}

/**
 * Every check funnels its finding through here so `evidence_id`, `rule_id`
 * and the fingerprint are always built the same way. `evidence_id` identifies
 * the probe request/response pair that produced the finding: it is exactly
 * the request's own `id`, never a counter or anything random, so it stays
 * deterministic across runs.
 */
export function buildFinding(args: BuildFindingArgs): DastFinding {
  const { check, severity, title, message, route, request, origin, identityParts } = args;
  const path = route?.path_resolved ?? request.path;
  const finding: DastFinding = {
    fingerprint: origin === undefined
      ? dastFingerprint(check, request.method, path, route?.file)
      : originFingerprint(check, origin, identityParts),
    tool: 'dast',
    rule_id: origin === undefined
      ? dastRuleId(check, request.method, path)
      : originRuleId(check, origin, identityParts),
    severity,
    category: 'security',
    subcategory: check,
    title,
    message,
    fix_available: false,
    check,
    evidence_id: request.id,
  };
  if (route !== undefined) {
    finding.file_path = route.file;
    finding.line_start = route.line;
  }
  return finding;
}

function routeFor(
  routes: readonly RouteRecord[],
  routeIndex: number | null,
): RouteRecord | undefined {
  return routeIndex === null ? undefined : routes[routeIndex];
}

/**
 * A route the inventory marked `auth_hint: 'required'` answering an anonymous
 * request with 2xx is a confirmed authentication bypass — the strongest
 * finding this tool can produce. `'unknown'` never fires: most routes carry no
 * declared auth requirement at all, and treating silence as a requirement
 * would light up every public homepage in existence.
 */
function checkAnonymousExposure(input: AnalyzeInput, findings: DastFinding[]): void {
  for (const r of input.results) {
    if (r.request.variant !== 'anonymous' || r.outcome !== 'completed' || r.status === null) continue;
    if (r.status < 200 || r.status >= 300) continue;
    const route = routeFor(input.plan.routes, r.request.route_index);
    if (route === undefined || route.auth_hint !== 'required') continue;

    findings.push(buildFinding({
      check: 'anonymous_exposure',
      // 'high', not 'critical': auth_hint 'required' can be INHERITED from a
      // document-level OpenAPI `security` default, not just declared on the
      // operation (see `authHint` in surface/specImport.ts). A genuinely
      // public route whose author forgot `security: []` inherits 'required'
      // and would otherwise be reported as a critical auth bypass on a
      // homepage — severity inflation, which is over-reporting by another
      // name.
      severity: 'high',
      title: 'Auth-required route served anonymously',
      message:
        `${r.request.method} ${route.path_resolved} is marked auth_hint: 'required' in the ` +
        `route inventory but returned ${r.status} to a request carrying no credentials.`,
      route,
      request: r.request,
    }));
  }
}

/** Shared tail of `checkReachability`'s two branches. */
function reachabilityFinding(
  route: RouteRecord,
  r: ProbeResult,
  severity: Severity,
  title: string,
  message: string,
): DastFinding {
  return buildFinding({ check: 'reachability', severity, title, message, route, request: r.request });
}

/**
 * Confirms what the static spec diff could only suspect. A 404 on a
 * synthetic-parameter path is ambiguous ("no such route" vs "no such record")
 * and must never produce a verdict either way — see `plan.ts#substituteParams`,
 * which is where `synthetic_params` comes from.
 */
function checkReachability(input: AnalyzeInput, findings: DastFinding[]): void {
  for (const r of input.results) {
    if (r.request.variant !== 'anonymous' || r.outcome !== 'completed' || r.status === null) continue;
    const route = routeFor(input.plan.routes, r.request.route_index);
    if (route === undefined) continue;

    const live = r.status !== 404;
    if (!live && r.request.synthetic_params) continue;

    if (route.provenance === 'code' && live && input.shadowPaths.has(route.path_resolved)) {
      findings.push(reachabilityFinding(route, r, 'medium', 'Confirmed shadow endpoint',
        `${r.request.method} ${route.path_resolved} is undocumented in any spec but the ` +
        `running server answers it (status ${r.status}).`));
    } else if (route.provenance === 'spec' && input.deadDocPaths.has(route.path_resolved)) {
      if (live) {
        findings.push(reachabilityFinding(route, r, 'info', 'Extractor coverage gap',
          `${r.request.method} ${route.path_resolved} is documented and answers ` +
          `(status ${r.status}), but the static extractor found no implementing code route — ` +
          `a tooling gap, not dead documentation.`));
      } else {
        findings.push(reachabilityFinding(route, r, 'medium', 'Confirmed dead documentation',
          `${r.request.method} ${route.path_resolved} is documented but the running server ` +
          `returns 404.`));
      }
    }
  }
}

/**
 * Broken authorization confirmed without needing a spec at all: if the
 * response to the same request is byte-identical with and without a
 * credential, the credential is not being checked. Equality only, never a
 * similarity score — timestamps and CSRF tokens make near-duplicates cheap to
 * produce, and that noise must cost a missed finding, never a fabricated one.
 *
 * Equality alone is NOT enough to call this `high`, though — a byte-identical
 * response is exactly what every public route (`/health`, `/`, `/docs`) gives
 * too, and firing `high` unconditionally accused every one of them of a
 * broken auth check that was never there. `high` requires one of two things
 * FIRST:
 *   - the route is KNOWN to require auth (`auth_hint: 'required'` — from a
 *     spec `security` declaration or a code auth hint), independent of any
 *     other evidence; or
 *   - the SAME credential is proven to change some OTHER route's response
 *     somewhere in this scan (`credentialProvenLive` below) — proof the
 *     credential is live and the server does distinguish requests carrying
 *     it, which is what makes THIS route's silence meaningful rather than
 *     "this whole app doesn't gate on auth" or "the credential is invalid".
 * Neither present: still reported (an identical response is still worth a
 * look), but capped at `info` — the same accusation a genuinely public route
 * deserves and no more.
 */
function checkDifferentialAuthz(input: AnalyzeInput, findings: DastFinding[]): void {
  if (!input.hasCredentials) return;
  const anonByKey = new Map<string, ProbeResult>();
  const authedByKey = new Map<string, ProbeResult>();
  for (const r of input.results) {
    if (r.request.variant === 'anonymous') anonByKey.set(`${r.request.method} ${r.request.path}`, r);
    if (r.request.variant === 'authenticated') authedByKey.set(`${r.request.method} ${r.request.path}`, r);
  }

  // Computed once for the whole scan, not per finding: a route that is
  // itself the byte-identical pair below can never also be the evidence for
  // "some OTHER route differs" (by definition its own anon/authed pair does
  // NOT differ), so nothing here double-counts a route against itself.
  const credentialProvenLive = [...authedByKey.entries()].some(([key, authed]) => {
    if (authed.outcome !== 'completed' || authed.status === null) return false;
    const anon = anonByKey.get(key);
    if (anon === undefined || anon.outcome !== 'completed' || anon.status === null) return false;
    return anon.status !== authed.status || anon.body_hash !== authed.body_hash;
  });

  for (const authed of input.results) {
    if (authed.request.variant !== 'authenticated' || authed.outcome !== 'completed') continue;
    const anon = anonByKey.get(`${authed.request.method} ${authed.request.path}`);
    if (anon === undefined || anon.outcome !== 'completed' || anon.status === null) continue;
    if (anon.status < 200 || anon.status >= 300) continue;
    if (anon.status !== authed.status || anon.body_hash !== authed.body_hash) continue;

    const route = routeFor(input.plan.routes, anon.request.route_index);
    const authKnownRequired = route?.auth_hint === 'required';
    const severity: Severity = authKnownRequired || credentialProvenLive ? 'high' : 'info';

    findings.push(buildFinding({
      check: 'differential_authz',
      severity,
      title: severity === 'high'
        ? 'Anonymous response matches the authenticated response'
        : 'Anonymous response matches the authenticated response on a route with no known auth requirement',
      message:
        `${anon.request.method} ${anon.request.path} returns a byte-identical response ` +
        `(status ${anon.status}) with and without credentials.` +
        (severity === 'high'
          ? authKnownRequired
            ? ' This route is documented or marked as requiring authentication.'
            : ' The same credential visibly changes the response on another route in this scan, ' +
              'so it is live and this silence is meaningful.'
          : ' Neither the route inventory nor any other route in this scan shows this credential ' +
            'is checked, so this may simply be a public route.'),
      route,
      request: anon.request,
    }));
  }
}

/**
 * The one CORS shape that matters: a browser only exposes a credentialed
 * response to a page on another origin when the server BOTH reflects that
 * origin (or wildcards it) AND opts in to credentials. Either alone is inert,
 * so both are required — reflecting an origin with no credentials flag is the
 * ordinary, safe way to serve a public API. Matching against `CORS_PROBE_ORIGIN`
 * specifically (never any non-wildcard value the server happens to return) is
 * what makes "reflected" provable: a fixed real domain the server always
 * returns could be a legitimate trusted-partner allowlist, not a reflection.
 */
function checkCors(input: AnalyzeInput, findings: DastFinding[]): void {
  for (const r of input.results) {
    if (r.request.variant !== 'cors' || r.outcome !== 'completed') continue;
    const allowOrigin = r.headers['access-control-allow-origin'];
    const allowCreds = r.headers['access-control-allow-credentials'];
    if (allowOrigin === undefined || allowCreds?.toLowerCase() !== 'true') continue;
    const wildcard = allowOrigin === '*';
    if (!wildcard && allowOrigin !== CORS_PROBE_ORIGIN) continue;

    const route = routeFor(input.plan.routes, r.request.route_index);
    findings.push(buildFinding({
      check: 'cors',
      severity: 'critical',
      title: wildcard
        ? 'CORS allows any origin alongside credentials'
        : 'CORS reflects the request origin alongside credentials',
      message:
        `Access-Control-Allow-Origin: ${allowOrigin} combined with ` +
        `Access-Control-Allow-Credentials: true lets a page on any origin read this response ` +
        `with the caller's credentials attached.`,
      route,
      request: r.request,
    }));
  }
}

/**
 * Only the redirect probe can show an OPEN redirect: it offers
 * `REDIRECT_PROBE_TARGET` in the usual redirect parameters (`plan.ts`), and
 * a `Location` on that host proves the destination is taken from the
 * request. Any other off-origin `Location` — an http→https upgrade, a www
 * canonicalisation, an SSO login — is a fixed redirect no attacker chose,
 * and read as "open redirect" every one of them was a medium finding
 * (review of 3.6, finding 6). `Location` is resolved against the request
 * URL first (a protocol-relative `//host/x` included); an unparseable one is
 * evidence of nothing. Manual redirects (`probe.ts` never follows one) are
 * what makes this observable at all.
 */
function checkOpenRedirect(input: AnalyzeInput, findings: DastFinding[]): void {
  const probeHost = new URL(REDIRECT_PROBE_TARGET).hostname;
  for (const r of input.results) {
    if (r.request.variant !== 'redirect' || r.outcome !== 'completed' || r.status === null) continue;
    if (r.status < 300 || r.status >= 400) continue;
    const location = r.headers['location'];
    if (location === undefined || location.trim() === '') continue;

    let resolved: URL;
    try {
      resolved = new URL(location, r.request.url);
    } catch {
      continue;
    }
    if (resolved.hostname !== probeHost) continue;

    const route = routeFor(input.plan.routes, r.request.route_index);
    findings.push(buildFinding({
      check: 'open_redirect',
      severity: 'medium',
      title: 'Redirect destination is taken from the request',
      message:
        `${r.status} on ${r.request.path} redirects to ${resolved.origin}, the destination the probe ` +
        `offered in a redirect parameter (${REDIRECT_PROBE_PARAMS.slice(0, 4).join(', ')}, …) — taken from ` +
        'the request, so a link to this route can send its visitor anywhere.',
      route,
      request: r.request,
    }));
  }
}

/**
 * `null` means an `ANY` route already covers this path — an `ANY` route means
 * the server was already known to answer any verb, so nothing `Allow` says is
 * news. Otherwise the union of concrete methods the inventory declares for
 * the path, computed through the same `substituteParams` the planner used, so
 * `/users/1` matches an inventory entry at `/users/{id}`.
 *
 * `routes` here is `AnalyzeInput.inventoryRoutes` — the FULL inventory, never
 * `plan.routes`. The `path_partial` guard below is only meaningful for that
 * full set: partials are dropped at `plan.ts` before `kept.push`, so the
 * guard can never hold for `plan.routes`. Its presence is the tell that this
 * function was always meant to read the whole inventory, and the same route
 * set `normalizeNuclei.ts#matchRoute` — documented as doing the same
 * comparison — is already handed.
 */
function knownMethodsForPath(routes: readonly RouteRecord[], path: string): Set<string> | null {
  const known = new Set<string>();
  for (const route of routes) {
    if (route.path_partial) continue;
    if (substituteParams(route.path_resolved).path !== path) continue;
    if (route.method === 'ANY') return null;
    known.add(route.method);
  }
  return known;
}

/**
 * `OPTIONS` is never news: nearly every HTTP server answers some form of it,
 * so its presence in `Allow` reveals nothing the inventory didn't already
 * imply. `HEAD` is news only when `GET` is NOT already known — HTTP defines
 * `HEAD` as `GET` without a body, and mainstream frameworks (Express, Flask,
 * ...) wire it up automatically for any GET route, with no separate
 * registration for the static extractor to ever have seen. Skipping this
 * carve-out would fire `method_surface` on nearly every GET route in
 * existence — the exact over-reporting this file's checks all exist to
 * avoid. Do not "fix" it back out.
 */
function isImpliedMethod(method: string, known: ReadonlySet<string>): boolean {
  return method === 'OPTIONS' || (method === 'HEAD' && known.has('GET'));
}

/**
 * The server admits a verb the static extractor never saw. Deduped per path:
 * the same `Allow` fact can surface on more than one probe to the same
 * resource, and repeating it would bury every other finding in the report.
 */
function checkMethodSurface(input: AnalyzeInput, findings: DastFinding[]): void {
  const reported = new Set<string>();
  for (const r of input.results) {
    if (r.request.variant !== 'anonymous' || r.outcome !== 'completed') continue;
    const allow = r.headers['allow'];
    if (allow === undefined || allow.trim() === '' || reported.has(r.request.path)) continue;

    // The FULL inventory, never `plan.routes` — see `AnalyzeInput`.
    const known = knownMethodsForPath(input.inventoryRoutes, r.request.path);
    if (known === null) continue;
    // A Set, not an array: a server is free to repeat a verb in `Allow`, and
    // an un-deduped `extra.join(', ')` renders "DELETE, DELETE" — one
    // discovery reported as though it were two.
    const extra = [...new Set(
      allow.split(',').map((m) => m.trim().toUpperCase())
        .filter((m) => m !== '' && !known.has(m) && !isImpliedMethod(m, known)),
    )];
    if (extra.length === 0) continue;
    reported.add(r.request.path);

    const route = routeFor(input.plan.routes, r.request.route_index);
    findings.push(buildFinding({
      check: 'method_surface',
      severity: 'medium',
      title: 'Server answers an undocumented HTTP method',
      message:
        `Allow on ${r.request.path} advertises ${extra.join(', ')}, absent from the extracted ` +
        `route inventory.`,
      route,
      request: r.request,
    }));
  }
}

export function analyzeRoutes(input: AnalyzeInput): DastFinding[] {
  const findings: DastFinding[] = [];
  checkAnonymousExposure(input, findings);
  checkReachability(input, findings);
  checkDifferentialAuthz(input, findings);
  checkCors(input, findings);
  checkMethodSurface(input, findings);
  checkOpenRedirect(input, findings);
  return findings;
}

/**
 * Headers expected on every response. HSTS is deliberately not in this
 * baseline — see `expectedSecurityHeaders` — because it only means anything
 * on a connection that is already TLS. `frame-ancestors` from the design
 * of record's check table is represented here as the `X-Frame-Options` header: the
 * concrete, single-header signal for clickjacking defence, rather than
 * parsing the (already separately-required) CSP value for a directive.
 */
const BASELINE_SECURITY_HEADERS = [
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
] as const;

const HSTS_HEADER = 'strict-transport-security';

/** HSTS joins the baseline only when the origin can act on it. */
function expectedSecurityHeaders(origin: string): string[] {
  const expected: string[] = [...BASELINE_SECURITY_HEADERS];
  if (origin.startsWith('https:')) expected.push(HSTS_HEADER);
  return expected;
}

/**
 * One finding per origin, never per route. The wrong implementation loops
 * over every probed route and emits an identical "missing CSP" finding per
 * route, so a 300-route scan buries every other finding under near-duplicate
 * copies of this one. A header counts as present the moment ANY completed
 * response carries it — a single handler (e.g. a 404 page) that forgets to
 * set it is not evidence the origin never sets it; only a header absent from
 * every completed response earns the finding.
 *
 * Nothing is concluded when every probe failed to complete: a timeout or a
 * cancelled probe carries no headers, and "no evidence" must never render as
 * "confirmed missing".
 */
function checkSecurityHeaders(input: AnalyzeInput, findings: DastFinding[]): void {
  const completed = input.results.filter((r) => r.outcome === 'completed' && r.status !== null);
  const first = completed[0];
  if (first === undefined) return;

  const expected = expectedSecurityHeaders(input.origin);
  const present = new Set<string>();
  for (const r of completed) {
    for (const header of expected) {
      if (r.headers[header] !== undefined) present.add(header);
    }
  }
  const missing = expected.filter((h) => !present.has(h));
  if (missing.length === 0) return;

  findings.push(buildFinding({
    check: 'security_headers',
    // Per the design of record: severity is a property of the check,
    // and a missing security header is explicitly called out as low there —
    // unlike a confirmed auth bypass, a missing header is a hardening gap,
    // not proof anything has actually been exploited.
    severity: 'low',
    title: 'Missing security headers',
    message:
      `${input.origin} did not return ${missing.join(', ')} on any of ${completed.length} ` +
      `completed response(s) observed during this scan.`,
    route: undefined,
    request: first.request,
    // This finding's identity is the origin, not whichever request happened
    // to be `completed[0]` — see `originFingerprint`'s doc comment for why
    // that distinction matters here specifically.
    origin: input.origin,
  }));
}

/**
 * Stack-trace signatures, anchored per language family — never the bare word
 * "error". The false positive this exists to avoid is ordinary user-facing
 * prose ("An error occurred, please try again"), which contains that word
 * and nothing else a real trace produces. Each pattern instead requires a
 * shape only a genuine trace has: a language-specific frame marker, a
 * filesystem path, or a driver-specific error code.
 */
const STACK_TRACE_SIGNATURES: readonly RegExp[] = [
  /Traceback \(most recent call last\)/, // Python
  /\n\tat [\w.$]+\(/, // Java: "\n\tat com.example.Main.run("
  /\n {4}at .*\(.*:\d+:\d+\)/, // Node: "\n    at fn (file:line:col)"
  /\/\S+ on line \d+/, // PHP: a filesystem path immediately before "on line N"
  /SQLSTATE\[/, // PDO / SQL driver errors
];

const VERSION_BANNER_HEADERS = ['server', 'x-powered-by'] as const;
const VERSION_SUBSTRING = /\d+\.\d+/;

/**
 * A `Server` / `X-Powered-By` value only counts once it names a version: a
 * bare `nginx` says which product answered, not which patch level, and that
 * gap — knowing the product versus knowing what to patch — is exactly what
 * this check must not blur.
 */
function versionBanner(headers: Record<string, string>): { header: string; value: string } | null {
  for (const header of VERSION_BANNER_HEADERS) {
    const value = headers[header];
    if (value !== undefined && VERSION_SUBSTRING.test(value)) return { header, value };
  }
  return null;
}

/**
 * The stack-trace branch of `checkInfoDisclosure`. Route-scoped on purpose:
 * a trace belongs to the handler that threw it, so `file_path` / `line_start`
 * and a (method, path)-derived fingerprint are all correct here. The banner
 * branch deliberately does NOT share this — it is origin-scoped and builds
 * its own finding; see the comment at its call site.
 */
function infoDisclosureFinding(
  route: RouteRecord | undefined,
  request: ProbeRequest,
  title: string,
  message: string,
): DastFinding {
  return buildFinding({ check: 'info_disclosure', severity: 'low', title, message, route, request });
}

/**
 * Two independent leaks, held to different granularities on purpose.
 *
 * A stack trace is reported per occurrence, never deduped: a trace on `/a`
 * and one on `/b` are different evidence (different code paths, potentially
 * different leaked file paths or line numbers), unlike a missing security
 * header, which is the identical fact repeated at every route. Collapsing
 * these to one finding would hide which route is actually at fault.
 *
 * A version banner is the opposite case, which is why `reportedBanners`
 * exists: `Server` / `X-Powered-By` is normally stamped by one global
 * middleware layer, so the exact same header/value pair shows up on every
 * route an app serves — an Express default on 300 probed routes is 300
 * byte-identical response headers, not 300 discoveries. Deduping by the
 * (header, value) pair keeps a *second, distinct* banner (a second backend
 * behind the same origin, say) its own finding, while collapsing the
 * "N routes = N duplicates" case `security_headers` was already written to
 * avoid — reusing the exact `reported`-Set idiom `checkMethodSurface` above
 * already applies to `Allow`, for the same reason.
 *
 * Because that scope is origin-wide, so is the banner finding's IDENTITY:
 * `(check, origin, header, value)`, with no route attached. Deduping globally
 * while identifying by whichever route won the race is the inconsistency this
 * once shipped with — the finding pointed at a source line that never set the
 * header, and its fingerprint moved when a different probe won on a later
 * run.
 *
 * The whole loop is `variant === 'anonymous'` only, matching every
 * route-scoped sibling. `plan.ts` sends a `cors` GET to every kept path (and
 * an `authenticated` twin when a credential exists) on top of the route's own
 * anonymous request, so an unfiltered loop reports one leak two or three
 * times, with identical fingerprints.
 */
function checkInfoDisclosure(input: AnalyzeInput, findings: DastFinding[]): void {
  const reportedBanners = new Set<string>();
  for (const r of input.results) {
    // Anonymous only, exactly like the four route-scoped siblings. Without
    // this, `plan.ts`'s unconditional `cors` GET at every kept path means any
    // GET route leaking a trace produces TWO findings with a byte-identical
    // fingerprint — three with credentials, which add an `authenticated`
    // variant on top. `INSERT OR IGNORE` absorbs the duplicate row in SQLite,
    // so the visible damage is in the returned `payload.findings` and in
    // `findings_count_by_severity`, both of which are built before any
    // database round-trip.
    //
    // The cost is real and deliberate: a trace visible ONLY under
    // credentials is now missed. Under-reporting is the direction this file
    // errs in — see the module header.
    if (r.request.variant !== 'anonymous') continue;
    if (r.outcome !== 'completed' || r.status === null) continue;
    const route = routeFor(input.plan.routes, r.request.route_index);

    if (STACK_TRACE_SIGNATURES.some((re) => re.test(r.body_prefix))) {
      findings.push(infoDisclosureFinding(route, r.request, 'Stack trace disclosed in response body',
        `${r.request.method} ${r.request.path} returned a stack trace in its response body ` +
        `(status ${r.status}).`));
    }

    const banner = versionBanner(r.headers);
    if (banner !== null) {
      const key = `${banner.header}:${banner.value}`;
      if (!reportedBanners.has(key)) {
        reportedBanners.add(key);
        // Origin-scoped identity, and NO route attribution — the banner comes
        // from one global middleware layer, so whichever probe won the race to
        // observe it first neither set the header nor owns the fact. Building
        // this through the route-scoped path (as it once did) pointed the
        // reader at a source line that does not set the header, and rotated
        // the fingerprint whenever a different probe won on a later run. The
        // `(header, value)` pair rides in `identityParts` so two banners from
        // two backends behind one origin stay two findings.
        findings.push(buildFinding({
          check: 'info_disclosure',
          severity: 'low',
          title: 'Version banner disclosed in response headers',
          message:
            `${input.origin} discloses ${banner.header}: ${banner.value} in its response ` +
            `headers, naming the exact version an attacker would look up advisories for.`,
          route: undefined,
          // Still the real request that observed it: `evidence_id` names the
          // exchange the evidence file holds, and is deliberately allowed to
          // float even when the identity above must not.
          request: r.request,
          origin: input.origin,
          identityParts: [banner.header, banner.value],
        }));
      }
    }
  }
}

export function analyzeOrigin(input: AnalyzeInput): DastFinding[] {
  const findings: DastFinding[] = [];
  checkSecurityHeaders(input, findings);
  checkInfoDisclosure(input, findings);
  return findings;
}
