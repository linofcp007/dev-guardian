/**
 * Did we SEE a check of who is asking, at this route? Pure: source text in,
 * one answer per route out.
 *
 * `auth_hint` stays `unknown` for every route read from code, on purpose: a
 * registration cannot prove that a route is protected or public. But a list
 * of forty routes with `unknown` on each is no help to the person deciding
 * which to look at first. This says what a reader would see on opening the
 * file, and never more:
 *
 *   - `on_route`         a guard in the decorators, the arguments or the body
 *                        of this route (`@login_required`, `requireAuth`,
 *                        `req.user`, `[Authorize]`);
 *   - `in_file`          none there, but the file puts one on the router, the
 *                        class or the group the route is in;
 *   - `declared_public`  the code says it is open (`[AllowAnonymous]`,
 *                        `permitAll`, `__return_true`);
 *   - `handler_elsewhere` the route only names its handler (`path('x/', views.x)`,
 *                        `[BookController::class, 'show']`): the function is in
 *                        a file this did not read, so there is nothing to say;
 *   - `not_seen`         none of these, and the handler is right there. **Not seen is not missing**: the guard
 *                        can be where the router is mounted, in a gateway, or
 *                        in a helper with a name we do not know.
 *
 * And `on_route` is not a pass either: that somebody is signed in does not
 * say the record is theirs. `scan_dast` with two users proves that.
 *
 * Reads by indentation, not with a parser: nine languages, and the question
 * is what a person sees. Comments are cut first — "no auth here" is not a
 * guard.
 */

import type { RouteRecord } from '../types.js';

type LoginCheck = NonNullable<RouteRecord['login_check']>;

/** A handler longer than this is read up to here: a guard comes first or not at all. */
const MAX_HANDLER_LINES = 80;
const MAX_DECORATOR_LINES = 12;

/**
 * Names that check who is asking, in the spellings of the frameworks the routes
 * pack covers. `session` alone is not one: `db.session.get(Order, id)` is the
 * database's, and calling that a login check is the error that costs most here.
 */
const GUARD =
  /\b(?:(?:login|permission|jwt|token|roles?|admin|auth|staff_member)_required|user_passes_test|requires?_?(?:auth|login|user|session|admin|role|permission|scope|api_?key|token)\w*|ensure_?(?:auth|logged|login|user|admin)\w*|is_?authenticated|is_?logged_?in|authenticate\w*|authori[sz]e\w*|verify_?(?:token|jwt|session|auth|user|api_?key)\w*|check_?(?:auth|login|session|permission|role|api_?key)\w*|validate_?(?:token|jwt|session)\w*|has_?(?:permission|role)\w*|(?:get_?)?current_?(?:\w+_)?(?:super)?user\w*|get_?server_?session|UseGuards|PreAuthorize|Secured|RolesAllowed|HTTPBearer|OAuth2\w*|jwt_?(?:auth|guard|middleware)\w*|auth_?(?:guard|middleware|required|check)\w*|LoginRequiredMixin|IsAuthenticated|permission_callback)\b|\breq(?:uest)?\.(?:user|auth|session)\b|(?<![.\w])session\s*(?:\[|\.get\(\s*['"]|\??\.user\b)|\$_SESSION\b|\bg\.user\b|\bAuth::|\bauth\(\)|['"]auth(?::\w+)?['"]|[,([]\s*(?:\w+\.)?auth\s*[,)(\]]/i;

/** The code says the route is open. Looked for first: `permission_callback => '__return_true'` names a guard and opens it. */
const PUBLIC = /\[AllowAnonymous\]|@PermitAll\b|\bpermitAll\b|\bpermit_all\b|\b__return_true\b|\bskip_before_action\b|\bAllowAny\b|@(?:Public|SkipAuth)\(\)/;

/** Where a guard is put on everything below it, by the names of the frameworks. */
const APPLIES_TO_MANY =
  /\.(?:use|Use|addHook|wrap|layer|route_layer|middleware|requireAuthorization|RequireAuthorization)\s*\(|\bmiddleware\b|\bbefore_(?:action|request)\b|\bdependencies\s*=|\bpermission_classes\b|^\s*(?:@UseGuards|@PreAuthorize|@Secured|@RolesAllowed|\[Authorize)|\bLoginRequiredMixin\b/;

/** The guard opens a group: it covers what is inside the braces, not the routes beside them. */
const OPENS_GROUP = /(?:\{|\bdo(?:\s*\|[^|]*\|)?)\s*$/;

/** `app.use('/auth', authRouter)` mounts the login pages; it guards nothing. */
const MOUNTS_ROUTER = /\bauth\w*(?:Router|Routes|Controller|Handler|Api)\b/i;

/** A handler written where the route is: a function, a closure, a block. */
const INLINE_HANDLER = /=>|\bfunction\b|\bfn\s*\(|\bfunc\s*\(|\blambda\b|\bdef\s|->\s*\{|\bdo\s*(?:\||$)|\|\s*\w*\s*\|/m;

const DECORATOR = /^\s*(?:@|\[|#\[)/;
const CLOSES = /^\s*[)\]}]/;

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** The code of a line: a comment on its own is nothing, one at the end is cut. `#[…]` is a Rust or PHP attribute. */
function codeOf(line: string): string {
  if (/^\s*(?:\/\/|\/?\*|#(?!\[)|<!-{2})/.test(line)) return '';
  return line.replace(/\s(?:\/\/|#(?!\[)).*$/, '');
}

/** Last line of the block that starts at `at`: the lines indented under it, and the brackets that close it. */
function endOfBlock(lines: readonly string[], at: number, max: number): number {
  const indent = indentOf(lines[at] ?? '');
  const limit = Math.min(lines.length - 1, at + max);
  let last = at;
  while (last < limit) {
    const next = lines[last + 1] ?? '';
    if (next.trim() !== '' && indentOf(next) <= indent && !CLOSES.test(next) && !/^\s*\{\s*$/.test(next)) break;
    last += 1;
  }
  return last;
}

/** First and last line (0-based, inclusive) of the route at `at`: its decorators, signature and body. */
function blockOf(lines: readonly string[], at: number): [number, number] {
  let first = at;
  while (first > 0 && at - first < MAX_DECORATOR_LINES && DECORATOR.test(lines[first - 1] ?? '')) first -= 1;

  const indent = indentOf(lines[at] ?? '');
  // A decorated handler starts below its decorators: skip to the signature first.
  let signature = at;
  if (DECORATOR.test(lines[at] ?? '')) {
    const limit = Math.min(lines.length - 1, at + MAX_DECORATOR_LINES);
    signature = at + 1;
    while (signature < limit) {
      const line = lines[signature] ?? '';
      if (line.trim() !== '' && indentOf(line) <= indent && !DECORATOR.test(line) && !CLOSES.test(line)) break;
      signature += 1;
    }
  }
  return [first, endOfBlock(lines, signature, MAX_HANDLER_LINES)];
}

/** The answer for each route of one file, keyed by the line the route was reported at (1-based). */
function readFile(source: string, routeLines: readonly number[]): Map<number, LoginCheck> {
  const lines = source.split(/\r?\n/);
  const code = lines.map(codeOf);
  const blocks = routeLines.map((line) => ({ line, span: blockOf(lines, line - 1) }));
  const inside = new Set(blocks.flatMap(({ span: [first, last] }) => Array.from({ length: last - first + 1 }, (_, i) => first + i)));
  const guards = code.flatMap((text, i) => {
    if (inside.has(i) || !APPLIES_TO_MANY.test(text) || MOUNTS_ROUTER.test(text) || !GUARD.test(text)) return [];
    return [OPENS_GROUP.test(text) ? { from: i, to: endOfBlock(lines, i, lines.length) } : { from: 0, to: lines.length }];
  });
  const covered = (line: number): boolean => guards.some((g) => line - 1 >= g.from && line - 1 <= g.to);
  return new Map(
    blocks.map(({ line, span: [first, last] }) => {
      const text = code.slice(first, last + 1).join('\n');
      if (PUBLIC.test(text)) return [line, 'declared_public'] as const;
      if (GUARD.test(text)) return [line, 'on_route'] as const;
      if (covered(line)) return [line, 'in_file'] as const;
      const here = DECORATOR.test(lines[line - 1] ?? '') || INLINE_HANDLER.test(text);
      return [line, here ? 'not_seen' : 'handler_elsewhere'] as const;
    }),
  );
}

/**
 * `routes` with `login_check` set on each one whose source was read. A route
 * whose file is not in `sources` keeps no answer: we did not look.
 */
export function withLoginChecks(routes: readonly RouteRecord[], sources: ReadonlyMap<string, string>): RouteRecord[] {
  const linesByFile = new Map<string, number[]>();
  for (const route of routes) {
    if (route.provenance !== 'code') continue;
    const lines = linesByFile.get(route.file);
    if (lines === undefined) linesByFile.set(route.file, [route.line]);
    else lines.push(route.line);
  }
  const answers = new Map<string, Map<number, LoginCheck>>();
  for (const [file, lines] of linesByFile) {
    const source = sources.get(file);
    if (source !== undefined) answers.set(file, readFile(source, lines));
  }
  return routes.map((route) => {
    const seen = route.provenance === 'code' ? answers.get(route.file)?.get(route.line) : undefined;
    return seen === undefined ? route : { ...route, login_check: seen };
  });
}

const WRITES: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'ANY']);

/** The counts, and the routes to open first: those that change something before those that read. */
export function loginCheckSummary(
  routes: readonly RouteRecord[],
  sampleSize: number,
): Record<LoginCheck, number> & { not_seen_sample: Array<Pick<RouteRecord, 'method' | 'path_resolved' | 'file' | 'line'>> } {
  const counts: Record<LoginCheck, number> = { on_route: 0, in_file: 0, declared_public: 0, handler_elsewhere: 0, not_seen: 0 };
  for (const { login_check } of routes) if (login_check !== undefined) counts[login_check] += 1;
  const open = routes
    .filter((r) => r.login_check === 'not_seen')
    .sort(
      (a, b) =>
        Number(WRITES.has(b.method)) - Number(WRITES.has(a.method)) ||
        a.path_resolved.localeCompare(b.path_resolved) ||
        a.method.localeCompare(b.method),
    );
  return {
    ...counts,
    not_seen_sample: open.slice(0, sampleSize).map(({ method, path_resolved, file, line }) => ({ method, path_resolved, file, line })),
  };
}
