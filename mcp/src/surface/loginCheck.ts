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
 *                        class or the group this route is in, before it;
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
 * is what a person sees. Comments, docstrings and imports are cut first — "no
 * auth here" is not a guard. Where the reading is in doubt the answer is
 * `not_seen`: a route opened for nothing costs a minute, one taken for
 * guarded is not opened at all.
 */

import type { RouteRecord } from '../types.js';

type LoginCheck = NonNullable<RouteRecord['login_check']>;

/** A handler longer than this is read up to here: a guard comes first or not at all. */
const MAX_HANDLER_LINES = 80;
const MAX_DECORATOR_LINES = 12;

/**
 * Names that check who is asking, in the spellings of the frameworks the routes
 * pack covers. `session` alone is not one: `db.session.get(Order, id)` is the
 * database's, `session["lang"]` a preference, and calling either a login check
 * is the error that costs most here. Nor is a name that is given a fixed value
 * (`isAuthenticated: false`, for a page), nor `passport.authenticate('session')`,
 * which only restores one.
 */
const NAMED_GUARD =
  /\b(?:(?:login|permission|jwt|token|roles?|admin|auth|staff_member)_required|user_passes_test|requires?_?(?:auth|login|user|session|admin|role|permission|scope|api_?key|token)\w*|ensure_?(?:auth|logged|login|user|admin)\w*|is_?authenticated|is_?logged_?in|authenticate\w*|authori[sz]e\w*|verify_?(?:token|jwt|session|auth|user|api_?key)\w*|check_?(?:auth|login|session|permission|role|api_?key)\w*|validate_?(?:token|jwt|session)\w*|has_?(?:permission|role)\w*|(?:get_?)?current_?(?:\w+_)?(?:super)?user\w*|get_?server_?session|UseGuards|PreAuthorize|Secured|RolesAllowed|HTTPBearer|OAuth2\w*|jwt_?(?:auth|guard|middleware)\w*|auth_?(?:guard|middleware|required|check)\w*|LoginRequiredMixin|IsAuthenticated|permission_callback)\b(?!\s*[:=]\s*(?:false|null|none)\b|\(\s*['"]session['"])|\bAuth::|\bauth\(\)|\bmiddleware\b[^;\n]{0,80}['"]auth(?::[\w,]+)?['"]|[,([]\s*(?:\w+\.)?auth\s*[,)(\]]/i;

/** The key of a session that says who it is. */
const WHO = String.raw`(?:id|(?!\w*csrf)\w*(?:user|uid|log(?:ged|in)|auth|account|admin|role|e-?mail|customer|member)\w*)`;
const SESSION_GUARD = new RegExp(
  String.raw`\breq(?:uest)?\.(?:user|auth)\b|\bg\.user\b|(?:(?<![.\w])|\breq(?:uest)?\.)session(?:\??\.${WHO}\b|(?:\s*\[|\??\.get\(|\??\.\[)\s*['"]${WHO}['"])|\$_SESSION\s*\[\s*['"]${WHO}['"]`,
  'i',
);
const hasGuard = (text: string): boolean => NAMED_GUARD.test(text) || SESSION_GUARD.test(text);

/** The code says the route is open. Looked for first: `permission_callback => '__return_true'` names a guard and opens it. */
const PUBLIC = /\[AllowAnonymous\]|@PermitAll\b|\bpermitAll\b|\bpermit_all\b|\b__return_true\b|\bskip_before_action\b|\bAllowAny\b|@(?:Public|SkipAuth)\(\)/;

/** `router.use(guard)` and its kin: on what is registered on the same router, from there on. */
const ON_ROUTER = /\.(?:use|Use|addHook|before_request)\s*\(/;
/** `Router::new().route(…).layer(guard)`: on the chain it is part of, above it too. */
const ON_CHAIN = /^\s*\.(?:wrap|layer|route_layer)\s*\(/;
/** A guard given to the router when it is made: `router = APIRouter(dependencies=[…])`, `g = app.MapGroup(…).RequireAuthorization()`. */
const ON_NEW_ROUTER = /\bdependencies\s*=|\.RequireAuthorization\s*\(/;
/** A decorator of a class covers the class; of a method, that method alone. */
const ON_CLASS = /^\s*(?:@UseGuards|@PreAuthorize|@Secured|@RolesAllowed|\[Authorize)/;
/** A line of the class that speaks for its methods. `only:` and `except:` leave some out, and we do not read which. */
const IN_CLASS = /\bbefore_action\b(?!.*\b(?:only|except):)|\bpermission_classes\b|\bclass\b.*\bLoginRequiredMixin\b/;
/** The guard opens a group: it covers what is inside the braces, not the routes beside them. */
const ON_GROUP = /\bmiddleware\b|\.(?:use|group|Group|route|Route)\s*\(/;
const OPENS_GROUP = /(?:\{|\bdo(?:\s*\|[^|]*\|)?)\s*$/;
/** A handler written inside `use(…)`: it guards only if it can refuse. `res.locals.user = req.user` lets everybody through. */
const INLINE_USE = /\.(?:use|Use|addHook)\s*\(.*(?:=>|\bfunction\b|\bfunc\s*\()/;
const REFUSES = /\b40[13]\b|\bunauthori[sz]ed\b|\bforbidden\b|\bredirect\w*\(|\babort\w*\(/i;

/** `app.use('/auth', authRouter)` mounts the login pages; it guards nothing. */
const MOUNTS_ROUTER = /\bauth\w*(?:Router|Routes|Controller|Handler|Api)\b/i;

/** A name brought into the file is not yet used. */
const IMPORTS = /^\s*(?:import\b|from\s+\S+\s+import\b|\}\s*from\b|(?:export\s+)?(?:const|let|var)\s[^=]*=\s*(?:await\s+)?(?:require|import)\s*\([^)]*\)\s*;?\s*$|use\s+[\w\\:{}, ]+;\s*$|using\s)/;

/** A handler written where the route is: a function, a closure, a block. */
const INLINE_HANDLER = /=>|\bfunction\b|\bfn\s*\(|\bfunc\s*\(|\blambda\b|\bdef\s|->\s*\{|\bdo\s*(?:\||$)|\|\s*\w*\s*\|/m;

const DECORATOR = /^\s*(?:@|\[|#\[)/;
const CLOSES = /^\s*[)\]}]/;

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** The code of a line: a comment on its own is nothing, one at the end is cut. `#[…]` is a Rust or PHP attribute. */
function codeOf(line: string): string {
  if (/^\s*(?:\/\/|\*|#(?!\[)|<!-{2})/.test(line) || IMPORTS.test(line)) return '';
  return line.replace(/\s(?:\/\/|#(?!\[)).*$/, '');
}

/**
 * The source without block comments and triple-quoted text, line for line. The
 * other strings are matched only to be kept: `'/files/*'` opens no comment.
 */
function withoutBlockComments(source: string): string {
  return source.replace(
    /"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|\/\/.*|#.*/g,
    (part) => (/^(?:"""|'''|\/\*)/.test(part) ? part.replace(/[^\n]+/g, ' ') : part),
  );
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

interface Scope {
  /** First line of the block a line lies in: the nearest one above that is indented less; -1 at the margin. */
  parent: number;
  /** Last line of that block. */
  end: number;
}

/** The block each line lies in, read once: a file that is all guards would otherwise be walked once per guard. */
function scopesOf(lines: readonly string[]): Scope[] {
  const open: number[] = [];
  const ends = new Map<number, number>([[-1, lines.length]]);
  return lines.map((line, i) => {
    if (line.trim() === '') return { parent: -1, end: lines.length };
    const indent = indentOf(line);
    while (open.length > 0 && indentOf(lines[open.at(-1) ?? 0] ?? '') >= indent) open.pop();
    const parent = open.at(-1) ?? -1;
    open.push(i);
    const end = ends.get(parent) ?? endOfBlock(lines, parent, lines.length);
    ends.set(parent, end);
    return { parent, end };
  });
}

/** `app.get(` and `@app.get(` are registered on `app`. */
const receiverOf = (line: string): string | null => /^\s*@?(\w+)\??\.\w/.exec(line)?.[1] ?? null;
const assignedTo = (line: string): string | null => /^\s*(?:(?:const|let|var|val)\s+)?(\w+)\s*(?::[^=]{1,60})?:?=(?!=)/.exec(line)?.[1] ?? null;

/** The routes one guard speaks for: those between two lines, on a router and below a path when it names them. */
interface GuardSpan {
  from: number;
  to: number;
  router?: string | null;
  below?: string;
}

function guardAt(code: readonly string[], at: number, { parent, end: scopeEnd }: Scope): GuardSpan | null {
  const text = code[at] ?? '';
  const inline = INLINE_USE.test(text);
  const body = inline ? code.slice(at, endOfBlock(code, at, MAX_HANDLER_LINES) + 1).join('\n') : text;
  if (!hasGuard(body) || MOUNTS_ROUTER.test(text) || (inline && !REFUSES.test(body))) return null;

  if (ON_ROUTER.test(text)) {
    const below = /\.(?:use|Use)\s*\(\s*['"]([^'"*]*)[^'"]*['"]\s*,/.exec(text)?.[1];
    return { from: at, to: scopeEnd, router: receiverOf(text), ...(below === undefined ? {} : { below }) };
  }
  if (ON_CHAIN.test(text)) return { from: Math.max(parent, 0), to: scopeEnd };
  if (ON_NEW_ROUTER.test(text)) {
    const start = assignedTo(text) !== null && !/^\s*dependencies\b/.test(text) ? at : parent;
    const router = start < 0 ? null : assignedTo(code[start] ?? '');
    return router === null ? null : { from: at, to: code.length, router };
  }
  if (ON_CLASS.test(text)) {
    let decorated = at + 1;
    while (decorated < code.length && ((code[decorated] ?? '').trim() === '' || DECORATOR.test(code[decorated] ?? ''))) decorated += 1;
    return /\bclass\b/.test(code[decorated] ?? '') ? { from: at, to: endOfBlock(code, decorated, code.length) } : null;
  }
  if (IN_CLASS.test(text)) return { from: at, to: /\bclass\b/.test(text) ? endOfBlock(code, at, code.length) : scopeEnd };
  if (ON_GROUP.test(text) && (OPENS_GROUP.test(text) || /^\s*\{/.test(code[at + 1] ?? ''))) return { from: at, to: endOfBlock(code, at, code.length) };
  return null;
}

/** The answer for each route of one file, keyed by the line the route was reported at (1-based). */
function readFile(source: string, routes: ReadonlyArray<Pick<RouteRecord, 'line' | 'path_raw'>>): Map<number, LoginCheck> {
  const code = withoutBlockComments(source).split(/\r?\n/).map(codeOf);
  const blocks = routes.map((route) => ({ ...route, span: blockOf(code, route.line - 1) }));
  const inside = new Set(blocks.flatMap(({ span: [first, last] }) => Array.from({ length: last - first + 1 }, (_, i) => first + i)));
  const scopes = scopesOf(code);
  const guards = scopes.flatMap((scope, i) => (inside.has(i) ? [] : (guardAt(code, i, scope) ?? [])));
  // `v1 := r.Group("/v1")`: what guards `r` guards `v1`.
  const madeFrom = new Map(code.flatMap((line): Array<[string, string]> => {
    const [, name, from] = /^\s*(?:(?:const|let|var|val)\s+)?(\w+)\s*:?=\s*(\w+)\.\w+\(/.exec(line) ?? [];
    return name === undefined || from === undefined || name === from ? [] : [[name, from]];
  }));
  const isOn = (router: string | null, wanted: string): boolean => {
    let at: string | null | undefined = router;
    for (let i = 0; i < 8 && at !== null && at !== undefined; i += 1) {
      if (at === wanted) return true;
      at = madeFrom.get(at);
    }
    return false;
  };
  const covered = (line: number, path: string): boolean => {
    const router = receiverOf(code[line - 1] ?? '');
    return guards.some((g) =>
      line - 1 >= g.from && line - 1 <= g.to &&
      (g.router === undefined || g.router === null || isOn(router, g.router)) &&
      (g.below === undefined || path.startsWith(g.below)));
  };
  return new Map(
    blocks.map(({ line, path_raw, span: [first, last] }) => {
      const text = code.slice(first, last + 1).join('\n');
      if (PUBLIC.test(text)) return [line, 'declared_public'] as const;
      if (hasGuard(text)) return [line, 'on_route'] as const;
      if (covered(line, path_raw)) return [line, 'in_file'] as const;
      const here = DECORATOR.test(code[line - 1] ?? '') || INLINE_HANDLER.test(text);
      return [line, here ? 'not_seen' : 'handler_elsewhere'] as const;
    }),
  );
}

/**
 * `routes` with `login_check` set on each one whose source was read. A route
 * whose file is not in `sources` keeps no answer: we did not look.
 */
export function withLoginChecks(routes: readonly RouteRecord[], sources: ReadonlyMap<string, string>): RouteRecord[] {
  const byFile = new Map<string, RouteRecord[]>();
  for (const route of routes) {
    if (route.provenance !== 'code') continue;
    const inFile = byFile.get(route.file);
    if (inFile === undefined) byFile.set(route.file, [route]);
    else inFile.push(route);
  }
  const answers = new Map<string, Map<number, LoginCheck>>();
  for (const [file, inFile] of byFile) {
    const source = sources.get(file);
    if (source !== undefined) answers.set(file, readFile(source, inFile));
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
