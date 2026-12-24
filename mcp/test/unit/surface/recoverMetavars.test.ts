/**
 * Every span in this file was captured from a real Semgrep run against a
 * multi-language fixture (1.86.0 for the metavariable ground truth, 1.164.0
 * for the redacted byte offsets that make recovery necessary). They are
 * observations, not invented shapes.
 */
import { describe, expect, it } from 'vitest';
import { extractSurface } from '../../../src/surface/extract.js';
import { recoverMetavars, type RecoveryOutcome } from '../../../src/surface/recoverMetavars.js';

const FILE = 'src/app.ts';

interface RedactedResult {
  check_id: string;
  path: string;
  start: { line: number; col: number; offset: number };
  end: { line: number; col: number; offset: number };
  extra: { metadata: Record<string, unknown>; severity: string };
}

/**
 * Build the exact shape modern Semgrep emits for a redacted match: position
 * intact, `extra.metavars` absent. Offsets are BYTE offsets, so they are
 * computed against the encoded buffer — the same way Semgrep computes them.
 */
function scenario(
  source: string,
  span: string,
  metadata: Record<string, unknown>,
  file = FILE,
): { json: { results: RedactedResult[] }; sources: Map<string, string> } {
  const buf = Buffer.from(source, 'utf8');
  const start = buf.indexOf(Buffer.from(span, 'utf8'));
  if (start < 0) throw new Error(`test span not present in source: ${span}`);
  return {
    json: {
      results: [
        {
          check_id: 'guardian-test',
          path: file,
          start: { line: 1, col: 1, offset: start },
          end: { line: 1, col: 1, offset: start + Buffer.byteLength(span, 'utf8') },
          extra: { metadata, severity: 'INFO' },
        },
      ],
    },
    sources: new Map([[file, source]]),
  };
}

/** Read a synthesized capture back out of the returned JSON. */
function mv(outcome: RecoveryOutcome, name: string): string | undefined {
  const results = (
    outcome.json as {
      results?: { extra?: { metavars?: Record<string, { abstract_content?: string }> } }[];
    }
  ).results;
  return results?.[0]?.extra?.metavars?.[name]?.abstract_content;
}

function recoverSpan(
  span: string,
  metadata: Record<string, unknown>,
  source = span,
): RecoveryOutcome {
  const { json, sources } = scenario(source, span, metadata);
  return recoverMetavars(json, sources);
}

const ROUTE = { guardian_kind: 'route' };

/* The three focused families, exactly as `configs/semgrep/routes.yml` declares
   them: one rule per verb, `metadata.method` for the verb, and the
   `guardian_focus: path` flag that tells this module the reported range was
   narrowed to $PATH. rulePack.test.ts holds these in lock-step with the pack. */
const FOCUS = { guardian_focus: 'path' };
const ACTIX_GET = { guardian_kind: 'route', framework: 'actix', method: 'GET', ...FOCUS };
const ACTIX_PATCH = { guardian_kind: 'route', framework: 'actix', method: 'PATCH', ...FOCUS };
const NEST_GET = { guardian_kind: 'route', framework: 'nestjs', method: 'GET', ...FOCUS };
const ASPNET_GET = { guardian_kind: 'route', framework: 'aspnet', method: 'GET', ...FOCUS };

describe('recoverMetavars — $PATH from the first string literal', () => {
  // The captured spans, one per framework. Quoting is asserted verbatim
  // because it is what `isLiteralPath` in extract.ts keys off.
  const cases: [name: string, span: string, expected: string][] = [
    ['express', "app.get('/health', (req, res) => res.send('ok'))", "'/health'"],
    ['flask', "@app.route('/flask-route')", "'/flask-route'"],
    ['go net/http', 'http.HandleFunc("/go-route", handler)', '"/go-route"'],
    ['spring', '@GetMapping("/spring-route")', '"/spring-route"'],
    ['rust actix', '#[get("/rust-route")]', '"/rust-route"'],
    ['laravel', "Route::get('/laravel-route', 'Controller@index')", "'/laravel-route'"],
    ['gin', 'r.GET("/gin-route", nil)', '"/gin-route"'],
    ['aspnet minimal', 'app.MapGet("/dotnet-route", () => "ok")', '"/dotnet-route"'],
    ['rails', "get '/ruby-route', to: 'users#index'", "'/ruby-route'"],
    ['django', "path('django-route/', flask_route)", "'django-route/'"],
  ];

  for (const [name, span, expected] of cases) {
    it(`recovers ${name}`, () => {
      const outcome = recoverSpan(span, ROUTE);
      expect(mv(outcome, '$PATH')).toBe(expected);
      expect(outcome.recovered).toBe(1);
      expect(outcome.unrecoverable).toBe(0);
    });
  }

  it('reads the path out of a multi-line span (Rust attribute + fn body)', () => {
    // Semgrep reports the whole item for `#[get($PATH)]`, not just the
    // attribute — the span really does span two lines, and the body contains
    // another string literal that must NOT be mistaken for the path.
    const span = '#[get("/rust-route")]\nasync fn hello() -> String { "ok".to_string() }';
    expect(mv(recoverSpan(span, ROUTE), '$PATH')).toBe('"/rust-route"');
  });

  it('invents nothing for a call with an empty argument list', () => {
    // A real over-match from the Rust rules as they were before validation:
    // Semgrep reported `"ok".to_string()` as a route span. Semgrep 1.86.0
    // binds `metavars: {}` there — it captured nothing — so taking the
    // receiver string would fabricate a route named `ok` that no ground-truth
    // run ever produced. The rule that produced it is fixed and no rule in the
    // pack emits such a span today, but the guard stays: this exact span came
    // from a pattern that was widened by hand in `configs/semgrep/routes.yml`,
    // which is the only source `map_attack_surface` reads, and the next hand
    // edit can do it again. Nothing outside that file reaches here —
    // `register_custom_rules` records paths for the SAST tools, and as of today
    // nothing reads them back.
    const outcome = recoverSpan('"ok".to_string()', ROUTE);
    expect(mv(outcome, '$PATH')).toBeUndefined();
    expect(outcome.unrecoverable).toBe(1);
    expect(extractSurface(outcome.json).routes).toHaveLength(0);
  });
});

describe('recoverMetavars — a rule that captures nothing by design', () => {
  // A bare `@Get()` / `[HttpGet]` / `@GetMapping` binds no $PATH on ANY
  // Semgrep version, so its rule declares `guardian_path: inherited` and this
  // module must hand the match straight back. The spans below are what
  // Semgrep 1.164.0 actually reports for those matches: the whole decorated
  // declaration, starting at whichever annotation comes first.
  const INHERITED = { guardian_kind: 'route', framework: 'nestjs', method: 'GET', guardian_path: 'inherited' };

  it('counts the match as noCaptures — neither recovered nor lost', () => {
    const outcome = recoverSpan("@Get()\n  findAll() { return this.svc.all('/decoy'); }", INHERITED);
    expect(outcome.noCaptures).toBe(1);
    expect(outcome.recovered).toBe(0);
    expect(outcome.unrecoverable).toBe(0);
    // `unrecoverable` is what flips a language's coverage to `unreadable`
    // ("routes here could not be read"), and nothing was lost here — the
    // route is in the snapshot, at an empty own-path, flagged partial.
    expect(outcome.unreadableRouteFiles).toEqual([]);
  });

  it('synthesizes no $PATH out of a decoy sitting in the declaration', () => {
    // The span contains a string literal that the scanner would happily read
    // as the path. This is the case the whole focus/no-scan design exists for:
    // the route has no path, so any path found in its span is invention.
    const outcome = recoverSpan("@Get()\n  findAll() { return this.svc.all('/decoy'); }", INHERITED);
    expect(mv(outcome, '$PATH')).toBeUndefined();
    const routes = extractSurface(outcome.json).routes;
    expect(routes).toHaveLength(1);
    expect(routes[0]?.path_resolved).toBe('');
    expect(routes[0]?.path_partial).toBe(true);
  });

  it('leaves the flag alone on a Semgrep that reports real metavariables', () => {
    // Such a rule DOES bind $M (the method name) on a non-redacting Semgrep,
    // which would otherwise be counted `intact` and make the two versions
    // report different totals for the same project. The flag is checked
    // first, so both versions count it the same way.
    const { json, sources } = scenario('@Get()\n  findAll() {}', '@Get()\n  findAll() {}', INHERITED);
    const withMetavars = {
      results: json.results.map((r) => ({
        ...r,
        extra: { ...r.extra, metavars: { $M: { abstract_content: 'findAll' } } },
      })),
    };
    const outcome = recoverMetavars(withMetavars, sources);
    expect(outcome.noCaptures).toBe(1);
    expect(outcome.intact).toBe(0);
    expect(extractSurface(outcome.json).routes).toHaveLength(1);
  });
});

describe('recoverMetavars — the class facts a prefix is joined from', () => {
  // Spans as Semgrep 1.182.0 reported them (no login, no metavariables) for
  // `test/fixtures/surface/annotations/`: a focused prefix is the literal,
  // quotes kept; a focused name is the identifier; a range is a whole
  // declaration from its first annotation.
  const PREFIX = { guardian_kind: 'scope', framework: 'spring', guardian_scope: 'prefix', guardian_focus: 'path' };
  const NAME = { guardian_kind: 'scope', framework: 'aspnet', guardian_scope: 'class-name', guardian_focus: 'name' };
  const TYPE = { guardian_kind: 'scope', framework: 'spring', guardian_scope: 'type' };

  it('recovers a focused prefix as $PATH — the span is the value', () => {
    const outcome = recoverSpan('"/api/orders"', PREFIX, '@RestController\n@RequestMapping("/api/orders")\nclass C {}');
    expect(mv(outcome, '$PATH')).toBe('"/api/orders"');
    expect(outcome.recovered).toBe(1);
  });

  it('recovers a focused name as $NAME', () => {
    const outcome = recoverSpan('OrdersController', NAME, '[Route("api/[controller]")]\npublic class OrdersController {}');
    expect(mv(outcome, '$NAME')).toBe('OrdersController');
    expect(outcome.recovered).toBe(1);
  });

  it('leaves a range untouched and counts it nowhere, on either Semgrep version', () => {
    // One of these per class and per action of every routed controller: none
    // is a route, and a decoy inside the span is never read.
    const span = '@RestController\nclass C { @GetMapping("/decoy") String d() { return ""; } }';
    const redacted = recoverSpan(span, TYPE);
    const { json, sources } = scenario(span, span, TYPE);
    const intact = recoverMetavars(
      { results: json.results.map((r) => ({ ...r, extra: { ...r.extra, metavars: { $C: { abstract_content: 'C' } } } })) },
      sources,
    );
    for (const outcome of [redacted, intact]) {
      expect(outcome).toMatchObject({ intact: 0, recovered: 0, unrecoverable: 0, noCaptures: 0, lostEdges: 0 });
    }
    expect(mv(redacted, '$PATH')).toBeUndefined();
  });

  it('counts an unreadable fact as a lost edge — its class reads partial, no route is missing', () => {
    const { json } = scenario('"/api/orders"', '"/api/orders"', PREFIX);
    const outcome = recoverMetavars(json, new Map());
    expect(outcome).toMatchObject({ unrecoverable: 1, lostEdges: 1, unreadableRouteFiles: [] });
  });
});

describe('recoverMetavars — $METHOD from the callee', () => {
  const cases: [span: string, expected: string][] = [
    ["app.get('/health', h)", 'get'],
    ["Route::get('/laravel-route', h)", 'get'],
    ['r.GET("/gin-route", nil)', 'GET'],
    ['app.MapGet("/dotnet-route", h)', 'MapGet'],
    ["@app.get('/fastapi-ish')", 'get'],
    // Ruby's bare form has no parentheses at all; the verb is the leading word.
    ["get '/ruby-route', to: 'users#index'", 'get'],
  ];

  for (const [span, expected] of cases) {
    it(`reads ${expected} from ${span}`, () => {
      expect(mv(recoverSpan(span, ROUTE), '$METHOD')).toBe(expected);
    });
  }

  it('emits no $METHOD when the rule already declares metadata.method', () => {
    // `@GetMapping(` would yield the callee `GetMapping`, which normalizeMethod
    // cannot read as a verb — it would return ANY and *override* the correct
    // metadata.method the rule carries. Emitting nothing is what keeps GET.
    const outcome = recoverSpan('@GetMapping("/spring-route")', {
      guardian_kind: 'route',
      framework: 'spring',
      method: 'GET',
    });
    expect(mv(outcome, '$METHOD')).toBeUndefined();
    expect(extractSurface(outcome.json).routes[0]?.method).toBe('GET');
  });

  it('lets normalizeMethod turn a recovered MapGet into GET end to end', () => {
    const outcome = recoverSpan('app.MapGet("/dotnet-route", h)', {
      guardian_kind: 'route',
      framework: 'aspnet-minimal',
    });
    expect(extractSurface(outcome.json).routes[0]?.method).toBe('GET');
  });

  it('recovers no $METHOD for a focused rule — there is no callee in the span', () => {
    // A focused span is a bare path literal. The actix rules are one per verb
    // and declare metadata.method precisely because focusing discards $METHOD;
    // reading a verb out of `"/rust/items/{id}/status"` would be invention.
    const outcome = recoverSpan('"/rust/items/{id}/status"', {
      ...ACTIX_PATCH,
    });
    expect(mv(outcome, '$METHOD')).toBeUndefined();
    expect(mv(outcome, '$PATH')).toBe('"/rust/items/{id}/status"');
    expect(extractSurface(outcome.json).routes[0]?.method).toBe('PATCH');
  });
});

/**
 * The three families whose Semgrep pattern must span the decorated declaration:
 * actix, NestJS and ASP.NET attribute routes.
 *
 * They used to be refused outright. Four generations of "find the route
 * attribute inside the declaration span" each invented routes that
 * `isLiteralPath` accepted, so they were emitted as RESOLVED paths a DAST tool
 * would request: anchoring on the first argument list turned
 * `#[allow(dead_code)]` into a route named `dead_code`; anchoring on the
 * attribute by name turned a commented-out `// [HttpGet("/orders/legacy")]`
 * into `/orders/legacy` while the live `/orders` vanished.
 *
 * `focus-metavariable: $PATH` removes the question instead of answering it:
 * Semgrep narrows its own reported range to the metavariable, so the offsets
 * point at the path literal and recovery is "the span is the value". The decoys
 * below are all still present in the SOURCE — they are simply not in the span,
 * which is why no assertion here depends on being able to tell them apart.
 *
 * The spans and sources are the real fixtures. That Semgrep really does report
 * these narrow ranges for them is measured by `test/e2e/rulePackFixture.test.ts`
 * against the actual binary; ground-truthed against 1.86.0, whose `$PATH`
 * captures are byte-for-byte equal to these spans.
 */
describe('recoverMetavars — focused rules: the span IS the value', () => {
  const focused: [
    name: string,
    span: string,
    source: string,
    metadata: Record<string, unknown>,
  ][] = [
    // --- a commented-out old route above the live one. The realistic case,
    // and the one that defeated round 4.
    [
      'rust, commented-out route above the live one',
      '"/rust/real"',
      '#[allow(dead_code)]\n// #[get("/rust/legacy")]\n#[get("/rust/real")]\nasync fn r() -> String { String::new() }',
      ACTIX_GET,
    ],
    [
      'aspnet, commented-out route above the live one',
      '"/orders"',
      '[Produces("application/json")]\n    // [HttpGet("/orders/legacy")]\n    [HttpGet("/orders")]\n    public IActionResult L() => Ok();',
      ASPNET_GET,
    ],
    [
      'nestjs, commented-out route above the live one',
      "'/n/real'",
      "@UseGuards(AuthGuard)\n  // @Get('/n/legacy')\n  @Get('/n/real')\n  r(): string { return 'ok'; }",
      NEST_GET,
    ],
    // --- a foreign decorator above the route one.
    [
      'rust, #[allow(dead_code)] first',
      '"/real/d"',
      '#[allow(dead_code)]\n#[get("/real/d")]\nasync fn d() -> String { String::new() }',
      ACTIX_GET,
    ],
    [
      'aspnet, [Produces("application/json")] first',
      '"/real/orders"',
      '[Produces("application/json")]\n    [HttpGet("/real/orders")]\n    public IActionResult L() => Ok();',
      ASPNET_GET,
    ],
    [
      "nestjs, @Roles('admin') first",
      "'/real/users'",
      "@Roles('admin')\n  @Get('/real/users')\n  findAll(): string[] { return []; }",
      NEST_GET,
    ],
    // --- the route attribute first.
    [
      'rust, route attribute first',
      '"/plain/ok"',
      '#[get("/plain/ok")]\n#[allow(clippy::unused_async)]\nasync fn p() -> String { String::new() }',
      ACTIX_GET,
    ],
    [
      'aspnet, route attribute first',
      '"/plain/ok"',
      '[HttpGet("/plain/ok")]\n    [Authorize]\n    public IActionResult P() => Ok();',
      ASPNET_GET,
    ],
    // --- anchor text inside a string.
    [
      'aspnet, anchor text inside a preceding attribute string',
      '"/q3/real"',
      'Roles("HttpGet(")]\n    [HttpGet("/q3/real")]\n    public IActionResult Q() => Ok();',
      ASPNET_GET,
    ],
    // --- apostrophes in comments / Rust lifetimes.
    [
      'rust, apostrophes in a doc comment and a lifetime',
      '"/t1/real"',
      '#[allow(dead_code)]\n/// Don\'t call this directly; use the router.\n#[get("/t1/real")]\nasync fn t1(n: &\'static str) -> impl Responder { ok(n) }',
      ACTIX_GET,
    ],
  ];

  for (const [name, span, source, metadata] of focused) {
    it(`recovers the real route — ${name}`, () => {
      const outcome = recoverSpan(span, metadata, source);
      expect(mv(outcome, '$PATH')).toBe(span);
      expect(outcome.recovered).toBe(1);
      expect(outcome.unrecoverable).toBe(0);

      // End to end: a resolved path, not a partial, and never the decoy.
      const route = extractSurface(outcome.json).routes[0];
      expect(route?.path_resolved).toBe(span.slice(1, -1));
      expect(route?.path_partial).toBe(false);
      for (const decoy of ['legacy', 'dead_code', 'application/json', 'admin', 'Authorize']) {
        expect(route?.path_resolved, `fabricated ${decoy}`).not.toContain(decoy);
      }
    });
  }

  it('does no searching, so a decoy INSIDE the span is returned verbatim', () => {
    // The flag path must not care what the span looks like: it slices and
    // stops. A path that itself contains attribute-shaped text is the sharpest
    // form of that — every previous generation would have dug the inner
    // `/fake` out of it, because every one of them searched.
    const span = '"/api/[HttpGet(\\"/fake\\")]/ok"';
    const outcome = recoverSpan(span, ASPNET_GET);
    expect(mv(outcome, '$PATH')).toBe(span);
    expect(mv(outcome, '$PATH')).not.toBe('"/fake"');
    expect(outcome.recovered).toBe(1);
  });

  it('degrades a range that ends INSIDE the literal to partial, not to a prefix', () => {
    // The one shape where a bad focused range could still produce a WRONG
    // resolved path rather than an incomplete one. A range six bytes short of
    // `"/orders/secret"` yields `"/orders/s`; stripping the lone opening quote
    // made that read as the clean path `/orders/s` at full confidence — a URL
    // that does not exist, published as verified, while the real one is absent.
    // The unmatched quote now survives into isLiteralPath, which rejects it.
    //
    // Not reachable from any measured input: 115 real captures (81 fixture + 34
    // probe) were byte-exact against Semgrep 1.86.0. But truncation has been
    // observed — a TypeScript template literal arrived two bytes short of its
    // closing backtick — and this feature has produced five fabrications, so
    // the remaining theoretical failure is converted from wrong to incomplete.
    const truncated: [style: string, span: string][] = [
      ['double', '"/orders/s'],
      ['single', "'/orders/s"],
      ['backtick', '`/orders/s'],
    ];
    for (const [style, span] of truncated) {
      const outcome = recoverSpan(span, ASPNET_GET);
      // Still recovered — the route exists and must stay visible as surface.
      expect(outcome.recovered, style).toBe(1);
      expect(mv(outcome, '$PATH'), style).toBe(span);

      const route = extractSurface(outcome.json).routes[0];
      expect(route, style).toBeDefined();
      expect(route?.path_partial, `${style} must not read as a resolved path`).toBe(true);
      expect(route?.confidence, style).toBe('low');
      // The raw text stays readable, and is never presented as a clean path.
      expect(route?.path_resolved, style).toBe(span);
      expect(route?.path_resolved, style).not.toBe('/orders/s');
      expect(route?.params, style).toEqual([]);
    }
  });

  it('keeps the source quoting, which is what isLiteralPath reads', () => {
    // Single quotes (TS), double quotes (Rust/C#) and a computed path all
    // arrive exactly as they sit in source. Adding a quote would fabricate a
    // URL; stripping one would erase a route we can legitimately name.
    expect(mv(recoverSpan("':id'", NEST_GET), '$PATH')).toBe("':id'");
    expect(mv(recoverSpan('"/x"', ACTIX_GET), '$PATH')).toBe('"/x"');

    // A focused capture that is not a literal — `#[get(ROUTE_CONST)]`. It stays
    // unquoted, so isLiteralPath rejects it and the route survives as partial
    // rather than being resolved to a name that is not a URL.
    const outcome = recoverSpan('ROUTE_CONST', ACTIX_GET);
    const route = extractSurface(outcome.json).routes[0];
    expect(route?.path_raw).toBe('ROUTE_CONST');
    expect(route?.path_partial).toBe(true);
    expect(route?.confidence).toBe('low');
  });

  it('reports the file of a genuinely unreadable route so coverage can attribute it', () => {
    // No family is refused any more, so this is the remaining real case: the
    // source is not in the map at all (deleted or rewritten mid-scan, or not
    // valid UTF-8). It must still not read as "no routes in this language".
    const { json } = scenario('#[get("/x")]', '"/x"', ACTIX_GET);
    const outcome = recoverMetavars(json, new Map());
    expect(outcome.unrecoverable).toBe(1);
    expect(outcome.unreadableRouteFiles).toEqual([FILE]);
  });

  it('does not let a lost env match flip a language to unreadable route coverage', () => {
    // `unreadableRouteFiles` feeds CoverageEntry, which is a per-language ROUTE
    // report. An unreadable `env` match is a real loss and stays in the
    // `unrecoverable` total that tools_run reports — but attributing it to
    // route coverage would claim a route was lost when none was involved.
    // A truncated span: no argument list and no trailing member to read.
    const outcome = recoverSpan('getenv', { guardian_kind: 'env' });
    expect(outcome.unrecoverable).toBe(1);
    expect(outcome.unreadableRouteFiles).toEqual([]);
  });

  it('still recovers the ten unfocused families by scanning their span', () => {
    // The flag must be surgical: an unfocused rule still goes through the
    // scanner. aspnet-minimal is a call, not an attribute, and shares both its
    // language and its `aspnet` name prefix with a focused family.
    expect(
      mv(
        recoverSpan('app.MapGet("/minimal/health", () => "ok")', {
          guardian_kind: 'route',
          framework: 'aspnet-minimal',
        }),
        '$PATH',
      ),
    ).toBe('"/minimal/health"');
    expect(
      mv(
        recoverSpan('@GetMapping("/spring/list")', {
          guardian_kind: 'route',
          framework: 'spring',
          method: 'GET',
        }),
        '$PATH',
      ),
    ).toBe('"/spring/list"');
  });

  it('never throws on a metadata.method that is not a plain verb', () => {
    // `metadata.method` was once interpolated raw into `new RegExp`, so
    // `method: "a("` threw a SyntaxError out of a module documented as never
    // throwing. Nothing reads it as a pattern any more — the focused path does
    // not look at it at all — but "never throws" is this module's contract to
    // an unguarded call site in mapAttackSurface.ts, and metadata is free text
    // in a YAML file. The guard stays on both paths.
    for (const method of ['a(', 'Get|Post', '[', '\\', '(?<', '']) {
      const focused = (): RecoveryOutcome => recoverSpan('"/x"', { ...ASPNET_GET, method });
      const scanned = (): RecoveryOutcome =>
        recoverSpan('app.MapGet("/x", h)', {
          guardian_kind: 'route',
          framework: 'aspnet-minimal',
          method,
        });
      expect(focused).not.toThrow();
      expect(scanned).not.toThrow();
      // A nonsense verb must not cost us the path: normalizeMethod degrades the
      // method to ANY, and the route is still reported.
      expect(mv(focused(), '$PATH')).toBe('"/x"');
      expect(focused().unrecoverable).toBe(0);
    }
  });

  it('ignores the focus flag on a kind that has no $PATH', () => {
    // `guardian_focus` is a route concept and rulePack.test.ts pins that no
    // rule in the pack sets it on another kind. This is the second layer: a
    // mount needs two captures, so if an in-repo edit ever put the flag on one,
    // the flag must not short-circuit it into a single $PATH and silently drop
    // $ROUTER. Nothing outside the pack can reach here — map_attack_surface
    // runs routes.yml and nothing else — so the edit is the whole threat model.
    const outcome = recoverSpan("app.use('/api', usersRouter)", {
      guardian_kind: 'mount',
      ...FOCUS,
    });
    expect(mv(outcome, '$PREFIX')).toBe("'/api'");
    expect(mv(outcome, '$ROUTER')).toBe('usersRouter');
  });
});

describe('recoverMetavars — paths that are code, not literals', () => {
  it('synthesizes $PATH unquoted from the first argument when there is no literal', () => {
    const outcome = recoverSpan('path(settings.ADMIN_URL, flask_route)', {
      guardian_kind: 'route',
      framework: 'django',
    });
    expect(mv(outcome, '$PATH')).toBe('settings.ADMIN_URL');
    expect(outcome.recovered).toBe(1);
  });

  it('keeps such a route but flags it path_partial — dropping it would erase surface', () => {
    const outcome = recoverSpan('@PostMapping(Paths.ORDERS)', {
      guardian_kind: 'route',
      framework: 'spring',
      method: 'POST',
    });
    const route = extractSurface(outcome.json).routes[0];
    expect(route).toBeDefined();
    expect(route?.path_raw).toBe('Paths.ORDERS');
    expect(route?.path_partial).toBe(true);
    expect(route?.confidence).toBe('low');
  });

  it('a recovered literal path is NOT flagged partial', () => {
    const outcome = recoverSpan("app.get('/health', h)", {
      guardian_kind: 'route',
      framework: 'express',
      confidence: 'high',
    });
    const route = extractSurface(outcome.json).routes[0];
    expect(route?.path_resolved).toBe('/health');
    expect(route?.path_partial).toBe(false);
    expect(route?.confidence).toBe('high');
  });
});

describe('recoverMetavars — wp-rest $NS + $ROUTE', () => {
  const WP = { guardian_kind: 'route', framework: 'wp-rest', confidence: 'medium' };

  it('splits a literal namespace and route, quotes preserved', () => {
    const outcome = recoverSpan(
      "register_rest_route('myplugin/v1', '/items', array('methods' => 'GET'))",
      WP,
    );
    expect(mv(outcome, '$NS')).toBe("'myplugin/v1'");
    expect(mv(outcome, '$ROUTE')).toBe("'/items'");
  });

  it('keeps a computed namespace unquoted so the route survives as path_partial', () => {
    // The dominant idiom in real WordPress plugins. Quoting `self::NAMESPACE`
    // would make isLiteralPath accept it and fabricate /wp-json/self::NAMESPACE/…
    const outcome = recoverSpan(
      "register_rest_route(self::NAMESPACE, '/computed', array('methods' => 'GET'))",
      WP,
    );
    expect(mv(outcome, '$NS')).toBe('self::NAMESPACE');
    expect(mv(outcome, '$ROUTE')).toBe("'/computed'");

    const route = extractSurface(outcome.json).routes[0];
    expect(route).toBeDefined();
    expect(route?.namespace).toBe('self::NAMESPACE');
    expect(route?.path_partial).toBe(true);
  });

  it('does not split on a comma nested inside the third argument', () => {
    const outcome = recoverSpan(
      "register_rest_route('ns/v1', '/items', array('methods' => 'GET', 'callback' => 'cb'))",
      WP,
    );
    expect(mv(outcome, '$ROUTE')).toBe("'/items'");
  });

  it('does not split on a comma inside a quoted string', () => {
    const outcome = recoverSpan("register_rest_route('ns,v1', '/items', array())", WP);
    expect(mv(outcome, '$NS')).toBe("'ns,v1'");
    expect(mv(outcome, '$ROUTE')).toBe("'/items'");
  });
});

// 3.28.0: an apostrophe in a comment of the options array lost 2 of a real plugin's 12 routes.
describe('recoverMetavars — comments inside the matched call', () => {
  const of = (file: string, span: string, metadata: Record<string, unknown>): RecoveryOutcome => {
    const { json, sources } = scenario(`${span}\n`, span, metadata, file);
    return recoverMetavars(json, sources);
  };
  const WP = { guardian_kind: 'route', framework: 'wp-rest' };

  it.each([
    ['// a visitor’s click, or a visitor\'s'],
    ["# isn't counted twice"],
    ["/* the site's (own\n * brackets [ */"],
    ["#[Attr('x')] fn() => 1, // it's"],
  ])('PHP: %s', (comment) => {
    const outcome = of('includes/a.php', `register_rest_route(\n  'pdk/v1', // the plugin's\n  '/click',\n  array(\n    ${comment}\n    'methods' => 'POST',\n  )\n)`, WP);
    expect(mv(outcome, '$NS')).toBe("'pdk/v1'");
    expect(mv(outcome, '$ROUTE')).toBe("'/click'");
    expect(outcome).toMatchObject({ recovered: 1, unrecoverable: 0, unreadableRouteFiles: [] });
  });

  it('a comment before the first argument is not its value, in JavaScript and in Python', () => {
    expect(mv(of('a.ts', "app.get(/* old: '/gone' */ '/real', (req, res) => { /* it's */ })", ROUTE), '$PATH')).toBe("'/real'");
    expect(mv(of('a.py', "app.route(  # was '/gone', isn't now\n  '/real')", ROUTE), '$PATH')).toBe("'/real'");
    // `//` divides in Python, `#` is no comment in JavaScript.
    expect(mv(of('a.py', "app.route('/x', n=7 // 2, m=[1])", ROUTE), '$PATH')).toBe("'/x'");
    expect(mv(of('a.js', "app.get('/y', (req) => this.#handler(req))", ROUTE), '$PATH')).toBe("'/y'");
  });

  it('`//` inside a string or a regular expression is no comment', () => {
    expect(mv(of('a.js', "app.get('/r', cors({ origin: /^https:\\/\\/x[/]/ }), (q) => q['a'])", ROUTE), '$PATH')).toBe("'/r'");
    expect(mv(of('a.js', "app.get('http://x/y', (q) => 1 / 2 / q)", ROUTE), '$PATH')).toBe("'http://x/y'");
    expect(mv(of('a.js', "app.use('/api', fix(/\\//), usersRouter)", { guardian_kind: 'mount' }), '$ROUTER')).toBe('usersRouter');
  });
});

describe('recoverMetavars — mount, import and env', () => {
  it('recovers $PREFIX and $ROUTER from an express mount', () => {
    const outcome = recoverSpan("app.use('/api', usersRouter)", { guardian_kind: 'mount' });
    expect(mv(outcome, '$PREFIX')).toBe("'/api'");
    expect(mv(outcome, '$ROUTER')).toBe('usersRouter');
    expect(extractSurface(outcome.json).mounts[0]).toMatchObject({
      prefix: '/api',
      router_var: 'usersRouter',
    });
  });

  it('recovers an ESM import with $MODULE unquoted, as the real run reports it', () => {
    // resolveModuleFile tests `specifier.startsWith('.')`, so a stray quote
    // would silently disable mount resolution.
    const outcome = recoverSpan("import usersRouter from './routes/users'", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(outcome, '$SYMBOL')).toBe('usersRouter');
    expect(mv(outcome, '$MODULE')).toBe('./routes/users');
  });

  it('recovers a CommonJS require', () => {
    const outcome = recoverSpan("const usersRouter = require('./routes/users')", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(outcome, '$SYMBOL')).toBe('usersRouter');
    expect(mv(outcome, '$MODULE')).toBe('./routes/users');
  });

  it('recovers a named import, first symbol only — the gap guardian-import-esm closed', () => {
    const outcome = recoverSpan("import { alpha, beta, gamma } from './multi'", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(outcome, '$SYMBOL')).toBe('alpha');
    expect(mv(outcome, '$MODULE')).toBe('./multi');
  });

  it('recovers a destructuring require, first symbol only — the CommonJS counterpart of the named-import gap', () => {
    // The span a redacting Semgrep 1.164.0 actually reports for
    // `const { a, b } = require("./x")` starts at `const`, not `import` —
    // three of the four pre-existing regexes require the literal `import`
    // keyword, and the fourth requires an identifier immediately after
    // `const`/`let`/`var`, which `{` is not. Before the destructuring
    // alternative was added, this synthesizer returned undefined for this
    // shape and the match was reported unrecoverable, even though
    // guardian-import-esm now matches it.
    const outcome = recoverSpan("const { formatDate, formatCurrency } = require('./format-utils')", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(outcome, '$SYMBOL')).toBe('formatDate');
    expect(mv(outcome, '$MODULE')).toBe('./format-utils');
  });

  it('does not mistake a destructuring require for a plain one, or vice versa', () => {
    // Both shapes must resolve to their OWN first-bound name, never fall
    // through to the other branch — the failure mode a regex ordering bug
    // would produce (e.g. reading "formatDate" out of the plain form because
    // a `{`-requiring check ran too late, or reading undefined out of the
    // destructured form because a bare-identifier check ran too early and
    // partially matched).
    const plain = recoverSpan("const adminRouter = require('./admin-router')", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(plain, '$SYMBOL')).toBe('adminRouter');

    const destructured = recoverSpan("const { adminRouter } = require('./admin-router')", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(destructured, '$SYMBOL')).toBe('adminRouter');
  });

  it('recovers a namespace import', () => {
    const outcome = recoverSpan("import * as ns from './namespaced'", {
      guardian_kind: 'import',
      framework: 'esm',
    });
    expect(mv(outcome, '$SYMBOL')).toBe('ns');
    expect(mv(outcome, '$MODULE')).toBe('./namespaced');
  });

  it('recovers the first name from a real multi-line, 9-name NestJS import', () => {
    // The exact shape node-nest/users.controller.ts's `import { Body,
    // Controller, ... } from '@nestjs/common'` reports: the span is the WHOLE
    // multi-line specifier list, not a single line.
    const span =
      'import {\n  Body,\n  Controller,\n  Delete,\n  Get,\n  HttpCode,\n  Param,\n  ' +
      "Patch,\n  Post,\n  Put,\n} from '@nestjs/common'";
    const outcome = recoverSpan(span, { guardian_kind: 'import', framework: 'esm' });
    expect(mv(outcome, '$SYMBOL')).toBe('Body');
    expect(mv(outcome, '$MODULE')).toBe('@nestjs/common');
  });

  const envCases: [span: string, expected: string][] = [
    ['process.env.API_KEY', 'API_KEY'],
    ["process.env['DB_URL']", "'DB_URL'"],
    ["os.environ['DATABASE_URL']", "'DATABASE_URL'"],
    ["os.getenv('TOKEN', '')", "'TOKEN'"],
    ["getenv('SECRET_KEY')", "'SECRET_KEY'"],
    ['Environment.GetEnvironmentVariable("DOTNET_KEY")', '"DOTNET_KEY"'],
  ];

  for (const [span, expected] of envCases) {
    it(`recovers $NAME from ${span}`, () => {
      expect(mv(recoverSpan(span, { guardian_kind: 'env' }), '$NAME')).toBe(expected);
    });
  }
});

describe('recoverMetavars — import, per stack (Task 3: eight-language rule pack)', () => {
  const PYTHON = { guardian_kind: 'import', framework: 'python' };
  const GO = { guardian_kind: 'import', framework: 'go' };
  const RUST = { guardian_kind: 'import', framework: 'rust' };
  const PHP_IMPORT = { guardian_kind: 'import', framework: 'php' };
  const JAVA_IMPORT = { guardian_kind: 'import', framework: 'java' };
  const CSHARP_IMPORT = { guardian_kind: 'import', framework: 'csharp' };
  const RUBY_IMPORT = { guardian_kind: 'import', framework: 'ruby' };

  describe('Python', () => {
    it('recovers a from-import', () => {
      const outcome = recoverSpan('from pathlib import Path', PYTHON);
      expect(mv(outcome, '$MODULE')).toBe('pathlib');
      expect(mv(outcome, '$SYMBOL')).toBe('Path');
    });

    it('recovers the bare-dot relative form (`from . import x`)', () => {
      const outcome = recoverSpan('from . import views', PYTHON);
      expect(mv(outcome, '$MODULE')).toBe('.');
      expect(mv(outcome, '$SYMBOL')).toBe('views');
    });

    it('recovers a named relative form (`from .x import y`)', () => {
      const outcome = recoverSpan('from .models import User', PYTHON);
      expect(mv(outcome, '$MODULE')).toBe('.models');
      expect(mv(outcome, '$SYMBOL')).toBe('User');
    });

    it('recovers a multi-level relative form', () => {
      const outcome = recoverSpan('from ..shared import util', PYTHON);
      expect(mv(outcome, '$MODULE')).toBe('..shared');
      expect(mv(outcome, '$SYMBOL')).toBe('util');
    });

    it('takes the first name of a multi-name from-import, matching the real rule', () => {
      const outcome = recoverSpan('from fastapi import APIRouter, FastAPI', PYTHON);
      expect(mv(outcome, '$SYMBOL')).toBe('APIRouter');
      expect(mv(outcome, '$MODULE')).toBe('fastapi');
    });

    it('recovers a bare import with $MODULE only — no $SYMBOL is fabricated', () => {
      // Guards the wrong implementation that reuses $MODULE as $SYMBOL: a bare
      // `import os` binds no separate symbol on a real (non-redacted) run
      // either, so inventing one here would make recovered output disagree
      // with intact output — exactly the version-dependence this module
      // exists to remove.
      const outcome = recoverSpan('import os', PYTHON);
      expect(mv(outcome, '$MODULE')).toBe('os');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });
  });

  describe('Go', () => {
    it('recovers an unaliased single import, no $SYMBOL', () => {
      const outcome = recoverSpan('import "net/http"', GO);
      expect(mv(outcome, '$MODULE')).toBe('net/http');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });

    it('recovers an aliased single import', () => {
      const outcome = recoverSpan('import myjson "encoding/json"', GO);
      expect(mv(outcome, '$MODULE')).toBe('encoding/json');
      expect(mv(outcome, '$SYMBOL')).toBe('myjson');
    });

    it('recovers the CURRENT item from a grouped span that GROWS with each match', () => {
      // Measured on 1.164.0: a grouped import's reported span is not tight
      // per item — it starts at `import (` and grows to include every prior
      // item too. Guards the wrong (and more obvious) implementation of
      // "take the first string literal", which is correct for the single
      // form but would recover "fmt" for every one of these four real,
      // measured spans from go-api/main.go instead of each one's own item.
      const cases: [span: string, module: string, symbol: string | undefined][] = [
        ['import (\n\t"fmt"', 'fmt', undefined],
        ['import (\n\t"fmt"\n\t"os"', 'os', undefined],
        [
          'import (\n\t"fmt"\n\t"os"\n\tmux "github.com/gorilla/mux"',
          'github.com/gorilla/mux',
          'mux',
        ],
        [
          'import (\n\t"fmt"\n\t"os"\n\tmux "github.com/gorilla/mux"\n\t"myproject/internal/orders"',
          'myproject/internal/orders',
          undefined,
        ],
      ];
      for (const [span, module, symbol] of cases) {
        const outcome = recoverSpan(span, GO);
        expect(mv(outcome, '$MODULE'), span).toBe(module);
        expect(mv(outcome, '$SYMBOL'), span).toBe(symbol);
      }
    });
  });

  describe('Rust', () => {
    it('recovers a single use, splitting at the LAST ::, module space-joined', () => {
      // Guards the wrong implementation that leaves the literal `::` in
      // $MODULE instead of reproducing Semgrep's own space-joined rendering
      // for a multi-segment capture (measured: "crate models", not
      // "crate::models").
      const outcome = recoverSpan('use crate::models::User', RUST);
      expect(mv(outcome, '$MODULE')).toBe('crate models');
      expect(mv(outcome, '$SYMBOL')).toBe('User');
    });

    it('recovers a single-segment module untouched (nothing to join)', () => {
      const outcome = recoverSpan('use std::HashMap', RUST);
      expect(mv(outcome, '$MODULE')).toBe('std');
      expect(mv(outcome, '$SYMBOL')).toBe('HashMap');
    });

    it('recovers the CURRENT item from a grouped span that GROWS with each match', () => {
      // Same measured growth as Go's grouped import — guards "take the first
      // item", which would recover "web" for all three of these real spans
      // from rust-actix/main.rs's 10-item group instead of each one's own.
      const cases: [span: string, symbol: string][] = [
        ['use actix_web::{web', 'web'],
        ['use actix_web::{web, App', 'App'],
        ['use actix_web::{web, App, HttpServer', 'HttpServer'],
      ];
      for (const [span, symbol] of cases) {
        const outcome = recoverSpan(span, RUST);
        expect(mv(outcome, '$MODULE'), span).toBe('actix_web');
        expect(mv(outcome, '$SYMBOL'), span).toBe(symbol);
      }
    });
  });

  describe('PHP', () => {
    it('splits at the LAST namespace separator, module space-joined', () => {
      // Guards the wrong implementation that leaves `\` in $MODULE instead of
      // reproducing Semgrep's own space-joined rendering (measured: "App Http
      // Controllers", not "App\Http\Controllers").
      const outcome = recoverSpan('use App\\Http\\Controllers\\OrderController', PHP_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('App Http Controllers');
      expect(mv(outcome, '$SYMBOL')).toBe('OrderController');
    });
  });

  describe('Java', () => {
    it('recovers a plain import, no $SYMBOL, module space-joined', () => {
      const outcome = recoverSpan('import java.util.List', JAVA_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('java util List');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });

    it('recovers a static import', () => {
      const outcome = recoverSpan('import static java.util.Collections.emptyList', JAVA_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('java util Collections emptyList');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });

    it('recovers a wildcard import with the trailing .* excluded from $MODULE', () => {
      // Guards the wrong implementation that leaves ".*" attached (recovering
      // "com example util *", which no real run ever reports) or that drops
      // the whole match instead of the wildcard marker alone.
      const outcome = recoverSpan('import com.example.util.*', JAVA_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('com example util');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });
  });

  describe('C#', () => {
    it('recovers a plain using — span includes the trailing ; — no $SYMBOL', () => {
      // Measured: the plain form's span includes the `;`; the aliased form's
      // (below) does not. Guards an implementation that assumes one shape and
      // silently drops the other.
      const outcome = recoverSpan('using System.Collections.Generic;', CSHARP_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('System Collections Generic');
      expect(mv(outcome, '$SYMBOL')).toBeUndefined();
    });

    it('recovers a single-segment plain using untouched (nothing to join)', () => {
      const outcome = recoverSpan('using System;', CSHARP_IMPORT);
      expect(mv(outcome, '$MODULE')).toBe('System');
    });

    it('recovers an aliased using — span does NOT include the trailing ;', () => {
      const outcome = recoverSpan('using Json = System.Text.Json.JsonSerializer', CSHARP_IMPORT);
      expect(mv(outcome, '$SYMBOL')).toBe('Json');
      expect(mv(outcome, '$MODULE')).toBe('System Text Json JsonSerializer');
    });
  });

  describe('Ruby', () => {
    it('recovers require, require_relative and load — all $MODULE only', () => {
      const cases: [span: string, expected: string][] = [
        ['require "net/http"', 'net/http'],
        ['require_relative "./user"', './user'],
        ['load "legacy_tasks.rb"', 'legacy_tasks.rb'],
      ];
      for (const [span, expected] of cases) {
        const outcome = recoverSpan(span, RUBY_IMPORT);
        expect(mv(outcome, '$MODULE'), span).toBe(expected);
        expect(mv(outcome, '$SYMBOL'), span).toBeUndefined();
      }
    });
  });
});

describe('recoverMetavars — counting and degradation', () => {
  it('leaves a match that already has metavars untouched and counts it intact', () => {
    const json = {
      results: [
        {
          check_id: 'guardian-route-express',
          path: FILE,
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: 10 },
          extra: {
            metadata: { guardian_kind: 'route', framework: 'express' },
            metavars: { $PATH: { abstract_content: "'/real'" } },
          },
        },
      ],
    };
    // A source that would recover something *different*, proving we did not
    // overwrite: real metavars are more precise than anything we reconstruct.
    const outcome = recoverMetavars(json, new Map([[FILE, "app.get('/other', h)"]]));
    expect(outcome.intact).toBe(1);
    expect(outcome.recovered).toBe(0);
    expect(mv(outcome, '$PATH')).toBe("'/real'");
  });

  it('treats an empty metavars object as missing and recovers into it', () => {
    const source = "app.get('/health', h)";
    const json = {
      results: [
        {
          check_id: 'guardian-route-express',
          path: FILE,
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: Buffer.byteLength(source, 'utf8') },
          extra: { metadata: { guardian_kind: 'route' }, metavars: {} },
        },
      ],
    };
    const outcome = recoverMetavars(json, new Map([[FILE, source]]));
    expect(outcome.recovered).toBe(1);
    expect(mv(outcome, '$PATH')).toBe("'/health'");
  });

  it('counts a file missing from the map as unrecoverable without throwing', () => {
    const { json } = scenario("app.get('/health', h)", "app.get('/health', h)", ROUTE);
    const outcome = recoverMetavars(json, new Map());
    expect(outcome.unrecoverable).toBe(1);
    expect(outcome.recovered).toBe(0);
    expect(mv(outcome, '$PATH')).toBeUndefined();
  });

  it('counts an offset past end-of-file as unrecoverable without throwing', () => {
    const source = "app.get('/health', h)";
    const json = {
      results: [
        {
          check_id: 'x',
          path: FILE,
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: 99_999 },
          extra: { metadata: ROUTE },
        },
      ],
    };
    const outcome = recoverMetavars(json, new Map([[FILE, source]]));
    expect(outcome.unrecoverable).toBe(1);
  });

  it('degrades rather than hangs on an unterminated string literal', () => {
    // `skipString` runs to end-of-span when a quote never closes. That exit was
    // an uncovered statement while it was also the mechanism behind a route
    // -fabrication defect, so it is pinned here. A truncated span is not
    // hypothetical: `end.offset` can land mid-literal if the file changed.
    const outcome = recoverSpan("app.use('/api", { guardian_kind: 'mount' });
    expect(outcome.unrecoverable).toBe(1);
    expect(recoverSpan("app.get('/oops", ROUTE).recovered + outcome.recovered).toBe(0);
  });

  it('never throws on malformed input', () => {
    expect(() => recoverMetavars(null, new Map())).not.toThrow();
    expect(() => recoverMetavars({ results: 'nope' }, new Map())).not.toThrow();
    expect(() => recoverMetavars({ results: [{ nonsense: true }] }, new Map())).not.toThrow();
    expect(recoverMetavars(null, new Map())).toMatchObject({
      intact: 0,
      recovered: 0,
      unrecoverable: 0,
    });
  });

  it('ignores matches with no guardian_kind rather than calling them unrecoverable', () => {
    // extract.ts skips these entirely, so counting them would fabricate a
    // "broken toolchain" signal out of a rule pack that simply has other rules.
    const json = {
      results: [
        {
          check_id: 'someone-elses-rule',
          path: FILE,
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: 5 },
          extra: { metadata: { category: 'security' } },
        },
      ],
    };
    const outcome = recoverMetavars(json, new Map([[FILE, 'hello world']]));
    expect(outcome).toMatchObject({ intact: 0, recovered: 0, unrecoverable: 0 });
  });

  it('does not mutate the input JSON', () => {
    const { json, sources } = scenario("app.get('/health', h)", "app.get('/health', h)", ROUTE);
    recoverMetavars(json, sources);
    expect(json.results[0]?.extra).not.toHaveProperty('metavars');
  });

  it('counts several results independently', () => {
    const source = "app.get('/health', h)\napp.use('/api', usersRouter)";
    const buf = Buffer.from(source, 'utf8');
    const one = "app.get('/health', h)";
    const two = "app.use('/api', usersRouter)";
    const json = {
      results: [
        {
          check_id: 'a', path: FILE,
          start: { line: 1, col: 1, offset: buf.indexOf(one) },
          end: { line: 1, col: 1, offset: buf.indexOf(one) + one.length },
          extra: { metadata: { guardian_kind: 'route' } },
        },
        {
          check_id: 'b', path: FILE,
          start: { line: 2, col: 1, offset: buf.indexOf(two) },
          end: { line: 2, col: 1, offset: buf.indexOf(two) + two.length },
          extra: { metadata: { guardian_kind: 'mount' } },
        },
        {
          check_id: 'c', path: 'missing.ts',
          start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 1, offset: 4 },
          extra: { metadata: { guardian_kind: 'env' } },
        },
      ],
    };
    const outcome = recoverMetavars(json, new Map([[FILE, source]]));
    expect(outcome).toMatchObject({ intact: 0, recovered: 2, unrecoverable: 1 });
  });
});

describe('recoverMetavars — byte offsets are not string indices', () => {
  it('slices by byte when a non-ASCII comment precedes the match', () => {
    // 10 × U+2615 (3 bytes each) plus two 2-byte letters put the byte offset
    // 22 code units ahead of the UTF-16 index. A naive `text.slice(start, end)`
    // starts 22 characters into the call and reports `'ok'` as the path.
    const source = "// ☕☕☕☕☕☕☕☕☕☕ configuração\napp.get('/health', (req, res) => res.send('ok'));";
    const span = "app.get('/health', (req, res) => res.send('ok'))";
    const outcome = recoverSpan(span, ROUTE, source);

    expect(mv(outcome, '$PATH')).toBe("'/health'");
    expect(mv(outcome, '$PATH')).not.toBe("'ok'");

    // Guard the guard: assert the two index spaces really do diverge here, so
    // this test cannot quietly stop testing anything.
    const buf = Buffer.from(source, 'utf8');
    expect(buf.indexOf(Buffer.from(span, 'utf8'))).not.toBe(source.indexOf(span));
  });

  it('recovers correctly when the non-ASCII text is inside the span itself', () => {
    const span = "app.get('/café', h)";
    expect(mv(recoverSpan(span, ROUTE), '$PATH')).toBe("'/café'");
  });
});

/**
 * Every span below is a real 1.164.0 observation from the auditor's corpus
 * (`test/fixtures/surface/frameworks/`), and every expected value is Semgrep
 * 1.86.0's own `abstract_content` for the same match — the parity the pack
 * header promises. Where the two disagreed, that disagreement WAS the defect.
 */
describe('recoverMetavars — fluent chains: the span grows rightwards', () => {
  const EXPRESS = { guardian_kind: 'route', framework: 'express' };

  /* `app.get('/chain-a', h).post('/chain-b', h);` reports TWO matches whose
     spans share a left edge — the outer call's receiver IS the inner call. */
  const CHAIN_SOURCE = "app.get('/chain-a', h).post('/chain-b', h);";

  it('reads the INNER call when the span stops at its closing bracket', () => {
    const outcome = recoverSpan("app.get('/chain-a', h)", EXPRESS, CHAIN_SOURCE);
    expect(mv(outcome, '$PATH')).toBe("'/chain-a'");
    expect(mv(outcome, '$METHOD')).toBe('get');
  });

  /* The regression this whole helper exists for: anchoring on the FIRST `(`
     read `'/chain-a'` out of this span too, so `/chain-a` was emitted twice
     and `/chain-b` never — while Semgrep 1.86.0 binds $PATH="'/chain-b'" and
     $METHOD="post" here. */
  it('reads the OUTER call, path and verb together, from the longer span', () => {
    const outcome = recoverSpan("app.get('/chain-a', h).post('/chain-b', h)", EXPRESS, CHAIN_SOURCE);
    expect(mv(outcome, '$PATH')).toBe("'/chain-b'");
    expect(mv(outcome, '$METHOD')).toBe('post');
  });

  it('handles a chain broken across lines, which is canonical Hono', () => {
    const source =
      "app\n  .get('/hono/a', (c) => c.text('a'))\n  .post('/hono/b', (c) => c.text('b'));";
    const span = "app\n  .get('/hono/a', (c) => c.text('a'))\n  .post('/hono/b', (c) => c.text('b'))";
    const outcome = recoverSpan(span, EXPRESS, source);
    expect(mv(outcome, '$PATH')).toBe("'/hono/b'");
    expect(mv(outcome, '$METHOD')).toBe('post');
  });

  /* The counter-case that rules out "just take the last call in the span".
     Semgrep's span for `app.MapPost(...).RequireAuthorization()` STOPS at the
     MapPost call's `)`, so the trailing call is not in the span at all — but a
     span that did include a trailing empty call must still read the path off
     the call that closes at the end, not off whichever call came last. */
  it('is unaffected by a trailing chained call outside the span', () => {
    const source = 'app.MapPost("/minimal/orders", () => Results.Created()).RequireAuthorization();';
    const outcome = recoverSpan(
      'app.MapPost("/minimal/orders", () => Results.Created())',
      { guardian_kind: 'route', framework: 'aspnet-minimal' },
      source,
    );
    expect(mv(outcome, '$PATH')).toBe('"/minimal/orders"');
    expect(mv(outcome, '$METHOD')).toBe('MapPost');
  });

  /* Laravel's fluent form is the same shape in another language: the verb call
     is LAST and the first `(` belongs to `middleware(...)`, whose argument is
     an array of middleware names. */
  it('reads past a leading Laravel middleware call', () => {
    const span =
      "Route::middleware(['auth:sanctum'])->get('/orders/secure', [OrderController::class, 'secure'])";
    const outcome = recoverSpan(span, { guardian_kind: 'route', framework: 'laravel' });
    expect(mv(outcome, '$PATH')).toBe("'/orders/secure'");
    expect(mv(outcome, '$METHOD')).toBe('get');
  });

  /* Ruby's DSL has no brackets at all, so it must still fall through to the
     first string literal rather than to nothing. */
  it('still falls through to the first literal for a bracket-less Ruby route', () => {
    const outcome = recoverSpan("get '/rails/orders', to: 'orders#index'", {
      guardian_kind: 'route',
      framework: 'rails',
    });
    expect(mv(outcome, '$PATH')).toBe("'/rails/orders'");
    expect(mv(outcome, '$METHOD')).toBe('get');
  });
});

describe('recoverMetavars — mount with middleware between prefix and router', () => {
  const MOUNT = { guardian_kind: 'mount', framework: 'express' };

  it('reads the LAST argument as $ROUTER, not the one after the prefix', () => {
    const outcome = recoverSpan("app.use('/api/users', authMw, usersRouter)", MOUNT);
    expect(mv(outcome, '$PREFIX')).toBe("'/api/users'");
    // `authMw` here is what "the next identifier after the literal" produced,
    // and it binds to nothing in buildPrefixIndex — which leaves every route in
    // the mounted file path_partial, the same outcome as no mount at all.
    expect(mv(outcome, '$ROUTER')).toBe('usersRouter');
  });

  it('still reads the two-argument form', () => {
    const outcome = recoverSpan("app.use('/admin', usersRouter)", MOUNT);
    expect(mv(outcome, '$PREFIX')).toBe("'/admin'");
    expect(mv(outcome, '$ROUTER')).toBe('usersRouter');
  });

  /* Pre-existing, deliberate truncation: `ns.router` recovers as the bare
     `ns`, which is what the import binds and therefore what buildPrefixIndex
     can match. guardian-mount-express's comment records why that is a
     coincidence rather than a correct reading; this pins that it survived. */
  it('keeps the bare-identifier truncation for a namespaced router', () => {
    const outcome = recoverSpan("app.use('/api', ns.router)", MOUNT);
    expect(mv(outcome, '$ROUTER')).toBe('ns');
  });
});

describe('recoverMetavars — import forms the synthesizers used to lose', () => {
  const ESM = { guardian_kind: 'import', framework: 'esm' };
  const PHP_IMPORT = { guardian_kind: 'import', framework: 'php' };
  const RUST = { guardian_kind: 'import', framework: 'rust' };
  const CSHARP_IMPORT = { guardian_kind: 'import', framework: 'csharp' };
  const PYTHON = { guardian_kind: 'import', framework: 'python' };

  it('binds the default half of a mixed import', () => {
    const outcome = recoverSpan("import def, { helperA } from './helpers.js'", ESM);
    expect(mv(outcome, '$SYMBOL')).toBe('def');
    expect(mv(outcome, '$MODULE')).toBe('./helpers.js');
  });

  /* Semgrep's span for a re-export starts INSIDE the statement — no `export`
     and no `import` keyword in it at all. */
  it('binds a re-export whose span carries no keyword', () => {
    const outcome = recoverSpan(
      "thing } from './thing.js'",
      ESM,
      "export { thing } from './thing.js';",
    );
    expect(mv(outcome, '$SYMBOL')).toBe('thing');
    expect(mv(outcome, '$MODULE')).toBe('./thing.js');
  });

  /* Review 8, finding 1: TypeScript's `type` keyword, and multi-line
     re-exports — the spans exactly as Semgrep 1.176.1 reported them. On a copy
     of mcp/src, 368 `import type` and 16 multi-line re-export matches were
     unrecoverable, and the surface run failed for them. */
  it.each([
    ["import type { Thing } from './types.js'", 'Thing', './types.js'],
    ["import type Def from './def.js'", 'Def', './def.js'],
    ["import type * as NS from './ns.js'", 'NS', './ns.js'],
    ["import { type Inline, other } from './inline.js'", 'Inline', './inline.js'],
    // A default import NAMED `type`: the keyword is the name.
    ["import type from './typeisname.js'", 'type', './typeisname.js'],
    // One span per name of a multi-line re-export, each from its name on.
    ["first,\n  second,\n} from './multi.js'", 'first', './multi.js'],
    ["second,\n} from './multi.js'", 'second', './multi.js'],
    ["more as alias,\n} from './multi2.js'", 'more', './multi2.js'],
    ["import {\n  spread1,\n  spread2,\n} from './spread.js'", 'spread1', './spread.js'],
  ])('binds %j', (span, symbol, module) => {
    const outcome = recoverSpan(span, ESM);
    expect(outcome.unrecoverable).toBe(0);
    expect(mv(outcome, '$SYMBOL')).toBe(symbol);
    expect(mv(outcome, '$MODULE')).toBe(module);
  });

  it('an unreadable import edge is counted as a lost edge, not a lost route', () => {
    const outcome = recoverSpan("not an import '/x'", ESM);
    expect(outcome.unrecoverable).toBe(1);
    expect(outcome.lostEdges).toBe(1);
    expect(outcome.unreadableRouteFiles).toEqual([]);
  });

  /* 1.86.0 binds the IMPORTED name, never the local alias — so recovery must
     too, even though `R2` is the name buildPrefixIndex would need. A router
     imported under an alias therefore does not resolve its mount; the route
     stays path_partial, which is the honest outcome for a link this resolver
     cannot follow. */
  it('binds the imported name of an aliased named import, matching 1.86.0', () => {
    const outcome = recoverSpan("import { Router as R2 } from 'express'", ESM);
    expect(mv(outcome, '$SYMBOL')).toBe('Router');
  });

  it('takes the LAST item of a PHP group use, whose span grows', () => {
    const source = 'use App\\Models\\{Order, Invoice};';
    const first = recoverSpan('use App\\Models\\{Order', PHP_IMPORT, source);
    expect(mv(first, '$MODULE')).toBe('App Models');
    expect(mv(first, '$SYMBOL')).toBe('Order');

    const second = recoverSpan('use App\\Models\\{Order, Invoice', PHP_IMPORT, source);
    expect(mv(second, '$MODULE')).toBe('App Models');
    // `{Order` is what the old `^use\s+(\S+)$` regex produced for the first
    // span; the second produced nothing at all.
    expect(mv(second, '$SYMBOL')).toBe('Invoice');
  });

  it('strips the `function` keyword from a PHP function import', () => {
    const outcome = recoverSpan('use function App\\Support\\slugify', PHP_IMPORT);
    expect(mv(outcome, '$MODULE')).toBe('App Support');
    expect(mv(outcome, '$SYMBOL')).toBe('slugify');
  });

  /* Reproduces a Semgrep quirk rather than a sensible reading: an ALIASED PHP
     `use` splits at the FIRST separator and drops the alias, so 1.86.0 reports
     $MODULE="App" and $SYMBOL="Support Helper" — neither of which is the name
     the statement binds (`H`). Parity with an intact run is the contract; see
     synthesizePhpImport. */
  it('reproduces 1.86.0 for an aliased PHP use, quirk and all', () => {
    const outcome = recoverSpan('use App\\Support\\Helper as H', PHP_IMPORT);
    expect(mv(outcome, '$MODULE')).toBe('App');
    expect(mv(outcome, '$SYMBOL')).toBe('Support Helper');
  });

  it('drops a Rust alias, single and grouped', () => {
    const single = recoverSpan('use std::collections::HashMap as Map', RUST);
    expect(single && mv(single, '$MODULE')).toBe('std collections');
    expect(mv(single, '$SYMBOL')).toBe('HashMap');

    const grouped = recoverSpan('use rocket::{get as rget', RUST, 'use rocket::{get as rget, routes};');
    expect(mv(grouped, '$MODULE')).toBe('rocket');
    expect(mv(grouped, '$SYMBOL')).toBe('get');
  });

  /* A grouped item may carry its own path; 1.86.0 folds that prefix into
     $MODULE instead of leaving `routing::get` sitting in $SYMBOL. */
  it('folds a grouped Rust item path into $MODULE', () => {
    const source = 'use axum::{routing::get, routing::post, Router};';
    const first = recoverSpan('use axum::{routing::get', RUST, source);
    expect(mv(first, '$MODULE')).toBe('axum routing');
    expect(mv(first, '$SYMBOL')).toBe('get');

    const third = recoverSpan('use axum::{routing::get, routing::post, Router', RUST, source);
    expect(mv(third, '$MODULE')).toBe('axum');
    expect(mv(third, '$SYMBOL')).toBe('Router');
  });

  it('strips `static` from a C# using directive', () => {
    const outcome = recoverSpan('using static System.Math;', CSHARP_IMPORT);
    expect(mv(outcome, '$MODULE')).toBe('System Math');
  });

  /* Semgrep space-joins a multi-segment capture, Python's $MODULE included.
     moduleEdges.ts's buildSpecifier undoes it so resolvePython still gets
     dots — the two halves have to move together. */
  it('space-joins an absolute dotted Python module, and only that', () => {
    expect(mv(recoverSpan('from django.urls import path', PYTHON), '$MODULE')).toBe('django urls');
    expect(mv(recoverSpan('from .models import User', PYTHON), '$MODULE')).toBe('.models');
    expect(mv(recoverSpan('from . import views', PYTHON), '$MODULE')).toBe('.');
  });
});

describe('recoverMetavars — destructured environment reads', () => {
  const ENV = { guardian_kind: 'env' };

  /* Without its own branch this span fell through to the trailing
     member-access fallback, which reads the last `.name` — and the span ENDS
     in `process.env`, so every destructured read was inventoried as a variable
     called `env`. */
  it('binds the first destructured name, not the trailing member', () => {
    const outcome = recoverSpan('const { STRIPE_KEY, SENTRY_DSN } = process.env', ENV);
    expect(mv(outcome, '$NAME')).toBe('STRIPE_KEY');
  });

  it('leaves the member and index forms alone', () => {
    expect(mv(recoverSpan('process.env.DATABASE_URL', ENV), '$NAME')).toBe('DATABASE_URL');
    expect(mv(recoverSpan("process.env['REDIS_URL']", ENV), '$NAME')).toBe("'REDIS_URL'");
  });

  it('reads the name from a two-argument .NET overload', () => {
    const outcome = recoverSpan(
      'Environment.GetEnvironmentVariable("TWO_ARG", EnvironmentVariableTarget.Process)',
      ENV,
    );
    expect(mv(outcome, '$NAME')).toBe('"TWO_ARG"');
  });
});
