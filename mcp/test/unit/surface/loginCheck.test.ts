import { describe, expect, it } from 'vitest';

import { loginCheckSummary, withLoginChecks } from '../../../src/surface/loginCheck.js';
import type { RouteRecord } from '../../../src/types.js';

function route(file: string, line: number, over: Partial<RouteRecord> = {}): RouteRecord {
  return {
    method: 'GET',
    path_raw: '/x',
    path_resolved: '/x',
    path_partial: false,
    confidence: 'high',
    framework: 'test',
    language: 'test',
    file,
    line,
    auth_hint: 'unknown',
    params: [],
    provenance: 'code',
    ...over,
  };
}

/** The answer for the route on the line that holds `«`; the mark is removed before reading. */
function answer(...source: string[]): string | undefined {
  const line = source.findIndex((l) => l.includes('«')) + 1;
  if (line === 0) throw new Error('no line is marked');
  const text = source.join('\n').replace('«', '');
  return withLoginChecks([route('/p/f', line)], new Map([['/p/f', text]]))[0]?.login_check;
}

describe('login_check — a guard on the route', () => {
  it.each<[string, string[]]>([
    ['flask decorator below the route', ["«@app.route('/a')", '@login_required', 'def a():', '    return 1']],
    ['flask decorator above the route', ['@jwt_required()', "«@app.route('/a')", 'def a():', '    return 1']],
    ['flask body', ["«@app.route('/a')", 'def a():', "    if not session.get('uid'):", '        abort(401)', '    return 1']],
    ['fastapi parameter', ["«@router.get('/a')", 'def a(', '    db: Session,', '    user: User = Depends(get_current_user),', ') -> A:', '    return 1']],
    ['flask session read', ["«@app.route('/a')", 'def a():', '    uid = session.get("uid")', '    return uid']],
    ['fastapi superuser', ["«@router.get('/a', dependencies=[Depends(get_current_active_superuser)])", 'def a():', '    return 1']],
    ['api key', ["«router.all('/a', requireApiKey, async (req, res) => {", '});']],
    ['express argument', ["«app.get('/a', requireAuth, (req, res) => {", '  res.json(1);', '});']],
    ['express short name', ["«router.post('/a', auth, (req, res) => {", '  res.json(1);', '});']],
    ['express body', ["«app.get('/a', async (req, res) => {", '  const o = await Order.findById(req.params.id);', '  if (o.owner !== req.user.id) return res.sendStatus(404);', '});']],
    ['nest guard', ['@UseGuards(JwtGuard)', "«@Get('/a')", 'find() {', '  return 1;', '}']],
    ['spring', ['«@GetMapping("/a")', '@PreAuthorize("hasRole(\'ADMIN\')")', 'public A a() {', '  return x;', '}']],
    ['asp.net', ['    [Authorize]', '    «[HttpGet("/a")]', '    public A Get()', '    {', '        return x;', '    }']],
    ['laravel middleware', ["«Route::get('/a', [A::class, 'show'])->middleware('auth:api');"]],
    ['php session', ["«$app->get('/a', function ($req, $res) {", "    if (empty($_SESSION['uid'])) { return $res->withStatus(401); }", '});']],
    ['gin', ['«r.GET("/a", AuthMiddleware(), func(c *gin.Context) {', '  c.JSON(200, 1)', '})']],
    ['wordpress', ["«register_rest_route('x/v1', '/a', [", "  'permission_callback' => 'my_check',", ']);']],
    ['django view told to ask', ["«path('a', View.as_view(login_required=True), name='a'),"]],
    ['the user of an express session', ["«app.get('/a', (req, res) => {", '  if (!req.session.userId) return res.sendStatus(401);', '});']],
    ['an id in the php session', ["«$app->get('/a', function ($req, $res) {", "    $me = $_SESSION['id'];", '});']],
    ['laravel middleware list', ["«Route::get('/a', [A::class, 'show'])->middleware(['web', 'auth']);"]],
  ])('%s', (_name, source) => {
    expect(answer(...source)).toBe('on_route');
  });
});

describe('login_check — declared public', () => {
  it.each<[string, string[]]>([
    ['asp.net', ['[Authorize]', '«[HttpGet("/a")]', '[AllowAnonymous]', 'public A Get()', '{', '}']],
    ['wordpress', ["«register_rest_route('x/v1', '/a', [", "  'permission_callback' => '__return_true',", ']);']],
    ['nest', ['@Public()', "«@Get('/a')", 'find() {', '}']],
  ])('%s: the opening wins over a guard beside it', (_name, source) => {
    expect(answer(...source)).toBe('declared_public');
  });
});

describe('login_check — a guard for the whole file', () => {
  it.each<[string, string[]]>([
    ['express router', ['router.use(requireAuth);', "«router.get('/a', (req, res) => {", '  res.json(1);', '});']],
    ['fastapi router', ['router = APIRouter(dependencies=[Depends(get_current_user)])', "«@router.get('/a')", 'def a():', '    return 1']],
    ['nest controller', ['@UseGuards(JwtGuard)', "@Controller('x')", 'export class X {', "  «@Get('/a')", '  find() {', '    return 1;', '  }', '}']],
    ['rails', ['before_action :authenticate_user!', "«get '/a', to: 'a#show'"]],
    ['laravel group', ["Route::middleware('auth')->group(function () {", "    «Route::get('/a', [A::class, 'show']);", '});']],
  ])('%s', (_name, source) => {
    expect(answer(...source)).toBe('in_file');
  });

  it.each<[string, string[]]>([
    ['fastapi router made over several lines', ['router = APIRouter(', '    prefix="/x",', '    dependencies=[Depends(get_current_user)],', ')', "«@router.get('/a')", 'def a():', '    return 1']],
    ['an inline guard that refuses', ['app.use((req, res, next) => {', '  if (!req.user) return res.sendStatus(401);', '  next();', '});', "«app.get('/a', (req, res) => {", '  res.json(1);', '});']],
    ['gin, a group made from the guarded engine', ['func main() {', '  r := gin.New()', '  r.Use(AuthRequired())', '  v1 := r.Group("/v1")', '  «v1.GET("/a", func(c *gin.Context) {', '    c.JSON(200, 1)', '  })', '}']],
    ['asp.net minimal group', ['var g = app.MapGroup("/x").RequireAuthorization();', '«g.MapGet("/a", () => 1);']],
    ['asp.net controller', ['[Authorize]', '[ApiController]', 'public class A : ControllerBase', '{', '    «[HttpGet("/a")]', '    public int Get() => 1;', '}']],
    ['axum layer, below the routes it covers', ['let app = Router::new()', '    «.route("/a", get(|| async { 1 }))', '    .layer(middleware::from_fn(require_auth));']],
    ['laravel group, its brace on the next line', ["Route::group(['middleware' => ['auth']], function ()", '{', "    «Route::get('/a', fn () => 1);", '});']],
  ])('%s', (_name, source) => {
    expect(answer(...source)).toBe('in_file');
  });

  it('a group with a guard covers what is inside it, not what is beside it', () => {
    const source = ["Route::get('/open', fn () => 1);", "Route::middleware('auth')->group(function () {", "    Route::get('/in', fn () => 2);", '});', "Route::get('/after', fn () => 3);"];
    const read = withLoginChecks([route('/p/f', 1), route('/p/f', 3), route('/p/f', 5)], new Map([['/p/f', source.join('\n')]]));
    expect(read.map((r) => r.login_check)).toEqual(['not_seen', 'in_file', 'not_seen']);
  });

  it('a mounted login router guards nothing', () => {
    expect(answer("app.use('/auth', authRouter);", "«app.get('/a', (req, res) => {", '  res.json(1);', '});')).toBe('not_seen');
  });

  it.each<[string, string[]]>([
    ['one on another path', ["app.use('/admin', requireAuth);"]],
    ['one on another router', ['adminRouter.use(requireAuth);']],
    ['one given to another router', ['admin = APIRouter(dependencies=[Depends(get_current_user)])']],
    ['one on another group', ['auth := r.Group("/admin")', 'auth.Use(AuthRequired())']],
    ['a session restored, not asked for', ["app.use(passport.authenticate('session'));"]],
    ['a user handed to the pages, nobody refused', ['app.use((req, res, next) => { res.locals.user = req.user; next(); });']],
    ['one of another method', ['  @UseGuards(AuthGuard)', '  helper() {}', '']],
    ['one chained to another route', ["Route::middleware('auth')->get('/me', fn () => 1);"]],
    ['one that leaves some actions out', ["before_action :authenticate_user!, only: [:edit]"]],
    ['an import', ["import { requireAuth } from './middleware/auth';", "const { requireLogin } = require('./middleware');", 'from middleware import require_auth']],
  ])('%s is not one for this route', (_name, before) => {
    expect(answer(...before, "«app.get('/a', (req, res) => {", '  res.json(1);', '});')).toBe('not_seen');
  });

  it('a guard on a path covers the routes below that path', () => {
    const source = "app.use('/admin/*', requireAuth);\napp.get('/admin/a', (req, res) => {});\napp.get('/open', (req, res) => {});";
    const read = withLoginChecks([route('/p/f', 2, { path_raw: '/admin/a' }), route('/p/f', 3, { path_raw: '/open' })], new Map([['/p/f', source]]));
    expect(read.map((r) => r.login_check)).toEqual(['in_file', 'not_seen']);
  });

  it('a guard set after the route does not cover it', () => {
    expect(answer("«app.get('/a', (req, res) => {", '  res.json(1);', '});', 'app.use(requireAuth);')).toBe('not_seen');
  });

  it('a guard inside ANOTHER route is not one for the file', () => {
    const source = ["app.get('/a', requireAuth, (req, res) => {", '  res.json(1);', '});', "app.get('/b', (req, res) => {", '  res.json(2);', '});'].join('\n');
    const read = withLoginChecks([route('/p/f', 1), route('/p/f', 4)], new Map([['/p/f', source]]));
    expect(read.map((r) => r.login_check)).toEqual(['on_route', 'not_seen']);
  });
});

describe('login_check — nothing seen', () => {
  it.each<[string, string[]]>([
    ['express', ["«app.delete('/a/:id', async (req, res) => {", '  await Order.deleteOne({ _id: req.params.id });', '});']],
    ['flask', ["«@app.route('/a')", 'def a():', '    return 1']],
    ['a comment about login is not a check', ["«app.get('/a', (req, res) => {", '  // TODO: requireAuth here', '  res.json(1); // no req.user yet', '});']],
    ['a python comment', ["«@app.route('/a')", 'def a():', '    # login_required?', '    return 1  # session["uid"]']],
    ['the session of the database is not the user\'s', ["«@app.route('/a/<int:id>')", 'def a(id):', '    o = db.session.get(Order, id)', '    session.exec(select(Order))', '    return session.get(Order, id)']],
    ['a block comment', ["«app.get('/a', /* requireAuth, */ (req, res) => {", '  /*', '  requireAuth', '  */', '  res.json(1);', '});']],
    ['a docstring', ["«@app.route('/a')", 'def a():', '    """Return it. TODO: login_required."""', '    return 1']],
    ['a preference kept in the session', ["«@app.route('/a')", 'def a():', '    lang = session.get("lang", "pt")', "    token = session['csrf_token']", '    return page(lang)']],
    ['a page told that nobody is signed in', ["«app.get('/a', (req, res) => {", "  res.render('a', { isAuthenticated: false });", '});']],
    ['a word in a log line', ["«app.get('/a', (req, res) => {", "  log.info('auth', 'none');", '});']],
    ['words that only start like a guard', ["«app.get('/a', (req, res) => {", "  res.json({ author: 'x', authority: 1 });", '});']],
  ])('%s', (_name, source) => {
    expect(answer(...source)).toBe('not_seen');
  });

  it('a path with a star opens no comment', () => {
    expect(answer("app.get('/files/*', sendFile);", "«app.get('/a', requireAuth, (req, res) => {", '  res.json(1); /* done */', '});')).toBe('on_route');
  });

  it('the next handler is not part of this one', () => {
    expect(answer("«@app.route('/a')", 'def a():', '    return 1', '', "@app.route('/b')", '@login_required', 'def b():', '    return 2')).toBe('not_seen');
  });

  it.each<[string, string]>([
    ['django', "«    path('a/', views.a, name='a'),"],
    ['laravel', "«Route::get('/a', [A::class, 'show']);"],
    ['express', "«router.get('/a', orders.show);"],
  ])('%s: a handler in another file is not called unguarded', (_name, line) => {
    expect(answer(line)).toBe('handler_elsewhere');
  });
});

describe('login_check — what is left alone', () => {
  it('a route of a spec, and one whose file was not read, get no answer', () => {
    const source = "app.get('/a', (req, res) => {});";
    const read = withLoginChecks(
      [route('/p/f', 1, { provenance: 'openapi' as RouteRecord['provenance'] }), route('/p/gone', 1)],
      new Map([['/p/f', source]]),
    );
    expect(read.every((r) => !('login_check' in r))).toBe(true);
  });

  it('auth_hint is never changed by it', () => {
    const read = withLoginChecks([route('/p/f', 1)], new Map([['/p/f', "app.get('/a', requireAuth, (req, res) => {});"]]));
    expect(read[0]).toMatchObject({ auth_hint: 'unknown', login_check: 'on_route' });
  });

  it('a line past the end of the file does not throw', () => {
    expect(withLoginChecks([route('/p/f', 99)], new Map([['/p/f', 'x']]))[0]?.login_check).toBe('handler_elsewhere');
  });
});

describe('loginCheckSummary', () => {
  it('counts each answer and lists the writes first', () => {
    const summary = loginCheckSummary(
      [
        route('/p/f', 1, { path_resolved: '/b', login_check: 'not_seen' }),
        route('/p/f', 2, { path_resolved: '/c', method: 'DELETE', login_check: 'not_seen' }),
        route('/p/f', 3, { path_resolved: '/a', login_check: 'not_seen' }),
        route('/p/f', 4, { login_check: 'on_route' }),
        route('/p/f', 5, { login_check: 'in_file' }),
        route('/p/f', 6, { login_check: 'declared_public' }),
        route('/p/f', 7, { login_check: 'handler_elsewhere' }),
        route('/p/f', 8),
      ],
      2,
    );
    expect(summary).toMatchObject({ on_route: 1, in_file: 1, declared_public: 1, handler_elsewhere: 1, not_seen: 3 });
    expect(summary.not_seen_sample.map((r) => `${r.method} ${r.path_resolved}`)).toEqual(['DELETE /c', 'GET /a']);
  });
});
