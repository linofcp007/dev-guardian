/**
 * What a compose file hands to whoever scans the network: a data store or an
 * admin panel published on every interface, and an account created with a
 * password from the top of any guessing list.
 *
 * Both are what an automated attacker tries before anything clever — a
 * honeypot network counted scripted `admin`/`admin` logins and probes for
 * Jenkins, n8n, Flowise, MLflow and Metabase in November 2026 — and neither
 * is a fault of the application's code, so no code scanner names them.
 *
 * Pure: a parsed service definition in, facts out. `composeChecks.ts` turns
 * them into findings.
 *
 * **Errs towards silence.** Only images known by name are looked at for an
 * open port, because "a published port" alone describes every web app. An
 * address held in a variable (`${BIND}:5432:5432`) is unknown and stays
 * silent; a variable's own default (`${BIND:-127.0.0.1}`) is read, since it is
 * what runs when nobody sets it.
 *
 * Not read: `env_file`, a configuration file mounted into the container
 * (a `redis.conf` with `requirepass`), YAML merge keys (`<<`), and any compose
 * file other than the one at the project root.
 */

/** `open`: answers with no login. `store`: a database behind its own login. `panel`: an admin or automation UI. */
export type ExposedKind = 'open' | 'store' | 'panel';

interface ExposedService {
  kind: ExposedKind;
  /** The published ports as written, for the reader. */
  ports: string[];
}

interface DefaultLogin {
  /** The environment variable that sets it. Its value is never carried. */
  key: string;
  /** `none`: the store is told to accept anyone; `obvious`: a password every guessing list starts with. */
  why: 'obvious' | 'none';
}

/** Stores that ship with no login at all, unless the service sets one. */
const OPEN_BY_DEFAULT: ReadonlySet<string> = new Set([
  'redis', 'redis-stack', 'redis-stack-server', 'valkey', 'keydb', 'dragonfly', 'memcached', 'mongo', 'mongodb',
  'mongodb-community-server', 'etcd', 'qdrant', 'chroma', 'chromadb', 'weaviate', 'milvus', 'ollama', 'cassandra', 'solr',
]);

/** Stores that ask for a login. */
const STORES: ReadonlySet<string> = new Set([
  'postgres', 'postgresql', 'postgis', 'timescaledb', 'pgvector', 'mysql', 'mysql-server', 'mariadb', 'percona', 'mssql',
  'neo4j', 'rabbitmq', 'influxdb', 'clickhouse', 'clickhouse-server', 'couchdb', 'minio', 'elasticsearch', 'opensearch',
  'cockroach',
]);

/** Consoles that administer something else, or run what they are given. */
const PANELS: ReadonlySet<string> = new Set([
  'adminer', 'phpmyadmin', 'mongo-express', 'pgadmin4', 'redis-commander', 'redisinsight', 'portainer', 'portainer-ce',
  'portainer-ee', 'jenkins', 'n8n', 'flowise', 'langflow', 'mlflow', 'metabase', 'kibana', 'airflow', 'superset',
  'geoserver', 'dify-api', 'dify-web', 'base-notebook', 'minimal-notebook', 'scipy-notebook', 'tensorflow-notebook',
  'pytorch-notebook', 'datascience-notebook', 'pyspark-notebook', 'all-spark-notebook',
]);

/** The same words the server-abuse Semgrep pack calls an obvious password. */
const OBVIOUS_PASSWORD =
  /^(?:admin\d*|administrator|root|toor|test\d*|guest|demo\d*|user\d*|default|secret|pass|passw(?:or|0r)?d[\d!]*|p@ssw(?:or|0r)d\d*!?|change_?me\d*!?|1234\d*|qwerty\d*|letmein|welcome\d*|postgres|mysql|mongo|redis|rabbitmq|minioadmin|neo4j|example)$/i;

const PASSWORD_KEY = /(?:^|_)(?:PASSWORD|PASSWD|PASS)$/i;
/** A key that creates the first account of whatever the image is. */
const FIRST_ACCOUNT_KEY = /(?:ROOT|ADMIN|SUPERUSER|DEFAULT|INITIAL|BOOTSTRAP)\w*_(?:PASSWORD|PASSWD|PASS)$/i;
const USER_KEY = /(?:^|_)(?:USER|USERNAME|LOGIN)$/i;
const EMPTY_ALLOWED_KEY = /ALLOW_EMPTY_(?:ROOT_)?PASSWORD$/i;
const LOGIN_KEY = /PASS(?:WORD|WD)?$|API_?KEY|AUTH|TOKEN|ROOT_USERNAME$/i;
const LOGIN_IN_COMMAND = /requirepass|aclfile|--auth\b|--keyFile\b|redis\.conf|valkey\.conf|mongod\.conf/i;
const OFF = /^(?:|0|no|none|false|off|disabled)$/i;

/** Stands for what a variable with no default holds: never a value of its own. */
const UNKNOWN = '\u0000';

/**
 * `${NAME:-default}` as its default, any other variable as {@link UNKNOWN}.
 * One pass over a bounded string, no nesting: a default holding another
 * `${…}` keeps its closing brace and so matches nothing below.
 */
function interpolated(text: string): string {
  return text.replace(/\$\{\w+(?::?-([^}]*)|[^}]*)\}|\$\w+/g, (_all, fallback: string | undefined) => fallback ?? UNKNOWN);
}

/** `registry.example:5000/bitnami/redis:7@sha256:…` as `redis`; Microsoft's SQL Server image as `mssql`. */
function imageName(image: unknown): string {
  if (typeof image !== 'string') return '';
  const path = interpolated(image).split('@')[0]?.toLowerCase().split('/') ?? [];
  const last = (path.at(-1) ?? '').split(':')[0] ?? '';
  return last === 'server' && path.at(-2) === 'mssql' ? 'mssql' : last;
}

/** `environment` in either form, values as text; a key with no value here (taken from the shell) is left out. */
function environmentOf(service: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  const env = service['environment'];
  if (Array.isArray(env)) {
    for (const entry of env) {
      if (typeof entry !== 'string') continue;
      const at = entry.indexOf('=');
      if (at > 0) out.set(entry.slice(0, at).trim(), interpolated(entry.slice(at + 1).trim()));
    }
  } else if (isRecord(env)) {
    for (const [key, value] of Object.entries(env)) {
      if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
        out.set(key, interpolated(String(value).trim()));
      }
    }
  }
  return out;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isLoopback(address: string): boolean {
  return address.startsWith('127.') || address === '::1' || address === 'localhost';
}

/** The address of a short `[address:][host:]container` port, `''` when it names none (every interface). */
function addressOf(port: string): string {
  const bracketed = /^\[([^\]]*)\]:/.exec(port);
  if (bracketed !== null) return bracketed[1] ?? '';
  const parts = port.split(':');
  return parts.length >= 3 ? parts.slice(0, -2).join(':') : '';
}

/** The ports other machines can reach, as written. */
function openPorts(ports: unknown): string[] {
  if (!Array.isArray(ports)) return [];
  const out: string[] = [];
  for (const port of ports) {
    let address: string;
    let shown: string;
    if (typeof port === 'string' || typeof port === 'number') {
      shown = String(port);
      address = addressOf(interpolated(shown));
    } else if (isRecord(port)) {
      address = typeof port['host_ip'] === 'string' ? interpolated(port['host_ip']) : '';
      shown = [port['published'], port['target']].filter((v) => v !== undefined).join(':');
    } else {
      continue;
    }
    if (isLoopback(address) || address.includes(UNKNOWN)) continue;
    out.push(shown);
  }
  return out;
}

function commandText(service: Record<string, unknown>): string {
  const words = [service['command'], service['entrypoint'], service['volumes']].flat();
  return words.filter((w): w is string => typeof w === 'string').join(' ');
}

function setsLogin(service: Record<string, unknown>, env: ReadonlyMap<string, string>): boolean {
  if (LOGIN_IN_COMMAND.test(commandText(service))) return true;
  for (const [key, value] of env) {
    if (LOGIN_KEY.test(key) && !EMPTY_ALLOWED_KEY.test(key) && !OFF.test(value)) return true;
  }
  return false;
}

/** The login the image comes with was switched off by hand. */
function loginSwitchedOff(env: ReadonlyMap<string, string>): boolean {
  if (/^false$/i.test(env.get('xpack.security.enabled') ?? '')) return true;
  if (/^true$/i.test(env.get('plugins.security.disabled') ?? '')) return true;
  if (/^true$/i.test(env.get('DISABLE_SECURITY_PLUGIN') ?? '')) return true;
  return acceptsAnyone(env) !== null;
}

function acceptsAnyone(env: ReadonlyMap<string, string>): string | null {
  for (const [key, value] of env) {
    if (key === 'POSTGRES_HOST_AUTH_METHOD' && value === 'trust') return key;
    if (EMPTY_ALLOWED_KEY.test(key) && !OFF.test(value) && !value.includes(UNKNOWN)) return key;
  }
  return null;
}

/** The known data store or admin panel other machines can reach, or null. */
export function exposedService(service: Record<string, unknown>): ExposedService | null {
  const image = imageName(service['image']);
  const open = OPEN_BY_DEFAULT.has(image);
  const store = STORES.has(image);
  if (!open && !store && !PANELS.has(image)) return null;
  const ports = openPorts(service['ports']);
  if (ports.length === 0) return null;
  if (!open && !store) return { kind: 'panel', ports };
  const env = environmentOf(service);
  const unlocked = loginSwitchedOff(env) || (open && !setsLogin(service, env));
  return { kind: unlocked ? 'open' : 'store', ports };
}

/**
 * The first account a service creates with an obvious password, or with none.
 * On a known image every `…PASSWORD` counts, since there it creates an
 * account; elsewhere only the keys that name a first account do — an
 * application's `DB_PASSWORD` is the same password a second time.
 */
export function defaultLogin(service: Record<string, unknown>): DefaultLogin | null {
  const env = environmentOf(service);
  const anyone = acceptsAnyone(env);
  if (anyone !== null) return { key: anyone, why: 'none' };

  const image = imageName(service['image']);
  const known = OPEN_BY_DEFAULT.has(image) || STORES.has(image) || PANELS.has(image);
  const users = new Set([...env].filter(([key, value]) => USER_KEY.test(key) && value !== '').map(([, value]) => value.toLowerCase()));
  for (const [key, value] of env) {
    if (!(known ? PASSWORD_KEY : FIRST_ACCOUNT_KEY).test(key)) continue;
    if (value === '' || value.includes(UNKNOWN)) continue;
    if (OBVIOUS_PASSWORD.test(value) || users.has(value.toLowerCase())) return { key, why: 'obvious' };
  }
  // Neo4j takes both halves in one variable.
  const neo4j = /^neo4j\/(.+)$/.exec(env.get('NEO4J_AUTH') ?? '')?.[1];
  if (neo4j !== undefined && OBVIOUS_PASSWORD.test(neo4j)) return { key: 'NEO4J_AUTH', why: 'obvious' };
  return null;
}

/** Whether any port of the service answers other machines. */
export function isPublished(service: Record<string, unknown>): boolean {
  return openPorts(service['ports']).length > 0;
}
