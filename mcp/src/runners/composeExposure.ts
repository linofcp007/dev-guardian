/**
 * What a compose file hands to whoever scans the network: a data store or an
 * admin panel published to the network, and an account created with a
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
 * Not read: `env_file`, `extends`, a value taken from the shell, a
 * configuration file mounted into the container (a `redis.conf` with
 * `requirepass`), and any compose file other than the one at the project root.
 * Where the login may be in one of them, the store is not called open.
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
/**
 * The keys that open a panel itself. Its others (`PMA_PASSWORD`,
 * `ME_CONFIG_MONGODB_ADMINPASSWORD`) repeat the password of the database it
 * looks at, which is reported where the account is created.
 */
const PANEL_LOGIN_KEY = /BASIC_?AUTH_PASSWORD$|^(?:FLOWISE|HTTP|INIT|JENKINS)_PASSWORD$|WWW_USER_PASSWORD$/i;
const DATABASE_KEY = /^(?:MYSQL|MARIADB|POSTGRES|MONGO|REDIS|DB|DATABASE)/i;
/** Told to let anyone in: an empty password, or no login at all. */
const ANYONE_KEY = /ALLOW_EMPTY_(?:ROOT_)?PASSWORD$|^ALLOW_NONE_AUTHENTICATION$|^AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED$/i;
const LOGIN_KEY = /(?:PASS(?:WORD|WD)?|ROOT_USERNAME)(?:_FILE)?$|API_?KEY|AUTH|TOKEN/i;
const LOGIN_IN_COMMAND = /requirepass|aclfile|--auth\b|--keyFile\b|redis\.conf|valkey\.conf|mongod\.conf/i;
const LOGIN_OFF_IN_COMMAND = /(?:^|\s)--insecure(?:\s|$)/;
const OFF = /^(?:|0|no|none|false|off|disabled)$/i;

/** Longer than any name, address or password; a file made to be slow to read is cut here. */
const MAX_TEXT = 4096;
const MAX_KEY = 200;

/** Stands for what a variable with no default holds: never a value of its own. */
const UNKNOWN = '\u0000';

/**
 * `${NAME:-default}` as its default, any other variable as {@link UNKNOWN}.
 * One pass over a bounded string, no nesting: a default holding another
 * `${…}` keeps its closing brace and so matches nothing below.
 */
function interpolated(text: string): string {
  return text.slice(0, MAX_TEXT).replace(/\$\{\w+(?::?-([^}]*)|[^}]*)\}|\$\w+/g, (_all, fallback: string | undefined) => fallback ?? UNKNOWN);
}

/** `registry.example:5000/bitnami/redis:7@sha256:…` as `redis`; Microsoft's SQL Server image as `mssql`. */
function imageName(image: unknown): string {
  if (typeof image !== 'string') return '';
  const path = interpolated(image).split('@')[0]?.toLowerCase().split('/') ?? [];
  const last = (path.at(-1) ?? '').split(':')[0] ?? '';
  return last === 'server' && path.at(-2) === 'mssql' ? 'mssql' : last;
}

/** A YAML merge key read as Compose reads it: what is written here wins over what `<<` brings. */
function merged(record: Record<string, unknown>): Record<string, unknown> {
  const from = [record['<<']].flat().filter(isRecord).reverse();
  return from.length === 0 ? record : { ...Object.assign({}, ...from), ...record };
}

/**
 * `environment` in either form, values as text. A key with no value here is
 * taken from the shell: it is `UNKNOWN`, as a variable with no default is.
 */
function environmentOf(service: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  const env = merged(service)['environment'];
  if (Array.isArray(env)) {
    for (const entry of env) {
      if (typeof entry !== 'string') continue;
      const at = entry.indexOf('=');
      if (at !== 0) out.set((at < 0 ? entry : entry.slice(0, at)).trim().slice(0, MAX_KEY), at < 0 ? UNKNOWN : interpolated(entry.slice(at + 1).trim()));
    }
  } else if (isRecord(env)) {
    for (const [key, value] of Object.entries(merged(env))) {
      if (value === null) out.set(key.slice(0, MAX_KEY), UNKNOWN);
      else if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
        out.set(key.slice(0, MAX_KEY), interpolated(String(value).trim()));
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
      address = addressOf(interpolated(shown.slice(0, MAX_KEY)));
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
  const { command, entrypoint, volumes } = merged(service);
  return [command, entrypoint, volumes].flat().filter((w): w is string => typeof w === 'string').join(' ');
}

/** The service sets a login, or takes its settings from a place this does not read. */
function mayHaveLogin(service: Record<string, unknown>, env: ReadonlyMap<string, string>): boolean {
  const { env_file: envFile, extends: parent } = merged(service);
  if ((envFile ?? parent ?? null) !== null) return true;
  if (LOGIN_IN_COMMAND.test(commandText(service))) return true;
  for (const [key, value] of env) {
    // `REDIS_ARGS=--requirepass …`: the command, in a variable.
    if (LOGIN_IN_COMMAND.test(value)) return true;
    if (LOGIN_KEY.test(key) && !ANYONE_KEY.test(key) && !OFF.test(value)) return true;
  }
  return false;
}

/** The login the image comes with was switched off by hand. */
function loginSwitchedOff(service: Record<string, unknown>, env: ReadonlyMap<string, string>): boolean {
  if (LOGIN_OFF_IN_COMMAND.test(commandText(service))) return true;
  if (/^false$/i.test(env.get('xpack.security.enabled') ?? '')) return true;
  if (/^true$/i.test(env.get('plugins.security.disabled') ?? '')) return true;
  if (/^true$/i.test(env.get('DISABLE_SECURITY_PLUGIN') ?? '')) return true;
  return acceptsAnyone(env) !== null;
}

function acceptsAnyone(env: ReadonlyMap<string, string>): string | null {
  for (const [key, value] of env) {
    if (key === 'POSTGRES_HOST_AUTH_METHOD' && value === 'trust') return key;
    if (key === 'NEO4J_AUTH' && value.toLowerCase() === 'none') return key;
    if (ANYONE_KEY.test(key) && !OFF.test(value) && !value.includes(UNKNOWN)) return key;
  }
  return null;
}

/** The known data store or admin panel other machines can reach, or null. */
export function exposedService(service: Record<string, unknown>): ExposedService | null {
  const image = imageName(merged(service)['image']);
  const open = OPEN_BY_DEFAULT.has(image);
  const store = STORES.has(image);
  if (!open && !store && !PANELS.has(image)) return null;
  const ports = openPorts(merged(service)['ports']);
  if (ports.length === 0) return null;
  if (!open && !store) return { kind: 'panel', ports };
  const env = environmentOf(service);
  const unlocked = loginSwitchedOff(service, env) || (open && !mayHaveLogin(service, env));
  return { kind: unlocked ? 'open' : 'store', ports };
}

/**
 * The first account a service creates with an obvious password, or with none.
 * On a known data store every `…PASSWORD` counts, since there it creates an
 * account; on a panel, the keys that open the panel; elsewhere only the keys
 * that name a first account — an application's `DB_PASSWORD` is the same
 * password a second time.
 */
export function defaultLogin(service: Record<string, unknown>): DefaultLogin | null {
  const env = environmentOf(service);
  const anyone = acceptsAnyone(env);
  if (anyone !== null) return { key: anyone, why: 'none' };

  const image = imageName(merged(service)['image']);
  const store = OPEN_BY_DEFAULT.has(image) || STORES.has(image);
  const createsAccount = (key: string): boolean => {
    if (store) return PASSWORD_KEY.test(key);
    if (!PANELS.has(image)) return FIRST_ACCOUNT_KEY.test(key);
    return PANEL_LOGIN_KEY.test(key) || (FIRST_ACCOUNT_KEY.test(key) && !DATABASE_KEY.test(key));
  };
  const users = new Set([...env].filter(([key, value]) => USER_KEY.test(key) && value !== '').map(([, value]) => value.toLowerCase()));
  for (const [key, value] of env) {
    if (!createsAccount(key)) continue;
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
  return openPorts(merged(service)['ports']).length > 0;
}
