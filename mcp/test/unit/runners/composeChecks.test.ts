/**
 * Docker Compose hardening checks (task 15, brief item 3): `/guardian-docker`
 * promised checks for privileged containers, host networking, a mounted
 * `docker.sock`, and `:latest` image tags — none of which `scan_containers`
 * ever ran. Pure function over the compose file's text; no scanner involved.
 */

import { describe, expect, it } from 'vitest';
import { checkCompose } from '../../../src/runners/composeChecks.js';
import { hangBound } from '../../helpers/timing.js';

function rule(findings: ReturnType<typeof checkCompose>, id: string) {
  return findings.filter((f) => f.rule_id === id);
}

describe('checkCompose', () => {
  it('flags a privileged service', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    privileged: true
`;
    const findings = checkCompose(yaml, 'docker-compose.yml');
    expect(rule(findings, 'compose-privileged')).toHaveLength(1);
    expect(rule(findings, 'compose-privileged')[0]?.file_path).toBe('docker-compose.yml');
  });

  it('does not flag a commented-out privileged: true (it is not a mapping key, just text)', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    # privileged: true
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-privileged')).toHaveLength(0);
  });

  it('does not flag a service without privileged, or with privileged: false', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    privileged: false
  other:
    image: myapp:1.0
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-privileged')).toHaveLength(0);
  });

  it('flags host network mode', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    network_mode: host
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-host-network')).toHaveLength(1);
  });

  it('does not flag a normal network_mode', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    network_mode: bridge
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-host-network')).toHaveLength(0);
  });

  it('flags a mounted docker.sock, short syntax', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-docker-sock')).toHaveLength(1);
  });

  it('flags a mounted docker.sock, long (object) syntax', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    volumes:
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-docker-sock')).toHaveLength(1);
  });

  it('does not flag an ordinary named volume or bind mount', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    volumes:
      - app-data:/data
      - ./config:/etc/app
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-docker-sock')).toHaveLength(0);
  });

  it('flags an explicit :latest tag', () => {
    const yaml = `
services:
  app:
    image: myapp:latest
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(1);
  });

  it('flags an image with no tag at all (implicit :latest)', () => {
    const yaml = `
services:
  app:
    image: myapp
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(1);
  });

  it('does not flag a pinned tag', () => {
    const yaml = `
services:
  app:
    image: myapp:1.4.2
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(0);
  });

  it('does not flag an image pinned by digest', () => {
    const yaml = `
services:
  app:
    image: myapp@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(0);
  });

  it('does not flag a tagged image on a registry with a port in its host (colon before the last slash)', () => {
    const yaml = `
services:
  app:
    image: registry.internal:5000/team/myapp:1.4.2
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(0);
  });

  it('flags an unpinned image on a registry with a port in its host', () => {
    const yaml = `
services:
  app:
    image: registry.internal:5000/team/myapp
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(1);
  });

  it('checks every service, not just the first', () => {
    const yaml = `
services:
  a:
    image: a:latest
  b:
    image: b:latest
`;
    expect(rule(checkCompose(yaml, 'c.yml'), 'compose-latest-tag')).toHaveLength(2);
  });

  it('returns no findings for a clean compose file', () => {
    const yaml = `
services:
  app:
    image: myapp:1.4.2
    volumes:
      - app-data:/data
`;
    expect(checkCompose(yaml, 'c.yml')).toEqual([]);
  });

  it('returns no findings, never throws, on a file with no services block', () => {
    expect(checkCompose('version: "3"\n', 'c.yml')).toEqual([]);
  });

  it('returns no findings, never throws, on unparseable YAML', () => {
    expect(checkCompose('not: [valid: yaml: at all', 'c.yml')).toEqual([]);
  });

  it('every finding is category=security and carries a fix-oriented message', () => {
    const yaml = `
services:
  app:
    image: myapp:1.0
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`;
    const findings = checkCompose(yaml, 'c.yml');
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) {
      expect(f.category).toBe('security');
      expect(f.tool).toBe('docker-compose');
      expect(f.message?.length ?? 0).toBeGreaterThan(0);
    }
  });
});

/** One service named `db`, its body given as YAML lines. */
function service(...lines: string[]): string {
  return ['services:', '  db:', ...lines.map((l) => `    ${l}`), ''].join('\n');
}

function found(yaml: string, id: string): Array<{ severity: string; title: string }> {
  return rule(checkCompose(yaml, 'c.yml'), id).map((f) => ({ severity: f.severity, title: f.title }));
}

describe('compose-exposed-service', () => {
  const OPEN = 'Service "db" publishes a data store that asks for no login to the network';
  const STORE = 'Service "db" publishes a database to the network';
  const PANEL = 'Service "db" publishes an admin or automation panel to the network';

  it.each([
    ['redis with no password', service('image: redis:7', 'ports: ["6379:6379"]'), 'high', OPEN],
    ['mongo with no root user', service('image: mongo:7', 'ports: ["27017:27017"]'), 'high', OPEN],
    ['elasticsearch with its security off', service('image: elasticsearch:8.17.0', 'environment: ["xpack.security.enabled=false"]', 'ports: ["9200:9200"]'), 'high', OPEN],
    ['postgres told to trust everyone', service('image: postgres:17', 'environment: {POSTGRES_HOST_AUTH_METHOD: trust}', 'ports: ["5432:5432"]'), 'high', OPEN],
    ['bitnami redis that allows an empty password', service('image: bitnami/redis:7', 'environment: {ALLOW_EMPTY_PASSWORD: "yes"}', 'ports: ["6379:6379"]'), 'high', OPEN],
    ['neo4j told to ask nothing', service('image: neo4j:5', 'environment: [NEO4J_AUTH=none]', 'ports: ["7687:7687"]'), 'high', OPEN],
    ['etcd told to ask nothing', service('image: bitnami/etcd:3.5', 'environment: [ALLOW_NONE_AUTHENTICATION=yes]', 'ports: ["2379:2379"]'), 'high', OPEN],
    ['weaviate that lets anonymous users in', service('image: semitechnologies/weaviate:1.28', 'environment: {AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: "true"}', 'ports: ["8080:8080"]'), 'high', OPEN],
    ['cockroach started insecure', service('image: cockroachdb/cockroach:v24', 'command: start-single-node --insecure', 'ports: ["26257:26257"]'), 'high', OPEN],
    ['redis whose environment says nothing of a login', service('image: redis:7', 'environment: {TZ: UTC, REDIS_PASSWORD: ""}', 'ports: ["6379:6379"]'), 'high', OPEN],
    ['postgres', service('image: postgres:17', 'ports: ["5432:5432"]'), 'medium', STORE],
    ['mongo whose settings are in a file', service('image: mongo:7', 'env_file: .env', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['mongo built on another service', service('image: mongo:7', 'extends: {file: base.yml, service: db}', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['mongo with its user from the shell, a list', service('image: mongo:7', 'environment: [MONGO_INITDB_ROOT_USERNAME]', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['mongo with its user from the shell, a mapping', service('image: mongo:7', 'environment: {MONGO_INITDB_ROOT_USERNAME: }', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['mongo with its password in a file secret', service('image: mongo:7', 'environment: {MONGO_INITDB_ROOT_PASSWORD_FILE: /run/secrets/p}', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['redis with its command in a variable', service('image: redis/redis-stack:7.4.0-v1', 'environment: {REDIS_ARGS: "--requirepass ${P}"}', 'ports: ["6379:6379"]'), 'medium', STORE],
    ['redis with its command in a merge key', 'x-r: &r\n  command: redis-server --requirepass ${P}\n  ports: ["6379:6379"]\nservices:\n  db:\n    <<: *r\n    image: redis:7\n', 'medium', STORE],
    ['a store bound to one address of the machine', service('image: postgres:17', 'ports: ["10.8.0.1:5432:5432"]'), 'medium', STORE],
    ['redis with requirepass', service('image: redis:7', 'command: redis-server --requirepass ${REDIS_PASSWORD}', 'ports: ["6379:6379"]'), 'medium', STORE],
    ['mongo with a root user', service('image: mongo:7', 'environment: {MONGO_INITDB_ROOT_USERNAME: root}', 'ports: ["27017:27017"]'), 'medium', STORE],
    ['SQL Server', service('image: mcr.microsoft.com/mssql/server:2022-latest', 'ports: ["1433:1433"]'), 'medium', STORE],
    ['jenkins', service('image: jenkins/jenkins:lts', 'ports: ["8080:8080"]'), 'medium', PANEL],
    ['n8n on a registry with a port', service('image: registry.example:5000/n8nio/n8n:1.80.0', 'ports: ["5678:5678"]'), 'medium', PANEL],
  ])('names %s', (_what, yaml, severity, title) => {
    expect(found(yaml, 'compose-exposed-service')).toEqual([{ severity, title }]);
  });

  it('reads what a merge key brings, under what the service says itself', () => {
    const merged = (own: string) => `x-e: &e\n  POSTGRES_PASSWORD: postgres\nservices:\n  db:\n    image: postgres:17\n    environment:\n      <<: *e\n      ${own}\n`;
    expect(found(merged('TZ: UTC'), 'compose-default-login')).toHaveLength(1);
    expect(found(merged('POSTGRES_PASSWORD: vT9xq2LmRz'), 'compose-default-login')).toEqual([]);
  });

  it('reads a file made to be slow in no time', () => {
    const started = Date.now();
    const long = 200_000;
    for (const lines of [
      ['image: x', `environment: {A: "${'${a'.repeat(long / 3)}"}`],
      ['image: x', `environment: ["${'ADMIN_'.repeat(long / 6)}=v"]`],
      ['image: redis', `ports: ["${'${a'.repeat(long / 3)}"]`],
    ]) checkCompose(service(...lines), 'c.yml');
    expect(Date.now() - started).toBeLessThan(hangBound(2_000));
  });

  it.each([
    ['a number', 'ports: [5432]'],
    ['a protocol', 'ports: ["5432:5432/tcp"]'],
    ['every interface by hand', 'ports: ["0.0.0.0:5432:5432"]'],
    ['every IPv6 interface', 'ports: ["[::]:5432:5432"]'],
    ['a variable host port', 'ports: ["${DB_PORT:-5432}:5432"]'],
    ['a variable address whose default is public', 'ports: ["${BIND:-0.0.0.0}:5432:5432"]'],
    ['the long form', 'ports: [{target: 5432, published: 5432}]'],
    ['one public port beside a loopback one', 'ports: ["127.0.0.1:5432:5432", "5433:5432"]'],
  ])('reads the port written as %s', (_what, ports) => {
    expect(found(service('image: postgres:17', ports), 'compose-exposed-service')).toHaveLength(1);
  });

  it.each([
    ['no published port', 'expose: ["5432"]'],
    ['IPv4 loopback', 'ports: ["127.0.0.1:5432:5432"]'],
    ['IPv6 loopback', 'ports: ["[::1]:5432:5432"]'],
    ['loopback in the long form', 'ports: [{target: 5432, published: 5432, host_ip: 127.0.0.1}]'],
    ['a variable whose default is loopback', 'ports: ["${BIND:-127.0.0.1}:5432:5432"]'],
    ['an address nobody can know from the file', 'ports: ["${BIND}:5432:5432"]'],
    ['a ports key of the wrong shape', 'ports: {a: 1}'],
  ])('stays silent on %s', (_what, ports) => {
    expect(found(service('image: postgres:17', ports), 'compose-exposed-service')).toEqual([]);
  });

  it('stays silent on a web application: a published port alone is what it is for', () => {
    expect(found(service('image: nginx:1.29', 'ports: ["80:80", "443:443"]'), 'compose-exposed-service')).toEqual([]);
    expect(found(service('build: .', 'ports: ["3000:3000"]'), 'compose-exposed-service')).toEqual([]);
  });
});

describe('compose-default-login', () => {
  it.each([
    ['a mapping', service('image: postgres:17', 'environment: {POSTGRES_PASSWORD: postgres}')],
    ['a list', service('image: mysql:8.4', 'environment: ["MYSQL_ROOT_PASSWORD=root"]')],
    ['a number', service('image: mysql:8.4', 'environment: {MYSQL_ROOT_PASSWORD: 123456}')],
    ['a default of a variable', service('image: postgres:17', 'environment: {POSTGRES_PASSWORD: "${DB_PASSWORD:-changeme}"}')],
    ['the user name again', service('image: postgres:17', 'environment: {POSTGRES_USER: acme, POSTGRES_PASSWORD: Acme}')],
    ['the first account of an image not known by name', service('image: grafana/grafana:12.0.0', 'environment: {GF_SECURITY_ADMIN_PASSWORD: admin}')],
    ['the first account of our own build', service('build: .', 'environment: ["ADMIN_PASSWORD=admin123"]')],
    ['RabbitMQ', service('image: rabbitmq:4', 'environment: {RABBITMQ_DEFAULT_USER: guest, RABBITMQ_DEFAULT_PASS: guest}')],
    ['the login page of a panel', service('image: mongo-express:1', 'environment: {ME_CONFIG_BASICAUTH_PASSWORD: pass}')],
    ['Neo4j, both halves in one variable', service('image: neo4j:5', 'environment: {NEO4J_AUTH: neo4j/password}')],
  ])('names an obvious password written as %s', (_what, yaml) => {
    expect(found(yaml, 'compose-default-login')).toEqual([
      { severity: 'medium', title: 'Service "db" creates an account with an obvious password' },
    ]);
  });

  it('is high when the port is published, and says a store lets anyone in when it does', () => {
    expect(found(service('image: postgres:17', 'environment: {POSTGRES_PASSWORD: postgres}', 'ports: ["5432:5432"]'), 'compose-default-login')[0]?.severity).toBe('high');
    expect(found(service('image: mysql:8.4', 'environment: {MYSQL_ALLOW_EMPTY_PASSWORD: "yes"}', 'ports: ["3306:3306"]'), 'compose-default-login')).toEqual([
      { severity: 'high', title: 'Service "db" accepts connections with no password' },
    ]);
  });

  it.each([
    ['a variable with no default', 'image: postgres:17', 'environment: {POSTGRES_PASSWORD: "${DB_PASSWORD}"}'],
    ['a variable the file insists on', 'image: postgres:17', 'environment: {POSTGRES_PASSWORD: "${DB_PASSWORD:?set it}"}'],
    ['a value taken from the shell', 'image: postgres:17', 'environment: [POSTGRES_PASSWORD]'],
    ['a file secret', 'image: postgres:17', 'environment: {POSTGRES_PASSWORD_FILE: /run/secrets/password}'],
    ['a password nobody lists', 'image: postgres:17', 'environment: {POSTGRES_PASSWORD: vT9xq2LmRz}'],
    ['empty passwords refused', 'image: mysql:8.4', 'environment: {MYSQL_ALLOW_EMPTY_PASSWORD: "no"}'],
    ["an application's copy of the database password", 'build: .', 'environment: {DB_PASSWORD: postgres}'],
    ["metabase's copy of its database's password", 'image: metabase/metabase:v0.52', 'environment: {MB_DB_USER: metabase, MB_DB_PASS: metabase}'],
    ["superset's copy of its database's password", 'image: apache/superset:4.1', 'environment: {DATABASE_PASSWORD: superset, DATABASE_USER: superset}'],
    ["phpMyAdmin's copy of the root password", 'image: phpmyadmin:5', 'environment: {MYSQL_ROOT_PASSWORD: root, PMA_PASSWORD: root}'],
  ])('stays silent on %s', (_what, image, env) => {
    expect(found(service(image, env), 'compose-default-login')).toEqual([]);
  });

  it('never repeats the value, only the name of the variable', () => {
    const [f] = rule(checkCompose(service('image: postgres:17', 'environment: {POSTGRES_PASSWORD: letmein}'), 'c.yml'), 'compose-default-login');
    expect(JSON.stringify(f)).not.toContain('letmein');
    expect(f?.message).toContain('POSTGRES_PASSWORD');
  });
});

describe('two services of one file', () => {
  it('are two findings to the database, whichever the rule: each carries its service', () => {
    const findings = checkCompose(
      ['services:', ...['a', 'b'].flatMap((n) => [
        `  ${n}:`, '    image: redis', '    privileged: true', '    network_mode: host',
        '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]', '    ports: ["6379"]', '    environment: {REDIS_PASSWORD: redis}',
      ])].join('\n'),
      'c.yml',
    );
    const rules = new Set(findings.map((f) => f.rule_id));
    expect(rules.size).toBe(6);
    expect(findings).toHaveLength(12);
    // One row per fingerprint is stored: equal ones would be one service lost.
    expect(new Set(findings.map((f) => f.fingerprint)).size).toBe(12);
    expect([...new Set(findings.map((f) => f.snippet))]).toEqual(['services.a', 'services.b']);
  });
});
