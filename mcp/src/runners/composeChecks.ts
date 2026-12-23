/**
 * Docker Compose hardening checks — `/guardian-docker` promised these
 * (privileged containers, host networking, a mounted `docker.sock`, `:latest`
 * image tags) and `scan_containers` never checked any of them: it only ran
 * Trivy against a Dockerfile and/or an image, never a compose file at all.
 * Since 3.25.0 also what the file hands to a scanner of the network: a data
 * store or an admin panel published on every interface, and a first account
 * with an obvious password (`composeExposure.ts`).
 *
 * **Each finding carries its service** (`services.<name>`) as its snippet. The
 * database keeps one row per fingerprint, and a compose finding has no line:
 * without the name, the second privileged service of a file had the first
 * one's fingerprint and was never stored, and a suppression of either was a
 * suppression of both.
 *
 * Pure text -> Finding[]: no scanner, no filesystem beyond what the caller
 * already read. `scanContainers.ts` wraps this as a `ScannerParser` so it
 * flows through the same `parser_inputs` pipeline as every other finding.
 */

import { parseYamlBounded } from '../platform/boundedParse.js';
import type { Category, Finding } from '../types.js';
import { defaultLogin, exposedService, isPublished, type ExposedKind } from './composeExposure.js';
import { makeFinding } from './scannerParsers/index.js';

const COMPOSE_TOOL_NAME = 'docker-compose';
const CATEGORY: Category = 'security';

export function checkCompose(text: string, filePath: string): Finding[] {
  // Bounded (platform/boundedParse.ts); scan_containers parses once itself and
  // names a file it could not parse, then hands the value to checkComposeValue.
  const parsed = parseYamlBounded(text);
  return parsed.ok ? checkComposeValue(parsed.value, filePath) : [];
}

/** The checks on an already-parsed compose document. */
export function checkComposeValue(doc: unknown, filePath: string): Finding[] {
  const services = getServices(doc);
  if (services === null) return [];

  const findings: Finding[] = [];
  for (const [name, service] of services) {
    findings.push(...checkService(name, service, filePath));
  }
  return findings;
}

function checkService(name: string, service: unknown, filePath: string): Finding[] {
  if (!isRecord(service)) return [];
  const findings: Finding[] = [];

  if (service['privileged'] === true) {
    findings.push(
      finding({
        ruleId: 'compose-privileged',
        severity: 'critical',
        title: `Service "${name}" runs privileged`,
        message:
          `"${name}" sets privileged: true, which gives the container the same access to the host ` +
          'as a process running as root outside any container (all devices, all capabilities). Drop ' +
          'it and grant only the specific capabilities the container needs with cap_add instead.',
        filePath,
        service: name,
      }),
    );
  }

  if (service['network_mode'] === 'host') {
    findings.push(
      finding({
        ruleId: 'compose-host-network',
        severity: 'high',
        title: `Service "${name}" uses host networking`,
        message:
          `"${name}" sets network_mode: host, which removes the network namespace isolation between ` +
          'the container and the host — the container can bind any host port and see the host\'s own ' +
          'network interfaces. Use the default bridge network and publish only the ports that are ' +
          'actually needed.',
        filePath,
        service: name,
      }),
    );
  }

  if (mountsDockerSock(service['volumes'])) {
    findings.push(
      finding({
        ruleId: 'compose-docker-sock',
        severity: 'critical',
        title: `Service "${name}" mounts the Docker socket`,
        message:
          `"${name}" mounts /var/run/docker.sock into the container. Anything with access to that ` +
          'socket can start a new, privileged container and use it to read or write anything on the ' +
          'host — it is root-equivalent host access, not merely container access. Use a proxy that ' +
          'exposes only the specific Docker API calls the container needs, if any are needed at all.',
        filePath,
        service: name,
      }),
    );
  }

  const image = service['image'];
  if (typeof image === 'string' && isUnpinnedTag(image)) {
    findings.push(
      finding({
        ruleId: 'compose-latest-tag',
        severity: 'medium',
        title: `Service "${name}" does not pin its image tag`,
        message:
          `"${name}" uses image "${image}", which resolves to :latest (explicitly or by omission). ` +
          'A rebuild pulls whatever the tag currently points to — not reproducible, and a compromised ' +
          'push to that tag reaches every deployment silently. Pin to a specific version tag or, ' +
          'stronger, a digest (image@sha256:...).',
        filePath,
        service: name,
      }),
    );
  }

  findings.push(...checkExposure(name, service, filePath));
  return findings;
}

const EXPOSED: Readonly<Record<ExposedKind, { severity: 'high' | 'medium'; what: string; risk: string }>> = {
  open: {
    severity: 'high',
    what: 'a data store that asks for no login',
    risk: 'Anyone who reaches the port reads, changes or deletes everything in it.',
  },
  store: {
    severity: 'medium',
    what: 'a database',
    risk: 'Automated scans look for the port and guess its password.',
  },
  panel: {
    severity: 'medium',
    what: 'an admin or automation panel',
    risk: 'These panels are probed by name: one default login or one unpatched release is enough to run code behind them.',
  },
};

/** What the service hands to a scanner of the network — see `composeExposure.ts`. */
function checkExposure(name: string, service: Record<string, unknown>, filePath: string): Finding[] {
  const findings: Finding[] = [];
  const exposed = exposedService(service);
  if (exposed !== null) {
    const { severity, what, risk } = EXPOSED[exposed.kind];
    findings.push(
      finding({
        ruleId: 'compose-exposed-service',
        severity,
        title: `Service "${name}" publishes ${what} on every network interface`,
        message:
          `"${name}" is ${what}, and ports: ${exposed.ports.join(', ')} publishes it to every machine that can reach ` +
          `this host — Docker writes its own firewall rules, so ufw does not close it. ${risk} The other services of the ` +
          'file reach it by name with no published port: remove ports, or bind it to this machine only ' +
          '("127.0.0.1:5432:5432") and reach it through a tunnel or a proxy with its own login.',
        filePath,
        service: name,
      }),
    );
  }

  const login = defaultLogin(service);
  if (login !== null) {
    const published = isPublished(service);
    findings.push(
      finding({
        ruleId: 'compose-default-login',
        severity: published ? 'high' : 'medium',
        title:
          login.why === 'none'
            ? `Service "${name}" accepts connections with no password`
            : `Service "${name}" creates an account with an obvious password`,
        message:
          `${login.key} of "${name}" ` +
          (login.why === 'none'
            ? 'tells it to let anyone in. '
            : 'is set to a password every guessing list starts with (or to the user name itself). ') +
          (published ? 'Its port is published, so a scan of the network logs in at the first try. ' : 'Its port is not published, but any other container on its network can log in. ') +
          'Generate a password, keep it in an .env that git ignores, and refuse to start without it: ' +
          '"${DB_PASSWORD:?set it in .env}".',
        filePath,
        service: name,
      }),
    );
  }
  return findings;
}

/** `services:` as `[name, definition][]`, or null when the document has none. */
function getServices(doc: unknown): Array<[string, unknown]> | null {
  if (!isRecord(doc)) return null;
  const services = doc['services'];
  if (!isRecord(services)) return null;
  return Object.entries(services);
}

/**
 * Whether `volumes` (compose's short `"host:container[:mode]"` strings, or
 * the long `{type, source, target}` object form) mounts the Docker socket —
 * checked against either side, since the socket can be exposed at a
 * different path inside the container.
 */
function mountsDockerSock(volumes: unknown): boolean {
  if (!Array.isArray(volumes)) return false;
  return volumes.some((v) => {
    if (typeof v === 'string') return v.split(':').some((part) => part.trim() === '/var/run/docker.sock');
    if (isRecord(v)) {
      return v['source'] === '/var/run/docker.sock' || v['target'] === '/var/run/docker.sock';
    }
    return false;
  });
}

/**
 * Whether `image` resolves to `:latest` — explicitly, or by omission (no tag
 * at all). A digest reference (`image@sha256:...`) is the most reproducible
 * form there is and is never flagged, even with no tag. A registry host's
 * own port (`registry:5000/...`) must not be mistaken for a tag: only the
 * segment AFTER the last `/` is checked for a `:`.
 */
function isUnpinnedTag(image: string): boolean {
  if (image.includes('@sha256:')) return false;
  const lastSegment = image.split('/').at(-1) ?? image;
  const colon = lastSegment.lastIndexOf(':');
  if (colon === -1) return true; // no tag at all -> implicit :latest
  return lastSegment.slice(colon + 1) === 'latest';
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function finding(opts: {
  ruleId: string;
  severity: Parameters<typeof makeFinding>[0]['severity'];
  title: string;
  message: string;
  filePath: string;
  service: string;
}): Finding {
  return makeFinding({
    tool: COMPOSE_TOOL_NAME,
    rule_id: opts.ruleId,
    severity: opts.severity,
    category: CATEGORY,
    subcategory: 'compose',
    title: opts.title,
    message: opts.message,
    file_path: opts.filePath,
    snippet: `services.${opts.service}`,
    fix_available: false,
  });
}
