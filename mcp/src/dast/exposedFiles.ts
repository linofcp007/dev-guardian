/**
 * Files a web server should never hand out: `.env`, the Git metadata, a
 * database dump, a cloud key.
 *
 * The first thing an automated scan of the network asks a new host for — in
 * November 2026 about one address in ten that touched a honeypot network
 * looked for `.env` — and the one thing the route inventory can never list,
 * because no route serves them: the web server does.
 *
 * Fixed, read-only GETs at the origin's root, one per path, sent beside the
 * inventory's probes and not counted in `max_requests`. No traversal
 * spelling (`/../.env`): that is a payload, and this tool sends none.
 *
 * **A 200 is never enough.** A single-page application answers every unknown
 * path with its `index.html` and status 200, so each path has a signature the
 * file itself would carry; without it there is no finding.
 *
 * **The body never leaves this module.** What was found is a file of secrets:
 * the finding says which file, never what is in it, and the evidence record
 * withholds the body (`evidence.ts`).
 */

import type { Severity } from '../types.js';
import { buildFinding, type DastFinding } from './analyze.js';
import { buildProbeUrl } from './plan.js';
import type { ProbeRequest, ProbeResult } from './types.js';

interface ExposedFile {
  path: string;
  /** What the reader is told it is. */
  what: string;
  severity: Severity;
  /** What to do besides closing the path. */
  then: string;
  holds: (body: string) => boolean;
}

/** Any markup, not only a whole page: a fragment, a comment or an XML error has lines of any shape. */
const LOOKS_MARKUP = /^\s*</;
const ROTATE = 'Treat every value in it as leaked and replace them all: closing the path does not take back what was read.';

/** A `KEY=value` line — in a page of HTML the same shape is a script, not a dotenv. */
const isDotenv = (body: string): boolean => !LOOKS_MARKUP.test(body) && /^(?:export )?[A-Z][A-Z0-9_]{2,}=/m.test(body);
const isSqlDump = (body: string): boolean =>
  !LOOKS_MARKUP.test(body) && /^PGDMP|^-- (?:MySQL|MariaDB|PostgreSQL) (?:database )?dump|^[ \t]*(?:CREATE TABLE|INSERT INTO)\s/im.test(body);
/** A token written in the file: `_authToken=${NPM_TOKEN}` names a variable, and says nothing. */
const isNpmToken = (body: string): boolean => !LOOKS_MARKUP.test(body) && /^(?:\/\/\S+:)?(?:_authToken|_auth|_password)[ \t]*=[ \t]*(?!['"]?\$\{)\S/m.test(body);

const DOTENV = { what: 'an environment file', severity: 'high', then: ROTATE, holds: isDotenv } as const;
const DUMP = { what: 'a database dump', severity: 'high', then: 'Delete it from the served folder, and treat the data in it as leaked.', holds: isSqlDump } as const;
const GIT = {
  severity: 'high',
  then: 'With it the whole source and its history can be rebuilt from outside: replace every secret that was ever committed.',
} as const;

export const EXPOSED_FILES: readonly ExposedFile[] = [
  { path: '/.env', ...DOTENV },
  { path: '/.env.local', ...DOTENV },
  { path: '/.env.production', ...DOTENV },
  { path: '/.git/HEAD', what: 'the Git metadata', ...GIT, holds: (b) => /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/.test(b) },
  { path: '/.git/config', what: 'the Git configuration', ...GIT, holds: (b) => /^\[core\]/m.test(b) },
  { path: '/.aws/credentials', what: 'cloud credentials', severity: 'high', then: ROTATE, holds: (b) => !LOOKS_MARKUP.test(b) && /^\s*aws_access_key_id\s*=/im.test(b) },
  { path: '/.npmrc', what: 'an npm configuration with a token', severity: 'high', then: ROTATE, holds: isNpmToken },
  { path: '/backup.sql', ...DUMP },
  { path: '/dump.sql', ...DUMP },
  { path: '/wp-config.php.bak', what: 'a copy of the WordPress configuration', severity: 'high', then: ROTATE, holds: (b) => /define\(\s*['"]DB_PASSWORD['"]/.test(b) },
  { path: '/actuator/env', what: 'the Spring Boot environment endpoint', severity: 'high', then: 'Expose only /actuator/health, and put the rest behind a login.', holds: (b) => /"propertySources"\s*:/.test(b) },
  { path: '/phpinfo.php', what: 'a phpinfo() page', severity: 'medium', then: 'Delete the file: it lists the server\'s versions, paths and environment variables.', holds: (b) => /<title>[^<]*phpinfo\(\)/i.test(b) },
  { path: '/server-status', what: "Apache's status page", severity: 'medium', then: 'Limit it to this machine (`Require local`): it shows the requests of other visitors as they happen.', holds: (b) => /<title>Apache Status<\/title>/i.test(b) },
];

/** One anonymous GET per path. `origin` was already authorized by `target.ts`. */
export function planExposedFiles(origin: string): ProbeRequest[] {
  return EXPOSED_FILES.flatMap(({ path }) => {
    const built = buildProbeUrl(origin, path);
    if (!built.ok) return [];
    return [{
      id: `exposed_file GET ${path}`,
      method: 'GET' as const,
      path,
      url: built.url,
      headers: { accept: '*/*' },
      variant: 'exposed_file' as const,
      synthetic_params: false,
      route_index: null,
    }];
  });
}

export function analyzeExposedFiles(results: readonly ProbeResult[]): DastFinding[] {
  const findings: DastFinding[] = [];
  for (const r of results) {
    if (r.request.variant !== 'exposed_file' || r.outcome !== 'completed' || r.status === null) continue;
    if (r.status < 200 || r.status >= 300) continue;
    const file = EXPOSED_FILES.find((f) => f.path === r.request.path);
    if (file === undefined || !file.holds(r.body_prefix)) continue;
    findings.push(buildFinding({
      check: 'exposed_files',
      severity: file.severity,
      title: `The server hands out ${file.path}`,
      message:
        `GET ${file.path} answered ${r.status} with ${file.what}, to a request with no credentials. ` +
        'Automated scans ask every new host for it. Serve only the folder of public files, never the ' +
        `project's root, and refuse any path that starts with a dot. ${file.then}`,
      route: undefined,
      request: r.request,
    }));
  }
  return findings;
}
