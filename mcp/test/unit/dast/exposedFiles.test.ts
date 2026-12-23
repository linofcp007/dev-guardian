/**
 * `dast/exposedFiles.ts`: what a server hands out that no route serves. The
 * two properties that matter: a 200 alone is never a finding, and what was in
 * the file never reaches the finding or the evidence.
 */

import { describe, expect, it } from 'vitest';
import { analyzeExposedFiles, EXPOSED_FILES, planExposedFiles } from '../../../src/dast/exposedFiles.js';
import { buildEvidence } from '../../../src/dast/evidence.js';
import type { ProbeResult } from '../../../src/dast/types.js';

const ORIGIN = 'http://localhost:3000';

/** The answer to the probe of `path`. */
function answer(path: string, body: string, status = 200): ProbeResult {
  const request = planExposedFiles(ORIGIN).find((r) => r.path === path);
  if (request === undefined) throw new Error(`no probe for ${path}`);
  return { request, outcome: 'completed', status, headers: {}, body_prefix: body, body_hash: 'h', elapsed_ms: 1, error: null };
}

const titles = (results: ProbeResult[]): string[] => analyzeExposedFiles(results).map((f) => `${f.severity} ${f.title}`);

/** What each file really looks like. */
const REAL: Readonly<Record<string, string>> = {
  '/.env': 'NODE_ENV=production\nDATABASE_URL=postgres://u:p@db/app\n',
  '/.env.local': '# local\nexport STRIPE_KEY=abc\n',
  '/.env.production': 'APP_KEY=base64:abc\r\nAPP_DEBUG=false\r\n',
  '/.git/HEAD': 'ref: refs/heads/main\n',
  '/.git/config': '[core]\n\trepositoryformatversion = 0\n',
  '/.aws/credentials': '[default]\naws_access_key_id = EXAMPLE\naws_secret_access_key = EXAMPLE\n',
  '/.npmrc': '//registry.npmjs.org/:_authToken=EXAMPLE\n',
  '/backup.sql': '-- MySQL dump 10.13  Distrib 8.4.0\n--\nCREATE TABLE `users` (\n',
  '/dump.sql': 'PGDMP\u0001\u000f',
  '/wp-config.php.bak': "<?php\ndefine( 'DB_PASSWORD', 'x' );\n",
  '/actuator/env': '{"activeProfiles":[],"propertySources":[{"name":"systemProperties"}]}',
  '/phpinfo.php': '<!DOCTYPE html><html><head><title>PHP 8.4.1 - phpinfo()</title></head>',
  '/server-status': '<html><head>\n<title>Apache Status</title>\n</head>',
};

describe('exposed files', () => {
  it('asks for each path once, by GET, with no credential and no traversal', () => {
    const requests = planExposedFiles(ORIGIN);
    expect(requests.map((r) => r.path)).toEqual(EXPOSED_FILES.map((f) => f.path));
    expect(new Set(requests.map((r) => r.url)).size).toBe(requests.length);
    for (const r of requests) {
      expect(r.method).toBe('GET');
      expect(r.headers).toEqual({ accept: '*/*' });
      expect(r.url).not.toContain('..');
    }
  });

  it('names every file by what is really in it', () => {
    expect(Object.keys(REAL).sort()).toEqual(EXPOSED_FILES.map((f) => f.path).sort());
    for (const [path, body] of Object.entries(REAL)) {
      expect(titles([answer(path, body)]), path).toEqual([
        expect.stringMatching(new RegExp(`^(?:high|medium) The server hands out ${path.replace(/[.]/g, '\\.')}$`)),
      ]);
    }
  });

  it('is silent on an npm configuration that names a variable, and not on one that holds the token', () => {
    const npmrc = (body: string) => titles([answer('/.npmrc', body)]).length;
    expect(npmrc('registry=https://r.example/\n//r.example/:_authToken=${NPM_TOKEN}\n_auth = "${AUTH}"\n')).toBe(0);
    expect(npmrc('//r.example/:_authToken=${NPM_TOKEN}\n//other.example/:_password="EXAMPLE"\n')).toBe(1);
    expect(npmrc('_auth = EXAMPLE\n')).toBe(1);
  });

  it('stays silent on what a server answers to any unknown path with a 200', () => {
    for (const body of [
      '<!doctype html><html><head><title>App</title></head><script>\nAPI_URL=1\n</script></html>',
      '<html><body>Not found</body></html>',
      '<div>\nAPI_URL=1\n_authToken=EXAMPLE\nINSERT INTO t\naws_access_key_id=EXAMPLE\n</div>',
      '<!doctype html>\n<script>\n  window.__auth = null;\n</script>',
      '{"error":"not found"}',
      'OK',
      '',
    ]) {
      expect(titles(EXPOSED_FILES.map((f) => answer(f.path, body))), JSON.stringify(body)).toEqual([]);
    }
  });

  it('stays silent on a refusal whose page quotes the file, and on a probe that never came back', () => {
    for (const [path, body] of Object.entries(REAL)) {
      expect(titles([answer(path, body, 403), answer(path, body, 404), answer(path, body, 302)]), path).toEqual([]);
      expect(titles([{ ...answer(path, body), outcome: 'timeout', status: null }]), path).toEqual([]);
    }
  });

  it('never carries what the file holds: not in the finding, not in the evidence', () => {
    const result = answer('/.env', 'DB_PASSWORD=vT9xq2LmRz-in-the-file\n');
    const [finding] = analyzeExposedFiles([result]);
    if (finding === undefined) throw new Error('expected a finding');
    const evidence = buildEvidence(finding, ORIGIN, [result]);
    expect(JSON.stringify([finding, evidence])).not.toContain('vT9xq2LmRz');
    expect(evidence.exchanges[0]?.response?.status).toBe(200);
    expect(evidence.exchanges[0]?.response?.body_excerpt).toBe('«withheld: 35 characters of the file itself»');
  });
});
