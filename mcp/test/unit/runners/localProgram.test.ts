/**
 * Which projects Semgrep's any-parameter path rule is `info` in (3.27.0): the
 * ones told, by what they are, to take nobody else's input — and only that
 * rule, which still says why.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { notLocalProgram } from '../../../src/runners/localProgram.js';
import { semgrepParserFor } from '../../../src/runners/scannerParsers/semgrep.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

afterAll(cleanupTempDirs);

const LOCAL: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({ name: 'cli', private: true, bin: { cli: 'cli.js' }, devDependencies: { typescript: '5' } }),
  'cli.js': "#!/usr/bin/env node\nconst path = require('path');\nconst { run } = require('./lib/run.js');\nrun(path.resolve('.'));\n",
  'lib/run.js': "// a page would `import ('express')` here\nimport { join } from 'node:path';\nimport { DatabaseSync } from 'node:sqlite';\nexport const at = (dir) => join(dir, 'x');\n",
  'test/server.test.js': "const http = require('http');\nhttp.createServer().listen(0);\n",
  'README.md': '# cli\n',
};

function project(files: Readonly<Record<string, string>>): string {
  const root = makeTempDir('local-program-');
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
}

const RULE = 'javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal';
const report = (rule: string, severity = 'WARNING'): string =>
  JSON.stringify({ results: [{ check_id: rule, path: 'lib/run.js', start: { line: 4 }, end: { line: 4 }, extra: { severity, message: 'Possible user input.', metadata: { category: 'security' } } }] });

describe('a local program', () => {
  it('a private command with no runtime dependency, its tests and prose left out', () => {
    expect(notLocalProgram(project(LOCAL))).toBeNull();
  });

  it.each<[string, Record<string, string>, RegExp]>([
    ['no package.json', { 'package.json': '' }, /was not read/],
    ['a published package', { 'package.json': '{"name":"x"}' }, /not private/],
    ['a runtime dependency', { 'package.json': '{"private":true,"dependencies":{"anything":"1"}}' }, /runtime dependencies/],
    ['a dependency of a workspace', { 'apps/web/package.json': '{"private":true,"dependencies":{"h3":"1"}}' }, /apps\/web\/package\.json declares/],
    ['an undeclared package', { 'lib/s.mjs': "import polka from 'polka';\n" }, /imports polka/],
    ['a package loaded late', { 'lib/s.js': "const load = () => require( 'some-server' );\n" }, /imports some-server/],
    ['an import over several lines', { 'lib/s.ts': "import {\n  serve,\n} from '@hono/node-server';\n" }, /imports @hono/],
    ['a re-export', { 'lib/s.ts': "export * from 'koa';\n" }, /imports koa/],
    ["a package with the name of one of Node's prefix-only modules", { 'lib/s.js': "require('sqlite');\n" }, /imports sqlite/],
    ['a module this Node does not have', { 'lib/s.js': "require('node:not-there');\n" }, /imports node:not-there/],
    ["Node's own server", { 'lib/s.js': "const { createServer } = require('node:http');\n" }, /imports node:http/],
    ['a raw socket', { 'lib/s.js': "import net from 'net';\n" }, /imports net/],
    ['a server module by getBuiltinModule', { 'lib/s.js': "process.getBuiltinModule('http').createServer();\n" }, /imports http/],
    ['a handler that imports nothing', { 'api/file.js': 'export default (req, res) => res.end(read(root, req.query.name));\n' }, /reads a request/],
    ['a function of a cloud host', { 'fn.js': 'exports.handler = async (e) => e;\n' }, /reads a request/],
    ['Bun', { 'lib/s.ts': 'Bun.serve({ fetch() {} });\n' }, /reads a request/],
    ['a worker', { 'lib/s.ts': 'export default { async fetch(r) { return r; } };\n' }, /reads a request/],
    ['a component', { 'src/App.tsx': 'export const App = () => null;\n' }, /is a page/],
    ['another language beside it', { 'site/index.php': '<?php echo 1;\n' }, /another language/],
    ['a container', { Dockerfile: 'FROM node:24\n' }, /deploys it/],
    ['a submodule', { '.gitmodules': '' }, /submodules/],
    ['a worker configuration', { 'wrangler.toml': 'name = "x"\n' }, /deploys it/],
  ])('not with %s', (_label, files, why) => {
    expect(notLocalProgram(project({ ...LOCAL, ...files }))).toMatch(why);
  });

  it('a file git ignores is not the project’s', () => {
    const root = project({ ...LOCAL, '.gitignore': 'tmp/\n', 'tmp/draft.py': 'print(1)\n' });
    expect(notLocalProgram(root)).toMatch(/tmp\/draft\.py is in another language/);
    expect(spawnSync('git', ['init', '-q'], { cwd: root }).status).toBe(0);
    expect(notLocalProgram(root)).toBeNull();
  });

  it('not without a package.json at all', () => {
    expect(notLocalProgram(project({ 'run.js': "require('fs');\n" }))).toBe('it has no package.json');
  });
});

describe("Semgrep's any-parameter path rule", () => {
  const parse = (root: string, rule: string, severity?: string) => semgrepParserFor(['auto']).parse(report(rule, severity), { project_path: root }).findings[0];

  it('is info in a local program, listed and explained, with the identity it had', () => {
    const local = parse(project(LOCAL), RULE);
    const served = parse(project({ ...LOCAL, 'lib/s.js': "require('http');\n" }), RULE);
    expect(served).toMatchObject({ severity: 'medium', message: 'Possible user input.' });
    expect(local?.severity).toBe('info');
    expect(local?.message).toMatch(/^Possible user input\. Only info here: .*local program.*medium again/);
    expect(local?.fingerprint).toBe(served?.fingerprint);
  });

  it('is the only rule touched', () => {
    const root = project(LOCAL);
    for (const rule of [
      'javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp',
      'javascript.lang.security.audit.child-process.detect-child-process',
      'mine.path-join-resolve-traversal',
      `${RULE}-strict`,
    ]) {
      expect(parse(root, rule)?.severity, rule).toBe('medium');
    }
  });
});
