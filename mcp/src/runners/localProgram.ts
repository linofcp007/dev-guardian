/**
 * Whether a project is a program its own user runs — a command, a hook, a
 * build script — with nobody else's input reaching it.
 *
 * Semgrep's `path-join-resolve-traversal` takes EVERY parameter of EVERY
 * function for an attacker's text, so in such a program it fires on each
 * helper that joins two paths: 800 of the 854 findings one project had
 * accepted by hand were this one rule (3.27.0). There it is `info`, and the
 * finding says why; nothing is dropped. Everywhere else it keeps its severity.
 *
 * Told by properties, never by a list of frameworks, and anything unknown is
 * "not local":
 *
 *   - every `package.json` is `private` (a published package is called by
 *     code nobody here sees) and declares no runtime dependency;
 *   - the code is JavaScript or TypeScript alone, read whole;
 *   - it imports its own files and Node's modules, none that listens;
 *   - it names no request, and no file deploys it to a host that would.
 *
 * The project's tests are left out: a fake server there serves the tests.
 */

import { isBuiltin } from 'node:module';
import { extname } from 'node:path';
import { languageOfFile } from '../frameworks/languages.js';
import { gitListSync } from '../frameworks/projectLanguages.js';
import { readProjectTextOrUndefined } from '../platform/projectFs.js';
import { listProjectFiles } from './projectFiles.js';

const MAX_FILES = 20_000;
const MAX_SCRIPT_BYTES = 64 * 1024 * 1024;

const NOT_WALKED: ReadonlySet<string> = new Set(['node_modules', '.git', '.guardian']);
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]s$/;
/** Node's own modules that take a connection, or run code that does. */
const LISTENERS: ReadonlySet<string> = new Set(['http', 'http2', 'https', 'net', 'tls', 'dgram', 'quic', 'inspector', 'cluster']);
const SCRIPT_EXTENSIONS: ReadonlySet<string> = new Set(['.js', '.cjs', '.mjs', '.ts', '.cts', '.mts']);
/** Pages and components: a browser, or a server that renders them. */
const PAGE_EXTENSIONS: ReadonlySet<string> = new Set(['.jsx', '.tsx', '.vue', '.svelte', '.astro', '.ejs', '.hbs', '.pug']);
/** A file that hands the code to a host answering requests with it. */
const DEPLOYED = /(?:^|\/)(?:wrangler\.(?:toml|jsonc?)|vercel\.json|netlify\.toml|serverless\.(?:ya?ml|json|[jt]s)|firebase\.json|app\.ya?ml|fly\.toml|procfile|(?:.*\.)?dockerfile(?:\..*)?|(?:docker-)?compose[\w.-]*\.ya?ml)$/i;
/** An `import … from 'x'` / `export … from 'x'` / `import 'x'` statement; then `require('x')`, `import('x')`, `getBuiltinModule('x')`. */
const IMPORTED = [
  /^[ \t]*(?:import|export)\b(?:[^;'"`()=]*?\bfrom)?\s*(['"])([^'"\s]{1,200})\1/gm,
  /\b(?:require|import|getBuiltinModule)\s*\(\s*(['"`])([^'"`\s]{1,200})\1\s*[,)]/g,
];
const REQUEST =
  /\b(?:req|request|event)\.(?:query|params|body|url|path|headers|rawPath|queryStringParameters|pathParameters)\b|\bexports\.handler\b|\b(?:Deno|Bun)\.(?:serve|listen)\b|\baddEventListener\s*\(\s*['"]fetch['"]|\bexport\s+default\s*\{\s*(?:async\s+)?fetch\b/;

/** Why the project at `root` is not told to be a local program; null when it is one. */
export function notLocalProgram(root: string): string | null {
  // A file git ignores is not the project's: Semgrep does not read it either.
  const files = (gitListSync(root) ?? listProjectFiles(root, NOT_WALKED)).filter((f) => !TEST_PATH.test(f));
  if (files.length > MAX_FILES) return `over ${MAX_FILES} files`;
  let packages = 0;
  let read = 0;
  for (const file of files) {
    const name = file.slice(file.lastIndexOf('/') + 1);
    if (DEPLOYED.test(file)) return `${file} deploys it`;
    if (name === '.gitmodules') return 'it holds submodules, listed without their files';
    if (name === 'package.json') {
      const why = packageServesOthers(readProjectTextOrUndefined(root, file));
      if (why !== null) return `${file} ${why}`;
      packages += 1;
      continue;
    }
    const extension = extname(name).toLowerCase();
    if (PAGE_EXTENSIONS.has(extension)) return `${file} is a page`;
    if (!SCRIPT_EXTENSIONS.has(extension)) {
      if (languageOfFile(file) !== null) return `${file} is in another language`;
      continue;
    }
    const text = readProjectTextOrUndefined(root, file);
    if (text === undefined) return `${file} was not read`;
    read += text.length;
    if (read > MAX_SCRIPT_BYTES) return `over ${MAX_SCRIPT_BYTES / 1024 / 1024} MiB of code`;
    const why = codeServesOthers(text);
    if (why !== null) return `${file} ${why}`;
  }
  return packages === 0 ? 'it has no package.json' : null;
}

function packageServesOthers(text: string | undefined): string | null {
  let manifest: unknown;
  try {
    manifest = JSON.parse(text ?? '');
  } catch {
    return 'was not read';
  }
  if (typeof manifest !== 'object' || manifest === null) return 'was not read';
  const fields = manifest as Record<string, unknown>;
  if (fields['private'] !== true) return 'is not private: others may call it';
  for (const key of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies']) {
    const declared = fields[key];
    if (declared !== undefined && (typeof declared !== 'object' || declared === null || Object.keys(declared).length > 0)) {
      return 'declares runtime dependencies';
    }
  }
  return null;
}

function codeServesOthers(source: string): string | null {
  // Whole-line comments quote other people's code.
  const text = source.replace(/^[ \t]*\/\/.*$/gm, '');
  for (const [, , specifier = ''] of IMPORTED.flatMap((re) => [...text.matchAll(re)])) {
    if (specifier.startsWith('.')) continue;
    const module = specifier.replace(/^node:/, '').split('/')[0] ?? '';
    // `isBuiltin`, not `builtinModules`: before Node 23.5 that list has no `node:sqlite`; and a bare `sqlite` is a package.
    if (LISTENERS.has(module) || !isBuiltin(specifier)) return `imports ${specifier.slice(0, 60)}`;
  }
  return REQUEST.test(text) ? 'reads a request' : null;
}
