/**
 * dev-guardian's prose against the dev-spec-driven names it may cite.
 *
 * A dev-spec-driven tool or command named in a skill, a command, a rules
 * template, a README or a server message is an instruction the model follows
 * in another plugin, and nothing in this repo fails when that plugin renames
 * it — `guardian-improve` went on citing `spec_backlog` for three
 * dev-spec-driven releases after it stopped being listed. So:
 *
 *   - every `spec_*` / `ears_*` / `steering_*` / `trace_*` name in the prose is
 *     a tool in DEV_SPEC_TOOLS, or one of dev-guardian's own identifiers
 *     (OWN_NAMES — `map_attack_surface`'s OpenAPI fields);
 *   - every `/spec…` command, and every retired dev-spec-driven command, is
 *     a command in DEV_SPEC_COMMANDS;
 *   - when a dev-spec-driven checkout (`../dev-spec-driven`) or install
 *     (`<claude config>/plugins/cache/<marketplace>/dev-spec-driven/<version>`)
 *     of the fixture's version or newer is on this machine, the fixture is
 *     held to it: each tool is in its `tools/list` (a real handshake, in
 *     Claude Code plugin mode) and each command is one of its command files.
 *     With none, that part is skipped, and its title says why;
 *   - the other direction, when that dev-spec-driven has `commands/spec-garden.md`
 *     (its global check, 1.43+, which drives dev-guardian's tools): every
 *     dev-guardian name it backticks — a tool and its arguments, a parameter, a
 *     `guardian://` URI, a `/guardian-*` command and its arguments, a CLI line —
 *     exists in dev-guardian ({@link gardenNameProblems}). Skipped without it.
 *
 * The lists, and where they come from: `devSpecNames.ts`. CHANGELOG.md is
 * history and names the old spellings on purpose, so it is not read.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { z } from 'zod';

import { RESOURCES } from '../../../src/resources/index.js';
import { listedTools as dgListedTools } from '../../../src/tools/index.js';
import { SEVERITIES } from '../../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';
import {
  DEV_SPEC_COMMANDS,
  DEV_SPEC_FIXTURE_VERSION,
  DEV_SPEC_HIDDEN_ALIASES,
  DEV_SPEC_LAUNCHER_FORWARDS,
  DEV_SPEC_RETIRED_COMMANDS,
  DEV_SPEC_TOOLS,
} from './devSpecNames.js';
import { commandDocs, enumValues, frontmatter, objectShape, proseFiles, REPO_ROOT, skillDocs, walkText } from './pluginDocs.js';

beforeAll(async () => {
  await import('../../../src/registerAll.js');
});
afterAll(cleanupTempDirs);

// ------------------------------------------------------------------ prose

/**
 * dev-guardian's own `spec_*` identifiers: `map_attack_surface`'s OpenAPI
 * input and result fields and the snapshot they are stored in — not
 * dev-spec-driven tools. A name added here is one this test can no longer
 * tell from a dev-spec-driven tool, so each must still be in `mcp/src`.
 */
const OWN_NAMES = new Set([
  'spec_diff',
  'spec_diff_summary',
  'spec_files',
  'spec_only',
  'spec_only_withheld',
  'spec_paths',
  'spec_route',
  'spec_routes_excluded',
  'spec_routes_total',
  'spec_sample',
]);

const TOOL_NAME = /(?<![A-Za-z0-9_])((?:spec|ears|steering|trace)_[a-z0-9_]+)/g;

/** `/spec…`, or a retired command, as a word of its own — never `/guardian-grill`, `docs/spec-x` or `.specs/`. */
const COMMAND_NAME = new RegExp(
  `(?<![\\w/.~:-])/(spec[\\w-]*|${Object.keys(DEV_SPEC_RETIRED_COMMANDS).join('|')})(?![\\w-])`,
  'g',
);

const toolNames = (text: string): string[] => [...text.matchAll(TOOL_NAME)].map((m) => m[1] ?? '');
const commandNames = (text: string): string[] => [...text.matchAll(COMMAND_NAME)].map((m) => m[1] ?? '');

const TOOLS = new Set(DEV_SPEC_TOOLS);
const COMMANDS = new Set(DEV_SPEC_COMMANDS);

function badTool(name: string): string | null {
  if (TOOLS.has(name) || OWN_NAMES.has(name)) return null;
  const instead = DEV_SPEC_HIDDEN_ALIASES[name];
  return instead !== undefined
    ? `${name} — a hidden alias since dev-spec-driven 1.26, not in tools/list: cite ${instead}`
    : `${name} — not a dev-spec-driven tool (devSpecNames.ts lists them)`;
}

function badCommand(name: string): string | null {
  if (COMMANDS.has(name)) return null;
  const instead = DEV_SPEC_RETIRED_COMMANDS[name];
  return instead !== undefined
    ? `/${name} — retired in dev-spec-driven 1.26: cite ${instead}`
    : `/${name} — not a dev-spec-driven command (devSpecNames.ts lists them)`;
}

describe('the matchers', () => {
  it('find dev-spec-driven names and leave dev-guardian names alone', () => {
    const text = [
      'call `spec_backlog` then spec_roadmap_edit { kind: "backlog" }, then ears_validate and trace_check;',
      'run /grill, /prReview or /spec-ff, then /spec-finish and (/spec <feature>).',
      'not these: has_spec_files, specPaths, /guardian-grill, docs/spec-x.md, .specs/feature, https://x.io/spec-y',
    ].join('\n');
    expect(toolNames(text)).toEqual(['spec_backlog', 'spec_roadmap_edit', 'ears_validate', 'trace_check']);
    expect(commandNames(text)).toEqual(['grill', 'prReview', 'spec-ff', 'spec-finish', 'spec']);
    expect(badTool('spec_backlog')).toMatch(/hidden alias.*spec_roadmap_edit/);
    expect(badCommand('grill')).toMatch(/retired.*\/clarify --grill/);
    expect(badCommand('spec-ff')).toMatch(/not a dev-spec-driven command/);
  });
});

describe("dev-guardian's prose cites only current dev-spec-driven names", () => {
  const prose = proseFiles();

  it('reads the prose it says it does, and finds the citations in it', () => {
    expect(prose.length).toBeGreaterThan(100);
    const rels = new Set(prose.map((p) => p.rel));
    for (const rel of ['skills/guardian-improve/SKILL.md', 'host-rules/clinerules', 'docs/tools.md', 'mcp/src/server.ts']) {
      expect(rels.has(rel), rel).toBe(true);
    }
    // A positive control: the handoff skill cites dev-spec-driven, so a matcher
    // that finds nothing fails here instead of passing every file below.
    const improve = prose.find((p) => p.rel === 'skills/guardian-improve/SKILL.md')?.text ?? '';
    expect(toolNames(improve)).toContain('spec_roadmap_edit');
    expect(commandNames(improve)).toContain('spec');
  });

  it('every dev-spec-driven tool it names is listed', () => {
    const problems = prose.flatMap(({ rel, text }) =>
      [...new Set(toolNames(text))].flatMap((n) => {
        const why = badTool(n);
        return why === null ? [] : [`${rel}: ${why}`];
      }),
    );
    expect(problems).toEqual([]);
  });

  it('every dev-spec-driven command it names exists', () => {
    const problems = prose.flatMap(({ rel, text }) =>
      [...new Set(commandNames(text))].flatMap((n) => {
        const why = badCommand(n);
        return why === null ? [] : [`${rel}: ${why}`];
      }),
    );
    expect(problems).toEqual([]);
  });

  // The cross-plugin review (RX-10): the prose said the launcher "forwards every argument"; it forwards
  // DEV_SPEC_LAUNCHER_FORWARDS only, and `node .specs/guardian.cjs metrics …` exits 3.
  it("cites dev-spec-driven's launcher only with what it forwards, and names that wherever it gives the generic line", () => {
    const problems: string[] = [];
    let generic = 0;
    for (const { rel, text } of prose) {
      for (const paragraph of text.split(/\r?\n\s*\r?\n/)) {
        const flat = paragraph.replace(/\s+/g, ' ');
        for (const m of flat.matchAll(/`node \.specs\/guardian\.cjs (\S+?)[\s`\\]/g)) {
          const word = m[1] ?? '';
          if (/^(?:<[^<>]+>|…)$/.test(word)) {
            generic += 1;
            const unnamed = DEV_SPEC_LAUNCHER_FORWARDS.filter((s) => !flat.includes(`\`${s}\``) && !flat.includes(`\\\`${s}\\\``));
            if (unnamed.length > 0) problems.push(`${rel}: \`node .specs/guardian.cjs ${word}\` without naming ${unnamed.join(', ')}`);
          } else if (!DEV_SPEC_LAUNCHER_FORWARDS.includes(word)) {
            problems.push(`${rel}: \`node .specs/guardian.cjs ${word}\` — the launcher does not forward ${word}`);
          }
        }
      }
    }
    // A positive control: the rules files, the router's reference and docs/ci.md give the generic line.
    expect(generic).toBeGreaterThan(5);
    expect(problems).toEqual([]);
  });

  it("dev-guardian's own spec_* names are still its own, and none is a dev-spec-driven tool", () => {
    const src: string[] = [];
    walkText(resolve(REPO_ROOT, 'mcp', 'src'), src);
    const used = new Set(src.flatMap((f) => toolNames(readFileSync(f, 'utf8'))));
    expect([...OWN_NAMES].filter((n) => !used.has(n))).toEqual([]);
    expect([...OWN_NAMES].filter((n) => TOOLS.has(n))).toEqual([]);
  });

  it('the fixture lists no name twice, and no retired name as current', () => {
    expect(DEV_SPEC_TOOLS.length).toBe(TOOLS.size);
    expect(DEV_SPEC_COMMANDS.length).toBe(COMMANDS.size);
    expect(Object.keys(DEV_SPEC_HIDDEN_ALIASES).filter((n) => TOOLS.has(n))).toEqual([]);
    expect(Object.keys(DEV_SPEC_RETIRED_COMMANDS).filter((n) => COMMANDS.has(n))).toEqual([]);
  });
});

// ------------------------------------------------- a live dev-spec-driven

interface LiveDevSpec {
  root: string;
  version: string;
  where: string;
}

function versionKey(v: string): number[] {
  return v.split(/[.+-]/).slice(0, 3).map((p) => Number.parseInt(p, 10) || 0);
}

function compareVersions(a: string, b: string): number {
  const [x, y] = [versionKey(a), versionKey(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

function pluginVersion(root: string, fallback: string): string {
  try {
    const manifest = JSON.parse(readFileSync(join(root, '.claude-plugin', 'plugin.json'), 'utf8')) as { version?: unknown };
    return typeof manifest.version === 'string' ? manifest.version : fallback;
  } catch {
    return fallback;
  }
}

function listDirs(abs: string): string[] {
  try {
    return readdirSync(abs, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
  } catch {
    return [];
  }
}

/** The sibling checkout, then the newest install, of the fixture's version or newer; null and why when there is none. */
function findLiveDevSpec(): { live: LiveDevSpec | null; reason: string } {
  const found: LiveDevSpec[] = [];
  const sibling = resolve(REPO_ROOT, '..', 'dev-spec-driven');
  if (existsSync(join(sibling, 'mcp', 'server.js'))) {
    found.push({ root: sibling, version: pluginVersion(sibling, '0.0.0'), where: 'the sibling checkout' });
  }
  const configDirs = [process.env['CLAUDE_CONFIG_DIR'], join(homedir(), '.claude')].filter(
    (d): d is string => d !== undefined && d !== '',
  );
  for (const configDir of [...new Set(configDirs)]) {
    const cache = join(configDir, 'plugins', 'cache');
    for (const marketplace of listDirs(cache)) {
      const plugin = join(cache, marketplace, 'dev-spec-driven');
      for (const version of listDirs(plugin)) {
        const root = join(plugin, version);
        if (existsSync(join(root, 'mcp', 'server.js'))) {
          found.push({ root, version: pluginVersion(root, version), where: `the install in ${cache}` });
        }
      }
    }
  }
  const usable = found.filter((f) => compareVersions(f.version, DEV_SPEC_FIXTURE_VERSION) >= 0);
  const pick =
    usable.find((f) => f.where === 'the sibling checkout') ??
    usable.sort((a, b) => compareVersions(b.version, a.version))[0];
  if (pick !== undefined) return { live: pick, reason: '' };
  const newest = found.sort((a, b) => compareVersions(b.version, a.version))[0];
  return {
    live: null,
    reason:
      newest === undefined
        ? 'no dev-spec-driven checkout (../dev-spec-driven) or install (<claude config>/plugins/cache) on this machine'
        : `the newest dev-spec-driven here, ${newest.version} (${newest.where}), is older than the fixture's ${DEV_SPEC_FIXTURE_VERSION}`,
  };
}

/** `tools/list` from a real handshake, in Claude Code plugin mode, in an empty project. */
function listedTools(live: LiveDevSpec): string[] {
  const project = makeTempDir('dg-devspec-');
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.startsWith('SPEC_') && !k.startsWith('DEV_SPEC_') && k !== 'CLAUDE_PROJECT_DIR') env[k] = v;
  }
  Object.assign(env, { SPEC_MCP_APPROVAL_HOOK: 'on', SPEC_MCP_PROMPTS: 'off', SPEC_PROJECT_DIR: project });
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'dev-guardian-contract-test', version: '0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ];
  const r = spawnSync(process.execPath, [join(live.root, 'mcp', 'server.js')], {
    cwd: project,
    env,
    input: requests.map((m) => JSON.stringify(m)).join('\n') + '\n',
    encoding: 'utf8',
    timeout: 30_000,
  });
  const reply = r.stdout
    .split(/\r?\n/)
    .filter((l) => l.trim().startsWith('{'))
    .map((l) => JSON.parse(l) as { id?: number; result?: { tools?: { name: string }[]; nextCursor?: string } })
    .find((m) => m.id === 2);
  if (reply?.result?.tools === undefined) {
    throw new Error(`no tools/list reply from ${live.root} (exit ${String(r.status)}): ${r.stderr.slice(0, 500)}`);
  }
  if (reply.result.nextCursor !== undefined) throw new Error('tools/list is paginated now: read the next pages too');
  return reply.result.tools.map((t) => t.name);
}

const { live, reason } = findLiveDevSpec();
const SOURCE = live === null ? `skipped: ${reason}` : `${live.version}, ${live.where}`;

describe(`the fixture against a live dev-spec-driven (${SOURCE})`, () => {
  it.skipIf(live === null)('every tool the fixture allows is in its tools/list in Claude Code plugin mode', { timeout: 40_000 }, () => {
    if (live === null) return;
    const listed = new Set(listedTools(live));
    expect(listed.size).toBeGreaterThan(10);
    expect(DEV_SPEC_TOOLS.filter((n) => !listed.has(n))).toEqual([]);
    expect(Object.keys(DEV_SPEC_HIDDEN_ALIASES).filter((n) => listed.has(n))).toEqual([]);
  });

  it.skipIf(live === null)('every command the fixture allows is one of its command files', () => {
    if (live === null) return;
    const files = new Set(
      readdirSync(join(live.root, 'commands'))
        .filter((f) => f.endsWith('.md'))
        .map((f) => f.slice(0, -'.md'.length)),
    );
    expect(DEV_SPEC_COMMANDS.filter((n) => !files.has(n))).toEqual([]);
    expect(Object.keys(DEV_SPEC_RETIRED_COMMANDS).filter((n) => files.has(n))).toEqual([]);
  });

  it.skipIf(live === null)('its launcher forwards what the fixture says: its GUARDIAN_FORWARDED, and help', () => {
    if (live === null) return;
    const src = readFileSync(join(live.root, 'mcp', 'lib', 'engine', 'guardian.js'), 'utf8');
    const m = /const GUARDIAN_FORWARDED = \[([^\]]*)\]/.exec(src);
    expect(m, 'GUARDIAN_FORWARDED in mcp/lib/engine/guardian.js').not.toBeNull();
    const forwarded = (m?.[1] ?? '').split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
    expect([...forwarded, 'help']).toEqual(DEV_SPEC_LAUNCHER_FORWARDS);
    expect(src).toMatch(/GUARDIAN_FORWARDED\.concat\(\["help"/);
  });
});

// ------------------------------------ the other direction: a live garden

/** What of dev-guardian a dev-spec-driven command file can name. */
interface DevGuardianSurface {
  tools: Map<string, Record<string, z.ZodType>>;
  /** Every parameter of every listed tool, at any depth, and every enum value one takes. */
  params: Set<string>;
  /** Each registered resource as a regex (a `{param}` segment captured by name), and its params in order. */
  resources: Array<{ re: RegExp; params: string[] }>;
  /** `/name` (a command or a skill) and its frontmatter's `argument-hint` ('' without one). */
  invocable: Map<string, string>;
  /** The CLI's subcommands (its usage lines, `node cli/dev-guardian.mjs <sub> …`) and the flags their lines name. */
  cli: Map<string, Set<string>>;
}

function devGuardianSurface(): DevGuardianSurface {
  const tools = new Map(dgListedTools().map((t) => [t.name, t.inputSchema] as const));
  const params = new Set<string>();
  const collect = (shape: Record<string, z.ZodType>): void => {
    for (const [k, v] of Object.entries(shape)) {
      params.add(k);
      for (const value of enumValues(v) ?? []) params.add(value);
      const nested = objectShape(v);
      if (nested !== null) collect(nested);
    }
  };
  for (const shape of tools.values()) collect(shape);
  const resources = RESOURCES.map((r) => {
    const names: string[] = [];
    const source = r.uri
      .replace(/\{\?[^}]*\}$/, '')
      .split(/(\{[a-z_]+\})/)
      .map((part) => {
        if (!/^\{[a-z_]+\}$/.test(part)) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        names.push(part.slice(1, -1));
        return '([^/{}]+|\\{[a-z_]+\\})';
      })
      .join('');
    return { re: new RegExp(`^${source}$`), params: names };
  });
  const invocable = new Map<string, string>();
  for (const d of [...commandDocs(), ...skillDocs()]) {
    const hint = frontmatter(d)['argument-hint'];
    invocable.set(d.name, typeof hint === 'string' ? hint : '');
  }
  const cli = new Map<string, Set<string>>();
  const cliSource = readFileSync(resolve(REPO_ROOT, 'cli', 'dev-guardian.mjs'), 'utf8');
  for (const m of cliSource.matchAll(/^\s+node cli\/dev-guardian\.mjs ([a-z][a-z-]*)([^\n]*)$/gm)) {
    const flags = cli.get(m[1] ?? '') ?? new Set<string>();
    for (const f of (m[2] ?? '').matchAll(/--[a-z][a-z-]*/g)) flags.add(f[0]);
    cli.set(m[1] ?? '', flags);
  }
  return { tools, params, resources, invocable, cli };
}

/** dev-spec-driven's own tools (the prefixes the matchers above read as its). */
const DEV_SPEC_TOOL = /^(?:spec|ears|steering|trace)_/;
const SNAKE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;
const flagIn = (flag: string, text: string): boolean => new RegExp(`(?<![\\w-])${flag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`).test(text);

/**
 * Every dev-guardian name a dev-spec-driven command file backticks that dev-guardian does not have — a property over
 * the file, read the way dev-guardian reads its own prose (`docReferences.test.ts`) — and how many it read. Per span
 * (whitespace folded: a span may wrap):
 *
 *   - `name {a, b: v}` whose name is not dev-spec-driven's: a listed tool; each key in its schema; a quoted value in
 *     the key's enum when it has one;
 *   - a bare snake_case name not dev-spec-driven's: a listed tool, or a parameter or enum value of one;
 *   - each `guardian://…`: a registered resource or template; a `{level}` given as a word, one of the severities;
 *   - `/guardian…` and its arguments: a command or a skill; a `<placeholder>`'s last word in a placeholder of its
 *     `argument-hint`, a `--flag` in it;
 *   - a bare `--flag` not in the file's own `argument-hint`: in some dev-guardian command's;
 *   - a CLI line — `<sub> --project …` (the dev-guardian CLI's project flag), or one through `dev-guardian.mjs` /
 *     `.specs/guardian.cjs` —: `<sub>` one of the CLI's subcommands, each `--flag` on its usage line.
 *
 * What it cannot hold: a name dev-spec-driven writes unbackticked, a dev-guardian CLI line with neither the launcher
 * nor `--project`, a snake_case word of dev-spec-driven's own that has no tool prefix (it reads as dev-guardian's and
 * fails: a false failure, never a silent pass). And four shapes that pass unread: a one-word name (a resource's
 * response field the garden names — `sources`, `total` — is no snake_case word, so `sources` renamed passes); a call
 * with nested braces (`tool {a, b: {c: {}}}` is no call span: its tool is not looked up); a call span with text after
 * its closing brace (`tool {a} -> findings`); and a dev-guardian name that starts with one of dev-spec-driven's tool
 * prefixes (`spec_paths`, say), exempt as dev-spec-driven's own. None is in today's garden but the one-word fields.
 */
function gardenNameProblems(text: string, dg: DevGuardianSurface): { problems: string[]; seen: number } {
  const problems: string[] = [];
  let seen = 0;
  const ownHint = /^argument-hint:\s*(.*)$/m.exec(text)?.[1] ?? '';
  const allHints = [...dg.invocable.values()].join(' ');
  const spans = [...text.replace(/```[\s\S]*?```/g, '').matchAll(/`([^`]+)`/g)].map((m) => (m[1] ?? '').replace(/\s+/g, ' ').trim());
  for (const s of spans) {
    const call = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+) ?\{([^{}]*)\}$/.exec(s);
    if (call !== null && !DEV_SPEC_TOOL.test(call[1] ?? '')) {
      seen += 1;
      const tool = call[1] ?? '';
      const shape = dg.tools.get(tool);
      if (shape === undefined) {
        problems.push(`${s}: no dev-guardian tool ${tool}`);
        continue;
      }
      for (const entry of (call[2] ?? '').split(',').map((e) => e.trim()).filter((e) => e !== '')) {
        const kv = /^([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*(.+))?$/.exec(entry);
        const field = kv === null ? undefined : shape[kv[1] ?? ''];
        if (kv === null || field === undefined) {
          problems.push(`${s}: ${tool} takes no ${entry}`);
          continue;
        }
        const literal = /^["'](.*)["']$/.exec(kv[2] ?? '')?.[1];
        const allowed = enumValues(field);
        if (literal !== undefined && allowed !== null && !allowed.includes(literal)) problems.push(`${s}: ${kv[1] ?? ''}="${literal}" not in [${allowed.join(', ')}]`);
      }
      continue;
    }
    if (SNAKE.test(s) && !DEV_SPEC_TOOL.test(s)) {
      seen += 1;
      if (!dg.tools.has(s) && !dg.params.has(s)) problems.push(`${s}: no dev-guardian tool or parameter`);
      continue;
    }
    const uris = [...s.matchAll(/guardian:\/\/[A-Za-z0-9_/{}-]+/g)].map((m) => m[0].replace(/\/+$/, ''));
    for (const uri of uris) {
      seen += 1;
      const hit = dg.resources.map((r) => ({ r, m: r.re.exec(uri) })).find((x) => x.m !== null);
      if (hit === undefined) {
        problems.push(`${uri}: no dev-guardian resource`);
        continue;
      }
      const level = hit.r.params.indexOf('level');
      const value = level < 0 ? undefined : hit.m?.[level + 1];
      if (value !== undefined && !value.startsWith('{') && !(SEVERITIES as readonly string[]).includes(value)) problems.push(`${uri}: ${value} is no severity`);
    }
    if (uris.length > 0) continue;
    const command = /^\/(guardian[a-z0-9-]*)((?: \S+)*)$/.exec(s);
    if (command !== null) {
      seen += 1;
      const hint = dg.invocable.get(command[1] ?? '');
      if (hint === undefined) {
        problems.push(`${s}: no dev-guardian command or skill /${command[1] ?? ''}`);
        continue;
      }
      for (const arg of (command[2] ?? '').trim().split(' ').filter((a) => a !== '')) {
        const word = /^<(?:[^<>]*\s)?([A-Za-z-]+)>$/.exec(arg)?.[1];
        if (word !== undefined && !new RegExp(`<[^<>]*\\b${word}\\b[^<>]*>`).test(hint)) problems.push(`${s}: /${command[1] ?? ''} takes no ${arg} (${hint})`);
        if (arg.startsWith('--') && !flagIn(arg, hint)) problems.push(`${s}: /${command[1] ?? ''} takes no ${arg} (${hint})`);
      }
      continue;
    }
    if (/^--[a-z][a-z-]*$/.test(s)) {
      if (flagIn(s, ownHint)) continue;
      seen += 1;
      if (!flagIn(s, allHints)) problems.push(`${s}: no dev-guardian command takes it`);
      continue;
    }
    const line = /^([a-z][a-z-]*) --project\b/.exec(s) ?? /(?:dev-guardian\.mjs|\.specs\/guardian\.cjs)"? ([a-z][a-z-]*)/.exec(s);
    if (line !== null) {
      seen += 1;
      const flags = dg.cli.get(line[1] ?? '');
      if (flags === undefined) {
        problems.push(`${s}: no dev-guardian CLI command ${line[1] ?? ''}`);
        continue;
      }
      for (const f of s.matchAll(/(?<![\w-])--[a-z][a-z-]*/g)) if (!flags.has(f[0])) problems.push(`${s}: ${line[1] ?? ''} takes no ${f[0]}`);
    }
  }
  return { problems, seen };
}

describe('the garden reader (what a dev-spec-driven command names of dev-guardian)', () => {
  it('passes what exists and names each name dev-guardian does not have', () => {
    const text = [
      '---',
      'argument-hint: "[--quick]"',
      '---',
      'Call `health_status {project_path}`, `scan_sast {project_path, local_only: true}`, `scan_secrets {project_path}` (never',
      '`verify_live`, never `auto_fix`), `spec_doctor',
      '   {all: true}`, `spec_approve`; read `guardian://findings/open` and `guardian://findings/by-severity/high`; then',
      '`/guardian-fix <fingerprint>` and its `--verify`; `--quick`; its CLI\'s `status --project .` or',
      '`node "<root>/cli/dev-guardian.mjs" dashboard --project . --no-open`; prose: `doFirst`, `kinds`, `doctor <f>`.',
      'Wrong: `health_check {project_path}`, `scan_sast {project_path, offline: true}`, `scan_secrets {verify: true}`,',
      '`no_such_param`, `guardian://findings/by-severity/severe`, `guardian://finding/open`, `/guardian-mend <fingerprint>`,',
      '`/guardian-fix <ticket>`, `/guardian-fix --apply-all`, `--redo`, `summary --project .`, `dashboard --project . --serve`.',
    ].join('\n');
    const { problems, seen } = gardenNameProblems(text, devGuardianSurface());
    expect(problems).toEqual([
      'health_check {project_path}: no dev-guardian tool health_check',
      'scan_sast {project_path, offline: true}: scan_sast takes no offline: true',
      'scan_secrets {verify: true}: scan_secrets takes no verify: true',
      'no_such_param: no dev-guardian tool or parameter',
      'guardian://findings/by-severity/severe: severe is no severity',
      'guardian://finding/open: no dev-guardian resource',
      '/guardian-mend <fingerprint>: no dev-guardian command or skill /guardian-mend',
      expect.stringMatching(/^\/guardian-fix <ticket>: \/guardian-fix takes no <ticket> \(/),
      expect.stringMatching(/^\/guardian-fix --apply-all: \/guardian-fix takes no --apply-all \(/),
      '--redo: no dev-guardian command takes it',
      'summary --project .: no dev-guardian CLI command summary',
      'dashboard --project . --serve: dashboard takes no --serve',
    ]);
    // 11 names that exist (dev-spec-driven's own — `spec_*`, `--quick`, `doctor <f>` — are not counted), 12 that do not.
    expect(seen).toBe(23);
  });
});

const GARDEN = live === null ? null : join(live.root, 'commands', 'spec-garden.md');
const HAS_GARDEN = GARDEN !== null && existsSync(GARDEN);

describe(`a live dev-spec-driven's garden, toward dev-guardian (${HAS_GARDEN ? SOURCE : `skipped: ${live === null ? reason : `${live.version} (${live.where}) has no commands/spec-garden.md`}`})`, () => {
  it.skipIf(!HAS_GARDEN)('every dev-guardian tool, argument, URI, command and CLI line commands/spec-garden.md names exists', () => {
    if (GARDEN === null) return;
    const { problems, seen } = gardenNameProblems(readFileSync(GARDEN, 'utf8'), devGuardianSurface());
    // A positive control: the garden drives dev-guardian's checkup, so a reader that finds nothing fails here.
    expect(seen).toBeGreaterThan(10);
    expect(problems).toEqual([]);
  });
});
