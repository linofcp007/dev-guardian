/**
 * Every table of `src/` looked up by a name is a {@link nameTable} (3.26.0):
 * in a plain object literal `TABLE['constructor']` is a function. In the
 * command guard that threw, and the rest of the command went unjudged; the
 * install reader threw the same way, so the install after it was not vetted.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { canonicalLanguage } from '../../../src/frameworks/languages.js';
import { parseInstallCommands } from '../../../src/pkgvet/parseCommand.js';
import { nameTable } from '../../../src/platform/nameTable.js';
import { INHERITED_NAMES } from '../../helpers/inheritedNames.js';
import { MCP_ROOT } from '../../helpers/tsxNode.js';

/** Tables only ever spread or walked whole, never looked up by a name. */
const WALKED: Readonly<Record<string, string>> = {
  'src/platform/gitSafety.ts STATIC_VARS': "spread into git's environment",
  'src/report/htmlTheme.ts DARK': 'walked into CSS',
  'src/report/htmlTheme.ts LIGHT': 'walked into CSS',
  'src/runners/processRunner.ts DOTNET_NO_TELEMETRY_ENV': "spread into a child's environment",
  'src/runners/repoConfig.ts NO_REPO_CONFIG': "spread into a child's environment",
  'src/runners/semgrepRun.ts SEMGREP_NO_VERSION_CHECK_ENV': "spread into a child's environment",
  'src/runners/syftRun.ts SYFT_NO_PHONE_HOME_ENV': "spread into a child's environment",
  'src/runners/trivyRun.ts TRIVY_NO_PHONE_HOME_ENV': "spread into a child's environment",
};

/** `file NAME` of every module-level `Record<string, …>` written as a plain object literal. */
function plainTables(): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(join(MCP_ROOT, 'src'), { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.ts')) continue;
    const path = join(entry.parentPath, entry.name);
    const text = readFileSync(path, 'utf8');
    for (const m of text.matchAll(/^(?:export )?(?:const|let) (\w+): [^\n]*\bRecord<string,[^;]*?>\s=\s*\{/gm)) {
      out.push(`${relative(MCP_ROOT, path).replaceAll('\\', '/')} ${m[1]}`);
    }
  }
  return out.sort();
}

describe('a table looked up by a name', () => {
  it('answers with its own rows alone', () => {
    const t = nameTable({ npm: 1 });
    expect(t['npm']).toBe(1);
    for (const name of INHERITED_NAMES) {
      expect(t[name], name).toBeUndefined();
      expect(name in t, name).toBe(false);
    }
    const count = nameTable<number>();
    count['constructor'] = (count['constructor'] ?? 0) + 1;
    expect(JSON.stringify(count)).toBe('{"constructor":1}');
  });

  it('is a nameTable in every module, or is on the list of those only walked whole', () => {
    expect(plainTables(), 'write it as nameTable({ … }) (src/platform/nameTable.ts), or list it here with its reason').toEqual(Object.keys(WALKED).sort());
  });

  it.each(INHERITED_NAMES)('the install reader takes %s as a word like any other', (name) => {
    for (const command of [`${name} install x; npm install left-pad`, `sudo ${name} x; npm install left-pad`, `npm ${name} x; npm install left-pad`]) {
      expect(JSON.stringify(parseInstallCommands(command)), command).toContain('left-pad');
    }
    expect(canonicalLanguage(name)).toBeNull();
  });
});
