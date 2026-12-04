/**
 * HD-3 (3.21.0): the files the suppressions pass hands on with no known line (`gitChanges.ts#readTokenChanges`'
 * `notJudged`) — what the `-G` listing holds before the pass's `reads` and its bounds, and the untracked files that may
 * hold a Semgrep or gitleaks directive — against real repositories, git isolated in every row (`inIsolatedRepo`).
 * No count bound: a file past the pass's own bound is handed on, never dropped.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { runDeferralCheck, runSuppressionCheck } from '../../src/testintegrity/gitChanges.js';
import { inIsolatedRepo } from '../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 120_000 });
afterAll(cleanupTempDirs);

const SEM = ['no', 'semgrep'].join('');
const bare = (code: string): string => `${code} // ${SEM}\n`;

describe('the suppressions pass hands on what it did not judge', () => {
  it('a fixture is never read for its directives: handed on whole; a file it read is not, its directive named', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.js', 'a();\n');
      row.branch();
      row.put('src/a.js', bare('eval(a);'));
      row.put('fixtures/x.js', bare('eval(x);'));
      row.sh('add', '-A');
      return runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    });
    expect(r?.handOff?.notJudged).toEqual(['fixtures/x.js']);
    expect(r?.handOff?.directives.map((d) => `${d.file}:${String(d.line)}`)).toEqual(['src/a.js:1']);
  });

  it('a file past the bound is handed on without lines, whatever the count', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.branch();
      row.put('src/a.js', bare('eval(a);'));
      row.put('src/b.js', bare('eval(b);'));
      row.sh('add', '-A');
      return runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true }, maxFiles: 1 });
    });
    expect(r?.handOff?.directives.map((d) => d.file)).toEqual(['src/a.js']);
    expect(r?.handOff?.notJudged).toEqual(['src/b.js']);
  });

  it('past the bound too: a file only the binary-judged listing names (no -G listing searches it) is handed on', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'src/b.js binary\n');
      row.put('src/b.js', 'b();\n');
      row.branch();
      row.put('src/a.js', bare('eval(a);'));
      row.put('src/b.js', bare('eval(b);'));
      row.sh('add', '-A');
      return runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true }, maxFiles: 1 });
    });
    expect(r?.handOff?.directives.map((d) => d.file)).toEqual(['src/a.js']);
    expect(r?.handOff?.notJudged).toEqual(['src/b.js']);
  });

  it('an untracked file the pass does not read is handed on when it may hold a directive; one that cannot is not', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.branch();
      row.put('fixtures/new.js', bare('eval(n);'));
      row.put('docs/notes.md', 'nothing here\n');
      return runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    });
    // The only directive of the change is in a file the pass does not read: the pass still applies, to hand it on.
    expect(r).not.toBeNull();
    expect(r?.handOff?.notJudged).toEqual(['fixtures/new.js']);
    expect(r?.findings).toEqual([]);
  });

  // 3.22.0 (M1): Semgrep honours a directive alone on the line above with no blank, case-folded by Unicode. Before, git's
  // -G token needed the blank: neither file was even listed, and nothing was handed on.
  it('a directive above with no blank, or spelled with U+017F, is listed and handed on with its line', async () => {
    const LONG_S = String.fromCharCode(0x17f);
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.js', 'a();\n');
      row.branch();
      row.put('src/a.js', `export function f(i) {\n  //${SEM}\n  return eval(i);\n}\n`);
      row.put('src/b.js', `export function g(i) {\n  //no${LONG_S}emgrep\n  return eval(i);\n}\n`);
      row.sh('add', '-A');
      return runSuppressionCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    });
    expect(r?.handOff?.directives.map((d) => `${d.file}:${String(d.line)} ${String(d.coversNext)}`)).toEqual(['src/a.js:2 true', 'src/b.js:2 true']);
    expect(r?.handOff?.notJudged).toEqual([]);
  });

  it('the other token passes hand nothing on', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.branch();
      row.put('src/a.js', `// ${['TO', 'DO'].join('')}: later\neval(a);\n`);
      row.sh('add', '-A');
      return runDeferralCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    });
    expect(r).not.toBeNull();
    expect(r?.handOff).toBeUndefined();
  });
});
