/**
 * The deferral-marker pass on real git repositories (`runDeferralCheck`, `testintegrity/gitChanges.ts`, 3.21.0): the
 * worktree, commit and index targets, untracked files, the base's linguist-generated / -vendored files left out (git
 * 2.40+; an older git reads them; a change that marks its own file is read), a file git judges binary, the null rule, the bound and the failures as notes
 * or skips, never a gap. Every row's git is isolated (`test/helpers/attributeRepos.ts`). The markers are spelled in
 * strings: a comment of this file that started with one would be a finding of the pass on dev-guardian's own branches.
 */

import { afterAll, describe, expect, it, vi } from 'vitest';
import { compileIgnore } from '../../src/platform/guardianIgnore.js';
import { git as realGit, type GitResult } from '../../src/runners/git.js';
import { runDeferralCheck } from '../../src/testintegrity/gitChanges.js';
import { findingRows, inIsolatedRepo, onEachTarget, type GitRow } from '../helpers/attributeRepos.js';
import { gitAtLeast } from '../helpers/gitVersion.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

const TODO = '// TODO: handle the error\n';

/** The base commit's id, 12 characters (the reason's `from`). */
const base12 = (row: GitRow): string => row.sh('rev-parse', 'main').slice(0, 12);

describe('runDeferralCheck on each target', () => {
  it('G1 the working tree: a tracked file edited and an untracked one, each reported, the reason exact', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      row.put('src/a.ts', `export const a = 1;\n${TODO}`);
      row.put('src/b.py', 'x = 1  # FIXME tune\n');
      return { r: await runDeferralCheck(row.dir, row.at('worktree')), from: base12(row) };
    });
    expect(findingRows(got.r)).toEqual(['deferral-added src/a.ts:2', 'deferral-added src/b.py:1']);
    expect(got.r?.toolRun).toEqual({
      name: 'guardian-deferrals',
      status: 'ok',
      reason: `read 2 changed file(s) with a deferral marker from ${got.from} to the working tree: 2 added — 2 naming no issue or task reported`,
    });
    expect(got.r?.notes).toEqual([]);
  });

  it('G1b an untracked file alone, its marker any case before a colon', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('README.md', 'x\n');
      row.branch();
      row.put('src/new.ts', 'export {};\n// todo: wire it\n');
      return runDeferralCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['deferral-added src/new.ts:2']);
  });

  it('G2 a commit not checked out: head’s lines, the reason names head', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      row.put('src/a.ts', `export const a = 1;\n// XXX: and this\n`);
      const opts = row.at('commit');
      return { r: await runDeferralCheck(row.dir, opts), head: (opts.head ?? '').slice(0, 12) };
    });
    expect(findingRows(got.r)).toEqual(['deferral-added src/a.ts:2']);
    expect(got.r?.toolRun.reason).toMatch(new RegExp(` to ${got.head}: 1 added — 1 naming no issue or task reported$`));
  });

  it('G3 the index: what is staged, the reason says so', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      row.put('src/a.ts', `${TODO}export const a = 1;\n`);
      return runDeferralCheck(row.dir, row.at('index'));
    });
    expect(findingRows(r)).toEqual(['deferral-added src/a.ts:1']);
    expect(r?.toolRun.reason).toMatch(/ to the staged changes: 1 added/);
  });

  it('a marker naming what tracks it: counted in the reason, no finding', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      row.put('src/a.ts', 'export const a = 1;\n// TODO(#42): after the API change\n// FIXME: now\n');
      return runDeferralCheck(row.dir, row.at('worktree'));
    });
    expect(findingRows(r)).toEqual(['deferral-added src/a.ts:3']);
    expect(r?.toolRun.reason).toMatch(/: 2 added — 1 naming no issue or task reported, 1 naming one$/);
  });

  it('DEF-7a a doc tag the only marker of a tracked file (@todo, its Doxygen backslash form, any case): git -G lists the file, reported on every target', async () => {
    // No word in capitals, none before `:` or `(`: only the tag's own tokens list these files.
    const BS = String.fromCharCode(92);
    const got = await inIsolatedRepo(async (row) => {
      row.put('src/a.php', '<?php\n/**\n * Loads it.\n */\nfunction load() {}\n');
      row.put('src/b.cpp', 'int b();\n');
      row.put('src/c.ts', 'export const c = 1;\n');
      row.branch();
      row.put('src/a.php', '<?php\n/**\n * Loads it.\n * @todo wire the cache\n */\nfunction load() {}\n');
      row.put('src/b.cpp', `int b();\n/// ${BS}todo later\n`);
      row.put('src/c.ts', 'export const c = 1;\n// @Todo, then\n');
      return onEachTarget(row, (opts) => runDeferralCheck(row.dir, opts));
    });
    for (const [target, r] of Object.entries(got)) {
      expect(findingRows(r), target).toEqual(['deferral-added src/a.php:4', 'deferral-added src/b.cpp:2', 'deferral-added src/c.ts:2']);
      expect(r?.findings.map((f) => f.title), target).toEqual([
        'src/a.php:4 adds a @todo comment that names no issue or task',
        `src/b.cpp:2 adds a ${BS}todo comment that names no issue or task`,
        'src/c.ts:2 adds a @todo comment that names no issue or task',
      ]);
      expect(r?.toolRun.reason, target).toMatch(/^read 3 changed file\(s\) with a deferral marker /);
    }
  });
});

describe('generated and vendored files: the base decides (DEF-2)', () => {
  /** The change adds a marker to `dist/x.js` (and to `src/a.ts`), `.gitattributes` in the base holding `line` (none: null). */
  const marked = async (line: string | null, opts: { addInChange?: string; git?: (cwd: string, args: readonly string[]) => Promise<GitResult> } = {}) =>
    inIsolatedRepo(async (row) => {
      if (line !== null) row.put('.gitattributes', `${line}\n`);
      row.put('dist/x.js', 'export const x = 1;\n');
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      if (opts.addInChange !== undefined) row.put('.gitattributes', `${opts.addInChange}\n`);
      row.put('dist/x.js', `export const x = 1;\n${TODO}`);
      row.put('src/a.ts', `export const a = 1;\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), ...(opts.git !== undefined ? { git: opts.git } : {}) });
    });
  const NOT_READ = '; 1 file(s) the base marks generated or vendored (linguist-generated, linguist-vendored) not read';
  // The base's attributes are asked with `check-attr --source`, which git takes from 2.40. An older one (Debian 12's
  // 2.39.5, the node:*-bookworm images) refuses it: every file is read — louder —, nothing counted, no note.
  const BASE_ATTRS = gitAtLeast(2, 40);
  /** What a change whose base marks dist/x.js generated or vendored (`line`) reports, on this git. */
  const baseMarked = (line: string, r: Awaited<ReturnType<typeof marked>>): void => {
    if (BASE_ATTRS) {
      expect(findingRows(r), line).toEqual(['deferral-added src/a.ts:2']);
      expect(r?.toolRun.reason, line).toMatch(new RegExp(`: 1 added — 1 naming no issue or task reported${NOT_READ.replace(/[()]/g, '\\$&')}$`));
    } else {
      expect(findingRows(r), line).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
      expect(r?.toolRun.status, line).toBe('ok');
      expect(r?.toolRun.reason, line).toMatch(/: 2 added — 2 naming no issue or task reported$/);
    }
    expect(r?.notes, line).toEqual([]);
  };

  it('G4 the base marks the file linguist-generated (set, or =true): not read, counted (git 2.40+; an older git reads it); without the attribute reported', async () => {
    for (const line of ['dist/x.js linguist-generated', 'dist/** -diff linguist-generated=true']) baseMarked(line, await marked(line));
    expect(findingRows(await marked(null))).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
    // `=false` and `-linguist-generated` declare it written by hand.
    for (const line of ['dist/x.js linguist-generated=false', 'dist/x.js -linguist-generated']) {
      expect(findingRows(await marked(line)), line).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
    }
  });

  it('G4v linguist-vendored in the base: not read (git 2.40+; an older git reads it)', async () => {
    baseMarked('dist/** linguist-vendored', await marked('dist/** linguist-vendored'));
  });

  it('G4b a file git judges binary (-diff), no linguist attribute: its new marker is reported', async () => {
    expect(findingRows(await marked('dist/** -diff'))).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
  });

  it('G4c the change itself marks its own file generated: read, as the base has no such line', async () => {
    const r = await marked(null, { addInChange: 'dist/x.js linguist-generated' });
    expect(findingRows(r)).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
  });

  it('G4d a git that refuses check-attr --source (older than 2.40): every file read, the working tree’s attribute never asked', async () => {
    const calls: string[][] = [];
    const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
      calls.push([...args]);
      if (args[0] === 'check-attr' && args.some((a) => a.startsWith('--source'))) return { exitCode: 129, stdout: '', stderr: "error: unknown option `source'\n" };
      return realGit(cwd, args);
    };
    const r = await marked(null, { addInChange: 'dist/x.js linguist-generated', git: refusing });
    expect(findingRows(r)).toEqual(['deferral-added dist/x.js:2', 'deferral-added src/a.ts:2']);
    expect(r?.notes).toEqual([]);
    expect(calls.filter((a) => a[0] === 'check-attr' && a.includes('linguist-generated'))).toHaveLength(1);
  });
});

describe('the null rule, the carry, the bounds and the failures', () => {
  it('G5 no marker in the change, an untracked file without one: null (the pass does not apply)', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      row.put('src/a.ts', 'export const a = 2;\n');
      row.put('src/b.ts', 'export const b = 1;\n');
      row.put('notes.md', '- [ ] TODO: write it\n');
      return runDeferralCheck(row.dir, row.at('worktree'));
    });
    expect(r).toBeNull();
  });

  it('G6 past the bound: a note, the pass still ok, never a gap', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, 'export {};\n');
      row.branch();
      for (const n of ['a', 'b', 'c']) row.put(`src/${n}.ts`, `export {};\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), maxFiles: 2 });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.notes).toEqual(['1 more changed file(s) with a deferral marker past the first 2 were not read']);
    expect(r?.findings).toHaveLength(2);
  });

  // Review 1 of 3.21.0, R1-DGNEW-06: the pass lists only the files it reads — never a fixture — before its bound, so a
  // fixture's marker (first in path order) never takes the bound's place from a source file's.
  it('G6b a fixture never fills the bound: the source file is read, no note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const p of ['fixtures/a.ts', 'src/b.ts']) row.put(p, 'export {};\n');
      row.branch();
      for (const p of ['fixtures/a.ts', 'src/b.ts']) row.put(p, `export {};\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), maxFiles: 1 });
    });
    expect(findingRows(r)).toEqual(['deferral-added src/b.ts:2']);
    expect(r?.notes).toEqual([]);
  });

  it('G7 a file moved without git mv (deleted, then untracked) keeps its marker: carried, not new', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/old.ts', `export const a = 1;\n${TODO}`);
      row.branch();
      row.sh('rm', '-q', '--', 'src/old.ts');
      row.put('src/new.ts', `export const a = 1;\n${TODO}`);
      return runDeferralCheck(row.dir, row.at('worktree'));
    });
    expect(r?.findings).toEqual([]);
    expect(r?.toolRun.reason).toMatch(/: no deferral marker added; 1 kept or moved from a removed line \(not new\)$/);
  });

  it('G8 a file over 2 MiB with a new marker: a note, not judged', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/big.ts', 'export {};\n');
      row.branch();
      row.put('src/big.ts', `export {};\n${TODO}${'// x\n'.repeat(450_000)}`);
      return runDeferralCheck(row.dir, row.at('worktree'));
    });
    expect(r?.findings).toEqual([]);
    expect(r?.notes).toEqual(['1 changed file(s) over 2 MiB or unreadable were not read for deferral markers']);
  });

  // Review 1 of 3.21.0, R1-DGNEW-08: a step that does not read the change says so in a note too (never a gap) —
  // dev-spec-driven's finish reads a `guardian-deferrals: ` coverage note as the pass's partial coverage, and with no
  // note its deferral-markers blocker was silently off.
  it('G9 a base that names no commit: skipped, its note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', TODO);
      row.branch();
      return runDeferralCheck(row.dir, { base: 'no-such-ref', target: { kind: 'worktree', untracked: true } });
    });
    const note = 'no-such-ref names no commit: the change was not read for deferral markers';
    expect(r).toEqual({ toolRun: { name: 'guardian-deferrals', status: 'skipped', reason: note }, findings: [], notes: [note] });
  });

  it('G9b no merge base of the base and HEAD (a shallow clone, unrelated histories): skipped, its note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export {};\n');
      row.branch();
      row.sh('checkout', '-q', '--orphan', 'elsewhere');
      row.sh('rm', '-rfq', '--cached', '.');
      row.put('src/a.ts', `export {};\n${TODO}`);
      row.sh('add', '-A');
      row.sh('commit', '-qm', 'unrelated');
      return runDeferralCheck(row.dir, { base: 'main', target: { kind: 'worktree', untracked: true } });
    });
    const note = 'no merge base of main and HEAD in this clone: the change was not read for deferral markers';
    expect(r).toEqual({ toolRun: { name: 'guardian-deferrals', status: 'skipped', reason: note }, findings: [], notes: [note] });
  });

  it('G10 a listing git refuses: skipped, its note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('src/a.ts', 'export {};\n');
      row.branch();
      row.put('src/a.ts', `export {};\n${TODO}`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('-G') && args.includes('--name-status') ? { exitCode: 128, stdout: '', stderr: 'fatal: refused\n' } : realGit(cwd, args);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), git: refusing });
    });
    const note = 'the change could not be listed for deferral markers (fatal: refused): no file was read for them';
    expect(r).toEqual({ toolRun: { name: 'guardian-deferrals', status: 'skipped', reason: note }, findings: [], notes: [note] });
  });
});

// 3.22.0 (DG-IGN): a `.guardianignore` line the change adds hides none of the markers it adds — a path the caller's
// list leaves out is read unless the merge base's list leaves it out too. The caller's list is handed over as its
// callers hand it (`member` and `ignored`, from one compiled text); the base's is read by the pass at the merge base.
describe('DG-IGN: a path the tree’s .guardianignore lists is read unless the merge base’s lists it too', () => {
  /** The caller's options for a `.guardianignore` holding `text`, as the CLI and review_pr build them. */
  const byList = (text: string): { member: (p: string) => boolean; ignored: (p: string) => boolean } => {
    const m = compileIgnore(text);
    return { member: (p) => !m.ignores(p), ignored: (p) => m.ignores(p) };
  };
  const ANYWAY = (n: number): string => `; ${String(n)} file(s) the change's own .guardianignore lists read anyway`;

  it('I1 the change lists its own file: read and reported on every target, the reason counts it, no note — with or without a list at the base', async () => {
    for (const baseList of [null, 'docs/\n']) {
      const got = await inIsolatedRepo(async (row) => {
        if (baseList !== null) row.put('.guardianignore', baseList);
        row.put('src/x.ts', 'export const x = 1;\n');
        row.branch();
        const tree = `${baseList ?? ''}src/x.ts\n`;
        row.put('.guardianignore', tree);
        row.put('src/x.ts', `export const x = 1;\n${TODO}`);
        const from = base12(row);
        return { from, on: await onEachTarget(row, (opts) => runDeferralCheck(row.dir, { ...opts, ...byList(tree) })) };
      });
      for (const [target, r] of Object.entries(got.on)) {
        expect(findingRows(r), `${String(baseList)} ${target}`).toEqual(['deferral-added src/x.ts:2']);
        expect(r?.notes, `${String(baseList)} ${target}`).toEqual([]);
        expect(r?.toolRun.reason, `${String(baseList)} ${target}`).toMatch(new RegExp(`^read 1 changed file\\(s\\) with a deferral marker from ${got.from} to .*: 1 added — 1 naming no issue or task reported${ANYWAY(1).replace(/[().]/g, '\\$&')}$`));
      }
    }
  });

  it("I3 a base line widened by the change: the widened part read; I2 the base's own line, and a negation the change adds, decide as before", async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.guardianignore', 'vendor/\ngen/*\n');
      for (const p of ['src/x.ts', 'gen/keep.ts', 'gen/other.ts']) row.put(p, 'export {};\n');
      row.branch();
      const tree = 'vendor/\ngen/*\n!gen/keep.ts\nsrc/\n';
      row.put('.guardianignore', tree);
      for (const p of ['src/x.ts', 'vendor/lib.ts', 'gen/keep.ts', 'gen/other.ts']) row.put(p, `export {};\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList(tree) });
    });
    // src/ only the change lists: read. vendor/ and gen/other.ts both lists leave out: not read. gen/keep.ts the tree
    // keeps: read as before.
    expect(findingRows(got)).toEqual(['deferral-added gen/keep.ts:2', 'deferral-added src/x.ts:2']);
    expect(got?.toolRun.reason).toMatch(new RegExp(`^read 2 changed file.*${ANYWAY(1).replace(/[().]/g, '\\$&')}$`));
  });

  it('a line moved from one file to another: the file only the base lists and the one only the change lists are both read', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('.guardianignore', 'src/x.ts\n');
      for (const p of ['src/x.ts', 'src/y.ts']) row.put(p, 'export {};\n');
      row.branch();
      const tree = 'src/y.ts\n';
      row.put('.guardianignore', tree);
      for (const p of ['src/x.ts', 'src/y.ts']) row.put(p, `export {};\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList(tree) });
    });
    expect(findingRows(got)).toEqual(['deferral-added src/x.ts:2', 'deferral-added src/y.ts:2']);
  });

  it("the base's list is read only when the tree's leaves a changed file out — once, through the pass's own git", async () => {
    const calls: string[][] = [];
    const counting = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
      calls.push([...args]);
      return realGit(cwd, args);
    };
    const prefixCalls = (): number => calls.filter((a) => a[0] === 'rev-parse' && a.includes('--show-prefix')).length;
    const listings = (): number => calls.filter((a) => a[0] === 'diff' && a.includes('--name-status')).length;
    const run = async (tree: string, baseList: string | null = null) =>
      inIsolatedRepo(async (row) => {
        if (baseList !== null) row.put('.guardianignore', baseList);
        for (const p of ['src/a.ts', 'src/x.ts']) row.put(p, 'export {};\n');
        row.branch();
        row.put('.guardianignore', tree);
        for (const p of ['src/a.ts', 'src/x.ts']) row.put(p, `export {};\n${TODO}`);
        return runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList(tree), git: counting });
      });
    const nothingLeft = await run('docs/\n');
    expect(findingRows(nothingLeft)).toEqual(['deferral-added src/a.ts:2', 'deferral-added src/x.ts:2']);
    expect([prefixCalls(), listings()]).toEqual([0, 1]);
    calls.length = 0;
    // The base keeps the file the change lists: the change listed again with the union.
    const one = await run('docs/\nsrc/x.ts\n');
    expect(findingRows(one)).toEqual(['deferral-added src/a.ts:2', 'deferral-added src/x.ts:2']);
    expect([prefixCalls(), listings()]).toEqual([1, 2]);
    calls.length = 0;
    // The base lists it too: its list read once, the change listed once.
    const both = await run('docs/\nsrc/x.ts\n', 'src/x.ts\n');
    expect(findingRows(both)).toEqual(['deferral-added src/a.ts:2']);
    expect([prefixCalls(), listings()]).toEqual([1, 1]);
    calls.length = 0;
    // A scope that leaves a path out for itself (a diff-scoped scan_sast with paths): no list left it out, nothing read.
    const scoped = await inIsolatedRepo(async (row) => {
      for (const p of ['src/a.ts', 'lib/y.ts']) row.put(p, 'export {};\n');
      row.branch();
      row.put('.guardianignore', 'docs/\n');
      for (const p of ['src/a.ts', 'lib/y.ts']) row.put(p, `export {};\n${TODO}`);
      const list = compileIgnore('docs/\n');
      const inScope = (p: string): boolean => p.startsWith('src/');
      return runDeferralCheck(row.dir, { ...row.at('worktree'), member: (p) => inScope(p) && !list.ignores(p), ignored: (p) => inScope(p) && list.ignores(p), git: counting });
    });
    expect(findingRows(scoped)).toEqual(['deferral-added src/a.ts:2']);
    expect([prefixCalls(), listings()]).toEqual([0, 1]);
  });

  it("git failing the project's prefix: the base's list is not read, every file kept, no note", async () => {
    const failingPrefix = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
      args[0] === 'rev-parse' && args.includes('--show-prefix') ? { exitCode: 128, stdout: '', stderr: 'fatal: a fixture' } : realGit(cwd, args);
    const r = await inIsolatedRepo(async (row) => {
      row.put('.guardianignore', 'src/x.ts\n');
      row.put('src/x.ts', 'export const x = 1;\n');
      row.branch();
      row.put('src/x.ts', `export const x = 1;\n${TODO}`);
      return runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList('src/x.ts\n'), git: failingPrefix });
    });
    // The base lists the file: read anyway (louder), as for any base list that is no matcher.
    expect(findingRows(r)).toEqual(['deferral-added src/x.ts:2']);
    expect(r?.notes).toEqual([]);
  });

  it('a base list that is no matcher keeps every file — over 1 MiB, past the compiler’s caps, a path past its step budget — with no note', async () => {
    const crafted = Array.from({ length: 50 }, (_, i) => `*${'a'.repeat(60)}b${String(i)}*`).join('\n');
    const longName = `x/${'a'.repeat(120)}.ts`;
    const cases: Array<{ base: string; tree: string; changed: string[]; expected: string[] }> = [
      // gibig: the base's file over the read bound, the change rewrites it small.
      { base: `src/x.ts\n${'#'.repeat(1024 * 1024 + 1)}\n`, tree: 'src/x.ts\n', changed: ['src/x.ts'], expected: ['deferral-added src/x.ts:2'] },
      // More patterns than an ignore file is applied up to.
      { base: Array.from({ length: 2001 }, (_, i) => `p${String(i)}/`).join('\n') + '\nsrc/x.ts\n', tree: 'src/x.ts\n', changed: ['src/x.ts'], expected: ['deferral-added src/x.ts:2'] },
      // A path past its step budget: the base keeps every file, lib/z.ts too, which it lists.
      { base: `${crafted}\nlib/\n`, tree: 'x/\nlib/\n', changed: [longName, 'lib/z.ts'], expected: ['deferral-added lib/z.ts:2', `deferral-added ${longName}:2`] },
    ];
    for (const c of cases) {
      const r = await inIsolatedRepo(async (row) => {
        row.put('.guardianignore', c.base);
        for (const p of c.changed) row.put(p, 'export {};\n');
        row.branch();
        row.put('.guardianignore', c.tree);
        for (const p of c.changed) row.put(p, `export {};\n${TODO}`);
        return runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList(c.tree) });
      });
      expect(findingRows(r), c.tree).toEqual(c.expected);
      expect(r?.notes, c.tree).toEqual([]);
      expect(r?.toolRun.reason, c.tree).toContain(ANYWAY(c.changed.length));
    }
  });

  it('gimv: a file renamed into a folder both lists leave out is not reported; one renamed where only the change lists it is', async () => {
    const kept = Array.from({ length: 40 }, (_, i) => `export const v${String(i)} = ${String(i)};\n`).join('');
    const rows = async (tree: string, to: string) =>
      inIsolatedRepo(async (row) => {
        row.put('.guardianignore', 'vendor/\n');
        row.put('src/moved.ts', kept);
        row.put('src/a.ts', 'export {};\n');
        row.branch();
        row.put('.guardianignore', tree);
        row.sh('rm', '-q', '--', 'src/moved.ts');
        row.put(to, `${kept}${TODO}`);
        row.put('src/a.ts', `export {};\n${TODO}`);
        row.sh('add', '-A');
        return findingRows(await runDeferralCheck(row.dir, { ...row.at('worktree'), ...byList(tree) }));
      });
    // Read by its old path (kept), found at its new one: the pass drops it there as the result filter did.
    expect(await rows('vendor/\n', 'vendor/moved.ts')).toEqual(['deferral-added src/a.ts:2']);
    expect(await rows('vendor/\nlib/\n', 'lib/moved.ts')).toEqual(['deferral-added lib/moved.ts:41', 'deferral-added src/a.ts:2']);
  });

  it("a project in a subfolder of its repository: the base's list is the project's own, read at its prefix", async () => {
    const run = async (baseList: string | null) =>
      inIsolatedRepo(async (row) => {
        if (baseList !== null) row.put('app/.guardianignore', baseList);
        row.put('.guardianignore', 'nothing/\n');
        for (const p of ['app/src/a.ts', 'app/vendor/x.ts']) row.put(p, 'export {};\n');
        row.branch();
        row.put('app/.guardianignore', 'vendor/\n');
        for (const p of ['app/src/a.ts', 'app/vendor/x.ts']) row.put(p, `export {};\n${TODO}`);
        return findingRows(await runDeferralCheck(`${row.dir}/app`, { ...row.at('worktree'), ...byList('vendor/\n') }));
      });
    // The project's own list at the base leaves vendor/ out: not read. None there: the change's line is read past.
    expect(await run('vendor/\n')).toEqual(['deferral-added src/a.ts:2']);
    expect(await run(null)).toEqual(['deferral-added src/a.ts:2', 'deferral-added vendor/x.ts:2']);
  });
});
