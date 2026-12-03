/**
 * The deferral-marker pass on real git repositories (`runDeferralCheck`, `testintegrity/gitChanges.ts`, 3.21.0): the
 * worktree, commit and index targets, untracked files, the base's linguist-generated / -vendored files left out (git
 * 2.40+; an older git reads them; a change that marks its own file is read), a file git judges binary, the null rule, the bound and the failures as notes
 * or skips, never a gap. Every row's git is isolated (`test/helpers/attributeRepos.ts`). The markers are spelled in
 * strings: a comment of this file that started with one would be a finding of the pass on dev-guardian's own branches.
 */

import { afterAll, describe, expect, it, vi } from 'vitest';
import { git as realGit, type GitResult } from '../../src/runners/git.js';
import { runDeferralCheck } from '../../src/testintegrity/gitChanges.js';
import { findingRows, inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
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
