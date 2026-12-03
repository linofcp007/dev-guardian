/**
 * The personal-data pass on real git repositories (`runPersonalDataCheck`, `testintegrity/gitChanges.ts`, 3.21.0):
 * the machine's values from its seams (an invented home and temporary folder, a private list in the row's folder) and
 * git's own configured address in the row's repository — never this machine's —, the listing's prefix, every path
 * read, the bound on the pickaxe, and no reason or note holding a value. Every row's git is isolated
 * (`test/helpers/attributeRepos.ts`).
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { git as realGit, type GitResult } from '../../src/runners/git.js';
import { PERSONAL_DATA_FAILED, runPersonalDataCheck } from '../../src/testintegrity/gitChanges.js';
import { folded, VALUE_LEFT_OUT } from '../../src/testintegrity/personalData.js';
import { findingRows, inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
import { cleanupTempDirs } from '../helpers/tempDir.js';

vi.setConfig({ testTimeout: 300_000 });
afterAll(cleanupTempDirs);

const BS = String.fromCharCode(92);
const HOME = `C:${BS}Users${BS}fixture-person`;
const TMP = `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp`;
const IN_HOME = `C:${BS}Users${BS}fixture-person${BS}proj${BS}a.js`;

/** The row's private list (its folder, never the data directory), and the machine seams pointing at it. */
function seams(row: GitRow, list: string | null): { home: string; tmp: string; termsFile: string | null } {
  if (list === null) return { home: HOME, tmp: TMP, termsFile: null };
  const file = join(row.root, 'personal-terms.txt');
  writeFileSync(file, list);
  return { home: HOME, tmp: TMP, termsFile: file };
}

const base12 = (row: GitRow): string => row.sh('rev-parse', 'main').slice(0, 12);

describe('runPersonalDataCheck: the values, the listing, the reason', () => {
  it('Q1 the home path, the configured address and a private term added: each reported, the reason exact', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'user.email', 'person@example.net');
      row.put('README.md', 'x\n');
      row.branch();
      row.put('README.md', `x\nsee ${IN_HOME}\nmail person@example.net\nhost build.acme.corp\n`);
      return { r: await runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, '# mine\nacme.corp\n') }), from: base12(row) };
    });
    expect(findingRows(got.r)).toEqual(['git-email-added README.md:3', 'home-path-added README.md:2', 'private-term-added README.md:4']);
    expect(got.r?.toolRun).toEqual({
      name: 'guardian-personal-data',
      status: 'ok',
      reason: `read 1 changed file(s) that may hold your personal data from ${got.from} to the working tree (looked for: your home path, your git email, 1 term(s) of your private list): 3 added value(s) reported`,
    });
    expect(got.r?.findings.find((f) => f.rule_id === 'private-term-added')?.title).toBe('README.md:4 adds the term on line 2 of your private list');
  });

  it("Q1b the home path in capitals, the 8.3 name: git's folded listing holds them", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.log', 'x\n');
      row.branch();
      row.put('a.log', `x\nC:${BS}USERS${BS}FIXTURE-PERSON${BS}x\n${TMP}${BS}y\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('commit'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.log:2', 'home-path-added a.log:3']);
  });

  it("Q2 a listing git refuses with its trace's argv (the folded values): the reason and the note are the fixed sentence", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('-G') ? { exitCode: 128, stdout: '', stderr: `trace: built-in: git diff -G ${args[args.indexOf('-G') + 1] ?? ''}\n` } : realGit(cwd, args);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: refusing, machine: seams(row, null) });
    });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: VALUE_LEFT_OUT }, findings: [], notes: [VALUE_LEFT_OUT] });
    expect(JSON.stringify(r)).not.toContain(folded('fixture-person'));
  });

  it("Q2b a reader note quoting git's trace (the --numstat listing refused) is the fixed sentence; the findings still made", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      const refusing = async (cwd: string, args: readonly string[]): Promise<GitResult> =>
        args.includes('--numstat') ? { exitCode: 128, stdout: '', stderr: `trace: run_command: git diff --numstat ${folded('fixture-person')}\n` } : realGit(cwd, args);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: refusing, machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
    expect(r?.notes).toEqual([VALUE_LEFT_OUT, 'the changed files git converts on their way in could not be listed either (--numstat failed): none was read as its bytes for personal data']);
    expect(JSON.stringify(r)).not.toContain(folded('fixture-person'));
  });

  it('Q3 a machine with no value (a home elsewhere, no configured address, no list): null — the pass does not apply', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: '/root', tmp: '/tmp', termsFile: null } });
    });
    expect(r).toBeNull();
  });

  it('Q4 a file git judges binary (-diff) holding the path: reported (the reader reads it as text)', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('.gitattributes', 'dist/** -diff linguist-generated\n');
      row.put('dist/bundle.js', 'x\n');
      row.branch();
      row.put('dist/bundle.js', `x\nconst root = "C:${BS}${BS}Users${BS}${BS}fixture-person${BS}${BS}build";\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added dist/bundle.js:2']);
  });

  it('Q5 git with no configured address: none looked for, and no note holds git’s own words', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(r?.toolRun.reason).toMatch(/\(looked for: your home path\): 1 added value\(s\) reported$/);
    expect(r?.notes).toEqual([]);
    expect(JSON.stringify(r)).not.toMatch(/auto-detect|identity unknown/i);
  });

  it("Q5b the committer's own address (committer.email) is looked for too", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'committer.email', 'builder@example.net');
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', 'x\nby builder@example.net\n');
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: '/root', tmp: '/tmp', termsFile: null } });
    });
    expect(findingRows(r)).toEqual(['git-email-added a.txt:2']);
  });

  it('Q6 every path: a notebook, a fixture, a lockfile', async () => {
    const r = await inIsolatedRepo(async (row) => {
      for (const p of ['notebook.ipynb', 'test/fixtures/a.json', 'package-lock.json']) row.put(p, '{}\n');
      row.branch();
      for (const p of ['notebook.ipynb', 'test/fixtures/a.json', 'package-lock.json']) row.put(p, `{}\n"/home/fixture-person/x"\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('index'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added notebook.ipynb:2', 'home-path-added package-lock.json:2', 'home-path-added test/fixtures/a.json:2']);
  });

  it('Q7 a private list too long for one git call: the home and the address still found, the rest counted in a note', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.sh('config', 'user.name', 'Fixture Person');
      row.sh('config', 'user.email', 'person@example.net');
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\nperson@example.net\n`);
      const list = Array.from({ length: 2000 }, (_, i) => `term-${String(i).padStart(4, '0')}-of-the-private-l`).join('\n');
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, list) });
    });
    expect(findingRows(got)).toEqual(['git-email-added a.txt:3', 'home-path-added a.txt:2']);
    const looked = /looked for: your home path, your git email, (\d+) term\(s\) of your private list/.exec(got?.toolRun.reason ?? '');
    const kept = Number(looked?.[1] ?? 'NaN');
    expect(kept).toBeGreaterThan(0);
    expect(got?.notes).toEqual([`${String(2000 - kept)} term(s) of your private list were not looked for: the list is longer than one git call holds`]);
  });

  it('Q8 an untracked file holding the path: reported', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('README.md', 'x\n');
      row.branch();
      row.put('settings/local.json', `{"root": "/Users/fixture-person/proj"}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added settings/local.json:1']);
  });

  it('Q9 a private list over 64 KiB: not read, a note that never names its folder', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, `${'acme.corp\n'.repeat(7000)}`) });
    });
    expect(r?.notes).toEqual(['your private list (personal-terms.txt) was not read (over 64 KiB): none of its terms was looked for']);
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
  });

  it('Q10 an untracked file over 2 MiB: a note, never a gap', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      mkdirSync(join(row.dir, 'out'), { recursive: true });
      writeFileSync(join(row.dir, 'out', 'big.log'), 'y\n'.repeat(1_200_000));
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.notes).toEqual(['1 changed file(s) over 2 MiB or unreadable were not read for personal data']);
  });

  it('Q10b a changed tracked file over 2 MiB holding the path: read on its diff, whatever its size', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('out/big.log', 'y\n');
      row.branch();
      row.put('out/big.log', `y\n${IN_HOME}\n${'y\n'.repeat(1_200_000)}`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: seams(row, null) });
    });
    expect(findingRows(r)).toEqual(['home-path-added out/big.log:2']);
    expect(r?.notes).toEqual([]);
  });

  it('Q11 a base that names no commit: skipped, no note', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', `${IN_HOME}\n`);
      row.branch();
      return runPersonalDataCheck(row.dir, { base: 'no-such-ref', target: { kind: 'worktree', untracked: true }, machine: seams(row, null) });
    });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: 'no-such-ref names no commit: the change was not read for personal data' }, findings: [], notes: [] });
  });

  it('Q11b a base whose name holds a value: the skip reason is the fixed sentence', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', `${IN_HOME}\n`);
      row.branch();
      return runPersonalDataCheck(row.dir, { base: 'fixture-person/gone', target: { kind: 'worktree', untracked: true }, machine: seams(row, null) });
    });
    expect(r?.toolRun).toEqual({ name: 'guardian-personal-data', status: 'skipped', reason: VALUE_LEFT_OUT });
  });
});

/** The row's private list as these bytes (its folder, never the data directory), and the machine seams pointing at it. */
function bytesSeams(row: GitRow, bytes: Buffer): { home: string; tmp: string; termsFile: string } {
  const file = join(row.root, 'personal-terms.txt');
  writeFileSync(file, bytes);
  return { home: HOME, tmp: TMP, termsFile: file };
}

const LIST = 'acme.corp\r\nClientCorp\r\n';
const NUL = String.fromCharCode(0);

// Review 1 of 3.21.0, R1-DGNEW-01: a private list saved as UTF-16 — what Windows PowerShell 5.1's `>` and `Out-File`
// write — was read as UTF-8, every term kept a NUL after each character, and Node refused git's argv with the folded
// values quoted in its error: the scan exited 3 and review_pr lost the whole review, the values in the message. The
// list is decoded as the hooks decode a file, and any failure of the pass is a note that holds no value.
describe('runPersonalDataCheck: the private list as Windows writes it, and the pass never failing out', () => {
  it("Q12 a list in UTF-16 with its mark (PowerShell 5.1's > / Out-File), or UTF-8 with one: its terms looked for", async () => {
    const lists: Array<[string, Buffer]> = [
      ['UTF-16LE', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(LIST, 'utf16le')])],
      ['UTF-16BE', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(LIST, 'utf16le').swap16()])],
      ['UTF-8 with its mark', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(LIST, 'utf8')])],
    ];
    for (const [name, bytes] of lists) {
      const r = await inIsolatedRepo(async (row) => {
        row.put('a.txt', 'x\n');
        row.branch();
        row.put('a.txt', 'x\nhost build.acme.corp\nfor ClientCorp\n');
        return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: bytesSeams(row, bytes) });
      });
      expect(findingRows(r), name).toEqual(['private-term-added a.txt:2', 'private-term-added a.txt:3']);
      expect(r?.notes, name).toEqual([]);
    }
  });

  it('Q13 a list that still holds a NUL: not read, its note; the home is still looked for', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\nhost build.acme.corp\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: bytesSeams(row, Buffer.from(`acme.corp\nClient${NUL}Corp\n`, 'utf8')) });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
    expect(r?.notes).toEqual(['your private list (personal-terms.txt) was not read (not text: it holds a NUL character): none of its terms was looked for']);
  });

  it("Q14 a value Node refuses in git's argv (a NUL in the home): the pass's fixed note, never a throw, never the value", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${IN_HOME}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: `C:${BS}Users${BS}fixture${NUL}person`, tmp: TMP, termsFile: null } });
    });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: PERSONAL_DATA_FAILED }, findings: [], notes: [PERSONAL_DATA_FAILED] });
  });

  // Review 1 of 3.21.0, R1-DGNEW-07: the pass's own sentences hold counts only — an account that is one of their words
  // never replaces them (a reader's note quoting git or a path is still cleaned: Q2b).
  it("Q15 an account named like a word of the pass's own notes (read): the notes are kept", async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', 'x\ncd /home/read/app\n');
      mkdirSync(join(row.dir, 'out'), { recursive: true });
      writeFileSync(join(row.dir, 'out', 'big.log'), 'y\n'.repeat(1_200_000));
      const machine = { ...bytesSeams(row, Buffer.from('acme.corp\n'.repeat(7000), 'utf8')), home: '/home/read', tmp: '/tmp' };
      return runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine });
    });
    expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
    expect(r?.notes).toEqual([
      '1 changed file(s) over 2 MiB or unreadable were not read for personal data',
      'your private list (personal-terms.txt) was not read (over 64 KiB): none of its terms was looked for',
    ]);
  });

  it('Q16 the property: on every failure path no result, note, error or stderr line holds a value, as written or folded', async () => {
    const values = ['fixture-person', 'fixtur~2', 'person@example.net', 'acme.corp', 'clientcorp'];
    const quoting = (when: (args: readonly string[]) => boolean) => async (cwd: string, args: readonly string[]): Promise<GitResult> => {
      if (when(args)) throw new Error(`The argument 'args' must be a string without null bytes. Received '${args.join(' ')}' for ${IN_HOME}`);
      return realGit(cwd, args);
    };
    const cases: Array<[string, (row: GitRow) => Promise<unknown>]> = [
      ['a UTF-16LE list', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: bytesSeams(row, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(LIST, 'utf16le')])) })],
      ['a NUL in the list', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: bytesSeams(row, Buffer.from(`acme.corp\nClient${NUL}Corp\n`, 'utf8')) })],
      ["Node's refusal of git's argv", (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { ...bytesSeams(row, Buffer.from(LIST)), home: `C:${BS}Users${BS}fixture${NUL}person` } })],
      ['a git call that throws on the listing', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: quoting((a) => a.includes('-G')), machine: bytesSeams(row, Buffer.from(LIST)) })],
      ['a git call that throws on git var', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), git: quoting((a) => a.includes('var')), machine: bytesSeams(row, Buffer.from(LIST)) })],
      [
        "a listing refused with git's trace",
        (row) =>
          runPersonalDataCheck(row.dir, {
            ...row.at('worktree'),
            git: async (cwd, args) => (args.includes('-G') ? { exitCode: 128, stdout: '', stderr: `trace: git diff -G ${args[args.indexOf('-G') + 1] ?? ''} in ${IN_HOME}\n` } : realGit(cwd, args)),
            machine: bytesSeams(row, Buffer.from(LIST)),
          }),
      ],
      ['a base whose name holds the account', (row) => runPersonalDataCheck(row.dir, { base: 'fixture-person/gone', target: { kind: 'worktree', untracked: true }, machine: bytesSeams(row, Buffer.from(LIST)) })],
      ['a list over 64 KiB', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: bytesSeams(row, Buffer.from('acme.corp\n'.repeat(7000))) })],
      ['a list that is a folder', (row) => runPersonalDataCheck(row.dir, { ...row.at('worktree'), machine: { home: HOME, tmp: TMP, termsFile: row.root } })],
    ];
    for (const [name, run] of cases) {
      const heard: string[] = [];
      const spies = [
        vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
          heard.push(String(chunk));
          return true;
        }) as typeof process.stderr.write),
        ...(['error', 'warn', 'log', 'info', 'debug'] as const).map((m) =>
          vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
            heard.push(a.map(String).join(' '));
          }),
        ),
      ];
      let out = '';
      try {
        out = JSON.stringify(
          await inIsolatedRepo(async (row) => {
            row.sh('config', 'user.name', 'Fixture Person');
            row.sh('config', 'user.email', 'person@example.net');
            row.put('a.txt', 'x\n');
            row.branch();
            row.put('a.txt', `x\n${IN_HOME}\nperson@example.net\nhost build.acme.corp, ClientCorp\n`);
            return run(row);
          }),
        );
      } finally {
        for (const s of spies) s.mockRestore();
      }
      const seen = `${out}\n${heard.join('\n')}`;
      expect(out, name).not.toBe('');
      for (const v of values) {
        expect(seen.toLowerCase().includes(v), `${name}: ${v}`).toBe(false);
        expect(seen.includes(folded(v)), `${name}: ${v} folded`).toBe(false);
      }
      // The account with a NUL in it: neither its JSON spelling nor its folded half (the messages' own invented
      // example, C:\Users\fixture-user, holds the bare word).
      for (const v of [`fixture${NUL}person`, 'fixture\\u0000person', folded('fixture')]) expect(seen.includes(v), `${name}: ${JSON.stringify(v)}`).toBe(false);
    }
  });
});
