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
import { oneShotOptions, PERSONAL_DATA_FAILED, runPersonalDataCheck } from '../../src/testintegrity/gitChanges.js';
import { folded, VALUE_LEFT_OUT } from '../../src/testintegrity/personalData.js';
import { findingRows, inIsolatedRepo, type GitRow } from '../helpers/attributeRepos.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';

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

const NOT_READ_NUL = 'your private list (personal-terms.txt) was not read (not text: it holds a NUL character): none of its terms was looked for';
const notReadAt = (line: number): string =>
  `your private list (personal-terms.txt) was not read (line ${String(line)} holds a control character, or one its encoding could not decode): none of its terms was looked for`;
const u8 = (s: string): Buffer => Buffer.from(s, 'utf8');
const u16 = (s: string): Buffer => Buffer.from(s, 'utf16le');
const BOM16 = Buffer.from([0xff, 0xfe]);
const BOM8 = Buffer.from([0xef, 0xbb, 0xbf]);
const U_UML = String.fromCharCode(0xfc);
const utf32le = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe, 0, 0]), ...[...s].map((c) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(c.codePointAt(0) ?? 0);
  return b;
})]);

/** A change that adds only `lines` to README.md — no home path, no address: only a listed term may be in it. */
async function termsOnly(list: Buffer | 'folder', lines: string, machine: { home?: string; base?: string } = {}): Promise<Awaited<ReturnType<typeof runPersonalDataCheck>>> {
  return inIsolatedRepo(async (row) => {
    row.put('README.md', 'x\n');
    row.branch();
    row.put('README.md', `x\n${lines}`);
    const seam = list === 'folder' ? { home: HOME, tmp: TMP, termsFile: row.root } : bytesSeams(row, list);
    const at = machine.base !== undefined ? { base: machine.base, target: { kind: 'worktree' as const, untracked: true } } : row.at('worktree');
    return runPersonalDataCheck(row.dir, { ...at, machine: { ...seam, ...(machine.home !== undefined ? { home: machine.home, tmp: '/tmp' } : {}) } });
  });
}

// Review 2 of 3.21.0, R2-DGFX-01: the private list's "was not read" notes reached the output only when the change also
// held another of the machine's values — a change adding only a listed term (what the list is for) made the pass
// null, no step, no note. What of the list was not looked for is said on every run, whatever the change holds.
describe("runPersonalDataCheck: the private list's notes on every run, whatever the change holds", () => {
  const refused: Array<[string, Buffer | 'folder', string]> = [
    ['a UTF-8 list with a NUL line', u8(`ClientCorp\n${NUL}\n`), NOT_READ_NUL],
    ['a UTF-32LE list (NULs after decoding)', utf32le('ClientCorp\r\n'), NOT_READ_NUL],
    ['a list over 64 KiB', Buffer.concat([BOM16, u16(`ClientCorp\r\n${'filler-term-xyz\r\n'.repeat(2400)}`)]), 'your private list (personal-terms.txt) was not read (over 64 KiB): none of its terms was looked for'],
    ['a list that is a folder', 'folder', 'your private list (personal-terms.txt) was not read (not a regular file, or unreadable): none of its terms was looked for'],
    ['an ANSI list with a non-ASCII term', Buffer.from(`ClientCorp\r\n${U_UML}ber-Fixture\r\n`, 'latin1'), notReadAt(2)],
  ];

  it('Q17 each refusal, the change adding only a listed term: the pass runs, its note, no finding', async () => {
    for (const [name, list, note] of refused) {
      const r = await termsOnly(list, '// the ClientCorp tenant\n');
      expect(r?.toolRun.status, name).toBe('ok');
      expect(r?.findings, name).toEqual([]);
      expect(r?.notes, name).toEqual([note]);
      expect(r?.toolRun.reason, name).toMatch(/^read 0 changed file\(s\) that may hold your personal data .*\(looked for: your home path\): none added; /);
      expect(JSON.stringify(r).toLowerCase(), name).not.toContain('clientcorp');
    }
  });

  it('Q18 a machine with no other value (no home under Users / home, no configured address) and a refused list: skipped, its note', async () => {
    const r = await termsOnly(u8(`ClientCorp\n${NUL}\n`), '// the ClientCorp tenant\n', { home: '/root' });
    expect(r).toEqual({ toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: NOT_READ_NUL }, findings: [], notes: [NOT_READ_NUL] });
  });

  it('Q19 a base with no merge base and a refused list: the skip carries the note', async () => {
    const r = await termsOnly(u8(`ClientCorp\n${NUL}\n`), '// the ClientCorp tenant\n', { base: 'no-such-ref' });
    expect(r).toEqual({
      toolRun: { name: 'guardian-personal-data', status: 'skipped', reason: `no-such-ref names no commit: the change was not read for personal data; ${NOT_READ_NUL}` },
      findings: [],
      notes: [NOT_READ_NUL],
    });
  });

  it('Q17b a list that reads: a change with no value is still "does not apply" (null)', async () => {
    expect(await termsOnly(u8('ClientCorp\n'), '// nothing of yours\n')).toBeNull();
  });
});

// Review 2 of 3.21.0, R2-DGFX-02 / -05: Windows PowerShell 5.1's `>>` appends UTF-16LE with no mark to a list in any
// other encoding, and `Set-Content` writes the ANSI code page: the NUL-interleaving guess read a short mixed list as
// one garbage UTF-16 term (no note), and an ANSI `ü` as U+FFFD (that term never found, no note). The list is decoded
// by its byte-order mark alone; a term its encoding did not give refuses the list, with a note. Each list below is
// byte-identical to what Windows PowerShell 5.1.26100 wrote (measured: SP/fx2pub-ps51-shapes.ps1).
describe('runPersonalDataCheck: the private list as Windows PowerShell 5.1 extends it', () => {
  it('Q20 a list another encoding extended with >> (UTF-8, UTF-8 with its mark, ANSI; short and long): not read, its note', async () => {
    const many = Array.from({ length: 30 }, (_, i) => `fixture-client-${String(i)}`).join('\r\n');
    const mixed: Array<[string, Buffer]> = [
      ['UTF-8, then >>', Buffer.concat([u8('acme-intranet\r\nClientCorp\r\n'), u16('NewClientCo\r\n')])],
      ['UTF-8 with its mark, then >>', Buffer.concat([BOM8, u8('acme-intranet\r\n'), u16('NewClientCo\r\n')])],
      ['ANSI (Set-Content), then >>', Buffer.concat([u8('acme-intranet\r\n'), u16('NewClientCo\r\n')])],
      ['a 30-term UTF-8 list, then >>', Buffer.concat([u8(`acme-intranet\r\nClientCorp\r\n${many}\r\n`), u16('NewClientCo\r\n')])],
    ];
    for (const [name, list] of mixed) {
      const r = await termsOnly(list, 'for ClientCorp\nand NewClientCo\nat acme-intranet\n');
      expect(r?.findings, name).toEqual([]);
      expect(r?.notes, name).toEqual([NOT_READ_NUL]);
    }
  });

  it('Q20b a list > or an editor began, extended with >> or Add-Content the way they write: every term looked for', async () => {
    const good: Array<[string, Buffer]> = [
      ['>, then >>', Buffer.concat([BOM16, u16('acme-intranet\r\nNewClientCo\r\n')])],
      ['UTF-8, then Add-Content', u8('acme-intranet\r\nClientCorp\r\nNewClientCo\r\n')],
      ['UTF-8 with its mark, then Add-Content', Buffer.concat([BOM8, u8('acme-intranet\r\nNewClientCo\r\n')])],
    ];
    for (const [name, list] of good) {
      const r = await termsOnly(list, 'and NewClientCo\nat acme-intranet\n');
      expect(findingRows(r), name).toEqual(['private-term-added README.md:2', 'private-term-added README.md:3']);
      expect(r?.notes, name).toEqual([]);
    }
  });

  it('Q21 an ANSI list (Set-Content) with a non-ASCII term: not read, the line named; the same term in UTF-8 or UTF-16 is found', async () => {
    const ansi = Buffer.from(`acme-intranet\r\nMueller-Fixture\r\n${U_UML}ber-Fixture\r\n`, 'latin1');
    const r = await termsOnly(ansi, `at acme-intranet\nfor ${U_UML}ber-Fixture\n`);
    expect(r?.findings).toEqual([]);
    expect(r?.notes).toEqual([notReadAt(3)]);
    for (const [name, list] of [
      ['Out-File -Encoding utf8', Buffer.concat([BOM8, u8(`acme-intranet\r\n${U_UML}ber-Fixture\r\n`)])],
      ['>', Buffer.concat([BOM16, u16(`acme-intranet\r\n${U_UML}ber-Fixture\r\n`)])],
    ] as Array<[string, Buffer]>) {
      const ok = await termsOnly(list, `at acme-intranet\nfor ${U_UML}ber-Fixture\n`);
      expect(findingRows(ok), name).toEqual(['private-term-added README.md:2', 'private-term-added README.md:3']);
    }
  });

  it('Q22 a term holding a control character (U+0001, a lone CR) refuses the list; a tab is text', async () => {
    for (const [name, sep] of [['U+0001', String.fromCharCode(1)], ['a lone CR', String.fromCharCode(13)]]) {
      const r = await termsOnly(u8(`acme.corp\nClient${sep}Corp\n`), 'host build.acme.corp\n');
      expect(r?.findings, name).toEqual([]);
      expect(r?.notes, name).toEqual([notReadAt(2)]);
    }
    const tab = String.fromCharCode(9);
    const r = await termsOnly(u8(`acme.corp\nClient${tab}Corp\n`), `host build.acme.corp\nfor Client${tab}Corp\n`);
    expect(findingRows(r)).toEqual(['private-term-added README.md:2', 'private-term-added README.md:3']);
  });
});

// Review 2 of 3.21.0, R2-DGFX-04: git's pickaxe folded ASCII letters only, so a tracked file whose line held a
// non-ASCII term in another case was never listed (an untracked one was read). Each such letter is an alternation of
// its case forms now.
it('Q23 a non-ASCII term in another case on a tracked line: listed and reported', async () => {
  for (const line of ['signed by ÅSA-BERG', 'signed by Åsa-Berg', 'the école fixture campus']) {
    const r = await inIsolatedRepo(async (row) => {
      row.put('a.txt', 'x\n');
      row.branch();
      row.put('a.txt', `x\n${line}\n`);
      return runPersonalDataCheck(row.dir, { ...row.at('commit'), machine: { ...bytesSeams(row, u8('åsa-berg\nÉcole Fixture\n')), home: '/root', tmp: '/tmp' } });
    });
    expect(findingRows(r), line).toEqual(['private-term-added a.txt:2']);
  }
  // The home's account folds the same way: a non-ASCII account in capitals.
  const r = await inIsolatedRepo(async (row) => {
    row.put('a.txt', 'x\n');
    row.branch();
    row.put('a.txt', `x\ncd C:${BS}USERS${BS}ÅSA-BERG${BS}proj\n`);
    return runPersonalDataCheck(row.dir, { ...row.at('commit'), machine: { home: `C:${BS}Users${BS}åsa-berg`, tmp: TMP, termsFile: null } });
  });
  expect(findingRows(r)).toEqual(['home-path-added a.txt:2']);
});

// Review 2 of 3.21.0, R2-DGFX-07: the binary listing (`-G <pattern> --text` over 100 `:(literal)` entries a call, a
// rename's two paths each) was bounded by entries only: a long pattern and long renamed paths passed Windows'
// 32,767-character command line, the spawn failed and the whole pass was the failed note. Each call is bounded by its
// characters too. The property: no call's arguments pass that limit; every binary is still read, whichever call.
it('Q24 renamed binaries with long paths and a long pattern: every call within the command line, every binary read', async () => {
  const name = (i: number): string => `${String(i).padStart(3, '0')}-${'x'.repeat(140)}.bin`;
  const marked = new Set([3, 55, 97]);
  const calls: string[][] = [];
  const r = await inIsolatedRepo(async (row) => {
    for (let i = 0; i < 100; i += 1) row.put(`a/${name(i)}`, Buffer.concat([Buffer.from([0, 1, 2, 3]), Buffer.alloc(4096, i)]));
    row.branch();
    row.sh('mv', 'a', 'b');
    for (let i = 0; i < 100; i += 1) row.put(`b/${name(i)}`, Buffer.concat([Buffer.from([0, 1, 2, 3]), Buffer.alloc(4096, i), Buffer.from(marked.has(i) ? ' ClientCorp ' : 'y')]));
    const list = ['ClientCorp', ...Array.from({ length: 40 }, (_, i) => `invented-fixture-term-${String(i)}`)].join('\n');
    const recording = async (cwd: string, args: readonly string[]): Promise<GitResult> => {
      calls.push([...args]);
      return realGit(cwd, args);
    };
    return runPersonalDataCheck(row.dir, { ...row.at('commit'), git: recording, machine: { ...bytesSeams(row, u8(`${list}\n`)), home: '/root', tmp: '/tmp' } });
  });
  expect(findingRows(r)).toEqual([...marked].map((i) => `private-term-added b/${name(i)}:1`).sort());
  const listings = calls.filter((a) => a.includes('--text') && a.includes('-G') && a.includes('--name-status'));
  expect(listings.length).toBeGreaterThanOrEqual(2);
  // Each argument costs its characters, a blank and a quote pair; the executable and `-C <dir>` have well over 1,700 left.
  const longest = Math.max(...listings.map((a) => a.reduce((sum, s) => sum + s.length + 3, 0)));
  expect(longest).toBeLessThanOrEqual(31_000);
});

// 3.22.0 (PUB-L1): a list in UTF-16 another tool extended — Git Bash's `echo … >>`, PowerShell 7's `>>`, cmd's `echo`,
// a script's append (UTF-8), Windows PowerShell 5.1's `>>` onto a big-endian list (the other order) — is read the way
// that tool wrote it after its last line break, as well as the way its mark says: the appended terms are looked for, at
// their line; the tail adds terms, never notes. Every list below is the bytes those tools write (SP/dgpub-probes).
describe('runPersonalDataCheck: a UTF-16 list another tool extended', () => {
  const LE = (s: string): Buffer => Buffer.concat([BOM16, u16(s)]);
  const BE = (s: string): Buffer => Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(u16(s)).swap16()]);
  const TWO = 'acme-intranet\r\nClientCorp\r\n';
  const titles = (r: Awaited<ReturnType<typeof termsOnly>>): string[] => (r?.findings ?? []).map((f) => f.title).sort();
  const AT = (readme: number, line: number): string => `README.md:${String(readme)} adds the term on line ${String(line)} of your private list`;
  const SHORT = (line: number): string => `line ${String(line)} of your private list is shorter than 4 characters: not looked for`;

  it('L1-1..5: a UTF-8 append (one line, CRLF of odd length, a short-looking odd one, two lines) and an other-order one: found at their line', async () => {
    const cases: Array<[string, Buffer, string, string[]]> = [
      ['L2 Git Bash echo >>', Buffer.concat([LE(TWO), u8('NewClientCo\n')]), 'for NewClientCo\n', [AT(2, 3)]],
      ['L3 pwsh 7 >> (13 bytes)', Buffer.concat([LE('acme-intranet\r\n'), u8('NewClientCo\r\n')]), 'for NewClientCo\n', [AT(2, 2)]],
      ['L9 echo Acme >> (5 bytes)', Buffer.concat([LE('acme-intranet\r\n'), u8('Acme\n')]), 'for Acme\n', [AT(2, 2)]],
      ['L8 PS 5.1 >> onto a big-endian list', Buffer.concat([BE('acme-intranet\r\n'), u16('NewClientCo\r\n')]), 'for NewClientCo\n', [AT(2, 2)]],
      ['X4 two UTF-8 lines', Buffer.concat([LE('acme-intranet\r\n'), u8('NewClientCo\nOtherClient\n')]), 'for NewClientCo\nand OtherClient\n', [AT(2, 2), AT(3, 3)]],
      ['C10 a UTF-8 append onto a big-endian list', Buffer.concat([BE('acme-intranet\r\n'), u8('NewClientCo\n')]), 'for NewClientCo\n', [AT(2, 2)]],
      ['C1 a UTF-8 chunk with its own mark (copy /b)', Buffer.concat([LE('acme-intranet\r\n'), BOM8, u8('NewClientCo\n')]), 'for NewClientCo\n', [AT(2, 2)]],
      // Its last byte is a LF and it holds NULs: the other order, never the UTF-8 reading.
      ['C9 a big-endian chunk onto a little-endian list', Buffer.concat([LE('acme-intranet\r\n'), Buffer.from(u16('NewClientCo\r\n')).swap16()]), 'for NewClientCo\n', [AT(2, 2)]],
    ];
    for (const [name, list, lines, expected] of cases) {
      const r = await termsOnly(list, lines);
      expect(titles(r), name).toEqual(expected);
      // L9: the shipped reading's "line 2 is shorter" note is false — the tail looks for a term on that line.
      expect(r?.notes, name).toEqual([]);
    }
  });

  // Still-pass (3.21.1 passes the rows from here on too): what the tail must leave as the shipped reading has it —
  // L1-6 a replacing reading or the tail's notes (mutants M5, M11), L1-7 M4, L1-9 M11, L1-10 M9, L1-11 M8, the refused list M12.
  it('L1-6 a legit last line in Gurmukhi with no final break (ends with byte 0x0A, no NUL): still found, and no note at all', async () => {
    // Its UTF-8 reading is four one-byte pieces: no term, and none of them a short-line note.
    const r = await termsOnly(LE('acme-intranet\r\nਸਿੰਘ'), 'by ਸਿੰਘ\n');
    expect(titles(r)).toEqual([AT(2, 2)]);
    expect(r?.notes).toEqual([]);
  });

  it('L1-7 a legit CJK last line whose bytes read as ASCII, no final break: the ASCII reading is not looked for', async () => {
    const r = await termsOnly(LE('acme-intranet\r\n伊整瑳整'), 'for Otestte\n');
    expect(findingRows(r) ?? []).toEqual([]);
    // A Gurmukhi character inside it (its high byte is 0x0A), a CJK one last: the bytes before it are no UTF-8 line.
    const inner = await termsOnly(LE('acme-intranet\r\n整整ਸ整'), 'at tete8\n');
    expect(findingRows(inner) ?? []).toEqual([]);
  });

  it('L1-9 a short UTF-8 append: the shipped note for its line stays', async () => {
    const r = await termsOnly(Buffer.concat([LE(TWO), u8('Abc\n')]), 'for ClientCorp\n');
    expect(titles(r)).toEqual([AT(2, 2)]);
    expect(r?.notes).toEqual([SHORT(3)]);
  });

  it('L1-10 a term the tail repeats is looked for once: the count is the shipped reading’s', async () => {
    const r = await termsOnly(Buffer.concat([LE(TWO), u8('ClientCorp\n')]), 'for ClientCorp\n');
    // acme-intranet, ClientCorp and the shipped reading of the tail's bytes (the union's price): 3, the repeat not again.
    expect(r?.toolRun.reason).toContain('(looked for: your home path, 3 term(s) of your private list)');
    expect(titles(r)).toEqual([AT(2, 2)]);
  });

  it('L1-11 a tail term holding a control character is not looked for, and nothing throws', async () => {
    const r = await termsOnly(Buffer.concat([LE('acme-intranet\r\n'), u8(`Acme${String.fromCharCode(27)}Corp\n`)]), 'at acme-intranet\n');
    expect(r?.toolRun.status).toBe('ok');
    expect(titles(r)).toEqual([AT(2, 1)]);
    // acme-intranet and the shipped reading of the tail: the control-character term is not among them.
    expect(r?.toolRun.reason).toContain('(looked for: your home path, 2 term(s) of your private list)');
  });

  it('a list its own reading refuses (a control character on line 1) and a UTF-8 tail: refused, nothing looked for', async () => {
    const r = await termsOnly(Buffer.concat([LE(`acme${String.fromCharCode(1)}intranet\r\n`), u8('NewClientCo\n')]), 'for NewClientCo\n');
    expect(r?.findings).toEqual([]);
    expect(r?.notes).toEqual([notReadAt(1)]);
    expect(r?.toolRun.reason).toMatch(/\(looked for: your home path\): none added; /);
  });
});

// 3.22.0 (PUB-6a): the one-shot `personal-data` command's read — every tracked line of HEAD, as added from the empty
// tree (`oneShotOptions`). A file `.guardianignore` lists is read there too: the CLI's row (cliPersonalData.test.ts).
describe('runPersonalDataCheck from a given start: the one-shot personal-data command', () => {
  /** The row's empty tree: hashed, never written. */
  const emptyTree = (row: GitRow): string => row.sh('hash-object', '-t', 'tree', '--stdin');

  it('from the empty tree, a committed line holding the home path is reported at its line; the same commit without `from` adds nothing', async () => {
    const got = await inIsolatedRepo(async (row) => {
      row.put('README.md', 'x\nsee /Users/fixture-person/notes\n');
      row.put('src/a.ts', 'export const a = 1;\n');
      row.branch();
      const sha = row.sh('rev-parse', 'HEAD');
      const tree = emptyTree(row);
      return {
        sha,
        tree,
        oneShot: await runPersonalDataCheck(row.dir, { ...oneShotOptions(sha, tree), machine: seams(row, null) }),
        sinceHead: await runPersonalDataCheck(row.dir, { base: sha, head: sha, target: { kind: 'commit', sha }, machine: seams(row, null) }),
      };
    });
    expect(findingRows(got.oneShot)).toEqual(['home-path-added README.md:2']);
    expect(got.oneShot?.notes).toEqual([]);
    expect(got.oneShot?.toolRun.reason).toBe(
      `read 1 changed file(s) that may hold your personal data from ${got.tree.slice(0, 12)} to ${got.sha.slice(0, 12)} (looked for: your home path): 1 added value(s) reported`,
    );
    expect(got.sinceHead).toBeNull();
  });

  it('from the empty tree, a repository where no line holds a value: an ok result with no finding, never null ("nothing to look for")', async () => {
    const r = await inIsolatedRepo(async (row) => {
      row.put('README.md', 'x\n');
      row.branch();
      return runPersonalDataCheck(row.dir, { ...oneShotOptions(row.sh('rev-parse', 'HEAD'), emptyTree(row)), machine: seams(row, null) });
    });
    expect(r?.toolRun.status).toBe('ok');
    expect(r?.toolRun.reason).toMatch(/^read 0 changed file\(s\) that may hold your personal data .*: none added$/);
    expect(r?.findings).toEqual([]);
    expect(r?.notes).toEqual([]);
  });

  it('oneShotOptions: the commit, from the tree given, every path (no member), no file-count bound — 501 files through the git seam, each read', async () => {
    const sha = 'c'.repeat(40);
    const tree = 'e'.repeat(40);
    const opts = oneShotOptions(sha, tree);
    expect(opts).toEqual({ base: sha, head: sha, from: tree, label: 'HEAD', target: { kind: 'commit', sha }, maxFiles: Infinity });
    const paths = Array.from({ length: 501 }, (_, i) => `logs/run-${String(i)}.txt`);
    const line = 'built in /Users/fixture-person/build';
    const unexpected: string[] = [];
    const fake = async (_cwd: string, args: readonly string[]): Promise<GitResult> => {
      const ok = (stdout: string): GitResult => ({ exitCode: 0, stdout, stderr: '' });
      if (args.includes('var')) return { exitCode: 128, stdout: '', stderr: '' };
      if (args.includes('--numstat')) return ok('');
      if (args.includes('--name-status')) return ok(paths.map((p) => `A\0${p}\0`).join(''));
      if (args[0] === 'diff' && args.includes('-U0')) {
        const p = args[args.length - 1] ?? '';
        return ok(`diff --git a/${p} b/${p}\nnew file mode 100644\n--- /dev/null\n+++ b/${p}\n@@ -0,0 +1 @@\n+${line}\n`);
      }
      if (args[0] === 'show') return ok(`${line}\n`);
      unexpected.push(args.join(' '));
      return { exitCode: 1, stdout: '', stderr: 'not in the fixture' };
    };
    const r = await runPersonalDataCheck(makeTempDir('dg-322-oneshot-'), { ...opts, git: fake, machine: { home: HOME, tmp: TMP, termsFile: null } });
    expect(unexpected).toEqual([]);
    expect(r?.findings).toHaveLength(501);
    expect(r?.notes).toEqual([]);
  });
});
