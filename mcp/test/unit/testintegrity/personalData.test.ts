/**
 * The personal-data pass's rule (`testintegrity/personalData.ts`, 3.21.0), pure: the values injected — an invented
 * account, short name, address and terms, never this machine's — each row a file read as added, or with removed lines.
 */

import { describe, expect, it } from 'vitest';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import {
  detectPersonalData,
  ERE_MAX,
  folded,
  homeAccounts,
  identEmail,
  PERSONAL_DATA_TOOL,
  personalPickaxe,
  personalRules,
  privateTerms,
  shortNote,
  VALUE_LEFT_OUT,
  withoutValues,
  type PersonalValues,
} from '../../../src/testintegrity/personalData.js';
import type { SuppressionFile } from '../../../src/testintegrity/suppressions.js';

const BS = String.fromCharCode(92);
const BT = String.fromCharCode(96);
const VALUES: PersonalValues = { accounts: ['fixture-person', 'FIXTUR~2'], emails: ['person@example.net'], terms: [{ term: 'acme.corp', line: 3 }] };
const RULES = personalRules(VALUES);

function added(path: string, text: string): SuppressionFile {
  return { path, added: text.split('\n').map((t, i) => ({ line: i + 1, text: t })), removed: [], after: text };
}

/** `rule path:line` of one file read as added. */
function rows(path: string, text: string, values: PersonalValues = VALUES): string[] {
  return detectPersonalData([added(path, text)], personalRules(values)).findings.map((f) => `${f.rule_id ?? ''} ${f.file_path ?? ''}:${String(f.line_start ?? 0)}`);
}

describe('personalValues: the home, the temporary folder, the addresses, the list', () => {
  it("P7 the home's account under Users / home, the 8.3 name the temporary folder holds there; none elsewhere", () => {
    expect(homeAccounts(`C:${BS}Users${BS}fixture-person`, `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp`)).toEqual(['fixture-person', 'FIXTUR~2']);
    expect(homeAccounts(`c:${BS}users${BS}fixture-person`, `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp`)).toEqual(['fixture-person', 'FIXTUR~2']);
    // A long temporary folder, or one elsewhere: the account alone.
    expect(homeAccounts(`C:${BS}Users${BS}fixture-person`, `C:${BS}Users${BS}fixture-person${BS}AppData${BS}Local${BS}Temp`)).toEqual(['fixture-person']);
    expect(homeAccounts(`C:${BS}Users${BS}fixture-person`, `D:${BS}Temp`)).toEqual(['fixture-person']);
    expect(homeAccounts('/home/fixture-person', '/tmp')).toEqual(['fixture-person']);
    expect(homeAccounts('/Users/fixture-person', '/var/folders/xy/T')).toEqual(['fixture-person']);
    expect(homeAccounts('/var/home/fixture-person', '/tmp')).toEqual(['fixture-person']);
    // No person's home: a root, a service's, a test's temporary home.
    for (const home of ['/root', '/', '', '/srv/app/fixture', '/var/lib/jenkins', `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp${BS}x${BS}home`]) {
      expect(homeAccounts(home, '/tmp'), home).toEqual([]);
    }
  });

  // Review 1 of 3.21.0, R1-DGNEW-04: the second value is the 8.3 short name (a `~` and a digit), never whatever the
  // temporary folder holds at the home's place — a shared folder's TEMP, or another profile's.
  it('P7c a TEMP under Users that is not the 8.3 name (Public, Default, Shared, another profile): the account alone', () => {
    for (const tmp of [`C:${BS}Users${BS}Public${BS}Temp`, `C:${BS}Users${BS}Default${BS}AppData${BS}Local${BS}Temp`, `C:${BS}Users${BS}fixture-person-admin${BS}AppData${BS}Local${BS}Temp`]) {
      expect(homeAccounts(`C:${BS}Users${BS}fixture-person`, tmp), tmp).toEqual(['fixture-person']);
    }
    expect(homeAccounts('/Users/fixture-person', '/Users/Shared/tmp')).toEqual(['fixture-person']);
    expect(homeAccounts(`C:${BS}Users${BS}fixture-person`, `C:${BS}Users${BS}FIXTUR~12${BS}AppData${BS}Local${BS}Temp`)).toEqual(['fixture-person', 'FIXTUR~12']);
  });

  it('P2b the address of a git identity line; none for a noreply domain or a line without one', () => {
    expect(identEmail('Fixture <person@example.net> 1796262374 +0000\n')).toBe('person@example.net');
    expect(identEmail('Fixture <1+fixture@users.noreply.github.com> 1 +0000')).toBeNull();
    expect(identEmail('Fixture <dev@noreply.example.com> 1 +0000')).toBeNull();
    expect(identEmail('Fixture <noreply@example.com> 1 +0000')).toBe('noreply@example.com');
    expect(identEmail('Fixture 1 +0000')).toBeNull();
  });

  it('the private list: one term a line, trimmed, blank and # lines skipped, a short one a note that never repeats it', () => {
    expect(privateTerms('# my list\n\n  acme.corp  \nabc\r\nFixture Person\n')).toEqual({
      terms: [{ term: 'acme.corp', line: 3 }, { term: 'Fixture Person', line: 5 }],
      notes: ['line 4 of your private list is shorter than 4 characters: not looked for'],
      short: [4],
    });
    expect(shortNote(4)).toBe('line 4 of your private list is shorter than 4 characters: not looked for');
    // 3.22.0: a tail another tool appended, numbered from the file's line it starts on.
    expect(privateTerms('NewClientCo\nab\n', 3)).toEqual({ terms: [{ term: 'NewClientCo', line: 3 }], notes: [shortNote(4)], short: [4] });
  });
});

describe('detectPersonalData: the rule', () => {
  it('P1 the home path in every spelling, the 8.3 name, a URL, a Markdown code span; another account, a prefix, a placeholder not', () => {
    const yes = [
      `C:${BS}Users${BS}fixture-person${BS}proj${BS}a.js`,
      `{"p": "C:${BS}${BS}Users${BS}${BS}fixture-person${BS}${BS}proj"}`,
      'see C:/Users/fixture-person/proj',
      'cd /c/Users/fixture-person/proj',
      'cd /mnt/c/users/FIXTURE-PERSON/proj',
      'path: /Users/fixture-person/Library',
      'HOME = "/home/fixture-person"',
      `C:${BS}Users${BS}FIXTUR~2${BS}AppData${BS}Local${BS}Temp`,
      'file:///C:/Users/fixture-person/x',
      `run ${BT}C:${BS}Users${BS}fixture-person${BT} first`,
      'it lives in /home/fixture-person.',
      '<dir>/home/fixture-person</dir>',
    ];
    for (const t of yes) expect(rows('a.txt', t), t).toEqual(['home-path-added a.txt:1']);
    const no = [
      `C:${BS}Users${BS}someone-else${BS}x`,
      `C:${BS}Users${BS}fixture-person2${BS}x`,
      `C:${BS}Users${BS}fixture-person-old${BS}x`,
      '/home/fixture-person.old/x',
      `C:${BS}Users${BS}<you>${BS}x`,
      'C%3A%5CUsers%5Cfixture-person',
      'the fixture-person account',
    ];
    for (const t of no) expect(rows('a.txt', t), t).toEqual([]);
  });

  it('P2 the git address, a whole address in any case, low; part of a longer one not', () => {
    const [f] = detectPersonalData([added('package.json', '"author": "F <PERSON@example.net>"')], RULES).findings;
    expect(f).toMatchObject({
      tool: PERSONAL_DATA_TOOL,
      rule_id: 'git-email-added',
      severity: 'low',
      category: 'compliance',
      subcategory: 'personal-data',
      title: 'package.json:1 adds the email address git commits under here',
    });
    for (const t of ['xperson@example.net', 'person@example.net.evil', 'person@example.netmunity']) expect(rows('a.md', t), t).toEqual([]);
    expect(rows('a.md', 'mail person@example.net.')).toEqual(['git-email-added a.md:1']);
  });

  it('P3 a term of the private list in any case, the line it is on in the title, one finding a line', () => {
    expect(rows('ci.yml', 'host: JENKINS.ACME.CORP')).toEqual(['private-term-added ci.yml:1']);
    const two: PersonalValues = { accounts: [], emails: [], terms: [{ term: 'acme.corp', line: 3 }, { term: 'Fixture Person', line: 5 }] };
    const found = detectPersonalData([added('a.md', 'by Fixture Person at acme.corp')], personalRules(two)).findings;
    expect(found.map((x) => x.title)).toEqual(['a.md:1 adds the term on line 3 of your private list']);
    expect(found[0]?.severity).toBe('medium');
    // 3.22.0 (OCC): which term it is, in its subcategory — the identity's key; a home path and an address keep theirs.
    expect(found[0]?.subcategory).toBe('personal-data:term-3');
    expect(detectPersonalData([added('a.md', '/home/fixture-person/x')], RULES).findings[0]?.subcategory).toBe('personal-data');
  });

  // Review 1 of 3.21.0, R1-DGNEW-03: a term is matched as a token, as withoutValues matches a value — no letter or
  // digit beside an end that is one — so a first name or a short client name no longer reports every word holding it.
  it('P3c a term as a token: in an identifier, a host or a sentence, never inside a longer word', () => {
    const terms = (...t: string[]): PersonalValues => ({ accounts: [], emails: [], terms: t.map((term, i) => ({ term, line: i + 1 })) });
    const yes: Array<[string, string]> = [
      ['acme', 'deploy to acme-prod'],
      ['acme', 'ACME_API_URL=x'],
      ['acme', 'see https://acme.corp/api'],
      ['acme.corp', 'host: jenkins.acme.corp'],
      ['Mark', "Mark's review"],
      ['Fixture Person', 'by Fixture Person, 2026'],
      ['sara', '(sara)'],
    ];
    for (const [term, line] of yes) expect(rows('a.md', line, terms(term)), `${term} in ${line}`).toEqual(['private-term-added a.md:1']);
    const no: Array<[string, string]> = [
      ['acme', 'the pacmen sprites'],
      ['Mark', 'Render the markdown table'],
      ['Mark', 'a bookmark'],
      ['Olaf', 'the Olafsson import'],
      ['Rita', 'the margarita recipe'],
      ['acme.corp', 'acme.corporate.example'],
      ['sara', 'the saraí corpus'],
      ['acme', 'acme2 is another one'],
      // Review 2 of 3.21.0, R2-DGFX-06: a digit before the term is no edge either.
      ['acme', 'the v2acme build'],
      ['acme', '2acme'],
    ];
    for (const [term, line] of no) expect(rows('a.md', line, terms(term)), `${term} in ${line}`).toEqual([]);
  });

  // Review 2 of 3.21.0, R2-DGFX-03: the token rule no longer found a client's name inside a camelCase or PascalCase
  // identifier — the commonest way it sits in code. A case transition is an edge too: lower then upper case, or an
  // upper case letter that starts a lower case run after another upper case one; never inside a run of one case.
  it('P3e a term at a camel / Pascal hump: in an identifier of either case; never inside a run of one case', () => {
    const terms = (term: string): PersonalValues => ({ accounts: [], emails: [], terms: [{ term, line: 1 }] });
    const yes: Array<[string, string]> = [
      ['acme', 'class AcmeClient {}'],
      ['acme', 'const acmeApiKey = process.env.X;'],
      ['acme', 'export async function fetchAcmeOrders() {}'],
      ['Contoso', 'const contosoUrl = cfg.url;'],
      ['Nordwind', 'new NordwindRepository()'],
      ['Nordwind', 'nordwindDb.connect()'],
      ['acme', 'class ACMEClient {}'],
      ['acme', 'const token = getACMEToken();'],
      // A match inside another one that starts at a hump (`xla|LALA`).
      ['lala', 'xlaLALA'],
    ];
    for (const [term, line] of yes) expect(rows('a.ts', line, terms(term)), `${term} in ${line}`).toEqual(['private-term-added a.ts:1']);
    const no: Array<[string, string]> = [
      // The all-same-case concatenation (stated in docs/ci.md).
      ['acme', 'const acmeclient = 1;'],
      ['Mark', 'MARKDOWN'],
      ['acme', 'PACMEN'],
      ['Olaf', 'the OLAFsson import'],
      // A letter outside the Basic Multilingual Plane beside the term is a letter (a surrogate pair read whole).
      ['acme', `${String.fromCodePoint(0x20000)}acme`],
      ['acme', `acme${String.fromCodePoint(0x20000)}`],
    ];
    for (const [term, line] of no) expect(rows('a.ts', line, terms(term)), `${term} in ${line}`).toEqual([]);
  });

  it('P3d an end of the term that is no letter or digit takes any neighbour: a domain after the account, a folder before a name', () => {
    const terms = (term: string): PersonalValues => ({ accounts: [], emails: [], terms: [{ term, line: 1 }] });
    expect(rows('a.md', 'mail ops@acme.example now', terms('@acme.example'))).toEqual(['private-term-added a.md:1']);
    expect(rows('a.md', `C:${BS}Clients${BS}acme${BS}x`, terms(`C:${BS}Clients${BS}`))).toEqual(['private-term-added a.md:1']);
    expect(rows('a.md', 'mail ops@acme.examples', terms('@acme.example'))).toEqual([]);
  });

  it('P4 the property: no finding, title or message holds a value or its folded form', () => {
    const text = [
      `C:${BS}Users${BS}fixture-person${BS}a`,
      `C:${BS}Users${BS}FIXTUR~2${BS}b`,
      'person@example.net',
      'jenkins.acme.corp',
    ].join('\n');
    const result = detectPersonalData([added('src/a.ts', text)], RULES);
    expect(result.findings).toHaveLength(4);
    const json = JSON.stringify(result).toLowerCase();
    for (const v of ['fixture-person', 'fixtur~2', 'person@example.net', 'acme.corp']) {
      expect(json.includes(v.toLowerCase()), v).toBe(false);
      expect(JSON.stringify(result).includes(folded(v)), v).toBe(false);
    }
    // ...and a note that held one is replaced whole: as a word, or folded (what git's trace prints of the listing).
    const ere = personalPickaxe(VALUES).ere;
    expect(withoutValues(`trace: git diff -G ${ere}`, VALUES)).toBe(VALUE_LEFT_OUT);
    expect(withoutValues(`fatal: cannot read C:/Users/fixture-person/proj`, VALUES)).toBe(VALUE_LEFT_OUT);
    expect(withoutValues('unable to auto-detect, using PERSON@example.net', VALUES)).toBe(VALUE_LEFT_OUT);
  });

  it('P5 a removed line of the same text carries one added one: moved, re-indented, to another file', () => {
    const line = `const home = 'C:${BS}Users${BS}fixture-person';`;
    const moved: SuppressionFile[] = [
      { path: 'a.ts', added: [], removed: [{ line: 4, text: line }], after: null },
      { path: 'b.ts', added: [{ line: 1, text: `   ${line}` }, { line: 2, text: line }], removed: [], after: null },
    ];
    expect(detectPersonalData(moved, RULES).counts).toEqual({ files: 2, reported: 1, carried: 1 });
  });

  it("P5b a file's own removed lines (removedOwn) carry its own added ones", () => {
    const line = 'contact: person@example.net';
    const f: SuppressionFile = { path: 'a.md', added: [{ line: 2, text: line }], removed: [], removedOwn: [{ line: 1, text: line }], after: null };
    expect(detectPersonalData([f], RULES).counts).toMatchObject({ reported: 0, carried: 1 });
  });

  it('P6 every path is read: fixtures, notebooks, snapshots, lockfiles, a generated bundle', () => {
    const line = `"/home/fixture-person/x"`;
    for (const p of ['test/fixtures/a.json', 'notebook.ipynb', 'src/__snapshots__/x.snap', 'package-lock.json', 'dist/bundle.js', 'README.md']) {
      expect(rows(p, line), p).toEqual([`home-path-added ${p}:1`]);
    }
  });

  it('P8 the identity holds nothing of the line: the value changed in place keeps it; one added above never takes it', () => {
    const at = (line: number) => detectPersonalData([{ path: 'a.md', added: [{ line, text: '/home/fixture-person/x' }], removed: [], after: null }], RULES).findings;
    const identities = (findings: ReturnType<typeof at>, text: string): string[] =>
      assignIdentities(findings, { readSource: () => text }).map((f) => f.identity);
    const lone = at(5);
    const before = identities(lone, 'a\nb\nc\nd\n/home/fixture-person/x\n');
    expect(identities(lone, 'a\nb\nc\nd\n/home/fixture-person/y/z\n')).toEqual(before);
    // A second one above it: neither takes the lone one's identity (keyed by occurrence and count, as a credential).
    const pair = identities([...at(2), ...lone], 'a\n/home/fixture-person/q\nc\nd\n/home/fixture-person/x\n');
    expect(pair).toHaveLength(2);
    expect(pair).not.toContain(before[0]);
    // The negative control: a finding of a pass keyed on its line moves with the line's text.
    const semgrep = lone.map((f) => ({ ...f, tool: 'semgrep' }));
    expect(identities(semgrep, 'a\nb\nc\nd\nx\n')).not.toEqual(identities(semgrep, 'a\nb\nc\nd\ny\n'));
  });

  // 3.22.0 (OCC): a lone term's identity held its rule and file alone, so accepting the term on line 3 of the list at
  // README.md:12 hid a later change's term on line 5 at README.md:40 (one identity). It holds which term it is now.
  describe('P8b the occurrence key: which term of the list', () => {
    const LIST: PersonalValues = { accounts: ['fixture-person'], emails: [], terms: [{ term: 'acme.corp', line: 3 }, { term: 'Fixture Client', line: 5 }] };
    const source = (line: number, text: string): string => `${Array.from({ length: 50 }, (_, i) => (i + 1 === line ? text : `l${String(i + 1)}`)).join('\n')}\n`;
    const identity = (line: number, text: string): string[] =>
      assignIdentities(detectPersonalData([{ path: 'README.md', added: [{ line, text }], removed: [], after: null }], personalRules(LIST)).findings, {
        readSource: () => source(line, text),
      }).map((f) => f.identity);

    it('two terms of the list, each alone in a later change of the same file: two identities', () => {
      const three = identity(12, 'host acme.corp');
      const five = identity(40, 'by Fixture Client');
      expect(three).toHaveLength(1);
      expect(five).toHaveLength(1);
      expect(five).not.toEqual(three);
    });

    // Still-pass (3.21.1 passes it too): the identities OCC must not change (mutants OCC-4, OCC-4b).
    it('the same term moved in the file keeps its identity; so does a home path, as in 3.21 (the literal identity)', () => {
      expect(identity(40, 'host acme.corp')).toEqual(identity(12, 'host acme.corp'));
      const home = identity(12, '/home/fixture-person/x');
      expect(identity(40, '/home/fixture-person/x')).toEqual(home);
      // 3.21.0's identity of this finding: an acceptance of a home path made then still holds.
      expect(home).toEqual(['275f66d2676efa60a3fcb106891f193a4dfc9f8f980a77b3359938c45afab96a']);
    });
  });

  it('P9 an account that is a common word: only a path segment after Users / home counts (api, /dev/null, user.email are not)', () => {
    const pi: PersonalValues = { accounts: ['pi'], emails: [], terms: [] };
    for (const t of ['const api = 1;', 'x > /dev/null', 'git config user.email', 'pipe /home/pip/x', '/home/pi-hole']) expect(rows('a.sh', t, pi), t).toEqual([]);
    expect(rows('a.sh', 'cd /home/pi/app', pi)).toEqual(['home-path-added a.sh:1']);
    // The pickaxe carries the same anchor: git lists no file for `api`.
    expect(new RegExp(personalPickaxe(pi).ere).test('const api = 1;')).toBe(false);
    expect(new RegExp(personalPickaxe(pi).ere).test('cd /home/pi/app')).toBe(true);
  });

  it('P10 withoutValues matches a value as a word: a note where it is part of a longer word is kept whole', () => {
    const ski: PersonalValues = { accounts: ['ski'], emails: [], terms: [] };
    const note = 'a file git is told to assume unchanged or to skip was read as git shows it for personal data';
    expect(withoutValues(note, ski)).toBe(note);
    const dev: PersonalValues = { accounts: ['dev'], emails: [], terms: [] };
    expect(withoutValues('the developer tools were not read', dev)).toBe('the developer tools were not read');
    expect(withoutValues('cannot open /home/dev/x', dev)).toBe(VALUE_LEFT_OUT);
  });

  // Review 2 of 3.21.0: a term the rule finds at a camel hump is one withoutValues cleans too (the token test alone kept it).
  it('P10b withoutValues cleans a term where the rule finds one: a path at a camel hump; inside a word not', () => {
    const acme: PersonalValues = { accounts: [], emails: [], terms: [{ term: 'acme', line: 1 }] };
    expect(withoutValues('src/AcmeClient.ts has a working-tree-encoding and is over 2 MiB', acme)).toBe(VALUE_LEFT_OUT);
    const kept = 'src/pacmen.ts has a working-tree-encoding and is over 2 MiB';
    expect(withoutValues(kept, acme)).toBe(kept);
  });

  // Review 2 of 3.21.0, R2-DGFX-04: the pickaxe folded ASCII letters only, so git never listed a tracked file holding a
  // non-ASCII term in another case. The property: the folded form matches every spelling the JS rule matches.
  it("P11 folded() matches each case spelling of a value the rule matches, a non-ASCII letter's too", () => {
    const esc = (v: string): string => v.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    const values = ['åsa-berg', 'École Fixture', `${String.fromCharCode(0x1c5)}emal`, `${String.fromCharCode(0x17f)}ven`, 'Ξενίας', 'Ёлка'];
    for (const v of values) {
      const spellings = [v, v.toUpperCase(), v.toLowerCase(), v.charAt(0).toUpperCase() + v.slice(1).toLowerCase(), 'sven', 'Sven', 'SVEN'];
      const ruled = spellings.filter((w) => new RegExp(`^${esc(v)}$`, 'iu').test(w));
      expect(ruled.length, v).toBeGreaterThan(1);
      for (const w of ruled) expect(new RegExp(`^(?:${folded(v)})$`).test(w), `${v} -> ${w}`).toBe(true);
    }
  });

  it('the pickaxe: the home and the addresses first, then the terms while it stays within ERE_MAX', () => {
    const many: PersonalValues = { ...VALUES, terms: Array.from({ length: 3000 }, (_, i) => ({ term: `term-${String(i).padStart(4, '0')}-of-the-private-list`, line: i + 1 })) };
    const p = personalPickaxe(many);
    expect(p.ere.length).toBeLessThanOrEqual(ERE_MAX);
    expect(p.ere.startsWith(`${folded('users')}[${BS}${BS}/]+(`)).toBe(true);
    expect(p.ere).toContain(folded('person@example.net'));
    expect(p.leftOut).toBe(many.terms.length - p.terms.length);
    expect(p.leftOut).toBeGreaterThan(2000);
    expect(p.terms[0]?.line).toBe(1);
  });
});
