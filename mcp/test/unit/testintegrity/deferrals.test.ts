/**
 * The deferral-marker pass's rule (`testintegrity/deferrals.ts#detectDeferrals`, 3.21.0), pure: each row a file read
 * as added (or with removed lines), on dev-guardian's own lexer. The cases are spelled in strings: a comment of this
 * file that started with a marker word would be a finding of the pass on dev-guardian's own branches.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { DEFERRAL_ERE, DEFERRAL_RULE, DEFERRALS_TOOL, detectDeferrals, mayHoldDeferral } from '../../../src/testintegrity/deferrals.js';
import type { SuppressionFile } from '../../../src/testintegrity/suppressions.js';
import { expectLinear } from '../../helpers/timing.js';

const BT = String.fromCharCode(96);
const BS = String.fromCharCode(92);

/** A file whose every line is added. */
function added(path: string, text: string): SuppressionFile {
  return { path, added: text.split('\n').map((t, i) => ({ line: i + 1, text: t })), removed: [], after: text };
}

/** The rows `path:line WORD` of one file read as added — `-` for none. */
function rows(path: string, text: string): string[] {
  return detectDeferrals([added(path, text)]).findings.map((f) => `${f.file_path ?? ''}:${String(f.line_start ?? 0)} ${/adds a (\w+) comment/.exec(f.title)?.[1] ?? '?'}`);
}

const reported = (path: string, text: string): boolean => rows(path, text).length > 0;
const counts = (files: SuppressionFile[]): ReturnType<typeof detectDeferrals>['counts'] => detectDeferrals(files).counts;

describe('detectDeferrals: the rule', () => {
  it('D1 a new marker at a comment start: one medium deferral-added at its line, title and message exact', () => {
    const { findings, counts: c } = detectDeferrals([added('src/a.ts', 'const x = 1;\n// TODO: handle the error\n')]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      tool: DEFERRALS_TOOL,
      rule_id: DEFERRAL_RULE,
      severity: 'medium',
      category: 'quality',
      subcategory: 'deferral',
      file_path: 'src/a.ts',
      line_start: 2,
      line_end: 2,
      title: 'src/a.ts:2 adds a TODO comment that names no issue or task',
      message:
        'This change leaves work for later in a comment (TODO). Do it now, delete the comment if nothing is left to do, or ' +
        'name what tracks it right after the word: TODO(#<issue>), TODO(<KEY>-<n>) or TODO(T-<n>) — the id is not looked ' +
        'up. An agent misjudges how long deferred work takes, and the next change copies the habit.',
    });
    expect(findings[0]?.snippet).toBeUndefined();
    expect(c).toEqual({ files: 1, added: 1, reported: 1, referenced: 0, carried: 0, unread: 0 });
  });

  it('D2 each word in capitals, at the comment end too; TODOS, a phone mask and a mask after a word are not', () => {
    for (const t of ['// TODO x', '// FIXME flaky on Windows', '// XXX: kernel style', '// HACK.', '// FIXME', '/* XXX */ run();', '// TODO!']) {
      expect(reported('a.ts', t), t).toBe(true);
    }
    for (const t of ['// TODOS are rendered here', '// XXX-XXX-XXXX phone mask', '// format: (XXX) XXX-XXXX', '// XXXL size', '// TODO.md lists them']) {
      expect(reported('a.ts', t), t).toBe(t === '// TODO.md lists them');
    }
  });

  it('D3 any case only right before a colon or a bracket; the word in capitals in the title', () => {
    expect(rows('a.ts', '// todo: lower case with a colon')).toEqual(['a.ts:1 TODO']);
    expect(rows('a.ts', '/**\n * Todo: unions?\n */')).toEqual(['a.ts:2 TODO']);
    expect(rows('a.py', '# Fixme(x) later')).toEqual(['a.py:1 FIXME']);
    expect(rows('a.ts', '// HACK around a Safari reflow')).toEqual(['a.ts:1 HACK']);
    for (const t of ['// Todo list item component', '// Hack around a Safari reflow', '// todo fix', '// todo']) expect(reported('a.ts', t), t).toBe(false);
  });

  it('D4 naming what tracks it right after the word: counted, not reported; other shapes reported', () => {
    const named = ['// TODO(#123): after the API change', '// TODO (T-7) the empty input', '// FIXME[PROJ-42]', '// TODO(b/123456) a bug', '// TODO(org/repo#4)', '// FIXME(#1234)'];
    for (const t of named) {
      expect(reported('a.ts', t), t).toBe(false);
      expect(counts([added('a.ts', t)]), t).toMatchObject({ added: 1, referenced: 1, reported: 0 });
    }
    const unnamed = ['// TODO(alice): owner only', '// TODO(later)', '// TODO(2025)', '// TODO(2025-12)', '// TODO: see #12', '// TODO(#123 later)', '// TODO()', '// TODO #123', '// TODO(https://example.com/o/r/issues/4)'];
    for (const t of unnamed) expect(reported('a.ts', t), t).toBe(true);
  });

  // Review 1 of 3.21.0, R1-DGNEW-06: one optional blank before the reference, as docs/ci.md says — never two.
  it('D4b two blanks before the reference: reported', () => {
    expect(reported('a.ts', '// TODO (#12) one blank')).toBe(false);
    expect(rows('a.ts', '// TODO  (#12) two blanks')).toEqual(['a.ts:1 TODO']);
    expect(reported('a.py', '# FIXME\t\t[PROJ-4] two tabs')).toBe(true);
  });

  it('D5 not read: a marker mid-comment, a string, a regular expression, a template or docstring line', () => {
    const texts: Array<[string, string]> = [
      ['a.ts', '// see the TODO above'],
      ['a.ts', "expect(out).toContain('TODO');"],
      ['a.ts', 'const re = /XXX|TODO/;'],
      ['a.ts', "it.todo('handles empty input');"],
      ['a.ts', `const t = ${BT}\n// TODO inside a template\n${BT};`],
      ['a.py', '"""TODO: a docstring is a string"""'],
      ['a.ts', 'return x; // fix later — TODO'],
    ];
    for (const [p, t] of texts) expect(rows(p, t), t).toEqual([]);
  });

  it('D5b a line that starts inside a template an earlier line opened is not read, the comment after its close too (as the suppressions pass)', () => {
    expect(rows('a.ts', `const t = ${BT}\nabc${BT}; // TODO: after the close\n// TODO: the next line`)).toEqual(['a.ts:3 TODO']);
  });

  it('D6 read in context: a JSDoc line, a block comment before code, HTML and hash comments, a Rust inner doc', () => {
    expect(rows('a.ts', '/**\n * TODO: document the options\n */')).toEqual(['a.ts:2 TODO']);
    expect(rows('a.ts', '/* FIXME */ run();')).toEqual(['a.ts:1 FIXME']);
    expect(rows('a.vue', '<template>\n<!-- TODO: the empty state -->\n</template>')).toEqual(['a.vue:2 TODO']);
    expect(rows('a.py', 'x = 1  # TODO: tune')).toEqual(['a.py:1 TODO']);
    expect(rows('w.yml', 'on: push\n# TODO: pin the action')).toEqual(['w.yml:2 TODO']);
    expect(rows('Dockerfile', '# TODO: slim image\nRUN x')).toEqual(['Dockerfile:1 TODO']);
    expect(rows('a.sh', 'echo hi # TODO quote it')).toEqual(['a.sh:1 TODO']);
    expect(rows('a.sh', 'echo hi#TODO')).toEqual([]);
    expect(rows('a.rs', '//! TODO: crate docs')).toEqual(['a.rs:1 TODO']);
    expect(rows('a.rs', '/// FIXME the doc')).toEqual(['a.rs:1 FIXME']);
  });

  it('D7 a removed marker of the same text carries one added one: moved, re-indented, to another file, in a moved JSDoc', () => {
    const moved = (removed: string, addedText: string, path = 'a.ts', from = 'a.ts'): ReturnType<typeof detectDeferrals> => {
      const files: SuppressionFile[] =
        path === from
          ? [{ path, added: [{ line: 1, text: addedText }], removed: [{ line: 1, text: removed }], after: addedText }]
          : [
              { path: from, added: [], removed: [{ line: 1, text: removed }], after: null },
              { path, added: [{ line: 1, text: addedText }], removed: [], after: addedText },
            ];
      return detectDeferrals(files);
    };
    expect(moved('// TODO: x', '    // TODO: x').counts).toMatchObject({ carried: 1, reported: 0 });
    expect(moved('// TODO: x  y', '// TODO:   x y').counts).toMatchObject({ carried: 1, reported: 0 });
    expect(moved('// todo: x', '// TODO: x').counts).toMatchObject({ carried: 1, reported: 0 });
    expect(moved('// TODO: x', '// TODO: y').counts).toMatchObject({ carried: 0, reported: 1 });
    expect(moved('// TODO: x', '// TODO: x', 'b.ts', 'a.ts').counts).toMatchObject({ carried: 1, reported: 0 });
    // A JSDoc block moved: its continuation line removed reads as code alone, and is read whole as a comment.
    const jsdoc = '/**\n * TODO: x\n */\nfunction f() {}';
    const block: SuppressionFile = { path: 'b.ts', added: jsdoc.split('\n').map((t, i) => ({ line: i + 1, text: t })), removed: [{ line: 1, text: ' * TODO: x' }], after: jsdoc };
    expect(detectDeferrals([block]).counts).toMatchObject({ carried: 1, reported: 0 });
  });

  it("D7b a file's own removed lines (removedOwn) carry its own added markers", () => {
    const f: SuppressionFile = { path: 'a.ts', added: [{ line: 1, text: '// FIXME: x' }], removed: [], removedOwn: [{ line: 1, text: '// FIXME: x' }], after: '// FIXME: x' };
    expect(detectDeferrals([f]).counts).toMatchObject({ carried: 1, reported: 0 });
  });

  // Review 1 of 3.21.0, R1-DGNEW-06: a file's own removedOwn carries are spent before the change-wide pool — spent the
  // other way, a.ts's marker took the one removed line c.ts holds, and b.ts's, which only that line carries, was new.
  it("D7c a file's own removedOwn first, then the change's removed lines: each added marker carried, none reported", () => {
    const k = '// FIXME: x';
    const files: SuppressionFile[] = [
      { path: 'a.ts', added: [{ line: 1, text: k }], removed: [], removedOwn: [{ line: 1, text: k }], after: k },
      { path: 'b.ts', added: [{ line: 1, text: k }], removed: [], after: k },
      { path: 'c.ts', added: [], removed: [{ line: 1, text: k }], after: null },
    ];
    expect(detectDeferrals(files)).toMatchObject({ findings: [], counts: { carried: 2, reported: 0 } });
  });

  it('D8 one finding a line: the first comment part holding a marker', () => {
    expect(rows('a.ts', '/* TODO a */ x(); // FIXME b')).toEqual(['a.ts:1 TODO']);
  });

  it('D9 not read: Markdown, JSON, text, an unlexed language, a fixture', () => {
    for (const [p, t] of [
      ['README.md', '- [ ] TODO: write docs'],
      ['package-lock.json', '"TODO": 1'],
      ['CHANGELOG.md', '// TODO: x'],
      ['a.swift', '// TODO: Swift is not lexed'],
      ['notes.txt', '// TODO: x'],
      ['test/fixtures/a.ts', '// TODO: x'],
      ['src/__snapshots__/a.ts', '// TODO: x'],
    ] as const) {
      expect(rows(p, t), p).toEqual([]);
    }
    expect(counts([added('test/fixtures/a.ts', '// TODO: x'), added('a.swift', '// TODO: x')]).files).toBe(0);
  });

  it('D10 the pickaxe: every line a marker reading reports or counts holds a token of DEFERRAL_ERE', () => {
    const lines = [
      '// TODO: x', '// todo: x', '/**\n * Todo: unions?\n */', '# Fixme(x)', '// XXX: x', '// xxx(x)', '// HACK x', '// hack: x', '// FIXME[PROJ-42]', '// TODO (T-7)',
    ];
    for (const text of lines) {
      const f = added('a.ts', text.replace(/^#/, '//'));
      const c = detectDeferrals([f]).counts;
      expect(c.added, text).toBe(1);
      expect(text.split('\n').some(mayHoldDeferral), text).toBe(true);
    }
    // POSIX ERE as V8 reads it: literals, bracket classes and `|` only — the one listing git makes (3.22.0: `@` and an
    // escaped backslash for the doc tags).
    expect(DEFERRAL_ERE).toMatch(/^[A-Za-z[\](:|@]*(?:\\\\[A-Za-z[\](:|@]*)*$/);
  });

  it('D11 linear on a long comment through the gutter, marker and reference readings', () => {
    const line = (n: number, unit: string): string => `// TODO(${unit.repeat(n)}`;
    for (const unit of ['(-', '/.', 'a/', 'a-', ' \t']) {
      expectLinear(`a ${JSON.stringify(unit)} comment`, (n) => {
        detectDeferrals([added('a.ts', line(n, unit))]);
      }, 20_000);
    }
    expectLinear('a long gutter', (n) => {
      detectDeferrals([added('a.ts', `//${' */!#'.repeat(n)}x`)]);
    }, 20_000);
  });

  it('D12 dev-guardian’s own source, every line read as added: no deferral-added finding', () => {
    const SRC = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'src');
    const files = readdirSync(SRC, { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => {
        const text = readFileSync(join(e.parentPath, e.name), 'utf8');
        return added(`src/${join(e.parentPath, e.name).slice(SRC.length + 1).split(/[\\/]/).join('/')}`, text);
      });
    expect(files.length).toBeGreaterThan(300);
    expect(detectDeferrals(files).findings.map((f) => f.title)).toEqual([]);
  });

  it("D13 the message's own way-out examples, copied as printed, are still reported; their filled forms are not", () => {
    const [f] = detectDeferrals([added('a.ts', '// FIXME: x')]).findings;
    const examples = [...(f?.message ?? '').matchAll(/\bFIXME\([^()\s]+\)/g)].map((m) => m[0]);
    expect(examples).toEqual(['FIXME(#<issue>)', 'FIXME(<KEY>-<n>)', 'FIXME(T-<n>)']);
    for (const e of examples) expect(reported('a.ts', `// ${e} the rest`), e).toBe(true);
    for (const e of ['FIXME(#12)', 'FIXME(PROJ-7)', 'FIXME(T-7)']) expect(reported('a.ts', `// ${e} the rest`), e).toBe(false);
  });

  it('D14 a line git and the text disagree on (a conversion): lexed alone, never skipped', () => {
    const f: SuppressionFile = { path: 'a.ts', added: [{ line: 1, text: '// TODO: x' }], removed: [], after: 'const a = 1;\n' };
    expect(detectDeferrals([f]).findings.map((x) => x.line_start)).toEqual([1]);
  });

  it('a file whose added lines were not read (its text not read) is counted unread, never judged', () => {
    const f: SuppressionFile = { path: 'a.ts', added: [{ line: 1, text: '// TODO: x' }], removed: [], after: null };
    expect(detectDeferrals([f])).toMatchObject({ findings: [], counts: { files: 1, unread: 1, added: 0 } });
  });

  // 3.22.0 (DEF-7a): the doc tags PHPDoc, JSDoc and Doxygen spell the word with — `@todo`, `\todo` — at a comment's
  // start, in any case: the tag as found, lower-cased, in the title and the way out; its carry key is the word's.
  describe('D15 the @todo / \\todo doc tags', () => {
    const titles = (path: string, text: string): string[] => detectDeferrals([added(path, text)]).findings.map((f) => f.title);
    const TITLE = (at: string, tag: string): string => `${at} adds a ${tag} comment that names no issue or task`;

    it('a tag at a comment start is reported, the tag in the title (PHPDoc, a line comment, Doxygen, capitals)', () => {
      expect(titles('a.php', '<?php\n/**\n * @todo Find a better way to match the first inner block.\n */')).toEqual([TITLE('a.php:3', '@todo')]);
      expect(titles('a.js', '// @todo Remove after removing support for Node 21')).toEqual([TITLE('a.js:1', '@todo')]);
      expect(titles('a.cpp', `/** ${BS}todo Track whether the cache is warm */`)).toEqual([TITLE('a.cpp:1', `${BS}todo`)]);
      expect(titles('a.ts', '/**\n * @TODO fix\n */')).toEqual([TITLE('a.ts:2', '@todo')]);
      const [f] = detectDeferrals([added('a.js', '// @todo x')]).findings;
      expect(f?.message).toContain('(@todo). Do it now');
      expect(f?.message).toContain('right after the word: @todo(#<issue>), @todo(<KEY>-<n>) or @todo(T-<n>)');
    });

    it('a tag naming what tracks it is counted, not reported', () => {
      for (const t of ['/**\n * @todo (#123) Support the class name\n */', '// @todo(T-4) the empty input', `/** ${BS}todo [PROJ-7] x */`]) {
        expect(titles('a.php', t), t).toEqual([]);
        expect(counts([added('a.php', t)]), t).toMatchObject({ added: 1, referenced: 1, reported: 0 });
      }
    });

    // Still-pass (3.21.1 passes it too): the tag's lookahead (mutant D7A-3).
    it('not a marker: a longer word, a tag inside a line, a string', () => {
      for (const [p, t] of [
        ['a.php', '/**\n * @todos are listed below\n */'],
        ['a.js', '// see dev@todo.example'],
        ['a.php', "$s = '@todo x';"],
        ['a.js', '// {@todo x}'],
        ['a.cpp', `// ${BS}todolist`],
      ] as const) {
        expect(titles(p, t), t).toEqual([]);
      }
    });

    it('a removed tag of the same text carries one added tag, and a word rewritten as its tag carries', () => {
      // The added line in a docblock (line 2), the removed one read alone: a star-led line is read whole as a comment.
      const moved = (removed: string, addedLine: string): ReturnType<typeof detectDeferrals>['counts'] =>
        detectDeferrals([{ path: 'a.php', added: [{ line: 2, text: addedLine }], removed: [{ line: 1, text: removed }], after: `/**\n${addedLine}\n */` }]).counts;
      expect(moved(' * @todo X', '   * @todo X')).toMatchObject({ added: 0, carried: 1, reported: 0 });
      expect(moved('// TODO X', ' * @todo X')).toMatchObject({ added: 0, carried: 1, reported: 0 });
      expect(moved(' * @todo X', ' * @todo Y')).toMatchObject({ carried: 0, reported: 1 });
    });

    it('the pickaxe holds a token for each tag (DEFERRAL_ERE, as V8 reads it)', () => {
      for (const t of ['@todo Find', `${BS}todo Find`, '@TODO fix', `${BS}ToDo x`]) expect(mayHoldDeferral(t), t).toBe(true);
      expect(mayHoldDeferral('dev at todo dot example')).toBe(false);
    });
  });
});
