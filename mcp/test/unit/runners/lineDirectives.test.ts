/**
 * A defect whose place the code itself gives (`runners/lineDirectives.ts`).
 *
 * The reports are the scanners' own, shortened: cppcheck 2.22.0, gosec 2.30.0
 * and 2.31.0 (golang:1.25-alpine) and the .NET 10 SDK, each over a file whose
 * line directive stands above a defect (2026-12-24).
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { resolveProjectPath } from '../../../src/platform/projectPath.js';
import { gosecIssuesIn } from '../../../src/runners/gosecRun.js';
import { lineDirectivesOf, placedBy, type DirectiveFamily } from '../../../src/runners/lineDirectives.js';
import { cppcheckParser } from '../../../src/runners/scannerParsers/cppcheck.js';
import { dotnetSarifParser } from '../../../src/runners/scannerParsers/dotnetSarif.js';
import { gosecParser } from '../../../src/runners/scannerParsers/gosec.js';
import type { Finding } from '../../../src/types.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

afterAll(cleanupTempDirs);

function project(files: Record<string, string>): string {
  const dir = resolveProjectPath(makeTempDir('line-directives-')).path;
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  return dir;
}

/** cppcheck's XML for defects at `places` (`file:line`), all in the translation unit `unit`. */
const cppcheckXml = (unit: string, places: readonly string[]): string =>
  [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<results version="2">',
    '    <cppcheck version="2.22.0"/>',
    '    <errors>',
    ...places.flatMap((p) => {
      const cut = p.lastIndexOf(':');
      return [
        `        <error id="arrayIndexOutOfBounds" severity="error" msg="Array index out of bounds." verbose="Array index out of bounds." cwe="788" file0="${unit}">`,
        `            <location file="${p.slice(0, cut)}" line="${p.slice(cut + 1)}" column="30" info="Array index out of bounds"/>`,
        '        </error>',
      ];
    }),
    '    </errors>',
    '</results>',
  ].join('\n');

/** gosec's report for G204 issues at `places` (`file:line`, absolute files). */
const gosecJson = (places: readonly string[]): string =>
  JSON.stringify({
    'Golang errors': {},
    Issues: places.map((p) => {
      const cut = p.lastIndexOf(':');
      return {
        severity: 'MEDIUM',
        confidence: 'HIGH',
        cwe: { id: '78', url: '' },
        rule_id: 'G204',
        details: 'Subprocess launched with variable',
        file: p.slice(0, cut),
        code: '2: \n3: import (\n',
        line: p.slice(cut + 1),
        column: '9',
        nosec: false,
        suppressions: null,
      };
    }),
    Stats: { files: 2, lines: 23, nosec: 0, found: places.length },
    GosecVersion: '2.31.0',
  });

const at = (fs: readonly Finding[]): string[] => fs.map((f) => `${f.file_path ?? ''}${f.line_start === undefined ? '' : `:${String(f.line_start)}`}`);

function cppcheck(files: Record<string, string>, unit: string, places: readonly string[], scanned = Object.keys(files)): Finding[] {
  const dir = project(files);
  return placedBy(cppcheckParser, lineDirectivesOf(dir, scanned, 'c')).parse(cppcheckXml(unit, places), { project_path: dir }).findings;
}

const DEFECT = 'int f(void) { int a[2]; a[5] = 1; return a[0]; }\n';

describe('cppcheck: a #line names the place', () => {
  it('no directive in the scan: every finding as it was, one outside the project dropped', () => {
    const files = { 'a.c': `#include "h.h"\n// issue #12, see #line 3 "x.c"\n${DEFECT}`, 'h.h': '#define X 3\n# /* "x.c" */ define Y 4\n#if 0\n#endif\n' };
    const found = cppcheck(files, 'a.c', ['a.c:3', '/usr/include/stdio.h:4', '../up.c:1']);
    expect(at(found)).toEqual(['a.c:3']);
    const plain = cppcheckParser.parse(cppcheckXml('a.c', ['a.c:3']), {}).findings;
    expect(found[0]?.fingerprint).toBe(plain[0]?.fingerprint);
  });

  it('a place outside the project is reported at the file that holds the directive, never dropped', () => {
    const found = cppcheck({ 'src/a.c': `#line 1 "/etc/passwd"\n${DEFECT}` }, 'src/a.c', ['/etc/passwd:1']);
    expect(at(found)).toEqual(['src/a.c']);
    expect(found[0]?.message).toContain('/etc/passwd:1');
    expect(found[0]?.severity).toBe('high');
  });

  // Each form cppcheck 2.22.0 honoured, and what it then called the file.
  it.each([
    ['#line 3 "other.c"', 'other.c:3'],
    ['# 7 "sys.h" 3', 'sys.h:7'],
    ['  #  line 3 "other.c"', 'other.c:3'],
    ['/* x */ # /* y */ line 6 "comment.c"', 'comment.c:6'],
    ['#li\\\nne 5 "splice.c"', 'splice.c:5'],
    ['#line 8 "sub/../esc\\x41.c"', 'esc/x41.c:8'],
    ['#line 9 "c:\\\\win\\\\x.c"', 'c:/win/x.c:9'],
    ['#line 12 "a" "b.c"', 'a:12'],
    ['#line 0x10 "hex.c"', 'hex.c:0'],
    ['#line 2 "../a.c"', '../a.c:2'],
    ['#file "pushed.c"', 'pushed.c:1'],
    ['char *s = "/*";\n/* x */ # line 3 "f.c"', 'f.c:3'],
    ['# /*\n*/ line 3 "far.c"', 'far.c:3'],
  ])('%s', (directive, claimed) => {
    const found = cppcheck({ 'src/a.c': `${directive}\n${DEFECT}` }, 'src/a.c', [claimed]);
    expect(at(found)).toEqual(['src/a.c']);
  });

  it("a header's directive is read too, its name from the header's folder or as written", () => {
    const files = { 'src/t.c': '#include "../inc/h.h"\n', 'inc/h.h': `#line 2 "gen/x.y"\n${DEFECT}` };
    expect(at(cppcheck(files, 'src/t.c', ['gen/x.y:2']))).toEqual(['inc/h.h']);
    expect(at(cppcheck(files, 'src/t.c', ['inc/gen/x.y:2']))).toEqual(['inc/h.h']);
  });

  it('the name of another file of the scan: reported at both, since either may hold it', () => {
    const files = { 'a.c': `#line 1 "b.c"\n${DEFECT}`, 'b.c': DEFECT, 'c.c': DEFECT };
    expect(at(cppcheck(files, 'a.c', ['b.c:1', 'c.c:1']))).toEqual(['b.c:1', 'a.c', 'c.c:1']);
  });

  it("only the lines the directive reaches: another file's own findings stay theirs alone", () => {
    const files = { 'a.c': `#line 100 "b.c"\n${DEFECT}`, 'b.c': DEFECT };
    expect(at(cppcheck(files, 'a.c', ['b.c:7', 'b.c:98', 'b.c:100', 'b.c:103', 'b.c:104']))).toEqual(['b.c:7', 'b.c:98', 'b.c:100', 'a.c', 'b.c:103', 'a.c', 'b.c:104']);
    // A number cppcheck reads another way (a longer one as -1, one with a letter up to it) reaches any line.
    for (const n of ['4294967303', '0x10', '1u']) {
      expect(at(cppcheck({ 'a.c': `#line ${n} "b.c"\n${DEFECT}`, 'b.c': DEFECT }, 'a.c', ['b.c:7']))).toEqual(['b.c:7', 'a.c']);
    }
  });

  it('a place outside the project that no name read here gives, and a name in another case', () => {
    expect(at(cppcheck({ 'a.c': `#define F "/etc/passwd"\n#line 1 F\n${DEFECT}` }, 'a.c', ['/etc/passwd:1', 'gone.c:1']))).toEqual(['a.c', 'gone.c:1']);
    expect(at(cppcheck({ 'a.c': `#line 1 "B.c"\n${DEFECT}`, 'b.c': DEFECT }, 'a.c', ['b.c:1']))).toEqual(['b.c:1', 'a.c']);
  });

  it('two defects given one place are two findings; so are two given one line of their own file', () => {
    const moved = cppcheck({ 'a.c': `#line 1 "/x"\n${DEFECT}` }, 'a.c', ['/x:1', '/x:1']);
    expect(new Set(moved.map((f) => f.fingerprint)).size).toBe(2);
    const own = cppcheck({ 'a.c': `${DEFECT}#line 1\n${DEFECT}` }, 'a.c', ['a.c:1', 'a.c:1']);
    expect(at(own)).toEqual(['a.c:1', 'a.c:1']);
    expect(new Set(own.map((f) => f.fingerprint)).size).toBe(2);
  });
});

describe('gosec: a //line names the place', () => {
  const A = 'package app\n\nfunc A(n string) error {\n';

  it('2.31.0: another file, one outside the project and one that is not there, all at the file that says so', () => {
    const dir = project({
      'app/a.go': `${A}//line ../other/o.go:3\n\treturn x(n)\n}\n//line /etc/passwd:1\nvar b = x("")\nvar c = /*line zz.pb.go:7:1*/ x("")\n`,
      'other/o.go': 'package other\n',
    });
    const directives = lineDirectivesOf(dir, ['app/a.go'], 'go');
    const raw = gosecJson([`${dir}/other/o.go:3`, '/etc/passwd:1', `${dir}/app/zz.pb.go:7`, `${dir}/other/p.go:9`]);
    // review_pr: `other/p.go` is a file of the package nobody changed; the other three are the change's.
    const theirs = gosecIssuesIn(raw, dir, (f, line) => f === 'app/a.go' || (directives?.holderOf(f, line) ?? null) !== null);
    const found = placedBy(gosecParser, directives).parse(theirs, { project_path: dir }).findings;
    expect(at(found)).toEqual(['app/a.go', 'app/a.go', 'app/a.go']);
    expect(new Set(found.map((f) => f.fingerprint)).size).toBe(3);
    // A whole scan holds other/o.go as well: its own place stays beside.
    const whole = placedBy(gosecParser, lineDirectivesOf(dir, ['app/a.go', 'other/o.go'], 'go')).parse(raw, { project_path: dir }).findings;
    expect(at(whole)).toEqual(['other/o.go:3', 'app/a.go', 'app/a.go', 'app/a.go', 'other/p.go:9']);
  });

  it('2.30.0: the right file, the line the directive says', () => {
    const dir = project({ 'app/a.go': `${A}//line ../other/o.go:3\n\treturn x(n)\n}\n` });
    const found = placedBy(gosecParser, lineDirectivesOf(dir, ['app/a.go'], 'go')).parse(gosecJson([`${dir}/app/a.go:3`]), { project_path: dir }).findings;
    expect(at(found)).toEqual(['app/a.go:3']);
  });

  it('a directive after an opener in a string, and one with no closer', () => {
    const dir = project({ 'a.go': 'package a\nvar s = "/*line "; var c = /*line far.go:7*/ x("")\n', 'b.go': 'package b\n/*line open.go:3' });
    const d = lineDirectivesOf(dir, ['a.go', 'b.go'], 'go');
    expect([d?.holderOf('far.go', 7), d?.holderOf('open.go', 3), d?.holderOf('a.go', 1)]).toEqual(['a.go', 'b.go', null]);
  });

  it('`// line` with a blank, or not at the start of its line, is a comment', () => {
    const dir = project({ 'a.go': 'package a\n// line x.go:3\n\t//line x.go:3\n' });
    expect(lineDirectivesOf(dir, ['a.go'], 'go')).toBeNull();
  });
});

describe('.NET: a #line names the place', () => {
  const sarif = (places: readonly string[]): string =>
    JSON.stringify({
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'csc', rules: [{ id: 'CA5351', properties: { category: 'Security' } }] } },
          results: places.map((p) => ({
            ruleId: 'CA5351',
            level: 'warning',
            message: { text: 'Broken hash' },
            locations: [{ physicalLocation: { artifactLocation: { uri: p.slice(0, p.lastIndexOf(':')) }, region: { startLine: Number(p.slice(p.lastIndexOf(':') + 1)) } } }],
          })),
        },
      ],
    });
  it.each([
    ['A.cs', '#line 3 "Other.cs"', 'Other.cs:3'],
    ['A.cs', '#line (1, 1) - (5, 60) 10 "partial.razor"', 'partial.razor:1'],
    ['A.vb', '#ExternalSource("page.aspx", 3)', 'page.aspx:3'],
    ['A.fs', '# 3 "lexer.fsl"', 'lexer.fsl:3'],
  ])('%s: %s', (file, directive, claimed) => {
    const dir = project({ [file]: `${directive}\nx\n` });
    const found = placedBy(dotnetSarifParser, lineDirectivesOf(dir, [file], 'dotnet')).parse([sarif([claimed])], { project_path: dir }).findings;
    expect(at(found)).toEqual([file]);
  });

  it('a page whose generated code is not a file of the scan keeps its place', () => {
    const dir = project({ 'A.cs': '#line hidden\nx\n', 'Index.cshtml': 'x\n' });
    const found = placedBy(dotnetSarifParser, lineDirectivesOf(dir, ['A.cs'], 'dotnet')).parse([sarif(['Index.cshtml:4'])], { project_path: dir }).findings;
    expect(at(found)).toEqual(['Index.cshtml:4']);
  });
});

describe('reading the sources', () => {
  it('a file that is not there is passed over; an empty scan has no directive', () => {
    const dir = project({ 'a.c': DEFECT });
    for (const [files, family] of [[['a.c', 'gone.c'], 'c'], [[], 'go'], [['a.c'], 'dotnet']] as Array<[string[], DirectiveFamily]>) {
      expect(lineDirectivesOf(dir, files, family)).toBeNull();
    }
  });

  it('a line written to make the reading slow is read in time, and names every file', () => {
    const n = 300_000;
    const dir = project({
      'a.c': '*/#'.repeat(n),
      'b.c': `#${' '.repeat(n)}`.repeat(2),
      'c.c': `${'/*'.repeat(n)}\n#line 3 "x.c"\n`,
      'a.go': `package a\n${'/*line '.repeat(n)}*/ ${':1'.repeat(n)}`,
    });
    const started = performance.now();
    expect(lineDirectivesOf(dir, ['a.c'], 'c')?.holderOf('any.c', 1)).toBe('a.c');
    expect(lineDirectivesOf(dir, ['b.c'], 'c')?.holderOf('any.c', 1)).toBe('b.c');
    expect(lineDirectivesOf(dir, ['c.c'], 'c')?.holderOf('x.c', 3)).toBe('c.c');
    lineDirectivesOf(dir, ['a.go'], 'go');
    // Linear: well under a second. Quadratic over 300,000 repeats would take minutes.
    expect(performance.now() - started).toBeLessThan(15_000);
  });
});
