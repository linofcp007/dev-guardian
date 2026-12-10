import { describe, expect, it } from 'vitest';
import { assignIdentities } from '../../../src/fingerprint/findingIdentity.js';
import { dedupeFindings, findingMergeKey } from '../../../src/runners/findingMerge.js';
import { makeFinding } from '../../../src/runners/scannerParsers/index.js';
import { detectSuppressions } from '../../../src/testintegrity/suppressions.js';

const f = (file: string, line: number) =>
  makeFinding({ tool: 't', rule_id: 'r', severity: 'high', category: 'security', title: 'x', file_path: file, line_start: line });

describe('dedupeFindings', () => {
  it('keeps the first of each finding and the order of the rest', () => {
    const a = f('a.ts', 1);
    const b = f('b.ts', 2);
    expect(dedupeFindings([a, b, { ...a }, b]).map(findingMergeKey)).toEqual([
      findingMergeKey(a),
      findingMergeKey(b),
    ]);
  });
});

const SEM = ['no', 'semgrep'].join('');
const NOSEC = ['no', 'sec'].join('');
const ALLOW = ['gitleaks', 'allow'].join(':');
const ESLINT = ['eslint', 'disable'].join('-');
const of = (path: string, line: string) => detectSuppressions([{ path, added: [{ line: 1, text: line }], removed: [], after: `${line}\n` }]).findings;
const kinds = (fs: readonly { subcategory?: string; severity: string }[]) => fs.map((f) => `${f.subcategory ?? ''} ${f.severity}`);

describe('dedupeFindings: several kinds of suppression at one place (3.24.0)', () => {
  it('three scanners\' bare directives on one line: one finding each, the first with the fingerprint it had, each with an identity of its own', () => {
    const all = of('src/a.py', `x = f()  # ${NOSEC} # ${SEM} # ${ALLOW}`);
    const kept = dedupeFindings(all);
    expect(kinds(kept)).toEqual(['suppression:bandit-nosec medium', 'suppression:nosemgrep medium', 'suppression:gitleaks-allow medium']);
    expect(new Set(all.map((f) => f.fingerprint)).size).toBe(1);
    expect(kept[0]?.fingerprint).toBe(all[0]?.fingerprint);
    expect(new Set(kept.map((f) => f.fingerprint)).size).toBe(3);
    const read = { projectPath: 'C:/p', readSource: () => null };
    const ids = (fs: Parameters<typeof assignIdentities>[0]) => assignIdentities(fs, read).map((f) => f.identity);
    expect(new Set(ids(kept)).size).toBe(3);
    expect(ids(kept)).toEqual(ids(all));
    // Again over its own result, and over the pass's twice: the same three.
    expect(dedupeFindings(kept)).toEqual(kept);
    expect(dedupeFindings([...all, ...all])).toEqual(kept);
  });
  it('a low first on a line never stands for the medium after it', () => {
    expect(kinds(dedupeFindings(of('src/a.js', `/* ${ESLINT}-line */ /* ${ESLINT} */`)))).toEqual(['suppression:eslint-disable-line low', 'suppression:eslint-disable medium']);
  });
  it('what two scanners\' reasoned directives on one line hide is two findings; the same two kinds on another line or in another file are findings of their own', () => {
    const hidden = (file: string, line: number) =>
      ['bandit-nosec', 'nosemgrep'].map((k) =>
        makeFinding({ tool: 'guardian-suppressions', rule_id: 'suppressed-finding-added', severity: 'medium', category: 'quality', title: 'suppressed-finding-added', file_path: file, line_start: line, line_end: line, subcategory: `suppression:hidden-${k}` }),
      );
    const all = [...hidden('src/a.py', 1), ...hidden('src/a.py', 2), ...hidden('src/b.py', 1)];
    const kept = dedupeFindings(all);
    expect(kept.map((x) => [x.file_path, x.line_start, x.subcategory])).toEqual(all.map((x) => [x.file_path, x.line_start, x.subcategory]));
    expect(new Set(kept.map((x) => x.fingerprint)).size).toBe(6);
  });
  it('one kind twice, and another tool\'s findings of one fingerprint: the first alone, as before', () => {
    const [one] = of('src/a.py', `x = f()  # ${SEM}`);
    expect(one && dedupeFindings([one, { ...one, title: 'again' }])).toEqual([one]);
    const t = (subcategory: string) => makeFinding({ tool: 'semgrep', rule_id: 'r', severity: 'high', category: 'security', title: 'x', file_path: 'a.ts', line_start: 1, subcategory });
    expect(dedupeFindings([t('a'), t('b')])).toEqual([t('a')]);
  });
});
