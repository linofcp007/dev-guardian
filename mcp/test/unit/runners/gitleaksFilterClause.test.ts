/**
 * `runners/gitleaksScan.ts#noteFiltersNotRun` (3.19.0): the working-tree
 * pass's clause naming the filters of the repository's own configuration the
 * listing ran nothing for (`runners/git.ts#TrackedChanges.filtersNotRun`) —
 * each of a driver's three command keys names it, a submodule's never does
 * (its drivers are not the listing's), and nothing else is named. The
 * listing itself, on real git: `gitUncommittedFiles.test.ts`; the clause end
 * to end: `scanSecretsGitleaks.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { GITLEAKS_WORKING_TREE, noteFiltersNotRun, type GitleaksScanResult } from '../../../src/runners/gitleaksScan.js';

/** The pass's reason after the clause for `keys`, on a pass whose reason was `before`. */
function reasonAfter(keys: readonly string[], before = 'scanned 3 file(s)'): string | undefined {
  const result: GitleaksScanResult = {
    tools_run: [{ name: GITLEAKS_WORKING_TREE, status: 'ok', reason: before }],
    missing_tools: [],
    parser_inputs: [],
    cancelled: false,
  };
  noteFiltersNotRun(result, keys);
  return result.tools_run[0]?.reason;
}

describe('noteFiltersNotRun: the filters the listing did not run, each named exactly', () => {
  it('a driver known by its process key alone, or its smudge key alone, is named', () => {
    expect(reasonAfter(['filter.p.process'])).toBe(
      "scanned 3 file(s); the repository's own filter `p` was not run: the files it transforms are read as on disk",
    );
    expect(reasonAfter(['filter.s.smudge'])).toBe(
      "scanned 3 file(s); the repository's own filter `s` was not run: the files it transforms are read as on disk",
    );
  });

  it("a submodule's filter key is never named, nor any command key that is not a filter's", () => {
    expect(reasonAfter(['filter.m.clean (submodule lib)', 'diff.tv.textconv', 'core.fsmonitor'])).toBe('scanned 3 file(s)');
  });

  it("several drivers: one clause, each once; nothing when there is none", () => {
    expect(reasonAfter(['filter.a.clean', 'filter.a.smudge', 'filter.b.process'])).toBe(
      "scanned 3 file(s); the repository's own filters `a`, `b` were not run: the files they transform are read as on disk",
    );
    expect(reasonAfter([])).toBe('scanned 3 file(s)');
  });
});
