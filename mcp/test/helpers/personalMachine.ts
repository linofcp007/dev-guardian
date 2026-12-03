/**
 * A machine with invented personal values, for the surfaces' rows of the personal-data pass (3.21.0): inside an
 * isolated row (`attributeRepos.ts#inIsolatedRepo`), the home is `<row>/Users/fixture-person` (`HOME` and
 * `USERPROFILE`: what `os.homedir()` reads) and dev-guardian's data directory `<row>/data` holding the private list
 * given (`GUARDIAN_DATA_DIR`). The process's own values are put back after `fn`. Never this machine's values: the
 * pass under test reads exactly these.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { GitRow } from './attributeRepos.js';

/** The invented home's account. */
export const FIXTURE_ACCOUNT = 'fixture-person';

/** Runs `fn` with the row's invented home and data directory (the private list `list` — text, or its bytes —, or none). */
export async function withPersonalMachine<T>(row: GitRow, list: string | Buffer | null, fn: (home: string) => Promise<T>): Promise<T> {
  const home = join(row.root, 'Users', FIXTURE_ACCOUNT);
  const data = join(row.root, 'data');
  mkdirSync(home, { recursive: true });
  mkdirSync(data, { recursive: true });
  if (list !== null) writeFileSync(join(data, 'personal-terms.txt'), list);
  const keys = ['HOME', 'USERPROFILE', 'GUARDIAN_DATA_DIR'] as const;
  const saved = new Map(keys.map((k) => [k, process.env[k]] as const));
  process.env['HOME'] = home;
  process.env['USERPROFILE'] = home;
  process.env['GUARDIAN_DATA_DIR'] = data;
  try {
    return await fn(home);
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}
