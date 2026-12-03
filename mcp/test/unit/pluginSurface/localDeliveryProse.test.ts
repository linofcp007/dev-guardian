/**
 * Wherever the prose offers `create_fix_pr`'s pull-request delivery, it
 * offers the local one too (LB-7). A model follows the delivery it reads, and
 * a user whose rule is "no pull requests" — some users' own instruction for
 * every project — needs the other way named where the first one is: the
 * local branch (`local_branch: true`, `/guardian-fix --branch`) that commits
 * the verified fix and pushes nothing.
 *
 * A property, not a word ban: dev-guardian documents pull requests for the
 * users who have them, and this does not forbid that. A file names the PR
 * delivery when a paragraph that names `create_fix_pr` also passes
 * `apply: true`, or when it gives `--pr --apply` / `--pr [--apply]` (the
 * command's and the READMEs' spellings) or a bare `/guardian-fix --pr` (the
 * skills' 3.20.0 spelling, review 1 of 3.21.0). Such a file must name
 * `local_branch` or `--branch`.
 *
 * The surface: every skill, reference and command file, the three READMEs
 * and the rendered rules (`host-rules/*`, generated from the template).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { allDocs, REPO_ROOT } from './pluginDocs.js';

/** Whether a text offers the pull-request delivery of `create_fix_pr`. */
function namesPullRequestDelivery(text: string): boolean {
  if (/--pr\s+(?:\[--apply\]|--apply\b)/.test(text) || /\/guardian-fix\s+--pr\b/.test(text)) return true;
  return text.split(/\r?\n[ \t]*\r?\n/).some((paragraph) => /\bcreate_fix_pr\b/.test(paragraph) && /\bapply:\s*true\b/.test(paragraph));
}

/**
 * Whether a text names the local delivery: `local_branch`, `/guardian-fix
 * --branch`, or a line that lists `--branch` beside `--pr` (a mode table's
 * row). A bare `--branch` is not enough: `/guardian-scan --branch` is a
 * scan scope of another command.
 */
function namesLocalDelivery(text: string): boolean {
  if (/\blocal_branch\b/.test(text) || /\/guardian-fix\s+--branch\b/.test(text)) return true;
  return text.split(/\r?\n/).some((line) => /--branch\b/.test(line) && /--pr\b/.test(line));
}

const surface: Array<{ rel: string; text: string }> = [
  ...allDocs().map((d) => ({ rel: d.rel, text: d.text })),
  ...['README.md', 'README.pt-PT.md', 'README.es.md'].map((rel) => ({ rel, text: readFileSync(resolve(REPO_ROOT, rel), 'utf8') })),
  ...readdirSync(resolve(REPO_ROOT, 'host-rules'))
    .sort()
    .map((f) => ({ rel: `host-rules/${f}`, text: readFileSync(join(REPO_ROOT, 'host-rules', f), 'utf8') })),
];

describe('the local delivery is offered wherever the pull-request delivery is', () => {
  it('the detector reads both spellings, and only in a create_fix_pr paragraph for apply: true', () => {
    expect(namesPullRequestDelivery('| `--pr`, `--pr --apply` | as pull requests |')).toBe(true);
    expect(namesPullRequestDelivery('| `/guardian-fix` | hint, `--pr [--apply]`, `--verify` |')).toBe(true);
    expect(namesPullRequestDelivery('Then `create_fix_pr { project_path: "<p>", apply: true }` opens it.')).toBe(true);
    expect(namesPullRequestDelivery('- `create_fix_pr` defaults to a dry run;\n  `apply: true` opens pull requests.')).toBe(true);
    // Another tool's apply, and create_fix_pr in another paragraph: not the PR delivery.
    expect(namesPullRequestDelivery('`init_project { apply: true }` installs them.\n\n`create_fix_pr` runs a dry run.')).toBe(false);
    // The bare command is the PR delivery too (3.20.0's guardian-security, -bugfix and -init said only that).
    expect(namesPullRequestDelivery('`/guardian-fix --pr` is for dependency bumps.')).toBe(true);
    expect(namesLocalDelivery('commit it with `local_branch: true`')).toBe(true);
    expect(namesLocalDelivery('`/guardian-fix --branch`')).toBe(true);
    expect(namesLocalDelivery('| `/guardian-fix` | hint, `--branch`, `--pr [--apply]` |')).toBe(true);
    // Another command's flag of the same spelling.
    expect(namesLocalDelivery('| `/guardian-scan` | `--staged`, `--branch`, `--since` |\n| `/guardian-fix` | `--pr [--apply]` |')).toBe(false);
  });

  it('the surface offers the pull-request delivery in several files (the check reads something)', () => {
    expect(surface.filter((f) => namesPullRequestDelivery(f.text)).length).toBeGreaterThanOrEqual(5);
  });

  it.each(surface.map((f) => [f.rel, f] as const))('%s', (_rel, f) => {
    if (!namesPullRequestDelivery(f.text)) return;
    expect(namesLocalDelivery(f.text), `${f.rel} offers create_fix_pr's pull request and never local_branch / --branch`).toBe(true);
  });
});
