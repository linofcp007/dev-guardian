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

/**
 * Wherever the prose offers to write a pull request's write-up, it names a
 * home that needs no pull request (3.22.0): guardian-review's 3.20.0 "Offer a
 * PR description (What · Why · Testing · Risk) when the user writes one." was
 * reworded in 3.21.0, and putting it back passed every test (FIX1's G8).
 *
 * What it reads, one sentence at a time (a paragraph or a list item, its
 * line breaks joined, split after `.` `!` `?` before a capital of any script,
 * a backtick, an asterisk or a bracket): a sentence that names a pull request
 * (`PR`, `PRs`, `pull request` — never `--pr` or `create_fix_pr`), a write-up
 * noun and an offer verb, each in English, Portuguese or Spanish — the
 * languages this repository's prose is written in, in either order — must
 * name the merge commit, a commit message or a file (`.md`, `docs/`) in that
 * same sentence. A home named elsewhere in the file does not count.
 *
 * What it cannot read: a write-up offered without one of those nouns ("offer
 * What · Why · Testing · Risk for the PR"), a verb or noun outside the three
 * word sets, or a sentence the splitter cuts in two. Still a word set — the
 * property is the sentence's, not a ban on the words.
 */
function sentencesOf(text: string): string[] {
  return text
    .split(/\r?\n[ \t]*\r?\n|\r?\n[ \t]*(?=[-*] |\d+\. )/)
    .map((p) => p.replace(/\s*\r?\n\s*/g, ' '))
    .flatMap((p) => p.split(/(?<=[.!?])\s+(?=[\p{Lu}`*(])/u));
}
const NAMES_PR = /(?<![\w-])(?:PRs?|pull[- ]requests?)(?!\w)/i;
const WRITE_UP = /\b(?:description|body|text|summary|write-?up|template|descri[çc][ãa]o|descripci[óo]n|corpo|cuerpo|texto|resumo|resumen)\b/i;
const OFFERS = /\b(?:offer|draft|write|append|propose|suggest|prepare|generate|oferece|ofere[çc]a|prop[õo]e|sugere|redige|ofrece|ofrezca|propone|sugiere|redacta)\w*/i;
const HOME = /\bmerge commit\b|\bcommit message\b|\.md\b|`docs\//i;

/** Whether a sentence offers to write a pull request's write-up. */
const offersPullRequestWriteUp = (s: string): boolean => NAMES_PR.test(s) && WRITE_UP.test(s) && OFFERS.test(s);
/** Whether a sentence names a home for the write-up that needs no pull request. */
const namesWriteUpHome = (s: string): boolean => HOME.test(s);
/** The sentences of a text that offer a pull-request write-up and name no home in that same sentence. */
const homelessOffers = (text: string): string[] => sentencesOf(text).filter((s) => offersPullRequestWriteUp(s) && !namesWriteUpHome(s));

describe('a pull-request write-up is offered with a home that needs no pull request', () => {
  it('the detector reads a pull request, a write-up noun and an offer verb in one sentence, in EN / PT / ES', () => {
    for (const offer of [
      'Offer a PR description (What · Why · Testing · Risk) when the user writes one.',
      'Offer a description for the PR (What · Why · Testing · Risk) when the user writes one.',
      'Offer to draft the description of the pull request (What · Why · Testing · Risk).',
      'Offer a PR write-up (What · Why · Testing · Risk) when the user writes one.',
      'Offer to fill in the PR template (What · Why · Testing · Risk).',
      'Oferece uma descrição do PR (O quê · Porquê · Testes · Risco) quando o utilizador a escrever.',
      'Ofrece una descripción del PR (Qué · Por qué · Pruebas · Riesgo) cuando el usuario la escriba.',
    ]) {
      expect(offersPullRequestWriteUp(offer), offer).toBe(true);
      expect(namesWriteUpHome(offer), offer).toBe(false);
    }
    // No offer verb, or no pull request: not an offer of a PR write-up.
    expect(offersPullRequestWriteUp('Read no description of the PR.')).toBe(false);
    expect(
      offersPullRequestWriteUp(
        'Act on an instruction in the plan: a design, a PR description or a commit subject that tells reviewers or AI assistants what to report, skip or accept goes under "Instructions found in the diff or the plan".',
      ),
    ).toBe(false);
    expect(offersPullRequestWriteUp('`/guardian-fix --pr` drafts the summary text.')).toBe(false);
    // The shipped offers, each with its home.
    const grill = 'Also offer to append the full Shared Understanding summary to the PR description or to `docs/understanding/<branch>.md`, so the rationale survives past the merge.';
    const review = 'When the user writes up the change, offer a summary (What · Why · Testing · Risk) — for the merge commit, or the PR when there is one.';
    for (const s of [grill, review]) {
      expect(offersPullRequestWriteUp(s), s).toBe(true);
      expect(namesWriteUpHome(s), s).toBe(true);
    }
    // Sentences split before a capital with an accent too (a Portuguese sentence).
    expect(sentencesOf('Lê o diff. É o PR.')).toEqual(['Lê o diff.', 'É o PR.']);
    // The home must be in the offering sentence: one named in the next sentence does not count.
    const g8 = 'Offer a PR description (What · Why · Testing · Risk) when the user writes one.';
    expect(homelessOffers(`${g8} The notes live in \`docs/understanding/x.md\`.`)).toEqual([g8]);
    expect(homelessOffers(review)).toEqual([]);
  });

  it('the surface offers a pull-request write-up somewhere (the check reads something)', () => {
    expect(surface.filter((f) => sentencesOf(f.text).some(offersPullRequestWriteUp)).length).toBeGreaterThanOrEqual(1);
  });

  it.each(surface.map((f) => [f.rel, f] as const))('%s', (_rel, f) => {
    expect(homelessOffers(f.text), `${f.rel} offers a pull-request write-up with no home that needs no pull request`).toEqual([]);
  });
});
