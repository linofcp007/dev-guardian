/**
 * The scanner configuration a change edits (3.21.0, HD-4): a diff cannot gate itself.
 *
 * A diff gate — `scan --diff-base` (dev-spec-driven's finish), the CI gate under a ref, `review_pr`, a diff-scoped
 * `scan_sast` — reads the project's configuration files from the tree it scans. One the change adds, edits or deletes
 * decides what its own gate accepts or excludes: a `.semgrepignore` line, a `.gitleaksignore` fingerprint, a
 * `.trivyignore` id, a rule taken out of `.semgrep.yml`. Each such file is a `guardian-suppressions` finding
 * `scanner-config-changed`, medium, keyed on its path — named, never undone (no scanner flag reads most of them from
 * elsewhere; CI's `--reset-exclusions-from` is the hard form).
 *
 * Which files: every one `ci/refConfig.ts#configChanges` names against the change's merge base (the diff passes' one
 * resolver, `runners/git.ts#mergeBase`), whose reader RAN in this gate — a run of that name in `tools_run` that was not
 * skipped, or a reader every gate has (`ALWAYS_RUNS`: git, dev-guardian itself) — a property of the run, never a list
 * of files: a JavaScript project's `.editorconfig` (the .NET analyzers') is nothing when no .NET step ran. Under
 * `--rules-ref`, only the files the gate still read from the tree (`applied: 'tree'`); without a ref, every one.
 * No exemption: a file another mechanism restores is still named.
 */

import { GUARDIAN_IGNORE_FILE } from '../platform/guardianIgnore.js';
import { makeFinding } from '../runners/scannerParsers/index.js';
import { mergeBase, showPrefix } from '../runners/git.js';
import { SUPPRESSIONS_TOOL } from '../testintegrity/suppressions.js';
import type { Finding, ToolRun } from '../types.js';
import { ALWAYS_RUNS, configChanges, type ConfigChange, type RefConfigCopy } from './refConfig.js';

const SCANNER_CONFIG_CHANGED = 'scanner-config-changed';

/**
 * Whether `f` is this check's finding on `.guardianignore` itself — its name in any case, as the check names it
 * (review 1 of 3.22.0): the gates' `.guardianignore` filters keep it, so a list that lists itself never hides its own
 * edit. Every other finding of the check stays under the list (a vendored folder's `.gitattributes`).
 */
export function namesTheIgnoreList(f: Finding): boolean {
  return f.tool === SUPPRESSIONS_TOOL && f.rule_id === SCANNER_CONFIG_CHANGED && (f.file_path ?? '').toLowerCase() === GUARDIAN_IGNORE_FILE;
}

/** Whether a reader of a configuration file ran in this gate: a run by its name (or `<name>:<kind>`) not skipped. */
function readerRan(toolsRun: readonly ToolRun[], runner: string): boolean {
  if (ALWAYS_RUNS.has(runner)) return true;
  return toolsRun.some((t) => t.status !== 'skipped' && (t.name === runner || t.name.startsWith(`${runner}:`)));
}

/** One finding per changed file a reader that ran read from the tree. */
function configChangedFindings(changes: readonly ConfigChange[], toolsRun: readonly ToolRun[], mergeBaseCommit: string): Finding[] {
  const out: Finding[] = [];
  for (const c of changes) {
    if (c.applied !== 'tree') continue;
    if (!c.runners.some((r) => readerRan(toolsRun, r))) continue;
    const verb = c.change === 'modified' ? 'changed' : c.change;
    const readers = c.read_by.join(', ');
    out.push(
      makeFinding({
        tool: SUPPRESSIONS_TOOL,
        rule_id: SCANNER_CONFIG_CHANGED,
        severity: 'medium',
        category: 'quality',
        subcategory: 'suppression:config',
        title: `${c.path} is ${verb} by this change, and this gate read it from the tree (${readers})`,
        message:
          `${c.path} is ${verb} by this change and ${readers} read it from the tree: what it accepts or excludes was not ` +
          `judged as the merge base (${mergeBaseCommit.slice(0, 12)}) would — review it.`,
        file_path: c.path,
      }),
    );
  }
  return out;
}

/**
 * HD-4 for one gate: the merge base of `base` and `head` (HEAD when absent) — the diff passes' own call —, the
 * configuration files the change edits against it ({@link configChanges}), and their findings. Nothing without a merge
 * base (the diff passes say so). `note`: why the files could not be compared — said, the findings then none.
 */
export async function scannerConfigChanges(
  projectPath: string,
  input: {
    base: string;
    head?: string;
    against: 'worktree' | 'index' | { commit: string };
    refApplied: boolean;
    fromRef?: Pick<RefConfigCopy, 'copied' | 'absent'>;
  },
  toolsRun: readonly ToolRun[],
): Promise<{ findings: Finding[]; note: string | null }> {
  const from = await mergeBase(projectPath, input.base, input.head ?? 'HEAD');
  if (from === null) return { findings: [], note: null };
  try {
    const prefix = await showPrefix(projectPath);
    const at = { ref: `the merge base (${from.slice(0, 12)})`, commit: from, prefix };
    const changes = await configChanges(projectPath, at, input.fromRef ?? { copied: [], absent: [] }, { refApplied: input.refApplied, against: input.against });
    return { findings: configChangedFindings(changes, toolsRun, from), note: null };
  } catch (e) {
    return { findings: [], note: `the scanner configuration files this change edits could not be compared with the merge base (${e instanceof Error ? e.message : String(e)}): none was named` };
  }
}
