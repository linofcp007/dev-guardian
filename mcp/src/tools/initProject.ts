/**
 * `init_project` — bootstrap a project with the dev-guardian config set.
 *
 * Steps:
 *   1. Run detect-stack to know what we're working with (or reuse the
 *      latest snapshot).
 *   2. Pick a profile-specific list of config files to install from the
 *      plugin's `configs/` directory into the project root.
 *   3. When `apply=true` (default), copy missing files, stamping provenance
 *      (`configdrift/`) so a later release can tell whether the project's
 *      copy is still the one we shipped. Files that already exist are
 *      skipped (idempotent) — with one exception that writes nothing the
 *      user owns: a file byte-identical to our baseline is adopted into the
 *      manifest, so projects that predate provenance tracking pick it up
 *      just by running init again.
 *   4. When `refresh=true`, additionally compare each config against the
 *      shipped baseline and report (or, with `apply=true`, act on) the
 *      difference. See `configdrift/refresh.ts` for why an edited file is
 *      never overwritten, under any flag.
 *   5. Run `scripts/scan/initial-scan.sh` (never under WSL: see the call
 *      site) so the response includes a
 *      first-pass summary of the project's current security state — except
 *      its own "Secrets:" line, which is replaced with one computed from
 *      `runGitleaksScan` (history AND working tree; see
 *      `computeSecretsStatusLine` below): the shell script's own
 *      `gitleaks detect` reads commits only, so an uncommitted `.env` used
 *      to read "0 findings". A pass with reduced coverage makes it partial,
 *      and no pass that ran makes it "not scanned", never "0 findings".
 *
 * ---- Why step 3 grew a provenance stamp -------------------------------
 *
 * Skipping an existing target is the right call — the user owns and edits
 * those files — but on its own it meant a fix to a shipped config never
 * reached anyone who had already run init. `configs/semgrep/base.yml`'s
 * `wp-unescaped-output` rule could not match anything at all (`pattern: echo
 * $_GET[$X]` is not valid PHP); it was fixed in b51a2dc, and every project
 * initialised before that still runs the dead rule. Nothing recorded what had
 * been copied, so nothing could notice. Now something does.
 *
 * Profiles:
 *   - minimal   → gitleaks + renovate
 *   - standard  → minimal + semgrep + pre-commit
 *   - paranoid  → standard's files, but the gitleaks and Renovate configs are
 *                  profile-specific variants (GITLEAKS_PARANOID,
 *                  RENOVATE_PARANOID below): no content-based secret
 *                  allowlist, and no automerge anywhere. Genuinely stricter,
 *                  not an alias — see the tool description for exactly what
 *                  differs.
 *
 * With pull requests off (`GUARDIAN_PULL_REQUESTS=off`, `fixpr/policy.ts`)
 * every profile installs no `renovate.json`: Renovate's job is opening pull
 * requests. It is reported in `files_skipped` (`pull_requests_off`).
 */

import { existsSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { z } from 'zod';
import type { ConfigFileSpec } from '../configdrift/refresh.js';
import {
  adoptIdenticalConfigs,
  installFile,
  refreshConfigs,
  type RefreshPlanItem,
} from '../configdrift/refresh.js';
import { hashConfigFile } from '../configdrift/hash.js';
import {
  emptyManifest,
  readManifest,
  upsertManifestEntry,
  writeManifest,
  type ConfigManifest,
} from '../configdrift/manifest.js';
import type { PluginContext } from '../context.js';
import { pullRequestsOff } from '../fixpr/policy.js';
import { configsDirFromScriptsDir } from '../platform/configsDir.js';
import { projectEntryKind } from '../platform/projectFs.js';
import { resolveVersion } from '../platform/version.js';
import { runGitleaksScan } from '../runners/gitleaksScan.js';
import { runShellScript } from '../runners/shellRunner.js';
import { ProjectPath } from '../schemas.js';
import type { StackSnapshot, ToolResult, ToolRun } from '../types.js';
import { computeCoverage } from './scanCoverage.js';
import { ensureReportDir, scannerAvailable } from './scanHelpers.js';
import { defineTool, registerToolModule, type ToolInput } from './index.js';
import { toolProjectPath } from './projectArg.js';

type Profile = 'minimal' | 'standard' | 'paranoid';

type FileProposal = ConfigFileSpec;

const GITLEAKS: FileProposal = {
  source: 'gitleaks/gitleaks.toml',
  target: '.gitleaks.toml',
  reason: 'baseline secret scan rules',
};
const GITLEAKS_PARANOID: FileProposal = {
  source: 'gitleaks/gitleaks-paranoid.toml',
  target: '.gitleaks.toml',
  reason: 'secret scan rules with no content-based allowlist (fixtures, placeholders, stopwords) — ' +
    'only generated/vendored trees stay excluded',
};
const RENOVATE: FileProposal = {
  source: 'renovate/renovate.json',
  target: 'renovate.json',
  reason: 'dependency update bot config',
};
const RENOVATE_PARANOID: FileProposal = {
  source: 'renovate/renovate-paranoid.json',
  target: 'renovate.json',
  reason: 'dependency update bot config with automerge disabled everywhere and a 7-day minimum ' +
    'release age — every update waits for a human, not just the risky ones',
};
const SEMGREP: FileProposal = {
  source: 'semgrep/base.yml',
  target: '.semgrep.yml',
  reason: 'baseline SAST rules',
};
const PRECOMMIT: FileProposal = {
  source: 'pre-commit/pre-commit-config.yaml',
  target: '.pre-commit-config.yaml',
  reason: 'pre-commit hooks',
};

const PROFILE_FILES: Record<Profile, FileProposal[]> = {
  minimal: [GITLEAKS, RENOVATE],
  standard: [GITLEAKS, RENOVATE, SEMGREP, PRECOMMIT],
  // Genuinely stricter than standard, not an alias of it — see the two
  // *_PARANOID proposals above for exactly what differs and why. Semgrep and
  // pre-commit are unchanged: their content is not profile-dependent.
  paranoid: [GITLEAKS_PARANOID, RENOVATE_PARANOID, SEMGREP, PRECOMMIT],
};

/**
 * The installed files whose job is opening pull requests — Renovate's config,
 * whichever profile's source — keyed by where they are installed. With
 * `GUARDIAN_PULL_REQUESTS=off` (`fixpr/policy.ts`) they are held back:
 * reported in `files_skipped` as `pull_requests_off`, never written,
 * refreshed or adopted, and an existing copy is left exactly as it is (it is
 * the user's file).
 */
const OPENS_PULL_REQUESTS: ReadonlySet<string> = new Set(['renovate.json']);

const inputSchema = {
  project_path: ProjectPath,
  profile: z
    .enum(['minimal', 'standard', 'paranoid'])
    .optional()
    .describe(
      'minimal (gitleaks, Renovate), standard (+ Semgrep, pre-commit) or paranoid (stricter). Default ' +
        'standard.',
    ),
  apply: z
    .boolean()
    .optional()
    .describe('When false, return only the proposed file list without writing. Default: true.'),
  refresh: z
    .boolean()
    .optional()
    .describe(
      'Compare installed configs with the current ones; writes only with apply, never over your edits.',
    ),
};

const tool = defineTool({
  name: 'init_project',
  title: "Bootstrap the project's dev-guardian configs",
  description:
    'Install the gitleaks, Renovate, Semgrep and pre-commit configs (profile minimal, standard or ' +
    'paranoid) and report a first secrets, vulnerability and SAST status. refresh compares your copies ' +
    'with the current ones: apply false only reports; apply true updates the files you never edited and ' +
    'writes <name>.new beside the others — an edited file is never overwritten.',
  inputSchema,
  handler: async (input, ctx) => handler(input, ctx),
});

registerToolModule(tool);

async function handler(
  inp: ToolInput<typeof inputSchema>,
  ctx: PluginContext,
): Promise<ToolResult<Record<string, unknown>>> {
  const projectPath = toolProjectPath(inp.project_path);
  if (typeof projectPath !== 'string') return projectPath;

  const profile: Profile = inp.profile ?? 'standard';
  const apply = inp.apply ?? true;
  const refresh = inp.refresh === true;

  const configsDir = configsDirFromScriptsDir(ctx.scriptsDir);
  // Read on every call. What the policy holds back never reaches the copy,
  // the refresh or the adoption below; it is reported after them.
  const heldBack = pullRequestsOff() === null ? [] : PROFILE_FILES[profile].filter((p) => OPENS_PULL_REQUESTS.has(p.target));
  const proposals = PROFILE_FILES[profile].filter((p) => !heldBack.includes(p));
  const version = resolveVersion();

  const written: FileProposal[] = [];
  const skipped: Array<FileProposal & { reason_skipped: string }> = [];
  const failed: Array<FileProposal & { error: string }> = [];
  let manifest: ConfigManifest = readManifest(projectPath) ?? emptyManifest();
  let manifestTouched = false;

  // `refresh` is a superset of the plain copy path — its `create` action does
  // exactly what the loop below does — so the two never both run. Letting the
  // loop write first and then asking refresh what it would have done reports
  // `up_to_date` for a file that had just been created, which is true and
  // useless.
  let refreshResult: { applied: boolean; plan: RefreshPlanItem[] } | undefined;
  if (refresh) {
    refreshResult = refreshConfigs({
      projectPath,
      configsDir,
      currentVersion: version,
      files: proposals,
      apply,
    });
    for (const item of refreshResult.plan) {
      const spec = proposals.find((p) => p.target === item.target);
      if (spec === undefined) continue;
      if (item.action === 'source_missing') {
        failed.push({ ...spec, error: item.reason });
      } else if (item.action === 'create' && apply) {
        written.push(spec);
      } else {
        skipped.push({ ...spec, reason_skipped: item.action });
      }
    }
  }

  if (!refresh) {
    for (const p of proposals) {
      const src = join(configsDir, p.source);
      const dst = join(projectPath, p.target);
      if (!existsSync(src)) {
        failed.push({ ...p, error: `source missing: ${src}` });
        continue;
      }
      // `lstat`, never `existsSync`: a dangling link reads as absent to the
      // latter, and the install would have followed it out of the project.
      const kind = projectEntryKind(dst);
      if (kind === 'file') {
        skipped.push({ ...p, reason_skipped: 'already_exists' });
        continue;
      }
      if (kind !== 'absent') {
        failed.push({
          ...p,
          error: `${p.target} is a link (a symlink or a junction) or not a regular file — never written through`,
        });
        continue;
      }
      if (!apply) continue;
      const w = installFile({ configsDir, source: p.source, projectPath, target: p.target, version, mode: 'create' });
      if (!w.ok) {
        failed.push({ ...p, error: w.reason });
        continue;
      }
      written.push(p);
      const srcHash = hashConfigFile(configsDir, p.source);
      if (srcHash !== null) {
        manifest = upsertManifestEntry(manifest, {
          target: p.target,
          source: p.source,
          plugin_version: version,
          source_sha256: srcHash,
          target_sha256: srcHash,
          recorded_at: new Date().toISOString(),
          provenance: 'copied',
        });
        manifestTouched = true;
      }
    }
  }

  if (apply && manifestTouched) writeManifest(projectPath, manifest);

  // Adoption pass for the files we skipped. Writes nothing the user owns —
  // it only records provenance for a copy that is byte-identical to ours, so
  // a project that predates the manifest starts being drift-checked from the
  // next `init_project` run onward.
  const adopted =
    apply && !refresh && skipped.length > 0
      ? adoptIdenticalConfigs({ projectPath, configsDir, currentVersion: version, files: proposals })
      : [];

  // Read the latest stack snapshot (if any) so the response carries
  // stack context without forcing detect_stack on the model.
  const stackSnapshot = readLatestStackSnapshot(ctx, projectPath);

  // initial-scan.sh is a status reporter; we capture stdout and return it
  // as a free-form `initial_state` string.
  let initialStateLines: string[] = [];
  if (apply && ctx.shell?.needs_wsl_path_translate === true) {
    // Never under WSL (review 3.6.1, finding 5). The script's gitleaks (`git
    // log -p`: textconv) and Semgrep (`git ls-files`: fsmonitor) run WSL's
    // git, which sees none of this process's git hardening — Windows passes
    // a variable into WSL only when WSLENV names it — and even passed, the
    // overrides come from reading the repository's configuration with the
    // Windows git, whose `includeIf` conditions match the Windows path, not
    // `/mnt/c/…`. The Secrets line below does not need the shell.
    initialStateLines = [
      '  Initial scan not run: the only shell is WSL, which dev-guardian\'s git hardening does not reach ' +
        '(install Git for Windows for this summary) — corre /guardian-scan',
    ];
  } else if (apply && ctx.shell) {
    const scriptPath = join(ctx.scriptsDir, 'scan', 'initial-scan.sh');
    if (existsSync(scriptPath)) {
      const r = await runShellScript({
        shell: ctx.shell,
        scriptPath,
        args: [projectPath],
        cwd: projectPath,
      });
      initialStateLines = r.stdout.split(/\r?\n/).filter((l) => l.length > 0);
    }
  }

  // initial-scan.sh's own "Secrets:" line runs plain `gitleaks detect`,
  // which reads COMMITS ONLY — an uncommitted `.env`, the file most likely
  // to hold a live secret, reports as clean. Replace it with a count from
  // the shared TS helper (history + working tree; see gitleaksScan.ts's own
  // doc comment for the full breakdown). Independent of `ctx.shell`: this
  // runs even on a host with no bash/WSL, where the block above never ran at
  // all and `initialStateLines` starts empty.
  if (apply) {
    const secretsLine = await computeSecretsStatusLine(projectPath);
    if (secretsLine !== null) {
      const idx = initialStateLines.findIndex((l) => /secrets:/i.test(l));
      if (idx >= 0) initialStateLines[idx] = secretsLine;
      else initialStateLines.splice(initialStateLines.length > 0 ? 1 : 0, 0, secretsLine);
    }
    // secretsLine === null: gitleaks is not on PATH, or the probe itself
    // failed. Either way there is nothing more accurate to say than what
    // initial-scan.sh already produced (or, when it's not installed, said
    // nothing at all — the shell script's own `command -v gitleaks` guard),
    // so the line is left exactly as it was.
  }

  return {
    ok: true,
    profile,
    applied: apply,
    plugin_version: version,
    files_written: written,
    files_skipped: [...skipped, ...heldBack.map((p) => ({ ...p, reason_skipped: 'pull_requests_off' }))],
    files_failed: failed,
    files_adopted: adopted,
    ...(refreshResult ? { refresh: refreshResult } : {}),
    stack_snapshot: stackSnapshot
      ? (stackSnapshot as unknown as Record<string, unknown>)
      : null,
    initial_state: initialStateLines,
  };
}

/** THIS project's newest stack snapshot — never the newest of any project (Task 24). */
function readLatestStackSnapshot(ctx: PluginContext, projectPath: string): StackSnapshot | null {
  const latest = ctx.storage.stack.getLatestForProject(projectPath);
  return latest?.snapshot ?? null;
}

/**
 * The corrected "  Secrets: N findings" line for `initial_state`, or `null`
 * when there is nothing more accurate to say (gitleaks is not installed, or
 * the probe itself failed) — see the call site for why `null` means "leave
 * the shell script's own line alone" rather than "delete it".
 *
 * Deliberately swallows every error: a status probe inside a bootstrap tool
 * must never be the reason `init_project` itself fails.
 */
async function computeSecretsStatusLine(projectPath: string): Promise<string | null> {
  try {
    if (!(await scannerAvailable('gitleaks'))) return null;

    const scanId = randomUUID();
    const reportDir = ensureReportDir(projectPath, scanId, 'init-secrets');
    const controller = new AbortController();
    const scan = await runGitleaksScan({
      projectPath,
      reportDir,
      scope: { kind: 'project' },
      env: process.env,
      signal: controller.signal,
    });

    const failed = scan.tools_run.filter((t) => t.status === 'failed');
    if (failed.length > 0) {
      const reasons = failed.map((t) => t.reason ?? t.status).join('; ');
      return `  Secrets: failed (${reasons}) — corre /guardian-scan`;
    }
    // Only `failed` used to be a gap (review 3.6.1, finding 4): a pass that
    // ran with reduced coverage — a shallow clone's missing history, an
    // oversized or unreadable file, a submodule: `ok`, its name in
    // `missing_tools` — and a scan whose every pass was skipped both read
    // "0 findings", a clean project's line.
    const why = (runs: readonly ToolRun[]): string => runs.map((t) => t.reason ?? t.status).join('; ');
    if (!scan.tools_run.some((t) => t.status === 'ok')) {
      return `  Secrets: not scanned (${why(scan.tools_run) || 'no gitleaks pass ran'}) — corre /guardian-scan`;
    }

    let total = 0;
    for (const { parser, input } of scan.parser_inputs) {
      total += parser.parse(input, { project_path: projectPath }).findings.length;
    }
    if (computeCoverage(scan.tools_run, scan.missing_tools) !== 'full') {
      const gaps = scan.tools_run.filter((t) => scan.missing_tools.includes(t.name));
      return `  Secrets: ${total} findings, partial (${why(gaps) || scan.missing_tools.join(', ')}) — corre /guardian-scan`;
    }
    return `  Secrets: ${total} findings`;
  } catch {
    return null;
  }
}
