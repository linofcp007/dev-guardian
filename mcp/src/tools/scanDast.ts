/**
 * `scan_dast` — active DAST driven by the static route inventory.
 *
 * The only tool in this server that sends traffic to a live system, so the
 * order of operations below is the safety design, not a convenience:
 *
 *   1. `resolveProjectPath` — where the snapshot and the reports live.
 *   2. `classifyTarget` — **before any network I/O at all**. Loopback probes
 *      directly; anything else needs `authorized_target: true`.
 *   3. The surface snapshot. No snapshot is a refusal naming
 *      `map_attack_surface`, never an empty scan: "zero routes probed" and
 *      "zero problems found" must not read alike.
 *   4. Credentials, from `auth_header_env` (recommended) or `auth_header`, and
 *      the second user's from `second_auth_header_env`.
 *   5. A liveness probe. Nothing listening is `target_not_found` — again a
 *      refusal, not a clean run.
 *
 * A refused target, a missing snapshot and a dead target are three distinct
 * outcomes and are returned as three distinct error codes. None of them
 * persists a scan row: an empty `dast` scan in the history would be read by
 * `diff_scans` and `risk_score` as a scan that found nothing.
 *
 * This file is glue. Every decision about what a response *means* lives in
 * the pure modules (`target`, `plan`, `analyze`, `exposedFiles`, `crossUser`,
 * `checkStatus`, `rateLimitFinding`, `normalizeNuclei`); nothing here inspects a status code
 * or a body to decide anything is wrong.
 */

import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { z } from 'zod';
import type { PluginContext } from '../context.js';
import {
  analyzeOrigin,
  analyzeRoutes,
  type AnalyzeInput,
  type DastFinding,
} from '../dast/analyze.js';
import { computeCheckStatuses } from '../dast/checkStatus.js';
import {
  analyzeCrossUser,
  crossUserStatus,
  MAX_OWNER_PATHS,
  planCrossUser,
  type CrossUserPath,
} from '../dast/crossUser.js';
import { armDeadline, DEFAULT_WALL_CLOCK_MS } from '../dast/deadline.js';
import { buildEvidence, writeEvidenceFiles, type EvidenceRecord } from '../dast/evidence.js';
import { analyzeExposedFiles, planExposedFiles } from '../dast/exposedFiles.js';
import { livenessMessage, livenessRequest } from '../dast/liveness.js';
import { runNuclei, runRateLimitBurst } from '../dast/passes.js';
import { DEFAULT_MAX_REQUESTS, planProbes } from '../dast/plan.js';
import {
  DEFAULT_CONCURRENCY,
  DEFAULT_PROBE_TIMEOUT_MS,
  executeProbe,
  executeProbes,
  type ProbeOptions,
} from '../dast/probe.js';
import { collectSecrets, credentialHeader, makeRedactor, redactObject, type Redactor } from '../dast/redact.js';
import { classifyTarget } from '../dast/target.js';
import type { PlanOutcome, ProbeRequest, ProbeResult } from '../dast/types.js';
import { ProjectPath } from '../schemas.js';
import { computeTreeHash } from '../treeHash/computeTreeHash.js';
import { nameAFew } from '../runners/semgrepReport.js';
import {
  SEVERITY_ORDER,
  type AttackSurfaceSnapshot,
  type PartialParse,
  type Finding,
  type ToolResult,
  type ToolRun,
} from '../types.js';
import { defineTool, registerToolModule, type ToolCallMeta, type ToolInput } from './index.js';
import { toolProjectPath } from './projectArg.js';
import { assessCoverage } from './scanCoverage.js';
import { ensureReportDir, readJsonSafe, scannerAvailable } from './scanHelpers.js';
import { countBySeverity } from '../severity/counts.js';

/** Name the own engine reports under in `tools_run`. Not a binary. */
const DAST_ENGINE = 'guardian-dast';

/**
 * Share of the PLANNED probes that must go unanswered — timed out or failed
 * to connect — before the run declares a coverage gap of its own.
 *
 * 10%, and the number is a balance between two ways of misleading a reader.
 * At 0 every scan with one flaky socket reports 'partial', which trains the
 * reader to ignore the field that exists to be believed. Too high and a
 * target answering a handful of probes out of hundreds still reports
 * `coverage: 'full'` — a "0 findings" result that scanned almost nothing,
 * which is precisely the failure `computeCoverage` was written to prevent.
 * One in ten planned probes going unanswered is past what flake explains.
 *
 * Measured against the plan rather than against what was attempted: probes
 * cut by the wall-clock ceiling record `cancelled` and are reported by the
 * separate `:wall-clock` entry, so they neither count here nor hide anything.
 */
const UNANSWERED_COVERAGE_THRESHOLD = 0.1;

const inputSchema = {
  project_path: ProjectPath,
  base_url: z
    .string()
    .min(1)
    .describe(
      'Origin of the running application, e.g. http://localhost:3000.',
    ),
  authorized_target: z
    .boolean()
    .optional()
    .describe(
      "The user's attestation that they may scan this non-loopback host. Never set it on their behalf.",
    ),
  allow_write_methods: z
    .boolean()
    .optional()
    .describe(
      'Allow POST/PUT/PATCH/DELETE probes, with an empty body. Default false.',
    ),
  probe_rate_limit: z
    .boolean()
    .optional()
    .describe(
      'Send one bounded burst with a fake credential to one login endpoint. Default false.',
    ),
  rate_limit_path: z
    .string()
    .min(1)
    .optional()
    .describe(
      'Inventory path to aim the rate-limit burst at. Default: inferred from auth-shaped paths.',
    ),
  auth_header_env: z
    .string()
    .min(1)
    .optional()
    .describe(
      'Name of an environment variable holding the Authorization header (or `Cookie: name=value`); the ' +
        'secret stays out of the conversation.',
    ),
  auth_header: z
    .string()
    .min(1)
    .optional()
    .describe(
      'Literal Authorization header: it lands in the transcript, so prefer auth_header_env.',
    ),
  second_auth_header_env: z
    .string()
    .min(1)
    .optional()
    .describe('The same for a second, ordinary user, who must not read what owner_paths lists.'),
  owner_paths: z
    .array(z.string().min(1).max(500))
    .max(MAX_OWNER_PATHS)
    .optional()
    .describe("Paths only the first user may read, with real ids, e.g. /api/orders/17. Add a page about the user signed in (/me): it shows that the second one is."),
  use_nuclei: z
    .boolean()
    .optional()
    .describe(
      'Also run nuclei against the origin (not these routes). Default false.',
    ),
  max_requests: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(`Ceiling on the inventory's probes. Default: ${DEFAULT_MAX_REQUESTS}. Reported when it cuts.`),
  timeout_ms: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(`Per-request timeout in milliseconds. Default: ${DEFAULT_PROBE_TIMEOUT_MS}.`),
  wall_clock_ms: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      `Ceiling on the whole probing phase, in ms. Default ${DEFAULT_WALL_CLOCK_MS}.`,
    ),
};

const tool = defineTool({
  name: 'scan_dast',
  title: 'Probe a running app against its route inventory',
  // The description is the only discovery surface an agent has, so it states
  // the preconditions and the envelope, not just the capability: the two
  // things that make a caller pick this tool wrongly are not knowing the app
  // must already be running, and not knowing a prior map_attack_surface run
  // is required.
  description:
    'Send real HTTP requests to an already-running application along the latest map_attack_surface ' +
    'inventory (none: no_surface_snapshot): reachability, anonymous access to auth-required routes, ' +
    'authorization differences, CORS, headers, disclosure, methods, open redirects, exposed files (.env, ' +
    ".git); with a second user and owner_paths, one user reading another's records. nuclei and a rate-limit " +
    'burst are opt-in. Loopback only unless the user attests authorized_target; read-only methods unless ' +
    'allow_write_methods. No injection payloads: a clean result is no proof of injection safety.',
  inputSchema,
  handler: (input, ctx, callMeta) => handler(input, ctx, callMeta),
});

registerToolModule(tool);

interface Inputs {
  project_path?: string;
  base_url?: string;
  authorized_target?: boolean;
  allow_write_methods?: boolean;
  probe_rate_limit?: boolean;
  rate_limit_path?: string;
  auth_header_env?: string;
  auth_header?: string;
  second_auth_header_env?: string;
  owner_paths?: string[];
  use_nuclei?: boolean;
  max_requests?: number;
  timeout_ms?: number;
  wall_clock_ms?: number;
}

/**
 * Every way this tool can refuse. Narrowed to exactly these five rather than
 * the full `DomainErrorCode` union so the set is readable in one glance —
 * they are the contract, and each one means a different thing to a caller.
 */
type RefusalCode =
  | 'unsupported_target'
  | 'target_not_authorized'
  | 'no_surface_snapshot'
  | 'target_not_found'
  | 'cancelled';

function fail(
  code: RefusalCode,
  message: string,
  retryWith?: Record<string, unknown>,
): ToolResult<Record<string, unknown>> {
  return {
    ok: false,
    error: { code, message, ...(retryWith === undefined ? {} : { retry_with: retryWith }) },
  };
}

async function handler(
  inp: ToolInput<typeof inputSchema>,
  ctx: PluginContext,
  callMeta?: ToolCallMeta,
): Promise<ToolResult<Record<string, unknown>>> {

  // ---- 1. Project path -------------------------------------------------
  const projectPath = toolProjectPath(inp.project_path);
  if (typeof projectPath !== 'string') return projectPath;

  // ---- 2. Target authorization, BEFORE any network I/O -----------------
  const target = classifyTarget(inp.base_url ?? '', inp.authorized_target === true);
  if (!target.allowed) {
    // An empty origin means the URL never parsed (or was not http/https) —
    // that is a malformed argument, not a refusal to touch someone else's
    // host, and conflating the two would send a caller looking for an
    // attestation flag that would not have helped.
    const code = target.origin === '' ? 'unsupported_target' : 'target_not_authorized';
    return fail(code, target.reason ?? 'Target refused.');
  }

  // ---- 3. The surface snapshot ----------------------------------------
  // PROJECT-SCOPED, deliberately: findings below carry `route.file` verbatim
  // as `file_path`, which `validate_finding` and every host that reports a
  // finding relativizes against THIS project's root. Reading "the newest
  // snapshot in the database" instead would let this scan probe (and then
  // persist findings pointing into) a DIFFERENT project's route inventory
  // whenever that other project was mapped more recently — silently, since
  // the snapshot would still be non-null and the scan would still "succeed".
  const persisted = ctx.storage.surface.getLatestForProject(projectPath);
  if (persisted === null) {
    return fail(
      'no_surface_snapshot',
      'No attack-surface snapshot exists for this project, so there is no route inventory to ' +
        'probe. Run map_attack_surface first, then re-run scan_dast. This is a refusal and not ' +
        'an empty scan on purpose: "zero routes probed" must never read as "zero problems found".',
      { run_first: 'map_attack_surface', project_path: projectPath },
    );
  }
  const snapshot: AttackSurfaceSnapshot = persisted.snapshot;

  // ---- 4. Credentials --------------------------------------------------
  const warnings: string[] = [];
  const credential = resolveCredential(inp, warnings);
  const second = resolveSecondUser(inp, credential.value, warnings);
  const redact = makeRedactor(collectSecrets(credential.value, second.value));

  const { timeoutMs, maxRequests, wallClockMs } = runLimits(inp);
  const aborted = (): boolean => callMeta?.signal?.aborted === true;

  // ---- 5. Liveness -----------------------------------------------------
  // Deliberately NOT fed into the analysis: it is a connectivity check, not a
  // planned probe, and letting an unplanned request at `/` reach the checks
  // would produce findings about a path the inventory never listed. It runs
  // outside the wall-clock ceiling, which is armed below: this is one request
  // already bounded by `timeoutMs`, and arming the ceiling first would make a
  // deadline that fired here indistinguishable from a dead target.
  const livenessOpts: ProbeOptions = { timeoutMs, concurrency: 1 };
  if (callMeta?.signal !== undefined) livenessOpts.signal = callMeta.signal;
  const liveness = await executeProbe(livenessRequest(target.origin), livenessOpts);
  if (liveness.outcome !== 'completed') {
    if (aborted()) return fail('cancelled', 'Scan was cancelled by the host.');
    return fail('target_not_found', livenessMessage(target, liveness, timeoutMs));
  }

  // ---- 6. Scan row + report directory ----------------------------------
  const scanId = randomUUID();
  const treeHash = await computeTreeHash(projectPath);
  if (persisted.tree_hash !== treeHash) {
    warnings.push(
      'The attack-surface snapshot was taken at a different working-tree state than the one on ' +
        'disk now — routes added or moved since then were not probed. Re-run map_attack_surface ' +
        'for an up-to-date inventory.',
    );
  }
  const evidenceDir = ensureReportDir(projectPath, scanId, 'dast');
  ctx.storage.scans.insert({
    scan_id: scanId,
    scan_type: 'dast',
    project_path: projectPath,
    tree_hash: treeHash,
    report_dir: evidenceDir,
  });

  // ---- 7. Plan, probe, analyse ----------------------------------------
  const plan = planProbes(snapshot.routes, {
    origin: target.origin,
    allowWriteMethods: inp.allow_write_methods === true,
    authHeaderValue: credential.value,
    maxRequests,
  });
  if (snapshot.routes.length === 0) {
    warnings.push(
      'The attack-surface snapshot contains no routes, so nothing was probed. Every per-route ' +
        'check reports no_candidate rather than a clean result — this is not a scan that found ' +
        'nothing.',
    );
  }
  if (plan.truncated) {
    warnings.push(
      `The max_requests ceiling (${maxRequests}) cut the plan: ` +
        `${plan.skipped.filter((s) => s.reason === 'cap').length} request(s) were not sent. ` +
        'Raise max_requests to cover the whole inventory.',
    );
  }

  // The wall-clock ceiling is armed here, around the probing phase only —
  // the part whose duration scales with the inventory and which neither
  // `timeoutMs` (one request) nor `maxRequests` (how many are planned)
  // bounds. It shares the AbortSignal mechanism `probe.ts` already honours,
  // so a probe it cuts records `outcome: 'cancelled'`, never `'timeout'`.
  const deadline = armDeadline(wallClockMs, callMeta?.signal);
  const probeOpts: ProbeOptions = {
    timeoutMs,
    concurrency: DEFAULT_CONCURRENCY,
    signal: deadline.signal,
  };

  // A host cancellation is a half-finished scan. Finalizing it `cancelled`
  // rather than `completed` is what keeps a partial run out of `getLatest()`
  // and out of every diff and baseline computed from it.
  const cancel = (): ToolResult<Record<string, unknown>> => {
    deadline.dispose();
    ctx.storage.scans.finalize({
      scan_id: scanId,
      status: 'cancelled',
      tools_run: [{ name: DAST_ENGINE, status: 'failed', reason: 'cancelled by the host' }],
      missing_tools: [],
    });
    return fail('cancelled', 'Scan was cancelled by the host.');
  };

  const results = await executeProbes(plan.requests, probeOpts);
  if (aborted()) return cancel();

  // Beside the inventory's probes, never among them: these paths belong to no
  // route, so nothing that reasons about the inventory may count them.
  const beside = planBeside(target.origin, inp.owner_paths ?? [], credential.value, second.value, warnings);
  const besideResults = await executeProbes(beside, probeOpts);
  if (aborted()) return cancel();
  const exposedResults = besideResults.filter((r) => r.request.variant === 'exposed_file');
  const crossResults = besideResults.filter((r) => r.request.variant !== 'exposed_file');
  const crossUser = analyzeCrossUser(crossResults, snapshot.routes);
  warnings.push(...crossUserWarnings(crossUser.paths));

  const analyzeInput: AnalyzeInput = {
    plan,
    // The full inventory alongside the probed subset, for the same reason the
    // rate-limit burst above gets `snapshot.routes`: the default read-only
    // envelope drops every write route from `plan.routes`, and a check that
    // asks "does the inventory know about this method?" against the probed
    // subset alone accuses the caller of routes this very snapshot contains.
    inventoryRoutes: snapshot.routes,
    results,
    origin: target.origin,
    shadowPaths: specPaths(snapshot, 'code_only'),
    deadDocPaths: specPaths(snapshot, 'spec_only'),
    hasCredentials: credential.value !== null,
  };
  const findings: DastFinding[] = [
    ...analyzeRoutes(analyzeInput),
    ...analyzeOrigin(analyzeInput),
    ...analyzeExposedFiles(exposedResults),
    ...crossUser.findings,
  ];

  const outcomes = outcomeCounts(results);
  const completed = outcomes.completed;
  const toolsRun: ToolRun[] = engineRuns(plan.requests.length, outcomes);
  const missingTools: string[] = [];

  // A surface map_attack_surface persisted as PARTIAL: this run is partial
  // coverage too, never a complete one (`partialSurfaceWarning`).
  const surfaceGaps = surfaceGapsOf(snapshot);
  if (surfaceGaps !== null) {
    missingTools.push(`${DAST_ENGINE}:partial-surface`);
    warnings.push(partialSurfaceWarning(surfaceGaps));
  }

  // ---- 8. Optional rate-limit burst ------------------------------------
  const burst = await runRateLimitBurst({
    requested: inp.probe_rate_limit === true,
    explicitPath: inp.rate_limit_path ?? null,
    // The full inventory, not `plan.routes`: the burst's target is almost
    // always a POST, which the default read-only envelope drops from the
    // plan. `probe_rate_limit` is its own authorization for exactly that one
    // route (the design of record).
    routes: snapshot.routes,
    origin: target.origin,
    // Shares the deadline's signal, so the burst is inside the ceiling too:
    // it is thirty requests, and thirty per-request timeouts after the
    // ceiling expired would put the total right back where it started.
    probeOpts,
    aborted: () => aborted() || deadline.hit(),
  });
  if (burst.finding !== null) findings.push(burst.finding);

  // The ceiling governs the probe plan and the burst, and nothing after, so
  // this is both the last moment it can fire and the right moment to read it.
  //
  // ONE read, held in ONE variable, used by every channel that reports the
  // cut. Reading `deadline.hit()` separately at each use site is how the
  // first version of this got it wrong: the flag was captured right after
  // `executeProbes`, so a ceiling that fired *during* the burst truncated the
  // rate-limit sample while the result still said `timed_out: false`, carried
  // no warning and reported full coverage — and, with nuclei requested, sat
  // next to a nuclei entry that DID re-read the flag and said the ceiling had
  // fired. Self-contradictory output in one object.
  //
  // Reading it here rather than after the nuclei pass also keeps a long
  // nuclei run — which has its own timeout and is deliberately outside this
  // ceiling — from being reported as a cut probe plan.
  const timedOut = deadline.hit();
  deadline.dispose();
  if (timedOut) {
    const cut = wallClockCut({ planned: plan.requests.length, outcomes, wallClockMs, burst: burst.summary, beside: besideResults });
    toolsRun.push(cut.toolRun);
    warnings.push(cut.warning);
  }

  // ---- 9. Optional nuclei pass -----------------------------------------
  const nuclei = await runNuclei({
    requested: inp.use_nuclei === true,
    binaryPath: inp.use_nuclei === true ? await scannerAvailable('nuclei') : null,
    origin: target.origin,
    outputDir: evidenceDir,
    routes: snapshot.routes,
    readOutput: readJsonSafe,
    // The same value the summary reports, not a second read — that divergence
    // is exactly the contradiction described above.
    cutByDeadline: timedOut,
    ...(callMeta?.signal === undefined ? {} : { signal: callMeta.signal }),
  });
  findings.push(...nuclei.findings);
  if (nuclei.toolRun !== null) toolsRun.push(nuclei.toolRun);
  if (nuclei.missing) missingTools.push('nuclei');

  // The burst and the nuclei pass both stop early on cancellation, so a
  // second check here is what stops a half-run being written as `completed`.
  if (aborted()) return cancel();

  // ---- 10. Evidence + persistence --------------------------------------
  const ordered = storeFindings(ctx, {
    scanId,
    findings,
    burstEvidence: burst.evidence,
    origin: target.origin,
    results: [...results, ...besideResults],
    evidenceDir,
    redact,
    warnings,
  });

  const checks = computeCheckStatuses({
    plan,
    results,
    hasSpecDiff: snapshot.spec_diff !== null,
    hasCredentials: credential.value !== null,
    exposedFiles: exposedResults,
    crossUser: crossUserStatus({
      hasBothUsers: credential.value !== null && second.value !== null,
      planned: crossResults.length,
      paths: crossUser.paths,
    }),
    rateLimit: burst.outcome,
    nuclei: nuclei.outcome,
  });

  const { coverage, warning: coverageWarning } = assessCoverage('dast', toolsRun, missingTools);
  if (coverageWarning !== null) warnings.unshift(coverageWarning);

  const meta: Record<string, unknown> = {
    target_origin: target.origin,
    target_class: target.target_class,
    target_host: target.host,
    // Recorded for the audit trail the design asks for: a non-loopback scan
    // must show that someone attested to it.
    authorized_target: inp.authorized_target === true,
    allow_write_methods: inp.allow_write_methods === true,
    // The env var NAME is not a secret; the value never appears anywhere.
    credential_source: credential.source,
    second_credential_source: second.source,
    requests_planned: plan.requests.length,
    requests_completed: completed,
    truncated: plan.truncated,
    timed_out: timedOut,
    checks,
    evidence_dir: evidenceDir,
  };
  ctx.storage.scans.finalize({
    scan_id: scanId,
    status: 'completed',
    // Through the choke point, not because a credential is known to be in
    // here but because requirement 2 is unconditional. `tools_run` carries
    // one string this codebase does not author — nuclei's first stderr line,
    // stored verbatim (`nuclei.ts#interpretRun`) — and "we never put it
    // there" is the exact argument that failed for the evidence files.
    tools_run: redactObject(toolsRun, redact),
    missing_tools: redactObject(missingTools, redact),
    report_dir: evidenceDir,
    meta: redactObject(meta, redact),
  });

  const record = ctx.storage.scans.getById(scanId);
  const payload: Record<string, unknown> = {
    scan_id: scanId,
    scan_type: 'dast',
    project_path: projectPath,
    tree_hash: treeHash,
    started_at: record?.started_at ?? new Date().toISOString(),
    finished_at: record?.finished_at ?? new Date().toISOString(),
    status: 'completed',
    tools_run: toolsRun,
    missing_tools: missingTools,
    report_paths: [evidenceDir],
    evidence_dir: evidenceDir,
    coverage,
    findings_count_by_severity: countBySeverity(ordered),
    // `top_findings` is the `ScanResult` contract every roll-up already reads
    // (`audit_executive`, `guardian://scans/{id}`); `findings` is the full
    // list, which a DAST run can afford to inline because its size is bounded
    // by the request ceiling. The overlap is deliberate, not an oversight.
    top_findings: ordered.slice(0, 10),
    findings: ordered,
    warnings,
    target: {
      origin: target.origin,
      host: target.host,
      target_class: target.target_class,
      authorized_target: inp.authorized_target === true,
    },
    summary: runSummary({
      routesInSnapshot: snapshot.routes.length,
      plan,
      probes: results.length,
      outcomes,
      maxRequests,
      timedOut,
      wallClockMs,
      checks,
      rateLimit: burst.summary,
      beside: besideResults,
      crossUser: crossUser.paths,
      surfaceGaps,
    }),
  };
  // The final choke point: every string on the way out, whatever produced it.
  return { ok: true, ...redactObject(payload, redact) };
}

/**
 * The gaps a persisted surface snapshot carries, or null for a complete
 * one: its own `missing_tools` (map_attack_surface lists `semgrep` for a
 * partial parse), the files Semgrep only partly parsed, and every step of its
 * run that failed yet let the snapshot persist — the metavariable recovery
 * (`semgrep-metavar-recovery`) that lost some matches, whose routes are then
 * missing from the inventory with nothing in `missing_tools` to say so.
 * `failed_steps` is present only when there are some.
 */
function surfaceGapsOf(
  snapshot: AttackSurfaceSnapshot,
): { missing_tools: string[]; partially_parsed: PartialParse[]; failed_steps?: ToolRun[] } | null {
  const partiallyParsed = snapshot.partially_parsed ?? [];
  const failedSteps = snapshot.tools_run.filter((run) => run.status === 'failed');
  if (snapshot.missing_tools.length === 0 && partiallyParsed.length === 0 && failedSteps.length === 0) return null;
  return {
    missing_tools: [...snapshot.missing_tools],
    partially_parsed: partiallyParsed,
    ...(failedSteps.length > 0 ? { failed_steps: failedSteps } : {}),
  };
}

/**
 * The warning for a surface map_attack_surface persisted as PARTIAL — a file
 * Semgrep only partly parsed (`partially_parsed`), a step of its run that
 * failed (the metavariable recovery lost matches), or any other gap its own
 * run recorded. Routes the map could not read were never in the inventory,
 * so never probed.
 */
function partialSurfaceWarning(gaps: NonNullable<ReturnType<typeof surfaceGapsOf>>): string {
  const files = gaps.partially_parsed.map((p) => p.file);
  const failed = (gaps.failed_steps ?? []).map((run) => run.name);
  const causes = [
    ...(files.length > 0 ? [`Semgrep only partly parsed ${nameAFew(files)}`] : []),
    ...(failed.length > 0 ? [`its ${failed.join(', ')} step failed`] : []),
  ];
  return (
    'The attack-surface snapshot is partial' +
    (causes.length > 0
      ? ` — ${causes.join('; ')}`
      : ` — its own scan recorded gaps (${gaps.missing_tools.join(', ')})`) +
    ': routes the map could not read were never probed. Fix the gap and re-run ' +
    'map_attack_surface for a complete inventory.'
  );
}

/** The probe timeout, request ceiling and wall-clock ceiling a call asked for, else the defaults. */
function runLimits(inp: Pick<Inputs, 'timeout_ms' | 'max_requests' | 'wall_clock_ms'>): {
  timeoutMs: number;
  maxRequests: number;
  wallClockMs: number;
} {
  const timeoutMs =
    typeof inp.timeout_ms === 'number' && inp.timeout_ms > 0
      ? Math.floor(inp.timeout_ms)
      : DEFAULT_PROBE_TIMEOUT_MS;
  const maxRequests =
    typeof inp.max_requests === 'number' && inp.max_requests > 0
      ? Math.floor(inp.max_requests)
      : DEFAULT_MAX_REQUESTS;
  const wallClockMs =
    typeof inp.wall_clock_ms === 'number' && inp.wall_clock_ms > 0
      ? Math.floor(inp.wall_clock_ms)
      : DEFAULT_WALL_CLOCK_MS;
  return { timeoutMs, maxRequests, wallClockMs };
}

/**
 * The engine's `tools_run` entries for a probe plan of `planned` requests.
 *
 * The engine "ran" when it either measured something or had nothing to
 * measure; it FAILED when probes were planned and the target answered none
 * of them. That second case used to report `ok` unconditionally, which made
 * a scan whose every probe timed out come back `coverage: 'full'` — a
 * "0 findings" result that scanned nothing, reading as a clean bill of
 * health. `computeCoverage`'s own contract says a run with nothing to do is
 * 'full' (no gaps, just no work), which is why zero planned requests is not
 * a failure here.
 *
 * A run in which the target answered SOME probes but silently dropped a
 * material share of them is not a full-coverage run either, and the engine
 * failure cannot say so — it only fires when literally nothing completed. A
 * target answering 1 of 300 used to report `tools_run: ok`, `coverage:
 * 'full'` and no warning, with `probe_outcomes.timeout: 299` sitting two
 * fields away contradicting it. Lose the same probes to the wall clock
 * instead and coverage correctly degrades; losing them to the target must
 * read the same way. A separate entry rather than a status on the engine's
 * own, mirroring the `:wall-clock` entry (`wallClockCut`): "the target did
 * not answer" and "this tool stopped asking" are different gaps, and keeping
 * them apart is what lets `computeCoverage` report 'partial' for a run that
 * measured part of the inventory instead of collapsing everything to 'none'.
 */
function engineRuns(planned: number, outcomes: Record<ProbeResult['outcome'], number>): ToolRun[] {
  const completed = outcomes.completed;
  const engineFailed = planned > 0 && completed === 0;
  const toolsRun: ToolRun[] = [
    {
      name: DAST_ENGINE,
      status: engineFailed ? 'failed' : 'ok',
      reason:
        `${planned} request(s) planned, ${completed} completed, ` +
        `${outcomes.timeout} timed out, ${outcomes.network_error} failed to connect` +
        (outcomes.cancelled > 0 ? `, ${outcomes.cancelled} cut short` : ''),
    },
  ];
  const unanswered = outcomes.timeout + outcomes.network_error;
  if (!engineFailed && planned > 0 && unanswered / planned >= UNANSWERED_COVERAGE_THRESHOLD) {
    toolsRun.push({
      name: `${DAST_ENGINE}:unanswered`,
      status: 'failed',
      reason:
        `the target never answered ${unanswered} of ${planned} probe(s) ` +
        `(${outcomes.timeout} timed out, ${outcomes.network_error} failed to connect) — ` +
        'the checks covering those routes reached no verdict, so this scan is not a ' +
        'complete picture of the inventory',
    });
  }
  return toolsRun;
}

/**
 * What a run the wall-clock ceiling cut reports: a separate `tools_run`
 * entry, not a status on the engine's own — "the run was cut" is a distinct
 * gap from "the target did not answer", and keeping them apart is what lets
 * `computeCoverage` report 'partial' for a run that measured some of the
 * inventory before the ceiling fired, and 'none' for one that measured
 * nothing at all — and a warning naming what was not sent.
 */
function wallClockCut(run: {
  planned: number;
  outcomes: Record<ProbeResult['outcome'], number>;
  wallClockMs: number;
  burst: { cut_by_ceiling: boolean; sent: number; burst_planned: number } | null;
  /** The fixed probes beside the inventory: exposed files, the second user. */
  beside: readonly ProbeResult[];
}): { toolRun: ToolRun; warning: string } {
  const { planned, outcomes, wallClockMs, burst } = run;
  const besideCut = run.beside.filter((r) => r.outcome === 'cancelled').length;
  return {
    toolRun: {
      name: `${DAST_ENGINE}:wall-clock`,
      status: 'failed',
      reason:
        `cut after ${outcomes.completed} of ${planned} probe(s): the ${wallClockMs}ms ` +
        'wall-clock ceiling was reached',
    },
    warning:
      `The scan reached its wall-clock ceiling (${wallClockMs}ms) and was cut: ` +
      `${outcomes.cancelled} of ${planned} probe(s) never ran` +
      (burst?.cut_by_ceiling === true
        ? `, and the rate-limit burst stopped after ${burst.sent} of ` +
          `${burst.burst_planned} requests`
        : '') +
      (besideCut > 0 ? `, and ${besideCut} of the ${run.beside.length} exposed-file and second-user probes were cut` : '') +
      '. Any check reporting target_error below may simply not have been reached rather ' +
      'than having failed against the target — raise wall_clock_ms and re-run before ' +
      'drawing a conclusion from it.',
  };
}

/**
 * The findings, most severe first, stored under `scanId` with their evidence
 * files — each finding's request/response pair, or the burst's own aggregate
 * record for its finding. Redaction is applied to the stored rows as a
 * whole, not to a hand-picked set of fields — see `redact.ts` for why "we
 * never put it there" is not a guarantee. An evidence file the cap or the
 * disk refused is a warning; the findings themselves are complete.
 */
function storeFindings(
  ctx: PluginContext,
  run: {
    scanId: string;
    findings: readonly DastFinding[];
    burstEvidence: ReadonlyMap<string, EvidenceRecord>;
    origin: string;
    results: readonly ProbeResult[];
    evidenceDir: string;
    redact: Redactor;
    warnings: string[];
  },
): DastFinding[] {
  const { scanId, findings, burstEvidence, origin, results, evidenceDir, redact, warnings } = run;
  const ordered = [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.fingerprint.localeCompare(b.fingerprint),
  );
  const records: EvidenceRecord[] = ordered.map(
    (f) => burstEvidence.get(f.fingerprint) ?? buildEvidence(f, origin, results),
  );
  const written = writeEvidenceFiles(evidenceDir, records, redact);
  if (written.capped > 0) {
    warnings.push(
      `${written.capped} finding(s) have no evidence file: the per-scan evidence cap was reached. ` +
        'The findings themselves are complete; only their raw request/response pairs were dropped.',
    );
  }
  if (written.failed > 0) {
    warnings.push(`${written.failed} evidence file(s) could not be written to ${evidenceDir}.`);
  }
  ctx.storage.findings.bulkInsert(
    ordered.map((f) =>
      redactObject(
        toInsertInput(f, scanId, written.written.has(f.fingerprint) ? evidenceDir : null),
        redact,
      ),
    ),
  );
  return ordered;
}

/** The response's `summary`: what was planned, sent and answered, and what cut it short. */
function runSummary(run: {
  routesInSnapshot: number;
  plan: PlanOutcome;
  /** Probe results — one per planned request sent or cut. */
  probes: number;
  outcomes: Record<ProbeResult['outcome'], number>;
  maxRequests: number;
  timedOut: boolean;
  wallClockMs: number;
  checks: ReturnType<typeof computeCheckStatuses>;
  rateLimit: Awaited<ReturnType<typeof runRateLimitBurst>>['summary'];
  /** The fixed probes beside the inventory, which `requests_planned` does not count. */
  beside: readonly ProbeResult[];
  crossUser: readonly CrossUserPath[];
  surfaceGaps: ReturnType<typeof surfaceGapsOf>;
}): Record<string, unknown> {
  const { plan, outcomes, timedOut } = run;
  const completed = outcomes.completed;
  return {
    routes_in_snapshot: run.routesInSnapshot,
    routes_planned: plan.routes.length,
    requests_planned: plan.requests.length,
    requests_completed: completed,
    requests_failed: run.probes - completed,
    /** completed / timeout / cancelled / network_error, so a run cut by the
     *  ceiling is not mistaken for a target that stopped answering. */
    probe_outcomes: outcomes,
    truncated: plan.truncated,
    max_requests: run.maxRequests,
    /** True when the wall-clock ceiling cut the run. Never silent. */
    timed_out: timedOut,
    wall_clock_ms: run.wallClockMs,
    /**
     * Probes the wall-clock ceiling cut. NOT "probes that never touched the
     * target": up to `DEFAULT_CONCURRENCY` of these were in flight when the
     * ceiling fired and had already reached the target, and the executor
     * cannot say afterwards which. It was called `probes_not_run`, which
     * claimed the stronger, unknowable thing and had an active scanner
     * under-reporting its own traffic — the wrong direction for an audit
     * trail. Renamed rather than adjusted by a guess: the count of probes
     * cut is exact, the count of probes untouched is not.
     */
    probes_cut: timedOut ? outcomes.cancelled : 0,
    skipped: plan.skipped,
    checks: run.checks,
    rate_limit: run.rateLimit,
    /**
     * Requests sent outside the inventory (exposed files, the second user),
     * on top of `requests_planned`: a scanner never under-reports its traffic.
     */
    requests_beside_inventory: run.beside.length,
    ...(run.crossUser.length > 0 ? { cross_user: run.crossUser } : {}),
    // Present only when the surface probed was itself partial.
    ...(run.surfaceGaps !== null ? { surface_gaps: run.surfaceGaps } : {}),
  };
}

/* -------------------------------------------------------------------- */
/* Credentials                                                           */
/* -------------------------------------------------------------------- */

interface ResolvedCredential {
  /** Already the header VALUE — never an environment-variable name. */
  value: string | null;
  /** For the audit trail. `env:NAME` records the name, never the secret. */
  source: string;
}

/**
 * `auth_header_env` wins when both are supplied: it is the recommended path
 * and the one whose secret never entered the transcript. An unset variable is
 * a reported warning and not a silent anonymous run — the caller asked for
 * authenticated probing and did not get it, and a scan that quietly drops the
 * credential reports `differential_authz` as if it had been tested.
 */
function resolveCredential(inp: Inputs, warnings: string[]): ResolvedCredential {
  const envName = inp.auth_header_env;
  if (envName !== undefined && envName !== '') {
    if (inp.auth_header !== undefined) {
      warnings.push(
        `Both auth_header_env and auth_header were supplied; auth_header_env (${envName}) was ` +
          'used and the literal auth_header was ignored.',
      );
    }
    const value = process.env[envName];
    if (value === undefined || value === '') {
      warnings.push(
        `auth_header_env named the environment variable ${envName}, but it is not set in this ` +
          'process. The scan ran ANONYMOUSLY: the differential-authorization check did not run ' +
          'and no authenticated probe was sent. Export the variable and re-run.',
      );
      return { value: null, source: `env:${envName} (unset)` };
    }
    return { value, source: `env:${envName}` };
  }

  if (inp.auth_header !== undefined && inp.auth_header !== '') {
    return { value: inp.auth_header, source: 'literal' };
  }
  return { value: null, source: 'none' };
}

/**
 * The second user, from the environment only. The same credential twice
 * proves nothing — A would be compared with A and every record would read as
 * leaked — so it is refused out loud.
 */
function resolveSecondUser(inp: Inputs, first: string | null, warnings: string[]): ResolvedCredential {
  const envName = inp.second_auth_header_env;
  if (envName === undefined || envName === '') {
    if ((inp.owner_paths ?? []).length > 0) {
      warnings.push('owner_paths was given without second_auth_header_env, so cross-user access was not tested: it needs two users.');
    }
    return { value: null, source: 'none' };
  }
  const value = process.env[envName];
  if (value === undefined || value === '') {
    warnings.push(`second_auth_header_env named the environment variable ${envName}, but it is not set in this process: cross-user access was not tested.`);
    return { value: null, source: `env:${envName} (unset)` };
  }
  if (first === null) {
    warnings.push('A second user was given without a first one (auth_header_env), so cross-user access was not tested.');
  } else if (first.trim() === value.trim()) {
    warnings.push('Both credentials are the same, so cross-user access was not tested: it needs two different users.');
    return { value: null, source: `env:${envName} (same as the first)` };
  } else if ((inp.owner_paths ?? []).length === 0) {
    warnings.push('Two users were given but no owner_paths, so cross-user access was not tested: list paths only the first user may read.');
  }
  return { value, source: `env:${envName}` };
}

/** The exposed files always; the second user's reads when both users and at least one path were given. */
function planBeside(
  origin: string,
  ownerPaths: readonly string[],
  first: string | null,
  second: string | null,
  warnings: string[],
): ProbeRequest[] {
  const requests = planExposedFiles(origin);
  if (first === null || second === null || ownerPaths.length === 0) return requests;
  const cross = planCrossUser(origin, ownerPaths, credentialHeader(first), credentialHeader(second));
  if (cross.rejected.length > 0) {
    warnings.push(`${cross.rejected.length} of owner_paths were not probed (off this origin, or past the limit of ${MAX_OWNER_PATHS}): ${nameAFew(cross.rejected)}.`);
  }
  return [...requests, ...cross.requests];
}

/** What the second-user test could not say, in words: none of these verdicts may read as a pass. */
function crossUserWarnings(paths: readonly CrossUserPath[]): string[] {
  const at = (verdict: CrossUserPath['verdict']): string[] => paths.filter((p) => p.verdict === verdict).map((p) => p.path);
  const failed = at('control_failed');
  const different = at('different_body');
  const unproven = at('not_proven');
  const open = at('open_to_all');
  const large = at('too_large');
  return [
    ...(failed.length > 0
      ? [`The first user could not read ${nameAFew(failed)} (or got an empty answer, or what an id that does not exist gets), so nothing was proved there: check the ids and the first credential.`]
      : []),
    ...(unproven.length > 0
      ? [`The second user got no record at ${nameAFew(unproven)}, but nothing shows that the server knew who they were: an expired credential, a rate limit or an error looks the same. Check the second credential, and add to owner_paths a page about the signed-in user, such as /me.`]
      : []),
    ...(open.length > 0
      ? [`A request with no credentials gets the first user's answer at ${nameAFew(open)}. If it is a private record, anyone can read it; if it is a public page, it proves nothing here.`]
      : []),
    ...(large.length > 0
      ? [`The answer at ${nameAFew(large)} is too large to compare, so the second user's access was not judged there: open it signed in as the second user.`]
      : []),
    ...(different.length > 0
      ? [`The second user also got a successful, different answer at ${nameAFew(different)}. It may be their own view, or a page that changes on every request: open it signed in as the second user and look whose data it shows.`]
      : []),
  ];
}

/* -------------------------------------------------------------------- */
/* Small helpers                                                         */
/* -------------------------------------------------------------------- */

/**
 * The resolved paths of the spec diff's `code_only` (shadow endpoints) or
 * `spec_only` (dead documentation) entries. An entry whose route is absent
 * contributes nothing: `SpecDiffEntry.path` is the normalised comparison key
 * (`/users/{}`), not a path `analyze.ts` can match a `RouteRecord` against.
 */
function specPaths(
  snapshot: AttackSurfaceSnapshot,
  side: 'code_only' | 'spec_only',
): ReadonlySet<string> {
  const out = new Set<string>();
  const diff = snapshot.spec_diff;
  if (diff === null) return out;
  for (const entry of diff[side]) {
    const route = side === 'code_only' ? entry.code_route : entry.spec_route;
    if (route !== undefined) out.add(route.path_resolved);
  }
  return out;
}

/**
 * `DastFinding` carries `check` and `evidence_id`, which are not columns.
 * They go into `raw` alongside the evidence file's path so a stored finding
 * still points at its proof, per the design of record ("pointed at by the finding, not
 * inlined into the SQLite row").
 *
 * `evidenceDir` is null when this finding's evidence file was capped or
 * failed to write. The pointer is then `null` rather than a path that looks
 * real and resolves to nothing — an absent value beats a fabricated one.
 */
function toInsertInput(
  finding: DastFinding,
  scanId: string,
  evidenceDir: string | null,
): Finding & { scan_id: string; raw: unknown } {
  const { check, evidence_id, ...rest } = finding;
  return {
    ...rest,
    scan_id: scanId,
    raw: {
      check,
      evidence_id,
      evidence_file:
        evidenceDir === null ? null : join(evidenceDir, `${finding.fingerprint}.json`),
    },
  };
}

/**
 * The four probe outcomes, counted. Reported because `requests_completed`
 * alone cannot tell "the target stopped answering" (`timeout`) from "this
 * tool stopped asking" (`cancelled`) — the distinction `probe.ts` was
 * deliberately built to preserve, and the one a wall-clock cut turns on.
 */
function outcomeCounts(results: readonly ProbeResult[]): Record<ProbeResult['outcome'], number> {
  const out: Record<ProbeResult['outcome'], number> = {
    completed: 0,
    timeout: 0,
    cancelled: 0,
    network_error: 0,
  };
  for (const result of results) out[result.outcome] += 1;
  return out;
}
