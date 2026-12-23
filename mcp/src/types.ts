/**
 * Core types shared across the dev-guardian MCP server.
 *
 * Authoritative shapes — anything written to or read from SQLite, returned
 * from a tool, or served as a resource MUST use the types declared here.
 *
 * Stability promise: changing any exported type in this file is a schema
 * change. Migrations in `storage/migrations/` and tool/resource handlers
 * must be updated in lockstep.
 */

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const CATEGORIES = [
  'security',
  'bug',
  'quality',
  'license',
  'compliance',
  'performance',
] as const;
export type Category = (typeof CATEGORIES)[number];

export const SCAN_STATUSES = ['running', 'completed', 'failed', 'cancelled'] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export const SCAN_TYPES = [
  'security_full',
  'sast',
  'secrets',
  'deps',
  // `deps_audit` wrote 'deps' until 2.0.x, sharing its cache entries with
  // `scan_deps`; see `isDepsAuditScan` for reading those older rows.
  'deps_audit',
  'containers',
  'iac',
  'bugs',
  'quality',
  'review_pr',
  'compliance',
  'audit',
  'sbom',
  'detect_stack',
  'perf',
  'init',
  'observability',
  // WordPress family
  'wordpress',
  'wp_audit',
  'wp_vuln_check',
  // Source-based vulnerability matching (no live URL): wp_vuln_check_source.
  'wp_vuln_check_source',
  'wp_cron_audit',
  'wp_rest_audit',
  // .NET family
  'dotnet_secrets',
  'dotnet_target_framework',
  'dotnet_efcore_audit',
  // AI-agent supply chain
  'skill_audit',
  // Active DAST
  'dast',
  // Agent workspace / host-config audit
  'agent_audit',
  // What the configured MCP servers actually serve (audit_mcp_tools)
  'mcp_tool_audit',
  // A SARIF log another tool wrote, imported (import_sarif); one open-set slot per meta.source_tool
  'sarif_import',
  // The LLM-assisted scan's plan: its hunt findings (tool `llm-hunt`) live in this scan
  'llm_scan',
] as const;
export type ScanType = (typeof SCAN_TYPES)[number];

/**
 * Scan types whose rows carry CVEs (`scan_cves`): the dependency scanners and
 * the full security scan, which runs Trivy too. For readers that want "the
 * latest scan that measured CVEs".
 */
export const CVE_SOURCE_SCAN_TYPES: readonly ScanType[] = ['deps_audit', 'deps', 'security_full'];

/**
 * Whether a scan row was written by `deps_audit` — the only tool that records
 * `bot_configured`. Rows from 2.0.x carry scan type 'deps', the type
 * `scan_deps` also writes, and are told apart by that very key: `scan_deps`
 * never wrote it. Without this, the latest `scan_deps` run shadowed the
 * latest `deps_audit` and read as "no dependency bot configured".
 */
export function isDepsAuditScan(scan: { scan_type: string; meta?: Record<string, unknown> }): boolean {
  if (scan.scan_type === 'deps_audit') return true;
  return scan.scan_type === 'deps' && scan.meta?.['bot_configured'] !== undefined;
}

export const TOOL_RUN_STATUSES = ['ok', 'skipped', 'failed'] as const;
export type ToolRunStatus = (typeof TOOL_RUN_STATUSES)[number];

/**
 * How complete a scan's coverage was. Derived (not persisted as a column)
 * from `tools_run` + `missing_tools`; see `tools/scanCoverage.ts`. Surfaced on
 * `ScanResult` so a "0 findings" result that scanned nothing never reads as
 * "all clear".
 */
export type ScanCoverage = 'full' | 'partial' | 'none';

export interface ToolRun {
  name: string;
  version?: string;
  status: ToolRunStatus;
  reason?: string;
  /**
   * What a pass with a target of its own looked at — `trivy-image`: the
   * image reference it scanned. `history/runCompare.ts` re-measures such a
   * pass's findings only by a pass over the same target, so scanning image B
   * never resolves image A's findings. Absent on every other pass, and on
   * rows written before it was recorded (read as "any image", as before).
   */
  target?: string;
  /**
   * `cosign-verify` only: the signer the image was verified against, in
   * canonical form (`runners/cosignCheck.ts#canonicalSignerPolicy`). Part of
   * the pass's target with `target`: a rejection for one signer is
   * re-measured only by a verification against the same signer
   * (`history/runCompare.ts#targetOf`) — a later `.*` that accepts anyone
   * never resolves it.
   */
  signer?: string;
  /**
   * A Semgrep run the shared judge (`runners/semgrepReport.ts`) found
   * `partial`: `ok`, and also listed in `missing_tools`, because these files
   * were only partly parsed (project-relative). What the CI gate's
   * `--accept-partial-parse` matches. Absent on every complete run.
   */
  partially_parsed?: PartialParse[];
  /**
   * Rules a Semgrep run did not load (a rule parse error) while the rest of
   * its rules ran — scan_sast's and bug_hunt's broken-rule shape, `ok` AND
   * missing. Their
   * findings were not looked for: `history/runCompare.ts` reads a finding of
   * one of these rules as not re-measured. `rule_id` is the id the rule's
   * findings are stored under. Absent on every other run.
   */
  failed_rules?: FailedRule[];
  /**
   * What a Semgrep run could not see that no file of `partially_parsed`
   * stands for (`runners/semgrepCoverageGaps.ts`): how many files were over
   * the size limit, how many initialised submodules hold files no listing
   * has, whether the file listing stopped early, and how many files git
   * tracks in the root `.guardian/`'s generated output, which no scan reads
   * (`platform/guardianOutput.ts`). Named in `reason` too; here as data,
   * because the CI gate never lets an acceptance of named files cover them
   * (`ci/gate.ts`). Absent: none.
   */
  unscanned?: { oversized?: number; submodules?: number; listing_incomplete?: true; guardian_output?: number };
  /**
   * The scanner is installed and ran, but its RULES did not load — none of
   * them (a Semgrep run in which every local rule failed to compile and no
   * registry pack ran), or its configuration was refused outright (an
   * unknown language, a rule missing a required key). Set on a `failed` run
   * only. A coverage warning then names the rule error, never "install the
   * scanner" (`tools/scanCoverage.ts`).
   */
  rule_config_error?: true;
  /**
   * With `rule_config_error` on a scan_sast Semgrep run: no registry or
   * project rule loaded, but the plugin's own LLM-application pack did, and
   * its findings are recorded. The run stays `failed` (the pack alone is not
   * a SAST scan); the coverage warning says what ran instead of "NOTHING was
   * scanned" (`tools/scanCoverage.ts`).
   */
  plugin_pack_only?: true;
  /**
   * A scan_sast Semgrep run without one of the plugin's own packs, not on
   * disk (a damaged install): `ok` and missing, the pack named in `reason`.
   * Here as data, because the CI gate never lets an acceptance of named files
   * cover it (`ci/gate.ts`). Absent: every pack was there.
   */
  plugin_pack_missing?: true;
  /**
   * A Semgrep run that ran the plugin's own packs, when one of them did not
   * fully run: by pack (`llm`), its status and why. Today only the LLM pack's
   * own taint fixpoint timeouts (`runners/semgrepReport.ts`,
   * `PluginPackFixpoint`) — the pack's gap, not the scan's: the run's status,
   * `missing_tools` and the CI gate are untouched. Absent: every pack the run
   * passed ran complete.
   */
  plugin_packs?: Record<string, { status: 'partial'; reason: string }>;
  /**
   * Files of the scanned project that decided part of this run and were
   * honoured on purpose — Trivy's `.trivyignore`, passed explicitly
   * (`runners/trivyRun.ts`). Named because they change what the run reports:
   * their entries are not findings. Absent: the run read no such file.
   */
  honoured_config?: string[];
  /**
   * What such a file suppressed in this run (`runners/trivyRun.ts`): counted
   * and named — in the scan's warnings, the CI gate's output and its SARIF —
   * and never a coverage gap. Absent: nothing was suppressed, or no such file
   * was read.
   */
  suppressed_by_repo_config?: RepoSuppression;
  /**
   * What a bound of the run's own left unread that is no gap — the secrets working-tree pass's files under a
   * `working-tree-encoding` over its size bounds or not on disk (`runners/gitleaksScan.ts`). Said in `reason` too; here
   * as data, because the CI gate prints each in `coverage_notes`, prefixed with the run's name (`ci/runScans.ts`): no CLI
   * output prints a reason. Never on a failed run (its gap's line holds the reason). Absent: none.
   */
  notes?: string[];
  /**
   * Responses only (`tools/responseBounds.ts`), never stored: when
   * `partially_parsed` was cut to its first entries for the MCP response,
   * how many the run named in all, and how many of each type.
   */
  partially_parsed_total?: number;
  partially_parsed_by_type?: Record<string, number>;
}

/** Findings the scanned repository's own configuration suppressed (`ToolRun.suppressed_by_repo_config`). */
export interface RepoSuppression {
  /** The project file whose entries suppressed them (`.trivyignore`). */
  file: string;
  /** How many findings it suppressed; null when the scanner cannot list them (`unlisted_because`). */
  count: number | null;
  /** Their ids, unique, in report order — the first 50. */
  ids: string[];
  /** How many distinct ids in all (`ids` holds the first 50). Absent: `ids.length`. */
  id_count?: number;
  /** The first 25, as they would have been reported, without the advisory's description. */
  findings: Finding[];
  /** Why `count` is null. */
  unlisted_because?: string;
}

/** A rule a Semgrep run did not load (`ToolRun.failed_rules`): its stored id, and Semgrep's reason. */
export interface FailedRule {
  rule_id: string;
  message: string;
}

export interface Finding {
  fingerprint: string;
  tool: string;
  rule_id?: string;
  severity: Severity;
  category: Category;
  subcategory?: string;
  title: string;
  message?: string;
  file_path?: string;
  line_start?: number;
  line_end?: number;
  snippet?: string;
  fix_available: boolean;
  fix_applied?: boolean;
  /**
   * Line-independent identity — the key every cross-scan comparison uses
   * first (suppressions, the CI baseline, `diff_scans`, `regression_alert`).
   * `fingerprint` hashes the line numbers and so changes when a line is
   * inserted above the finding; this does not. See
   * `fingerprint/findingIdentity.ts`. Absent on rows written before schema 7
   * and on findings from tools that do not compute one; consumers then fall
   * back to `fingerprint`.
   */
  identity?: string;
  /**
   * sha256 of what the finding flags (its source lines, whitespace-collapsed,
   * or `package@installed_version` for a dependency) — a hash, never the
   * text. Present exactly when `identity` is.
   */
  content_key?: string;
  /**
   * The weakness, as CWE ids (`CWE-89`), ascending — from the scanner
   * (Semgrep rule metadata, Trivy `CweIDs`, Bandit `issue_cwe`) or, for a
   * finding class that is one weakness by definition (a known-vulnerable
   * dependency, a committed secret), from its parser. An annotation: part
   * of neither `fingerprint` nor `identity`. ABSENT MEANS UNKNOWN — rows
   * stored before schema 13, and findings whose scanner named no CWE — never
   * "no weakness". See `frameworks/taxonomy.ts`.
   */
  cwe?: string[];
  /**
   * OWASP Top 10:2025 categories (`A05:2025`), in list order: the scanner's
   * own 2025 labels plus the categories OWASP maps `cwe` to
   * (`frameworks/owaspTop10_2025.ts`). Absent means unknown or unmapped —
   * never filed under a category.
   */
  owasp?: string[];
  /**
   * Other ids of the SAME vulnerability, as its scanner records them
   * (Trivy `VendorIDs`, pip-audit's OSV `aliases`, npm audit's GHSA and
   * CVE ids, WPScan's further CVEs) — never an id the text mentions. With
   * the rule id, these are the finding's own vulnerability ids
   * (`intel/vulnIds.ts`). Not part of the fingerprint or identity. Absent
   * when the scanner gave none, and on every row stored before migration 014.
   */
  vuln_aliases?: string[];
  /**
   * A scanner's finding a directive the change adds had hidden (3.21.0, `testintegrity/hiddenByDirective.ts`): the
   * directive's file, line and label — reported as the scanner finds it, judged like any other. Carried by the CI
   * verdict and the diff tools' responses; not stored (the finding's message says it).
   */
  hidden_by_added_directive?: { file: string; line: number; kind: string };
  /**
   * Bandit's (3.22.0): the first line of the statement it reports, when it starts above `line_start` (Bandit's
   * `line_range` against its `line_number`) — Bandit honours a `# nosec` on any line of it
   * (`testintegrity/hiddenByDirective.ts`). No part of the fingerprint, the identity or the keys; not stored.
   */
  span_start?: number;
  /**
   * Bandit's (3.22.0 review 1): a check Bandit runs over the whole file (B613 in 1.9.4), read from its own mark — no end
   * column (`end_col_offset` 0) on a one-line `line_range` (review 2: a node ending at column 0 spans two lines or more).
   * Bandit honours a `# nosec` on line 1 for it too, beside its own line
   * (`testintegrity/hiddenByDirective.ts`). No part of the fingerprint, the identity or the keys; not stored.
   */
  file_check?: true;
}

export interface ScanRecord {
  scan_id: string;
  scan_type: ScanType;
  project_path: string;
  tree_hash: string;
  started_at: string;
  finished_at: string | null;
  status: ScanStatus;
  tools_run: ToolRun[];
  missing_tools: string[];
  report_paths: string[];
  cached?: boolean;
  cached_from?: string;
  meta?: Record<string, unknown>;
}

export type FindingsCountBySeverity = Record<Severity, number>;

/**
 * What a `severity_min` floor withheld from ONE response — never from the
 * scan's history.
 *
 * `severity_min` is a property of the request, not of the tree that was
 * scanned, so the findings counted here ARE persisted under this scan's
 * `scan_id` and every history reader (`diff_scans`, `set_baseline`,
 * `regression_alert`, `report_export`) sees them. This block exists so the
 * caller can tell a thin response apart from a clean project, which is the
 * only difference the two have from the outside.
 *
 * A structural flattening of `severity/breakdown.ts`'s `SeverityShortfall`
 * plus the floor that produced it — declared here rather than imported so
 * `types.ts` keeps its zero imports.
 */
export interface SeverityFilterDisclosure {
  /** The floor the caller passed. */
  severity_min: Severity;
  /** How many findings this response withholds. Zero when none fell below. */
  withheld: number;
  /** Per-tier counts of the withheld findings; every tier present, zeroes included. */
  withheld_by_severity: FindingsCountBySeverity;
  /** Smallest step down from the floor that recovers anything. Null when nothing was withheld. */
  suggested_severity_min: Severity | null;
  /** How many of `withheld` that suggestion actually recovers — never assumed to be all. */
  recovered_by_suggestion: number;
}

export interface ScanResult extends ScanRecord {
  /**
   * `finished_at` minus `started_at` of the scan row, in ms — the scan that
   * produced these findings, which for a cache hit is the original run.
   * Null when the row has no finish time.
   */
  duration_ms?: number | null;
  findings_count_by_severity: FindingsCountBySeverity;
  top_findings: Finding[];
  warnings: string[];
  /**
   * Trust signal for the severity counts above. 'none' means no scanner
   * actually ran — the counts are meaningless, not clean. Derived from
   * tools_run/missing_tools; see `tools/scanCoverage.ts`.
   */
  coverage?: ScanCoverage;
  /**
   * Present whenever `severity_min` was passed. `findings_count_by_severity`
   * and `top_findings` above describe the FILTERED view; this describes what
   * that view left out, and the scan's stored findings are the union of the
   * two.
   */
  severity_filter?: SeverityFilterDisclosure;
}

export interface Cve {
  cve_id: string;
  package_name: string;
  installed_version?: string;
  fixed_version?: string;
  severity: Severity;
  first_seen_scan_id: string;
  last_seen_scan_id: string;
}

export interface Suppression {
  id: number;
  finding_fingerprint: string;
  /** The suppressed finding's `identity`, when it had one. A suppression
   *  matches a finding on either key. */
  finding_identity?: string;
  reason: string;
  created_at: string;
  expires_at?: string;
  created_by?: string;
  /**
   * The project this suppression belongs to (migration 011). Absent means
   * "every project" — every row written before this column existed, and any
   * row an older build still inserts without it — never "no project"; the
   * match predicate treats it exactly like the global behaviour it always
   * had. Present on every suppression `suppress_finding` writes from now on.
   */
  project_path?: string;
  /**
   * Migration 014: the suppression is also a VEX statement that the product
   * is `not_affected` by the CVE the finding names, for `vex_justification`'s
   * reason. Absent on an ordinary suppression — which states nothing in VEX
   * terms and is never exported as `not_affected`.
   */
  vex_status?: VexSuppressionStatus;
  /** Present exactly when `vex_status` is (suppress_finding requires it). */
  vex_justification?: OpenVexJustification;
  vex_impact_statement?: string;
}

/** The only VEX status a suppression can carry: the others are not reasons to hide a finding. */
export type VexSuppressionStatus = 'not_affected';

/**
 * OpenVEX's `not_affected` justification labels (OpenVEX spec v0.2.0, "Status
 * Justifications" — the labels of CISA's VEX Status Justifications, June 2022).
 */
export const OPENVEX_JUSTIFICATIONS = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
] as const;
export type OpenVexJustification = (typeof OPENVEX_JUSTIFICATIONS)[number];

export interface Baseline {
  id: number;
  scan_id: string;
  set_at: string;
  note?: string;
}

/**
 * One manifest-bearing directory `detectStack` found while walking the
 * project (the root itself, path `'.'`, when it has a manifest or a
 * WordPress/PHP signal of its own, plus every nested manifest up to depth 3).
 * The top-level `languages` / `package_managers` / `frameworks` on
 * {@link StackSnapshot} are the union of every entry here — added so a repo
 * whose manifests live below the root (this repo: `mcp/package.json`) is no
 * longer reported as having no languages at all.
 */
export interface SubProjectStack {
  /** `/`-separated, relative to the project root; `'.'` for the root itself. */
  path: string;
  languages: string[];
  package_managers: string[];
  frameworks: string[];
}

export interface StackSnapshot {
  os: 'linux' | 'darwin' | 'wsl' | 'debian' | 'rhel' | 'arch' | 'macos' | 'windows' | 'unknown';
  arch: string;
  languages: string[];
  package_managers: string[];
  frameworks: string[];
  existing_tools: string[];
  has_docker: boolean;
  has_compose: boolean;
  has_terraform: boolean;
  has_kubernetes: boolean;
  has_ansible: boolean;
  has_github_actions: boolean;
  has_gitlab_ci: boolean;
  /** `has_terraform || has_kubernetes || has_ansible` — one flag for "any IaC". */
  has_iac: boolean;
  /** Per-directory detail behind the top-level union — see {@link SubProjectStack}. */
  projects: SubProjectStack[];
  /**
   * Project files detection found and did not read — a link out of the
   * project or to a device, a FIFO, a file over the size cap, a directory
   * link out of the project the walk did not enter, a read past the
   * detection's budget — each with why, at most 50. What they would have
   * said (a framework, a tool, a sub-project) is missing from the arrays
   * above. Absent when every file it looked at was read.
   */
  unread_files?: Array<{ path: string; reason: string }>;
  /** How many more `unread_files` there were than the 50 listed. Absent: none. */
  unread_files_more?: number;
}

export const HTTP_METHODS = [
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'ANY',
] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

/**
 * Where a route came from. `'code'` means Semgrep matched a route registration
 * in source; `'spec'` means an OpenAPI or Swagger document declared it. The two
 * live in the same `routes[]` array so a consumer sees one inventory, but the
 * difference between them is the whole point of the spec diff — a route that is
 * only `'code'` is undocumented, and one that is only `'spec'` may not exist.
 */
export type RouteProvenance = 'code' | 'spec';

/**
 * One externally reachable HTTP route, extracted statically.
 *
 * `path_raw` is what the source literally says at the match site.
 * `path_resolved` adds any prefix we could resolve (router mounting,
 * WordPress REST namespaces).
 *
 * `path_partial` is true whenever `path_resolved` is not a usable URL path,
 * which happens for two distinct reasons:
 *   1. A prefix may be missing and we could not resolve it — the module is
 *      mounted twice, or at a computed prefix, or not mounted anywhere we can
 *      see; or a Spring / ASP.NET class-level prefix cannot be read from the
 *      controller's file (surface/resolvers/classPrefix.ts). `path_raw` is
 *      always the route's OWN path; a resolved prefix shows in `path_resolved`
 *      only.
 *   2. The captured value is not a literal path at all but a code expression
 *      (`self::NAMESPACE`, `Paths.ORDERS`, `$route`). No prefix is involved;
 *      the path itself is unknown. `path_resolved` then holds the raw source
 *      text so a human can read what was written, and `confidence` is 'low'.
 *      See `isLiteralPath` in surface/extract.ts.
 *
 * Either way consumers must not treat `path_resolved` as a complete URL path
 * — in particular, must not send a request to it.
 */
export interface RouteRecord {
  method: HttpMethod;
  provenance: RouteProvenance;
  path_raw: string;
  path_resolved: string;
  path_partial: boolean;
  file: string;
  line: number;
  framework: string;
  language: string;
  /**
   * Never inferred from the absence of an auth decorator — see the design
   * of record. 'none' is emitted only for affirmative public declarations such as
   * WordPress `permission_callback: '__return_true'`.
   */
  auth_hint: 'none' | 'required' | 'unknown';
  /**
   * Whether a check of who is asking was SEEN in the source, for a route read
   * from code (`surface/loginCheck.ts` says what each value means). An aid to
   * decide what to open first, never a verdict: `not_seen` is not missing, and
   * `on_route` does not say the record belongs to whoever asked. Absent on a
   * route of a spec, when its file could not be read, and on every snapshot
   * stored before 3.25.0.
   */
  login_check?: 'on_route' | 'in_file' | 'declared_public' | 'handler_elsewhere' | 'not_seen';
  params: string[];
  confidence: 'high' | 'medium' | 'low';
  /**
   * Framework-level route namespace, when the framework has one. Currently
   * only WordPress: `register_rest_route('myplugin/v1', '/items')` yields
   * namespace 'myplugin/v1'. Semgrep cannot concatenate two metavariables
   * into a third, so the extractor keeps them as separate fields and the WP
   * resolver combines them.
   */
  namespace?: string;
}

/**
 * Outcome of importing one OpenAPI 3.x or Swagger 2.0 document via
 * `surface/specImport.ts`. One report per spec file, regardless of how many
 * routes it yielded — a spec that parses cleanly but declares nothing is
 * still `'ok'` at the format-detection level, distinct from a document that
 * could not be parsed at all or names no recognisable version.
 */
export interface SpecFileReport {
  file: string;
  format: 'openapi-3' | 'swagger-2' | 'unknown';
  status: 'ok' | 'parse_error' | 'unsupported_version' | 'no_paths';
  routes_found: number;
  /** Present for every status except 'ok'. One line, names the cause. */
  reason?: string;
  /**
   * Path items whose value was a `$ref` this module did not turn into a
   * route — whether the ref is external (this module reads text, never a
   * filesystem, so it can't be followed) or internal (`#/...`): internal
   * `$ref`s are resolved for `parameters` entries only, never for a whole
   * path item, so an internal path-item ref is exactly as unresolved as an
   * external one. Counted, never ignored: a path item that vanished
   * silently would resurface as false dead documentation in the diff.
   */
  unresolved_refs: number;
}

/**
 * One row of `surface/specDiff.ts`'s comparison of code-extracted routes
 * against spec-declared ones. `path` is the normalised comparison key
 * (`normalisePath` output), not either route's raw or resolved path — read
 * that from `code_route` / `spec_route` when present.
 */
export interface SpecDiffEntry {
  method: HttpMethod;
  /** The normalised comparison key, human-readable: `/users/{}`. */
  path: string;
  code_route?: RouteRecord;
  spec_route?: RouteRecord;
  /** Present on `unmatchable` entries: one line saying why. */
  reason?: string;
}

/**
 * Output of `surface/specDiff.ts#diffSpecRoutes`. `null` at the call site
 * (never this type) is how "no spec was found" is distinguished from "the
 * spec documents nothing" — see that module's doc comment.
 */
export interface SpecDiff {
  /**
   * One row per (code route, spec route) PAIR sharing a normalised path and
   * a compatible method — not one row per route documented. A single `ANY`
   * code route paired against a spec path that declares both `get` and
   * `post` contributes two entries here, so `matched.length` can exceed the
   * number of distinct code or spec routes involved. Read it as "matched
   * pairs", never as "N routes are documented".
   */
  matched: SpecDiffEntry[];
  /** In the code, absent from every spec — shadow endpoints. */
  code_only: SpecDiffEntry[];
  /** In a spec, absent from the code — dead documentation. */
  spec_only: SpecDiffEntry[];
  /** Could not be classified either way. Never reported as a finding. */
  unmatchable: SpecDiffEntry[];
  /**
   * Resolvable code routes that looked like shadow endpoints — no spec route
   * matched them — but were withheld from `code_only` because a partial spec
   * route's raw path is a suffix of theirs: that spec route (its own prefix
   * unresolved, e.g. from a templated `servers[].url`) may be this very
   * route, so it was filed under `unmatchable` instead. Not a clean bill of
   * health: a single templated server URL can drive this arbitrarily high,
   * silently withholding every shadow-endpoint finding the diff would
   * otherwise report. Surfaced so that gap is visible, not just safe.
   */
  code_only_withheld: number;
  /**
   * The mirror of `code_only_withheld`: resolvable spec routes that looked
   * like dead documentation but were withheld from `spec_only` because a
   * partial code route's raw path is a suffix of theirs. Same caveat, other
   * direction — see that field's doc comment.
   */
  spec_only_withheld: number;
}

/** A `app.use('/prefix', router)`-style mount, consumed by the Node resolver. */
export interface MountRecord {
  prefix: string;
  router_var: string;
  file: string;
  line: number;
}

export interface CoverageEntry {
  language: string;
  detected: boolean;
  routes_found: number;
  /**
   * Matches Semgrep reported for this language whose captures could not be
   * read, so the routes exist but are absent from the inventory. Non-zero only
   * on a Semgrep that redacts match content AND when re-reading the source at
   * the reported offsets failed (see `surface/recoverMetavars.ts`) — no rule
   * family is refused, so this does not track any framework or language.
   */
  unreadable_matches: number;
  /**
   * 'no_rules' means the language was detected but the rule pack covers no
   * framework for it — the case most tools hide by reporting zero.
   *
   * 'unreadable' means Semgrep DID match routes here and we could not read
   * them. It exists so that case never collapses into 'no_matches', which a
   * consumer reads as "this language exposes nothing" — the inverse of the
   * truth, and the falsehood this whole tool is built to avoid.
   *
   * It no longer describes any rule family: every family is now recovered on
   * every Semgrep version. What remains is the genuine case — source that could
   * not be read at the offsets reported, e.g. a file rewritten mid-scan.
   */
  status: 'ok' | 'no_matches' | 'no_rules' | 'unreadable';
  /**
   * `guardian_kind: import` matches for this language whose specifier could
   * not be resolved to a file in the project — a bare/third-party specifier
   * (`'express'`, `'os'`), a target outside the scanned tree, or a language
   * whose imports are never resolvable at all (java, csharp, ruby, php — see
   * `RESOLVABLE_LANGUAGES` in `surface/moduleEdges.ts`). Counted rather than
   * silently dropped: `validate_finding`'s negative verdict depends on
   * knowing the import graph has a hole here. Non-zero for those four
   * languages BY DESIGN, not a defect — it is a different coverage
   * dimension from `status` above, which is about route extraction, not
   * import resolution, so a language can be `ok` here and still show 100%
   * unresolved imports.
   */
  unresolved_imports: number;
}

export interface AttackSurfaceSnapshot {
  routes: RouteRecord[];
  env_vars: { name: string; file: string; line: number }[];
  ports: { port: number; source: string }[];
  /** Precomputed view over `routes`; duplicated so consumers need no regex. */
  webhooks: RouteRecord[];
  coverage: CoverageEntry[];
  tools_run: ToolRun[];
  missing_tools: string[];
  spec_files: SpecFileReport[];
  /**
   * `null` when no spec parsed. Deliberately not an empty diff: "no spec was
   * found" and "the spec documents nothing" must stay distinguishable, or a
   * project without a spec reads as one where every endpoint is undocumented.
   */
  spec_diff: SpecDiff | null;
  /**
   * Resolved file-level import edges — the data source for `validate_finding`'s
   * import graph (`mcp/src/validate/importGraph.ts`; see that module's doc
   * comment for why file-level, not call-level). Produced by
   * `surface/moduleEdges.ts`'s `extractModuleEdges` + `resolveModuleEdges`,
   * a second, wider extraction over the same `guardian_kind: import`
   * matches `mapAttackSurface.ts` already reads for mount resolution — this
   * one requires no bound symbol, so it covers languages the mount-
   * resolution extraction does not.
   *
   * Every `module_file` here is confirmed to be a file Semgrep actually
   * scanned in this run. An edge whose target could not be resolved to a
   * real file is counted in `coverage[].unresolved_imports` instead of
   * appearing here — never guessed, because a fabricated edge would read as
   * reachability to a later consumer.
   */
  imports: { file: string; module_file: string }[];
  /**
   * The imports that name a package rather than a project file — `express`,
   * `lodash/merge`, `yaml`, `github.com/gin-gonic/gin` — and which files
   * import each, project-relative POSIX like `imports`. Stdlib modules are
   * here too; nothing tells them apart from a package by the text alone.
   * Read by `validate_finding`'s dependency provider to decide whether a
   * vulnerable package is imported, and whether by a file a route reaches
   * (`surface/moduleEdges.ts#externalImports` says what is left out).
   *
   * ABSENT on every snapshot persisted before it was recorded — "this
   * snapshot never looked" must not read as "nothing imports any package",
   * so a reader checks `=== undefined` first — and on one stored in an
   * earlier shape of this field (`surfaceRepo.ts` drops it on read).
   */
  external_imports?: ExternalImports;
  /**
   * Files Semgrep could read only in part (a warn-level `PartialParsing`, a
   * syntax error confined to one file): the routes outside the unparsed span
   * are in `routes`, the ones inside it may be missing. Present only when
   * there were some — the snapshot is then partial coverage, with `semgrep`
   * both `ok` in `tools_run` and listed in `missing_tools`. Absent on every
   * snapshot persisted before this field existed.
   */
  partially_parsed?: PartialParse[];
}

/**
 * `AttackSurfaceSnapshot.external_imports`, stored compactly: each importing
 * path once in `files`, and per (specifier, language) the indices of the
 * files that import it. The flat `{file, specifier, language}` list it
 * replaced measured 783 KB of a 933 KB snapshot at 10.5k imports.
 */
export interface ExternalImports {
  /** Project-relative POSIX files, each once, sorted — the index space of `packages[].files`. */
  files: string[];
  packages: ExternalImportEntry[];
}

export interface ExternalImportEntry {
  specifier: string;
  language: string;
  /** Indices into `ExternalImports.files`, at most `MAX_FILES_PER_PACKAGE` (`surface/moduleEdges.ts`). */
  files: number[];
  /** How many files import it in all — more than `files.length` when the list was capped. */
  file_count: number;
}

/** One file a Semgrep run could not fully parse, as `map_attack_surface` reports it. */
export interface PartialParse {
  /** Project-relative when the file is inside the project. */
  file: string;
  /** Semgrep's error type (`PartialParsing`, `Syntax error`, …). */
  type: string;
  /** The first line of Semgrep's message. */
  message: string;
  /**
   * `Fixpoint timeout` entries only (`runners/semgrepReport.ts`): how many
   * functions of this file the taint analysis gave up on. One entry per
   * file, however many functions.
   */
  functions?: number;
}

/**
 * Discriminated union covering every domain-level failure a tool can return.
 * Protocol-level failures (validation, internal exceptions) are surfaced as
 * MCP JSON-RPC errors instead — never as a `DomainError`.
 */
export const DOMAIN_ERROR_CODES = [
  'missing_scanner',
  'no_bash_shell',
  'not_a_git_repo',
  'working_tree_dirty',
  'unknown_scan_id',
  'unknown_finding',
  'requires_elevation',
  'unsupported_os',
  'output_too_large',
  'scanner_failed',
  'cancelled',
  'not_a_wordpress_install',
  'not_a_wordpress_project',
  'target_not_found',
  'unsupported_target',
  'target_not_authorized',
  'no_surface_snapshot',
  // import_sarif: why a log was refused (tools/importSarif.ts).
  'invalid_sarif',
  'outside_project',
  'refused_file',
  'not_found',
  // llm_scan and its steps llm_scan_start / llm_scan_task / llm_scan_submit (tools/llmScan*.ts).
  'invalid_input',
  'needs_surface',
  'too_many_open_plans',
  'nothing_to_plan',
  'plan_abandoned',
  'plan_corrupt',
  'needs_confirm',
  'limit_reached',
  'sampling_unavailable',
  'already_closed',
  'bad_lease',
  'too_large',
  'store_failed',
  // Another process held the database's lock past the wait (tools/index.ts).
  'database_busy',
  // A call the user's own policy refuses (create_fix_pr's apply under GUARDIAN_PULL_REQUESTS=off, fixpr/policy.ts):
  // its own code, so a host can tell a policy from a mistyped argument.
  'policy_refused',
] as const;
export type DomainErrorCode = (typeof DOMAIN_ERROR_CODES)[number];

export interface DomainError {
  code: DomainErrorCode;
  message: string;
  retry_with?: Record<string, unknown>;
}

export type ToolResult<T> =
  | ({ ok: true } & T)
  | { ok: false; error: DomainError };
