/**
 * The bookkeeping-name table (`history/runNames.ts`) is exhaustive — by
 * reading the source, not by trusting a list.
 *
 * Round 3 aliased names by a rule (`base-variant` speaks for `base`) and
 * fell back to the scan's coverage for whatever the rule missed; it missed
 * `npm` (findings say `npm-audit`) and `guardian-dast` (findings say
 * `dast`), and a partial scan resolved their findings. So this test reads
 * `src/` for every finding `tool` a scanner can produce and every name a
 * scan writes to `tools_run` / `missing_tools`, and fails on either one the
 * table does not place — or on a table name nothing writes any more.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  KNOWN_FINDING_KEYS,
  RUN_NAMES,
  SKILL_OSV,
  TRIVY_CONFIG,
  TRIVY_FS,
  TRIVY_FS_KEYS,
  findingKey,
  keysOfRun,
  runNameEntry,
  trivyFsKey,
} from '../../../src/history/runNames.js';
import { MANIFEST_ECOSYSTEMS, MANIFEST_ECOSYSTEM_LOCKFILES } from '../../../src/runners/scannerParsers/trivy.js';

const SRC = fileURLToPath(new URL('../../../src/', import.meta.url));

function tsFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return tsFiles(p);
    return e.name.endsWith('.ts') ? [p] : [];
  });
}

const SOURCES = tsFiles(SRC).map((path) => ({
  file: relative(SRC, path).split('\\').join('/'),
  text: readFileSync(path, 'utf8'),
}));

/** Group 1 of every match; `absent` stands in for a match whose group 1 did not take part. */
function collect(
  pattern: RegExp,
  only?: (file: string) => boolean,
  absent?: string,
): Array<{ file: string; value: string }> {
  const out: Array<{ file: string; value: string }> = [];
  for (const { file, text } of SOURCES) {
    if (only !== undefined && !only(file)) continue;
    for (const m of text.matchAll(pattern)) {
      const value = m[1] ?? absent;
      if (value !== undefined) out.push({ file, value });
    }
  }
  return out;
}

/**
 * `tool: '<literal>'` keys that are not findings — response fields and
 * install records. A new one fails the test below until it is either mapped
 * (it is a finding tool) or listed here (it is not).
 */
const NOT_FINDING_TOOLS = new Set([
  'tools/perfCheck.ts:lighthouse',
  'tools/perfCheck.ts:k6',
  'tools/installToolchain.ts:all-default',
  // audit_mcp_tools' per-kind wording and severity tables, keyed by item kind.
  'mcpaudit/pins.ts:tool',
  'mcpaudit/pins.ts:high',
]);

/** Every finding `tool` value the source can produce. */
function findingTools(): string[] {
  const found = [
    // Parser constants: `const BANDIT_TOOL_NAME = 'bandit'` — exported only where another module imports it.
    ...collect(/(?:export )?const [A-Z_]+_TOOL_NAME\s*=\s*'([^']+)'/g),
    // Module constants used as `tool: TOOL` (skillaudit).
    ...collect(/\bconst TOOL\s*=\s*'([^']+)'/g),
    // Literal `tool: 'dast'` in findings built by hand (dast, dotnet).
    ...collect(/\btool:\s*'([^']+)'/g).filter((x) => !NOT_FINDING_TOOLS.has(`${x.file}:${x.value}`)),
  ];
  return [...new Set(found.map((x) => x.value))].sort();
}

/** Every name a scan in the source writes to `tools_run` or `missing_tools`. */
function bookkeepingNames(): string[] {
  const found = [
    // `{ name: 'semgrep', status: … }`, on one line or several.
    ...collect(/\{\s*name:\s*'([^']+)',\s*status:/g),
    // `missing_tools.push('semgrep')`.
    ...collect(/(?:missing_tools|missingTools)\??\.push\(\s*'([^']+)'\s*\)/g),
    // quality_check's helpers: `notInstalled(out, 'jscpd')`, `record(out, 'ruff', …)`.
    ...collect(/\b(?:notInstalled|record)\(\s*out,\s*'([^']+)'/g, (f) => f === 'tools/qualityCheck.ts'),
    // deps_audit's native auditors are recorded by command.
    ...collect(/tryNativeAudit\(\{\s*command:\s*'([^']+)'/g),
    // scan_iac's and scan_containers' Trivy config passes: `judgeTrivyConfig({ name: 'trivy-config', … })`.
    ...collect(/judgeTrivyConfig\(\{\s*name:\s*'([^']+)'/g),
    // gitleaks' passes.
    ...collect(/export const GITLEAKS_[A-Z_]+\s*=\s*'([^']+)'/g),
    // gosec's, govulncheck's, shellcheck's, cppcheck's, Psalm's, detekt's, RuboCop's and SpotBugs' passes, and the
    // Go, PHP, Java and Ruby runtimes' gaps.
    ...collect(/(?:export )?const (?:GOSEC|GO_TOOLCHAIN|GOVULNCHECK|SHELLCHECK|CPPCHECK|PSALM|PHP_RUNTIME|DETEKT|RUBOCOP|SPOTBUGS|JAVA_RUNTIME|RUBY_RUNTIME|SQUAWK)\s*=\s*'([^']+)'/g),
    // dev-guardian's own in-process passes: the client-trust checks, the test-integrity check, the suppressions pass and
    // (3.21.0) the deferral-marker and personal-data passes.
    ...collect(/export const (?:CLIENT_TRUST_TOOL|TEST_INTEGRITY_TOOL|SUPPRESSIONS_TOOL|DEFERRALS_TOOL|PERSONAL_DATA_TOOL)\s*=\s*'([^']+)'/g),
    // A staged scope's files changed again since `git add`: `export const STAGED_CONTENT_GAP = 'staged-content'`.
    ...collect(/export const STAGED_CONTENT_GAP\s*=\s*'([^']+)'/g),
    // judgeTrivyFs' walk gap: `export const TRIVY_MANIFEST_WALK_GAP = 'trivy:manifest-walk'`.
    ...collect(/export const TRIVY_[A-Z_]+_GAP\s*=\s*'([^']+)'/g),
    // audit_executive: one entry per sub-tool.
    ...collect(/const [A-Z_]*SUB_TOOLS\s*=\s*\[([^\]]+)\]/g).flatMap((x) =>
      [...x.value.matchAll(/'([^']+)'/g)].flatMap((m) => (m[1] === undefined ? [] : [{ file: x.file, value: m[1] }])),
    ),
  ];
  // scan_dast: `const DAST_ENGINE = 'guardian-dast'` and `${DAST_ENGINE}:unanswered`.
  const engine = collect(/const DAST_ENGINE\s*=\s*'([^']+)'/g)[0]?.value;
  if (engine !== undefined) {
    found.push({ file: 'tools/scanDast.ts', value: engine });
    for (const x of collect(/\$\{DAST_ENGINE\}(:[a-z-]+)/g)) found.push({ file: x.file, value: `${engine}${x.value}` });
  }
  // llm_scan: `export const LLM_HUNT_TOOL = 'llm-hunt'` and the hunt plan's pass `${LLM_HUNT_TOOL}:open-tasks`
  // (llmscan/planRecord.ts), which goes to missing_tools in an array — no `.push(…)` nor `{ name, status }` above.
  const hunt = collect(/export const LLM_HUNT_TOOL\s*=\s*'([^']+)'/g)[0]?.value;
  if (hunt !== undefined) {
    for (const x of collect(/\$\{LLM_HUNT_TOOL\}(:[a-z-]+)/g)) found.push({ file: x.file, value: `${hunt}${x.value}` });
  }
  // scan_skill's OSV entry: `name: 'osv.dev', status: report.osv.online ? …`.
  found.push(...collect(/name:\s*'(osv\.dev)'/g));
  // audit_mcp_tools: one `${MCP_AUDIT_TOOL_NAME}:<source>::<server>` per server
  // (or `:<name>` for one no config declares) — each a pass of the base name.
  found.push(...collect(/export const MCP_AUDIT_TOOL_NAME\s*=\s*'([^']+)'/g));
  // review_pr's per-file passes: `semgrepOnFiles` / `banditOnFiles` hand `name: '…'` to `scanFileBatches`.
  found.push(...collect(/\bname:\s*'([^']+)'/g, (f) => f === 'runners/fileBatchScan.ts'));
  // security_scan_full's own entry for a child that threw or answered an error: the child's name.
  found.push(...collect(/const FIRST_CHILD\s*=\s*'([^']+)'/g));
  found.push(...quoted(collect(/const OTHER_CHILDREN\s*=\s*\[([^\]]+)\]/g)));
  // generate_sbom: `let producedBy: 'syft' | 'trivy' | null`.
  found.push(...quoted(collect(/let producedBy:\s*([^=;]+)/g)));
  // scan_deps / deps_audit / scan_wordpress, through runners/trivyRun.ts#judgeTrivyFs:
  // `coverage.gaps.map((g) => `trivy:${g.ecosystem}`)`, one per ecosystem of trivy.ts' manifest-coverage table.
  for (const x of collect(/(`trivy:\$\{g\.ecosystem\}`)/g)) {
    found.push(...MANIFEST_ECOSYSTEMS.map((e) => ({ file: x.file, value: `trivy:${e}` })));
  }
  return [...new Set(found.map((x) => x.value))].sort();
}

/** Every `'…'` inside each collected value, as its own entry. */
function quoted(xs: Array<{ file: string; value: string }>): Array<{ file: string; value: string }> {
  return xs.flatMap((x) =>
    [...x.value.matchAll(/'([^']+)'/g)].flatMap((m) => (m[1] === undefined ? [] : [{ file: x.file, value: m[1] }])),
  );
}

/**
 * Bookkeeping names a scan writes through an expression rather than a
 * literal, and where {@link bookkeepingNames} reads each one's value. The
 * collectors above only see literals; a new expression fails the test below
 * until it is placed here — with the collector that reads it, or with why it
 * never reaches a `scans` row. (`history/` is left out: it reads rows.)
 */
const NAME_EXPRESSIONS: Readonly<Record<string, string>> = {
  'runners/gitleaksScan.ts:GITLEAKS_HISTORY': 'the GITLEAKS_* constants',
  'runners/gitleaksScan.ts:GITLEAKS_WORKING_TREE': 'the GITLEAKS_* constants',
  'runners/gitleaksScan.ts:name': 'a parameter only ever given a GITLEAKS_* constant',
  'runners/gitleaksScan.ts:entry.name': "noteSubmodules: the name of one of this scan's own passes (GITLEAKS_*)",
  'runners/fileBatchScan.ts:opts.name': "semgrepOnFiles' and banditOnFiles' `name: '…'`",
  'runners/scannerPasses.ts:pass.name':
    "a pass that threw: its ScannerPass `name: '…'` in tools/scanSast.ts — 'semgrep', 'bandit', 'gosec', 'cppcheck', PSALM, 'dotnet-analyzers', the names the passes write themselves",
  'runners/scannerPasses.ts:name': "the merge's copy of each pass's own missing_tools names",
  'runners/gosecRun.ts:GOSEC': 'the GOSEC / GO_TOOLCHAIN constants',
  'runners/govulncheckRun.ts:GOVULNCHECK': 'the GOVULNCHECK constant',
  'runners/cppcheckRun.ts:CPPCHECK': 'the CPPCHECK constant',
  'runners/psalmRun.ts:PSALM': 'the PSALM / PHP_RUNTIME constants',
  'tools/scanWordpress.ts:PSALM': 'the PSALM constant',
  'runners/shellcheckRun.ts:SHELLCHECK': 'the SHELLCHECK constant',
  'runners/detektRun.ts:DETEKT': 'the DETEKT / JAVA_RUNTIME constants',
  'runners/rubocopRun.ts:RUBOCOP': 'the RUBOCOP / RUBY_RUNTIME constants',
  'runners/spotbugsRun.ts:SPOTBUGS': 'the SPOTBUGS / JAVA_RUNTIME constants',
  'runners/squawkRun.ts:SQUAWK': 'the SQUAWK constant',
  'tools/reviewPr.ts:SQUAWK': 'the SQUAWK constant (runners/squawkRun.ts)',
  'tools/qualityCheck.ts:SHELLCHECK': 'the SHELLCHECK constant',
  'tools/depsAudit.ts:name': "runners/govulncheckRun.ts#govulncheckModules' `missing`: GOVULNCHECK or 'go'",
  'tools/reviewPr.ts:GOSEC': 'the GOSEC / GO_TOOLCHAIN constants',
  'tools/reviewPr.ts:name': "runners/gosecRun.ts#gosecOnPackages' `missing`: GOSEC or GO_TOOLCHAIN",
  'tools/qualityCheck.ts:name': "notInstalled's and record's name argument",
  'clienttrust/clientTrustPass.ts:CLIENT_TRUST_TOOL': 'the CLIENT_TRUST_TOOL constant (clienttrust/publicEnv.ts)',
  'testintegrity/gitChanges.ts:TEST_INTEGRITY_TOOL': 'the TEST_INTEGRITY_TOOL constant (testintegrity/detect.ts)',
  'testintegrity/gitChanges.ts:SUPPRESSIONS_TOOL': 'the SUPPRESSIONS_TOOL constant (testintegrity/suppressions.ts)',
  'testintegrity/gitChanges.ts:tool': "tokenPassFrom's `tool`: the DEFERRALS_TOOL and PERSONAL_DATA_TOOL constants",
  'testintegrity/gitChanges.ts:DEFERRALS_TOOL': 'the DEFERRALS_TOOL constant (testintegrity/deferrals.ts)',
  'testintegrity/gitChanges.ts:PERSONAL_DATA_TOOL': 'the PERSONAL_DATA_TOOL constant (testintegrity/personalData.ts)',
  'tools/reviewPr.ts:...result.missing': "runClientTrustChecks' `missing`: CLIENT_TRUST_TOOL",
  'tools/reviewPr.ts:...integrity.missing': "runTestIntegrityCheck's `missing`: TEST_INTEGRITY_TOOL",
  'tools/scanSast.ts:...result.missing': "runClientTrustChecks' and runTestIntegrityCheck's `missing`: CLIENT_TRUST_TOOL, TEST_INTEGRITY_TOOL",
  'tools/qualityCheck.ts:opts.name': "runOnFileBatches' `name: '…'` (ruff, radon, eslint)",
  'tools/auditExecutive.ts:name': 'the *SUB_TOOLS arrays',
  'tools/securityScanFull.ts:name': 'FIRST_CHILD and OTHER_CHILDREN',
  'tools/scanDast.ts:DAST_ENGINE': 'DAST_ENGINE',
  'tools/scanDast.ts:`${DAST_ENGINE}:unanswered`': 'the `${DAST_ENGINE}:…` passes',
  'tools/scanDast.ts:`${DAST_ENGINE}:wall-clock`': 'the `${DAST_ENGINE}:…` passes',
  'tools/scanDast.ts:`${DAST_ENGINE}:partial-surface`': 'the `${DAST_ENGINE}:…` passes',
  'tools/generateSbom.ts:producedBy': "producedBy's declared type",
  'tools/mapAttackSurface.ts:RECOVERY_STEP':
    'never reaches a scans row: map_attack_surface returns its tools_run and caches the surface, writing no scan',
  'tools/reviewPr.ts:...secrets.missing_tools': "a copy of gitleaksScan's names",
  'tools/scanWordpress.ts:...secrets.missing_tools': "a copy of gitleaksScan's names",
  'tools/scanDeps.ts:...judged.missing':
    "runners/trivyRun.ts#judgeTrivyFs' `missing`: 'trivy', or `trivy:${g.ecosystem}` per MANIFEST_ECOSYSTEMS entry",
  'tools/depsAudit.ts:...judged.missing':
    "runners/trivyRun.ts#judgeTrivyFs' `missing`: 'trivy', or `trivy:${g.ecosystem}` per MANIFEST_ECOSYSTEMS entry",
  'tools/reviewPr.ts:...scoped.missing':
    "runners/trivyRun.ts#judgeTrivyFs' `missing`: 'trivy', or `trivy:${g.ecosystem}` per MANIFEST_ECOSYSTEMS entry",
  'tools/complianceCheck.ts:...judged.missing':
    "runners/trivyRun.ts#judgeTrivyFs' `missing`: 'trivy', or `trivy:${g.ecosystem}` per MANIFEST_ECOSYSTEMS entry",
  'tools/scanToolFactory.ts:STAGED_CONTENT_GAP': 'the STAGED_CONTENT_GAP constant (platform/scope.ts)',
  'tools/scanWordpress.ts:...judged.missing':
    "runners/trivyRun.ts#judgeTrivyFs' `missing`: 'trivy', or `trivy:${g.ecosystem}` per MANIFEST_ECOSYSTEMS entry",
  'runners/trivyConfig.ts:name': "judgeTrivyConfig's `name: '…'` ('trivy-config', 'trivy-dockerfile')",
  'tools/scanIac.ts:...judged.missing': "judgeTrivyConfig's `missing`: its own `name: '…'`",
  'tools/scanContainers.ts:...judged.missing': "judgeTrivyConfig's `missing`: its own `name: '…'`",
  'tools/scanIac.ts:spec.name': "runWorkflowScanner's own WorkflowScannerSpec.name — the caller only ever passes the literals 'zizmor' or 'actionlint'",
  'tools/scanIac.ts:run.toolRun.name': "the missing_tools push for a workflow scanner runWorkflowScanner reported missing — copies that same run's own toolRun.name ('zizmor'/'actionlint')",
  'tools/auditAgentConfig.ts:unreadName':
    '`agent-audit:<source label>` — a failed pass of the agent-audit base (a config that exists and was not read), which runNameEntry falls back to',
  'ci/runScans.ts:SEMGREP_TOOL_NAME': "the SEMGREP_TOOL_NAME constant: the suppressions step's second Semgrep run that could not be made (3.21.0)",
  'ci/runScans.ts:BANDIT_TOOL_NAME':
    "the BANDIT_TOOL_NAME constant ('bandit', runners/scannerParsers/bandit.ts): the suppressions step's Bandit run with no report to repeat (3.22.0)",
  'ci/runScans.ts:name':
    "restoreStep's gaps: its own runs' names — semgrepOnFiles' 'semgrep', GITLEAKS_WORKING_TREE (3.21.0), banditOnFiles' 'bandit' (3.22.0)",
  'tools/reviewPr.ts:SUPPRESSIONS_TOOL': "the SUPPRESSIONS_TOOL constant: the configuration pass's note (3.21.0)",
  'tools/scanSast.ts:SUPPRESSIONS_TOOL': "the SUPPRESSIONS_TOOL constant: the configuration pass's note (3.21.0)",
  'tools/auditMcpTools.ts:runName':
    "`${MCP_AUDIT_TOOL_NAME}:<server>` — a pass of the MCP_AUDIT_TOOL_NAME base, which runNameEntry falls back to",
};

/** Every `tools_run` / `missing_tools` write whose name is an expression, as `file:expression`. */
function nameExpressions(): string[] {
  const writes = (file: string): boolean => !file.startsWith('history/');
  const found = [
    // `{ name: GITLEAKS_HISTORY, status: … }`, `{ name, status: … }`, `{ name: `${DAST_ENGINE}:…`, status: … }`.
    ...collect(/\{\s*name(?:\s*:\s*(`[^`]*`|[^,}]+?))?\s*,\s*status\s*:/g, writes, 'name'),
    // `missing_tools.push(name)`, `missing_tools.push(...other.missing_tools)`.
    ...collect(/(?:missing_tools|missingTools)\??\.push\(\s*([^)]+?)\s*\)/g, writes),
  ];
  return [...new Set(found.filter((x) => !/^'[^']*'$/.test(x.value)).map((x) => `${x.file}:${x.value}`))].sort();
}

/** The keys a finding of `tool` can have (Trivy split by pass and lock file ecosystem, scan_skill by pass). */
function keysOfTool(tool: string): string[] {
  const lockFiles = MANIFEST_ECOSYSTEM_LOCKFILES.flatMap((e) => e.lockfiles);
  const shapes = [
    { tool },
    { tool, subcategory: 'cve' },
    { tool, category: 'license' as const },
    { tool, subcategory: 'misconfiguration' },
    { tool, rule_id: 'osv-vulnerable-dependency' },
    ...lockFiles.flatMap((file_path) => [
      { tool, subcategory: 'cve', file_path },
      { tool, category: 'license' as const, file_path },
    ]),
  ];
  return [...new Set(shapes.map((s) => findingKey(s)))];
}

describe('runNames: exhaustive over the source', () => {
  const tools = findingTools();
  const names = bookkeepingNames();

  it('the source scan finds what it must (positive control)', () => {
    expect(tools).toEqual(
      expect.arrayContaining([
        'npm-audit', 'dast', 'nuclei', 'trivy', 'semgrep', 'gitleaks', 'bandit', 'phpcs', 'security-code-scan',
        'guardian-scanskill', 'scan_dotnet_secrets', 'dotnet_efcore_audit', 'wpscan', 'eslint', 'ruff',
        'hadolint', 'docker-compose', 'budgets', 'pip-audit', 'dotnet-list-package', 'agent-audit',
        'zizmor', 'actionlint', 'mcp-tool-audit',
      ]),
    );
    expect(names).toEqual(
      expect.arrayContaining([
        'npm', 'pip-audit', 'guardian-dast', 'guardian-dast:unanswered', 'guardian-dast:wall-clock', 'nuclei',
        'gitleaks', 'gitleaks-working-tree', 'trivy', 'trivy-image', 'trivy-config', 'trivy-dockerfile',
        'semgrep-wp', 'phpcs-wpcs', 'phpcs', 'dotnet-sdk', 'security-code-scan', 'osv.dev', 'jscpd',
        'security_scan_full', 'deps_audit', 'quality_check', 'compliance_check', 'scan_wordpress',
        'hadolint', 'docker-compose', 'budgets', 'scan_sast', 'scan_iac', 'syft', 'dotnet', 'agent-audit',
        'zizmor', 'actionlint', 'mcp-tool-audit',
        'trivy:npm', 'trivy:dotnet',
      ]),
    );
    expect(nameExpressions()).toEqual(
      expect.arrayContaining(['runners/gitleaksScan.ts:GITLEAKS_HISTORY', 'tools/securityScanFull.ts:name']),
    );
  });

  it('every finding tool a scanner produces is measured by some bookkeeping name', () => {
    const measured = new Set(Object.values(RUN_NAMES).flatMap((e) => [...e.measures]));
    const unplaced = tools.flatMap((t) => keysOfTool(t).filter((k) => !measured.has(k)).map((k) => `${t} (${k})`));
    expect(unplaced).toEqual([]);
  });

  it('every bookkeeping name a scan writes is in the table', () => {
    expect(names.filter((n) => !Object.hasOwn(RUN_NAMES, n))).toEqual([]);
  });

  it('every name written through an expression is one the collectors read (or never reaches a scan)', () => {
    expect(nameExpressions().filter((x) => !Object.hasOwn(NAME_EXPRESSIONS, x))).toEqual([]);
  });

  it('every name in the table is still written by some scan (no stale entries)', () => {
    expect(Object.keys(RUN_NAMES).filter((n) => !names.includes(n))).toEqual([]);
    expect(Object.keys(NAME_EXPRESSIONS).filter((x) => !nameExpressions().includes(x))).toEqual([]);
  });
});

describe('runNames: the pairs that do not share a name', () => {
  it.each([
    ['npm', ['npm-audit']],
    ['pip-audit', ['pip-audit']],
    ['dotnet', ['dotnet-list-package']],
    ['agent-audit', ['agent-audit']],
    ['mcp-tool-audit:.mcp.json::github', ['mcp-tool-audit']],
    ['guardian-dast', ['dast']],
    ['guardian-dast:unanswered', ['dast']],
    ['guardian-dast:wall-clock', ['dast']],
    ['semgrep-wp', ['semgrep']],
    ['phpcs-wpcs', ['phpcs']],
    ['gitleaks-working-tree', ['gitleaks']],
    ['dotnet-sdk', ['security-code-scan', 'dotnet-analyzers']],
    ['trivy-image', [...TRIVY_FS_KEYS, TRIVY_CONFIG]],
    ['hadolint', ['hadolint']],
    ['docker-compose', ['docker-compose']],
    ['budgets', ['budgets']],
    ['scan_sast', ['semgrep', 'bandit', 'gosec', 'cppcheck', 'psalm', 'spotbugs', 'security-code-scan', 'dotnet-analyzers']],
    ['php', ['psalm']],
    ['cppcheck', ['cppcheck']],
    ['go', ['gosec', 'govulncheck']],
    ['scan_iac', [TRIVY_CONFIG, 'zizmor', 'actionlint']],
    ['zizmor', ['zizmor']],
    ['actionlint', ['actionlint']],
    ['syft', []],
    ['trivy-config', [TRIVY_CONFIG]],
    ['trivy-dockerfile', [TRIVY_CONFIG]],
    ['osv.dev', [SKILL_OSV]],
    ['deps_audit', [...TRIVY_FS_KEYS, 'npm-audit', 'pip-audit', 'dotnet-list-package', 'govulncheck']],
    ['scan_deps', TRIVY_FS_KEYS],
    ['trivy:npm', [trivyFsKey('npm')]],
    ['trivy:dotnet', [trivyFsKey('dotnet')]],
  ])('%s measures %j', (name, keys) => {
    expect(keysOfRun(name, true)).toEqual(keys);
  });

  it("jscpd or radon not ok leaves the quality budgets unmeasured: they are read from those scanners' reports", () => {
    expect(keysOfRun('jscpd', true)).toEqual(['jscpd']);
    expect(keysOfRun('jscpd', false)).toEqual(['jscpd', 'budgets']);
    expect(keysOfRun('radon', false)).toEqual(['radon', 'budgets']);
  });

  it("cosign's two passes each measure their own findings, on the image they were given, only on request", () => {
    // A verification and an existence check are different measurements: a
    // later existence-only scan that finds a signature must never resolve an
    // earlier "signed by the wrong identity" finding.
    expect(keysOfRun('cosign-verify', true)).toEqual(['cosign-verify']);
    expect(keysOfRun('cosign-referrers', true)).toEqual(['cosign-referrers']);
    // `cosign` is only ever skipped (not installed, offline): neither pass ran.
    expect(keysOfRun('cosign', false)).toEqual(['cosign-verify', 'cosign-referrers']);
    for (const name of ['cosign-verify', 'cosign-referrers']) {
      expect(runNameEntry(name)?.ownTarget, name).toBe(true);
      expect(runNameEntry(name)?.onRequest, name).toBe(true);
    }
  });

  it('`trivy-image` looks at a target no other pass does; the Dockerfile and IaC passes do not', () => {
    expect(runNameEntry('trivy-image')?.ownTarget).toBe(true);
    expect(runNameEntry('trivy-dockerfile')?.ownTarget).toBeUndefined();
    expect(runNameEntry('trivy-config')?.ownTarget).toBeUndefined();
  });

  it('`trivy` that ran ok is the dependency pass; not ok, Trivy is absent and no pass ran', () => {
    expect(keysOfRun('trivy', true)).toEqual(TRIVY_FS_KEYS);
    expect(keysOfRun('trivy', false)).toEqual([...TRIVY_FS_KEYS, TRIVY_CONFIG]);
  });

  it('an unlisted `base:suffix` is a pass of a known base; anything else is unknown', () => {
    expect(runNameEntry('guardian-dast:some-new-pass')?.measures).toEqual(['dast']);
    expect(keysOfRun('some-future-scanner', true)).toBeNull();
    // Not the prototype's keys.
    expect(keysOfRun('constructor', true)).toBeNull();
    expect(KNOWN_FINDING_KEYS.has('npm-audit')).toBe(true);
  });

  it('Trivy findings are keyed by the pass that produces them', () => {
    expect(findingKey({ tool: 'trivy', subcategory: 'cve' })).toBe(TRIVY_FS);
    expect(findingKey({ tool: 'trivy', category: 'license' })).toBe(TRIVY_FS);
    expect(findingKey({ tool: 'trivy', subcategory: 'misconfiguration' })).toBe(TRIVY_CONFIG);
    expect(findingKey({ tool: 'npm-audit', subcategory: 'cve' })).toBe('npm-audit');
  });
});

describe('runNames: a Trivy ecosystem gap (`trivy:<ecosystem>`) speaks for that ecosystem only', () => {
  // Decision: scan_deps / deps_audit list `trivy:<ecosystem>` missing when
  // Trivy ran ok but produced no Result for a root manifest of that
  // ecosystem. Excluding the name (it measures nothing) would let an older
  // scan's CVE from a lock file that has since gone read "resolved"; the old
  // fallback to the `trivy` entry vetoed every Trivy finding, npm CVEs and
  // IaC misconfigurations included, for as long as one .csproj lacked a lock
  // file. So a dependency finding is keyed by its lock file's ecosystem, and
  // the gap names exactly that key.
  it.each([
    ['packages.lock.json', 'dotnet'],
    ['src/Api/packages.lock.json', 'dotnet'],
    ['src\\Api\\packages.lock.json', 'dotnet'],
    ['packages.config', 'dotnet'],
    ['package-lock.json', 'npm'],
    ['web/yarn.lock', 'npm'],
    ['pnpm-lock.yaml', 'npm'],
    ['bun.lock', 'npm'],
    ['composer.lock', 'composer'],
    ['Gemfile.lock', 'rubygems'],
    ['Cargo.lock', 'cargo'],
  ])('a CVE or license finding in %s is keyed to %s', (file_path, eco) => {
    expect(findingKey({ tool: 'trivy', subcategory: 'cve', file_path })).toBe(trivyFsKey(eco));
    expect(findingKey({ tool: 'trivy', category: 'license', file_path })).toBe(trivyFsKey(eco));
  });

  it('anything else Trivy reports stays on its pass key', () => {
    // An OS package in an image, a Maven pom, a secret: none of them is what
    // a manifest gap left unmeasured. (A Go module is, since review I1: a
    // go.mod Trivy could not parse is the `trivy:go` gap.)
    expect(findingKey({ tool: 'trivy', subcategory: 'cve', file_path: 'alpine:3.18 (alpine 3.18.4)' })).toBe(TRIVY_FS);
    expect(findingKey({ tool: 'trivy', subcategory: 'cve', file_path: 'go.mod' })).toBe(trivyFsKey('go'));
    expect(findingKey({ tool: 'trivy', subcategory: 'cve', file_path: 'pom.xml' })).toBe(TRIVY_FS);
    expect(findingKey({ tool: 'trivy', subcategory: 'secret', file_path: 'package-lock.json' })).toBe(TRIVY_FS);
    expect(findingKey({ tool: 'trivy', subcategory: 'misconfiguration', file_path: 'package-lock.json' })).toBe(
      TRIVY_CONFIG,
    );
  });

  it('every manifest ecosystem has its own entry, which measures that ecosystem and nothing else', () => {
    for (const eco of MANIFEST_ECOSYSTEMS) {
      expect(Object.hasOwn(RUN_NAMES, `trivy:${eco}`)).toBe(true);
      expect(keysOfRun(`trivy:${eco}`, false)).toEqual([trivyFsKey(eco)]);
      expect(keysOfRun(`trivy:${eco}`, true)).toEqual([trivyFsKey(eco)]);
    }
  });

  it('every entry that measures Trivy dependency findings measures every ecosystem of them', () => {
    const measuresFs = Object.entries(RUN_NAMES).filter(([, e]) => (e.measures as readonly string[]).includes(TRIVY_FS));
    expect(measuresFs.map(([n]) => n)).toEqual(
      expect.arrayContaining(['trivy', 'trivy-image', 'scan_deps', 'deps_audit', 'security_scan_full']),
    );
    for (const [, e] of measuresFs) expect(e.measures).toEqual(expect.arrayContaining([...TRIVY_FS_KEYS]));
  });
});
