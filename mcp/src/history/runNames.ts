/**
 * The names a scan's bookkeeping uses — `tools_run[].name` and
 * `missing_tools[]` — and which findings each one speaks for.
 *
 * `history/runCompare.ts` asks, per finding, "did the scanner that reports
 * this run ok?", and the two vocabularies do not line up:
 *
 *   - deps_audit records its native auditors by COMMAND (`npm`,
 *     `pip-audit`) while npm's findings say `npm-audit`;
 *   - scan_dast records its engine as `guardian-dast`, and the engine's
 *     partial-run markers as `guardian-dast:unanswered` and
 *     `guardian-dast:wall-clock`, while its findings say `dast`;
 *   - every Trivy finding says `trivy`, whichever pass produced it
 *     (`trivy`, `trivy-image`, `trivy-config`, `trivy-dockerfile`), and
 *     scan_deps / deps_audit list a manifest Trivy produced no Result for
 *     as `trivy:<ecosystem>` (`trivy:dotnet` for a root .csproj with no
 *     packages.lock.json) beside a `trivy` that ran ok;
 *   - deps_audit's .NET SDK is recorded as `dotnet`, its findings say
 *     `dotnet-list-package`;
 *   - scan_secrets' two gitleaks passes are `gitleaks` and
 *     `gitleaks-working-tree`; the WordPress passes are `semgrep-wp` and
 *     `phpcs-wpcs`, listed missing as `semgrep` and `phpcs`;
 *   - scan_sast lists the absent .NET SDK as `dotnet-sdk`, not the
 *     `dotnet-analyzers` / `security-code-scan` analysers it runs;
 *   - audit_executive records one entry per SUB-TOOL (`deps_audit`,
 *     `security_scan_full`, …), each standing for several scanners.
 *
 * Round 3 guessed with a naming rule (a `base-variant` name also speaks for
 * `base`) and fell back to the scan's overall coverage for every name the
 * rule missed — so a failed `npm` beside an ok Trivy (coverage `partial`)
 * resolved every npm-audit finding, and a failed `guardian-dast` beside an
 * ok nuclei resolved every engine finding. This table replaces the guess.
 * It is exhaustive by test: `test/unit/history/runNames.test.ts` reads
 * every finding `tool` and every bookkeeping name out of `src/` and fails
 * on one this table does not place, on a name written through an
 * expression the test has not been taught to read, and on an entry here
 * that no scan writes any more.
 */

import { MANIFEST_ECOSYSTEMS, manifestEcosystemOfTarget } from '../runners/scannerParsers/trivy.js';
import type { Finding } from '../types.js';

/** Trivy's dependency / image pass: CVEs, licenses, secrets. */
export const TRIVY_FS = 'trivy:fs';
/** Trivy's config pass: misconfigurations (IaC, Dockerfile). */
export const TRIVY_CONFIG = 'trivy:config';
/** scan_skill's OSV lookup has a bookkeeping entry of its own (`osv.dev`). */
export const SKILL_OSV = 'guardian-scanskill:osv';

/**
 * A Trivy CVE or license finding read out of one ecosystem's lock file
 * (`packages.lock.json` → `trivy:fs:dotnet`): the findings a
 * `trivy:<ecosystem>` gap leaves unmeasured, and nothing else.
 */
export function trivyFsKey(ecosystem: string): string {
  return `${TRIVY_FS}:${ecosystem}`;
}

/** Every key Trivy's dependency pass can produce: {@link TRIVY_FS} and one per ecosystem. */
export const TRIVY_FS_KEYS: readonly string[] = [TRIVY_FS, ...MANIFEST_ECOSYSTEMS.map(trivyFsKey)];

const SKILL_TOOL = 'guardian-scanskill';
const SKILL_OSV_RULE = 'osv-vulnerable-dependency';

/**
 * The key a finding is measured under: its `tool`, split where one tool
 * name covers passes that are recorded — and can fail — separately. A Trivy
 * dependency finding is split once more, by the ecosystem of the lock file
 * it came from, because scan_deps / deps_audit record a gap per ecosystem.
 */
export function findingKey(
  f: Pick<Finding, 'tool'> & Partial<Pick<Finding, 'rule_id' | 'category' | 'subcategory' | 'file_path'>>,
): string {
  if (f.tool === 'trivy') {
    if (f.subcategory === 'secret') return TRIVY_FS;
    if (f.category !== 'license' && f.subcategory !== 'cve') return TRIVY_CONFIG;
    const eco = f.file_path === undefined ? null : manifestEcosystemOfTarget(f.file_path);
    return eco === null ? TRIVY_FS : trivyFsKey(eco);
  }
  if (f.tool === SKILL_TOOL && f.rule_id === SKILL_OSV_RULE) return SKILL_OSV;
  return f.tool;
}

/**
 * The `tool` of every finding {@link findingKey} can put under `key` — its
 * inverse, for a query that reads only one key's findings
 * (`history/openSet.ts`'s carry-forward): a Trivy key is `trivy`'s, the OSV
 * key scan_skill's, any other key its own tool.
 */
export function toolsOfKey(key: string): string[] {
  if (key.startsWith('trivy:')) return ['trivy'];
  if (key === SKILL_OSV) return [SKILL_TOOL];
  return [key];
}

interface RunName {
  /**
   * The finding keys ({@link findingKey}) this entry speaks for. Empty: it
   * reports no findings (evidence only, or metadata).
   */
  measures: readonly string[];
  /**
   * What it speaks for when it did NOT run ok, when that is more: `trivy`
   * skipped or failed means Trivy itself is absent, so no pass of it ran.
   */
  whenNotOk?: readonly string[];
  /**
   * It looks at a target no other pass looks at — `trivy-image`, a container
   * image — under keys other passes also measure: a misconfiguration is
   * `trivy:config` whether the image or the Dockerfile produced it, and the
   * finding does not say which. Every entry without this flag looks at the
   * project's files. `runCompare.ts#targetNotRun` keys a finding by the
   * target of each pass that may have produced it, in both directions: a
   * finding of a scan where this pass ran ok is re-measured only by a scan
   * that ran it ok again (a Dockerfile-only run never looked at the image),
   * and one where a project-files pass produced the key only by a scan that
   * ran such a pass (an image-only run never looked at the Dockerfile — Task
   * 24, probe H1). Which image is the run's own `ToolRun.target`: two images
   * are two targets, and a row that did not record one reads as any image.
   */
  ownTarget?: true;
  /**
   * It runs only when a caller asks for it — `trivy-image` needs an image,
   * nuclei must be requested — never merely because there is something for
   * it to scan. A newer scan that did not run it at all therefore did not
   * look (the target did not go away), and the open set keeps its older
   * findings (`runCompare.ts#openGapFor`). A pass without the flag that is
   * absent says its target is gone: Bandit once the Python is.
   */
  onRequest?: true;
}

const scanner = (...measures: string[]): RunName => ({ measures });

/** Every name a scan in this codebase writes to `tools_run` or `missing_tools`. */
export const RUN_NAMES = {
  // SAST — scan_sast, bug_hunt, review_pr, map_attack_surface, security_scan_full.
  semgrep: scanner('semgrep'),
  'semgrep-wp': scanner('semgrep'),
  bandit: scanner('bandit'),
  // scan_sast's and review_pr's Go pass (runners/gosecRun.ts), and the
  // missing_tools entry when the Go toolchain that it — and deps_audit's
  // govulncheck — loads packages through is absent.
  gosec: scanner('gosec'),
  go: scanner('gosec', 'govulncheck'),
  // scan_sast's and review_pr's C/C++ pass (runners/cppcheckRun.ts).
  cppcheck: scanner('cppcheck'),
  // scan_sast's and scan_wordpress' PHP taint pass (runners/psalmRun.ts), and
  // the missing_tools entry when the PHP runtime it runs on is absent or too old.
  psalm: scanner('psalm'),
  php: scanner('psalm'),
  // scan_sast's pass over compiled Java and Kotlin (runners/spotbugsRun.ts), FindSecBugs
  // included; and the missing_tools entry when the Java runtime that it — and
  // quality_check's detekt — runs on is absent.
  spotbugs: scanner('spotbugs'),
  java: scanner('spotbugs', 'detekt'),
  'security-code-scan': scanner('security-code-scan'),
  // scan_sast's .NET build pass: the SDK's own security analyzers, read from SARIF.
  'dotnet-analyzers': scanner('dotnet-analyzers'),
  // scan_sast's and review_pr's client-trust pass (clienttrust/clientTrustPass.ts): env
  // files (the git-ignored ones too) and Supabase migrations. Absent when the project
  // has neither: its target is gone, as Bandit's is without Python.
  'guardian-client-trust': scanner('guardian-client-trust'),
  // review_pr's and a diff-scoped scan_sast's check of the change for weakened tests
  // (testintegrity/): absent when the change touches no test file.
  'guardian-test-integrity': scanner('guardian-test-integrity'),
  // The same callers' pass over the suppressions the change adds (testintegrity/suppressions.ts):
  // absent when no changed file holds a suppression's token; skipped, never failed.
  'guardian-suppressions': scanner('guardian-suppressions'),
  // Their pass over the deferral markers the change adds (testintegrity/deferrals.ts, 3.21.0):
  // absent when no changed file of a lexed language holds a marker's token; skipped, never failed.
  'guardian-deferrals': scanner('guardian-deferrals'),
  // Their pass over this machine's personal data the change adds (testintegrity/personalData.ts, 3.21.0): absent
  // when the machine has no value to look for or no changed file holds one; skipped, never failed.
  'guardian-personal-data': scanner('guardian-personal-data'),
  // quality_check's own reading of the project's text (quality/junk.ts, 3.29.0): skipped where it
  // knows no language, failed where part of the project was not read.
  'guardian-junk': scanner('guardian-junk'),
  // review_pr's pass over the changed .sql files when the reviewed tree has a root .squawk.toml
  // (runners/squawkRun.ts): absent without one, or with no changed .sql file.
  squawk: scanner('squawk'),
  // scan_sast's missing_tools entry when the SDK that runs both analyzers is absent.
  'dotnet-sdk': scanner('security-code-scan', 'dotnet-analyzers'),

  // Secrets — scan_secrets, scan_wordpress, review_pr (runners/gitleaksScan.ts).
  gitleaks: scanner('gitleaks'),
  'gitleaks-working-tree': scanner('gitleaks'),

  // Trivy, by pass.
  trivy: { measures: TRIVY_FS_KEYS, whenNotOk: [...TRIVY_FS_KEYS, TRIVY_CONFIG] },
  // `trivy image --scanners vuln,secret,misconfig`: CVEs and secrets, and
  // the image's own misconfigurations.
  'trivy-image': { measures: [...TRIVY_FS_KEYS, TRIVY_CONFIG], ownTarget: true, onRequest: true },
  'trivy-config': scanner(TRIVY_CONFIG),
  'trivy-dockerfile': scanner(TRIVY_CONFIG),

  // scan_deps / deps_audit / scan_wordpress: Trivy ran ok but produced no Result for a
  // manifest of this ecosystem, anywhere in the tree (trivy.ts, `assessManifestCoverage`). Listed
  // missing, never ok, so each is a gap in exactly its own ecosystem's
  // dependency findings: an older scan's NuGet CVE is not re-measured when
  // packages.lock.json has gone, and an npm CVE beside it still resolves.
  // (Unlisted, the name would fall back to `trivy`'s not-ok keys — every
  // Trivy finding, IaC misconfigurations included.) One per
  // MANIFEST_ECOSYSTEMS entry: the exhaustiveness test holds the two equal.
  'trivy:npm': scanner(trivyFsKey('npm')),
  'trivy:composer': scanner(trivyFsKey('composer')),
  'trivy:dotnet': scanner(trivyFsKey('dotnet')),
  'trivy:rubygems': scanner(trivyFsKey('rubygems')),
  'trivy:cargo': scanner(trivyFsKey('cargo')),
  'trivy:gradle': scanner(trivyFsKey('gradle')),
  'trivy:python': scanner(trivyFsKey('python')),
  'trivy:go': scanner(trivyFsKey('go')),
  // The manifest walk stopped early (runners/trivyRun.ts#judgeTrivyFs):
  // coverage cannot be full, but Trivy read the whole tree — no finding of
  // its is left unmeasured by this, only the check of which manifests it read.
  'trivy:manifest-walk': scanner(),
  // A pom.xml was scanned with --offline-scan (runners/trivyRun.ts): Trivy
  // read its direct dependencies but did not fetch and resolve the
  // transitive ones — a repository's pom must not choose where Trivy fetches
  // or send the user's ~/.m2 credentials there. The direct-dependency CVEs it
  // did report are real; the transitive ones it never produced measure
  // nothing to carry forward.
  'trivy:maven-offline': scanner(),

  // deps_audit's native auditors, recorded by command: `npm audit`,
  // `pip-audit` (parsed into findings since Task 10), and the .NET SDK's
  // `dotnet list package --vulnerable`, whose findings say
  // `dotnet-list-package`.
  npm: scanner('npm-audit'),
  'pip-audit': scanner('pip-audit'),
  dotnet: scanner('dotnet-list-package'),
  // deps_audit's Go pass (runners/govulncheckRun.ts): the vulnerable functions the code calls.
  govulncheck: scanner('govulncheck'),

  // quality_check. Its read of `.guardian/budgets.yml` measures the quality
  // budgets against jscpd's and radon's own reports, so either one not
  // running ok leaves the budget findings unmeasured too.
  eslint: scanner('eslint'),
  ruff: scanner('ruff'),
  radon: { measures: ['radon'], whenNotOk: ['radon', 'budgets'] },
  jscpd: { measures: ['jscpd'], whenNotOk: ['jscpd', 'budgets'] },
  staticcheck: scanner('staticcheck'),
  shellcheck: scanner('shellcheck'),
  // quality_check's Kotlin and Ruby passes (runners/detektRun.ts, runners/rubocopRun.ts), and
  // the missing_tools entry when the Ruby runtime RuboCop runs on is absent.
  detekt: scanner('detekt'),
  rubocop: scanner('rubocop'),
  ruby: scanner('rubocop'),
  budgets: scanner('budgets'),

  // scan_containers, beside its Trivy passes: the Dockerfile linter and the
  // compose-file hardening checks.
  hadolint: scanner('hadolint'),
  'docker-compose': scanner('docker-compose'),
  // scan_containers' cosign check of the image it was given
  // (runners/cosignCheck.ts). Two passes, two keys: an existence check that
  // finds a signature must never resolve a verification's "signed by the
  // wrong identity". Each looks at its image only, and only on request (it
  // needs an image). `cosign` is only ever skipped — not installed, or
  // GUARDIAN_OFFLINE=1 — so neither pass ran.
  'cosign-verify': { measures: ['cosign-verify'], ownTarget: true, onRequest: true },
  'cosign-referrers': { measures: ['cosign-referrers'], ownTarget: true, onRequest: true },
  cosign: scanner('cosign-verify', 'cosign-referrers'),

  // scan_iac's GitHub Actions workflow passes, gated on .github/workflows
  // existing — independent of Trivy and of each other.
  zizmor: scanner('zizmor'),
  actionlint: scanner('actionlint'),

  // scan_wordpress's PHPCS pass, and its missing_tools name.
  'phpcs-wpcs': scanner('phpcs'),
  phpcs: scanner('phpcs'),

  // scan_dast: the own engine, its partial-run markers, and nuclei.
  'guardian-dast': scanner('dast'),
  'guardian-dast:unanswered': scanner('dast'),
  'guardian-dast:wall-clock': scanner('dast'),
  // The surface it probed was partial (a file Semgrep only partly parsed):
  // routes the map could not read were never probed.
  'guardian-dast:partial-surface': scanner('dast'),
  nuclei: { measures: ['nuclei'], onRequest: true }, // only with use_nuclei

  // WordPress.
  wpscan: scanner('wpscan'),
  wp_plugin_check: scanner(), // a findings-less lookup
  'wp-cli': scanner(), // wp_audit, wp_cron_audit: report through meta
  'http-probe': scanner(), // wp_rest_audit: reports through meta

  // wp_vuln_check_source: source-based WP vuln matching, no live URL.
  'wordfence-feed': scanner('wordfence'),
  'wp-plugin-api': scanner('wp-plugin-api'),
  // Named, partial sub-gaps (fix round 1) — the pass itself stayed 'ok'
  // (real matching/checking happened), but some installed components
  // could not be covered. Same pattern as `trivy:<ecosystem>` below: an
  // unlisted `base:suffix` would inherit `base`'s measures via
  // `runNameEntry`'s fallback at runtime, but the exhaustiveness test
  // requires an exact literal key, so both get their own entry.
  'wordfence-feed:unmatched-version': scanner('wordfence'),
  // A plugins/themes directory (or component) the inventory could not read — a link out of the
  // install, a network path, an unlistable directory: not inventoried, so not checked (W2E round 2).
  'wordfence-feed:not-inventoried': scanner('wordfence'),
  'wp-plugin-api:deadline': scanner('wp-plugin-api'),

  // .NET. `scan_dotnet_secrets` and `dotnet_target_framework_check` are
  // also audit_executive's entries for those sub-tools.
  scan_dotnet_secrets: scanner('scan_dotnet_secrets'),
  dotnet_efcore_audit: scanner('dotnet_efcore_audit'),
  dotnet_target_framework_check: scanner(),

  // perf_check's `perf` rows (3.17.0): report through meta, no finding.
  lighthouse: scanner(),
  k6: scanner(),

  // compliance_check: its policy-document walk, and the RGPD Semgrep pack
  // (configs/semgrep/rgpd.yml), whose findings say `semgrep`.
  'policy-docs': scanner(),

  // A `diff.staged` scope whose files changed again since `git add`
  // (`platform/scope.ts#STAGED_CONTENT_GAP`): the scanners read those files'
  // working-tree content, so what they report was measured — only not on the
  // content the commit carries. A coverage gap, no finding of its own; the
  // scan is scoped, so it never feeds the open set.
  'staged-content': scanner(),
  'semgrep-rgpd': scanner('semgrep'),

  // scan_skill.
  'guardian-scanskill:patterns': scanner(SKILL_TOOL),
  'guardian-scanskill:yara': scanner(SKILL_TOOL),
  'guardian-scanskill:taint': scanner(SKILL_TOOL),
  // The package past the walk's caps, and the files and directories it did
  // not read: a finding in them is not re-measured.
  'guardian-scanskill:walk': scanner(SKILL_TOOL),
  'guardian-scanskill:unread': scanner(SKILL_TOOL),
  'osv.dev': scanner(SKILL_OSV),

  // audit_agent_config: its own static checks of the agent workspace config.
  'agent-audit': scanner('agent-audit'),
  // audit_mcp_tools: one `mcp-tool-audit:<source>::<server>` entry per server
  // it started (`runNameEntry` reads each as a pass of this base); a server
  // that failed or was skipped leaves the audit's findings unmeasured.
  'mcp-tool-audit': scanner('mcp-tool-audit'),
  // llm_scan: the hunt's findings (tool `llm-hunt`); written by the submit step of llm_scan.
  'llm-hunt': scanner('llm-hunt'),
  // A hunt plan with hunt tasks still without a valid answer, or an entry point set aside or not visited
  // (`llmscan/planRecord.ts`, in missing_tools beside an ok `llm-hunt`): the hunt's findings are not re-measured.
  'llm-hunt:open-tasks': scanner('llm-hunt'),

  // import_sarif: the importer's own pass. It speaks for no key: an import's
  // findings carry the TOOL that wrote the log (an open set of names), and
  // only an import of the same source tool measures them
  // (`runCompare.ts#compareScansFor`, `scanRoles.ts#sameImportSlot`).
  sarif: scanner(),

  // audit_executive: one entry per sub-tool. `runCompare.ts` reads the
  // sub-scan's own bookkeeping instead whenever the row still exists; these
  // speak for a sub-tool that failed before it wrote one.
  security_scan_full: scanner('semgrep', 'bandit', 'gosec', 'cppcheck', 'psalm', 'spotbugs', 'security-code-scan', 'dotnet-analyzers', 'gitleaks', ...TRIVY_FS_KEYS, TRIVY_CONFIG),
  quality_check: scanner('eslint', 'ruff', 'radon', 'jscpd', 'staticcheck', 'shellcheck', 'detekt', 'rubocop', 'guardian-junk', 'budgets'),
  deps_audit: scanner(...TRIVY_FS_KEYS, 'npm-audit', 'pip-audit', 'dotnet-list-package', 'govulncheck'),
  compliance_check: scanner(...TRIVY_FS_KEYS, 'semgrep'),
  scan_wordpress: scanner('semgrep', 'gitleaks', ...TRIVY_FS_KEYS, 'phpcs', 'psalm'),

  // security_scan_full: its own entry for a child that threw, answered an
  // error, or is not registered — the child wrote no bookkeeping of its own.
  // (An audit reads these through the security_scan_full sub-scan.)
  scan_sast: scanner('semgrep', 'bandit', 'gosec', 'cppcheck', 'psalm', 'spotbugs', 'security-code-scan', 'dotnet-analyzers'),
  scan_secrets: scanner('gitleaks'),
  scan_deps: scanner(...TRIVY_FS_KEYS),
  scan_iac: scanner(TRIVY_CONFIG, 'zizmor', 'actionlint'),

  // generate_sbom: the producer of an SBOM row, which holds no findings.
  syft: scanner(),
} as const satisfies Record<string, RunName>;

const BY_NAME: ReadonlyMap<string, RunName> = new Map(Object.entries(RUN_NAMES));

/**
 * The entry for a bookkeeping name, or null when this table does not know
 * it. A `base:suffix` name that is not listed is a pass of `base` and speaks
 * for what `base` does — a failed one then vetoes `base`'s findings.
 */
export function runNameEntry(name: string): RunName | null {
  const listed = BY_NAME.get(name);
  if (listed !== undefined) return listed;
  const colon = name.indexOf(':');
  return colon > 0 ? (BY_NAME.get(name.slice(0, colon)) ?? null) : null;
}

/** The finding keys `name` speaks for, given whether it ran ok; null when the name is unknown. */
export function keysOfRun(name: string, ok: boolean): readonly string[] | null {
  const entry = runNameEntry(name);
  if (entry === null) return null;
  return ok ? entry.measures : (entry.whenNotOk ?? entry.measures);
}

/**
 * Every finding key some bookkeeping name speaks for. A finding whose key is
 * here, read against a scan whose bookkeeping never names it, was not
 * looked for: that scan did not run its scanner.
 */
export const KNOWN_FINDING_KEYS: ReadonlySet<string> = new Set(
  [...BY_NAME.values()].flatMap((e) => [...e.measures, ...(e.whenNotOk ?? [])]),
);
