/**
 * Semgrep `--json` output parser.
 *
 * Maps each entry in `results[]` to a single Finding:
 *   - severity:    extra.severity (INFO/WARNING/ERROR) → info/medium/high,
 *                  bumped to `critical` for security rules — unless the rule
 *                  states its severity on dev-guardian's scheme in
 *                  `metadata.guardian_severity` (info … critical), which wins.
 *   - category:    extra.metadata.category when present, else heuristic on
 *                  the check_id; falls back to 'quality'.
 *   - subcategory: extra.metadata.subcategory or heuristic
 *   - rule_id:     check_id
 *   - file_path:   path, normalised to project-relative POSIX
 *   - line range:  start.line .. end.line
 *   - snippet:     extra.lines, clamped to 1 KB by `makeFinding`
 *   - fix_available: true when `extra.fix` (autofix string) exists
 *   - cwe / owasp: extra.metadata.cwe and extra.metadata.owasp, each a string
 *                  or a list (the registry writes lists; `getString` used to
 *                  drop them) — see `frameworks/taxonomy.ts`. Only 2025
 *                  OWASP labels count; a 2017/2021 one is never renumbered.
 */

import { SEVERITIES, type Category, type Finding, type Severity } from '../../types.js';
import { CONTAINER_PROJECT_ROOT } from '../dockerScanner.js';
import { redactCredentialSnippet } from '../../redaction/secretFindingRedaction.js';
import { notLocalProgram } from '../localProgram.js';
import { localRuleIdNormalizer, type RuleIdContext } from '../semgrepRuleIds.js';
import {
  asArray,
  getNumber,
  getProp,
  getString,
  makeFinding,
  normalizeSeverity,
  parseInputAsJson,
  toRelativeIfPossible,
  type ParserContext,
  type ParserOutput,
  type ScannerParser,
} from './index.js';

/** The `tool` of every Semgrep finding (the CI gate's taint-incomplete relaxation reads only those, `ci/gate.ts`). */
export const SEMGREP_TOOL_NAME = 'semgrep';

export const semgrepParser: ScannerParser = {
  name: SEMGREP_TOOL_NAME,
  parse(input: unknown, ctx: ParserContext = {}): ParserOutput {
    const root = parseInputAsJson(input);
    const results = asArray(getProp(root, 'results'));
    const findings: Finding[] = [];

    for (const raw of results) {
      const finding = mapResult(raw, ctx);
      if (finding) findings.push(finding);
    }

    return { findings, cves: [] };
  },
};

/**
 * {@link semgrepParser} for a run that passed these `--config` values: a
 * rule from one of their local files is stored under the id
 * `runners/semgrepRuleIds.ts` gives it — a project rule's id from the
 * project root, a plugin pack's rule's own id, any other file's as Semgrep
 * spells it — never under the path of the machine it ran on (`rule_id` is
 * part of a finding's identity). `rules.projectPath` defaults to the parse
 * context's project, `rules.cwd` (Semgrep's working directory) to the
 * project. Registry ids are passed through unchanged.
 */
export function semgrepParserFor(configs: readonly string[], rules: RuleIdContext = {}): ScannerParser {
  return {
    name: SEMGREP_TOOL_NAME,
    parse: (input, ctx = {}) => {
      const projectPath = rules.projectPath ?? ctx.project_path;
      const normalize = localRuleIdNormalizer(configs, {
        ...rules,
        ...(projectPath !== undefined ? { projectPath } : {}),
      });
      const out = semgrepParser.parse(input, { ...ctx, semgrep_rule_id: normalize });
      return { ...out, findings: inLocalProgram(withoutRegistryTwins(out.findings), ctx.project_path) };
    },
  };
}

/** The registry's rules for a downloaded script run at once in a workflow step, and the plugin's own (`configs/semgrep/workflows.yml`), which also reads the blocks Semgrep's shell parser no longer does. */
const REGISTRY_REMOTE_SCRIPT = /^yaml\.github-actions\.(?:[\w-]+\.)*(?:gha-curl-pipe-shell|curl-eval)$/;
const OWN_REMOTE_SCRIPT = 'workflow-remote-script-run';

/** One step, one finding: the plugin's leaves where the registry's rule reported the same line, so an accepted one does not come back under another name. */
function withoutRegistryTwins(findings: Finding[]): Finding[] {
  const at = (f: Finding): string => `${String(f.line_start)} ${String(f.file_path)}`;
  const told = new Set(findings.filter((f) => REGISTRY_REMOTE_SCRIPT.test(f.rule_id ?? '')).map(at));
  return told.size === 0 ? findings : findings.filter((f) => f.rule_id !== OWN_REMOTE_SCRIPT || !told.has(at(f)));
}

/**
 * Semgrep's registry rule that takes every parameter of a function for an
 * attacker's text (its own metadata: confidence LOW). In a program with nobody
 * else's input — `runners/localProgram.ts` — it is `info`, and says so.
 */
const ANY_PARAMETER_RULE = /^javascript\.(?:[\w-]+\.)*path-join-resolve-traversal$/;
const IN_LOCAL_PROGRAM =
  'Only info here: this rule takes any function parameter for an attacker\'s text, and the project is a local program — ' +
  'private, no runtime dependencies, and no code of it takes a request. It is medium again as soon as one of those changes.';

function inLocalProgram(findings: Finding[], projectPath: string | undefined): Finding[] {
  const aboveInfo = (f: Finding): boolean => f.severity !== 'info' && f.rule_id !== undefined && ANY_PARAMETER_RULE.test(f.rule_id);
  // Asked once, and only when the rule fired: the answer reads the project's code.
  if (projectPath === undefined || !findings.some(aboveInfo) || notLocalProgram(projectPath) !== null) return findings;
  return findings.map((f) => (aboveInfo(f) ? { ...f, severity: 'info', message: f.message === undefined ? IN_LOCAL_PROGRAM : `${f.message} ${IN_LOCAL_PROGRAM}` } : f));
}

function mapResult(raw: unknown, ctx: ParserContext): Finding | null {
  const extra = getProp(raw, 'extra');
  const start = getProp(raw, 'start');
  const end = getProp(raw, 'end');
  const metadata = getProp(extra, 'metadata');

  const reportedId = getString(raw, 'check_id');
  const checkId = reportedId === undefined ? undefined : (ctx.semgrep_rule_id?.(reportedId) ?? reportedId);
  const message = getString(extra, 'message');
  const filePath = getString(raw, 'path');
  if (!checkId || !filePath) return null;

  const severity = mapSeverity(getString(extra, 'severity'), metadata);
  const category = mapCategory(metadata, checkId);
  const subcategory = mapSubcategory(metadata, checkId);
  const lineStart = getNumber(start, 'line');
  const lineEnd = getNumber(end, 'line') ?? lineStart;

  const fixAvailable =
    getString(extra, 'fix') !== undefined ||
    Array.isArray(getProp(extra, 'fixed_lines'));

  const input: Parameters<typeof makeFinding>[0] = {
    tool: SEMGREP_TOOL_NAME,
    rule_id: checkId,
    severity,
    category,
    title: shortenTitle(message, checkId),
    fix_available: fixAvailable,
    file_path: relativePath(filePath, ctx.project_path),
    taxonomy: { cwe: getProp(metadata, 'cwe'), owasp: getProp(metadata, 'owasp') },
  };
  if (message !== undefined) input.message = message;
  if (subcategory !== undefined) input.subcategory = subcategory;
  if (lineStart !== undefined) input.line_start = lineStart;
  if (lineEnd !== undefined) input.line_end = lineEnd;
  const snippet = getString(extra, 'lines');
  if (snippet !== undefined) input.snippet = snippet;

  // The registry secrets family (and any other rule/subcategory naming a
  // credential) reports the real matched text in `extra.lines` when the
  // caller is logged in or running via Docker — the anonymous "requires
  // login" placeholder is the only case that redacts itself. Redacted here,
  // at the source, rather than trusted to a later step.
  return redactCredentialSnippet(makeFinding(input));
}

/**
 * Project-relative POSIX path. A path still absolute under the container
 * mount after relativising against the host project is a Docker-fallback
 * result (`/src/app.js`) and loses the mount prefix, so it reads exactly as
 * the native run of the same tree would (`app.js`) — fingerprints, dedupe
 * and baselines all key on it. A native run can never produce such a path:
 * every file it reports lies under the project path, which the first step
 * already removed (a project that genuinely lives at `/src` included).
 */
function relativePath(filePath: string, projectPath: string | undefined): string {
  const rel = toRelativeIfPossible(filePath, projectPath);
  const mount = `${CONTAINER_PROJECT_ROOT}/`;
  return rel.startsWith(mount) ? rel.slice(mount.length) : rel;
}

function mapSeverity(rawSeverity: string | undefined, metadata: unknown): Severity {
  // A rule may say where it sits on dev-guardian's scheme: a heuristic
  // security rule is `high`, which ERROR + category security (critical) and
  // WARNING (medium) cannot express (configs/semgrep/client-trust.yml).
  const stated = getString(metadata, 'guardian_severity')?.trim().toLowerCase();
  const declared = SEVERITIES.find((s) => s === stated);
  if (declared !== undefined) return declared;
  // Semgrep's three-level severity is too coarse for security rules; if the
  // rule self-identifies as security, bump ERROR → critical so it actually
  // shows up in the critical bucket.
  const base = normalizeSeverity(rawSeverity);
  const cat = getString(metadata, 'category')?.toLowerCase();
  if (base === 'high' && (cat === 'security' || cat === 'vulnerability')) return 'critical';
  return base;
}

function mapCategory(metadata: unknown, checkId: string): Category {
  const explicit = getString(metadata, 'category')?.toLowerCase();
  if (explicit) {
    if (explicit === 'security' || explicit === 'vulnerability') return 'security';
    if (explicit === 'performance') return 'performance';
    // `correctness` is a bug class. It used to sit in the quality branch
    // above this one too, which matched first, so the bug mapping written
    // for it never ran.
    if (explicit === 'bug' || explicit === 'correctness') return 'bug';
    if (explicit === 'best-practice' || explicit === 'maintainability') return 'quality';
  }

  // Heuristic on the check_id string.
  const lowered = checkId.toLowerCase();
  if (
    /(security|audit|sqli|xss|injection|secret|crypto|csrf|ssrf|deserial|path[-_]traversal)/i.test(
      lowered,
    )
  ) {
    return 'security';
  }
  if (/(perf|performance|n-plus-one|slow)/i.test(lowered)) return 'performance';
  if (/(bug|race|null|undefined|nullable|off[-_]by[-_]one)/i.test(lowered)) return 'bug';
  return 'quality';
}

function mapSubcategory(metadata: unknown, checkId: string): string | undefined {
  const explicit = getString(metadata, 'subcategory');
  if (explicit) return explicit.toLowerCase();
  const owasp = getString(metadata, 'owasp');
  if (owasp) return owasp.toLowerCase().split(':')[0];
  // Try the last segment of the check_id as a coarse subcategory.
  const parts = checkId.split('.');
  const last = parts.at(-1);
  return last && last !== checkId ? last : undefined;
}

function shortenTitle(message: string | undefined, checkId: string): string {
  if (message && message.length > 0) {
    const firstLine = message.split(/\r?\n/)[0] ?? message;
    return firstLine.length > 140 ? firstLine.slice(0, 137) + '…' : firstLine;
  }
  return checkId;
}
