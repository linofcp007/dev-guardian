/**
 * A scanned repository's own configuration for the scanners it is scanned
 * with — one convention for every runner (round 4, item 3; round 5, item 2).
 *
 * A file a scanner reads from the project decides part of what the scan
 * reports. Where that is the project's call to make — its accepted risks,
 * its rule selection, its ignores — the file is honoured, and the run that
 * read it NAMES it: `tools_run[].honoured_config` lists the files, and the
 * run's reason says what they decide ("honoured the project's .bandit (its
 * skips and tests decide what is reported)"). {@link REPO_CONFIG} is the one
 * table of which runner reads which files; `test/unit/runners/repoConfig
 * .test.ts` fails when a scanner is spawned in `src/` without an entry here
 * (or in {@link NO_REPO_CONFIG}, saying why it reads none), or when the file
 * that spawns it does not name what it reads.
 *
 * Where honouring is not legitimate — a `trivy.yaml` that can point Trivy at
 * another server, a `.syft.yaml`, a `.bandit` below the root — the helper
 * that spawns the scanner keeps the file out instead (`trivyRun.ts`,
 * `syftRun.ts`, scan_sast's `--ini`), and there is nothing to name.
 *
 * `nested` files apply below the root too, each to its own subtree
 * (measured for `.semgrepignore` on Semgrep 1.176.1: a `sub/.semgrepignore`
 * excluded `sub/deep/`): every one the scanner would read is found — git's
 * own listing in a work tree (tracked, and untracked files `.gitignore` does
 * not exclude), else a bounded walk — and named.
 *
 * Every listing and read goes through `platform/projectFs.ts` (review of
 * 3.0, W2E): a `when` file used to be `stat`ed for its size and then read,
 * and a FIFO swapped in between blocked the read. A config that could not be
 * checked is never treated as absent: one present as a link (which the
 * scanner follows — a `.gitleaks.toml` link to an allow-everything config
 * took gitleaks from 1 finding to 0, and was named nowhere), a FIFO or a
 * directory, one whose `when` file could not be read, and a directory the
 * nested walk could not list are all named, with why.
 */

import { join } from 'node:path';
import { describeReadRefusal, listProjectDirOrNull, ReadBudget } from '../platform/projectFs.js';
import type { ToolRun } from '../types.js';
import { git, splitNul } from './git.js';
import { PROJECT_WALK_EXCLUDE, SCANNER_WALK_EXCLUDE } from './projectFiles.js';

export interface RepoConfigFile {
  /** Project-relative, `/`-separated; for a `nested` file, its name at any depth. */
  file: string;
  /** What it decides, in the run's reason. */
  decides: string;
  /** Named only when its text matches — a file other tools share (`pyproject.toml`). */
  when?: RegExp;
  /** It applies below the root too, where it sits; every one is named. */
  nested?: boolean;
  /**
   * The scanner reads it because it is HANDED it — a target, not a file it
   * looks for (pip-audit's `-r` requirements): `file` names the kind, and
   * the caller names the ones it handed ({@link honouredHandedFiles}).
   */
  handed?: boolean;
}

/** The runners that read project configuration, by the name their `tools_run` entry or spawn goes by. */
export type RepoConfigRunner =
  | 'trivy'
  | 'gitleaks'
  | 'bandit'
  | 'hadolint'
  | 'actionlint'
  | 'zizmor'
  | 'semgrep'
  | 'pip-audit'
  | 'dotnet'
  | 'dotnet-analyzers'
  | 'ruff'
  | 'jscpd'
  | 'radon'
  | 'staticcheck'
  | 'eslint'
  | 'shellcheck'
  | 'cppcheck'
  | 'detekt'
  | 'squawk'
  | 'guardian';

const NUGET_CONFIGS = ['NuGet.config', 'nuget.config', 'NuGet.Config'];

/**
 * A line of a pip requirements file that chooses where requirements are
 * installed from: `--index-url` / `-i`, `--extra-index-url`, `--no-index`,
 * `--find-links` / `-f` (a directory or page of archives, an index of its
 * own) and `--trusted-host` (an index served without verified TLS). pip
 * reads them only at the start of a line (on a requirement's line only
 * per-requirement options count), a short option's value possibly attached
 * (`-ihttps://…`).
 */
const PIP_INDEX_OPTION = /^[ \t]*(?:-[if]|--(?:index-url|extra-index-url|no-index|find-links|trusted-host)(?=[\s=]|$))/m;

/** Which project files each runner reads (or is handed), and what they decide. */
export const REPO_CONFIG: Readonly<Record<RepoConfigRunner, readonly RepoConfigFile[]>> = {
  // Passed explicitly (`--ignorefile`), never found by Trivy itself (trivyRun.ts).
  trivy: [{ file: '.trivyignore', decides: 'its entries are not reported' }],
  // gitleaks reads `<source>/.gitleaks.toml` itself; every pass reads `.gitleaksignore`.
  gitleaks: [
    { file: '.gitleaks.toml', decides: 'its rules and allowlists decide what is reported' },
    { file: '.gitleaksignore', decides: 'its fingerprints are not reported' },
  ],
  // The root one only, passed with `--ini` (scanSast.ts), whole-project and
  // scoped runs alike: one below it is kept out.
  bandit: [{ file: '.bandit', decides: 'its skips and tests decide what is reported' }],
  // Passed with `--config` (scanContainers.ts); hadolint runs outside the project.
  hadolint: [
    { file: '.hadolint.yaml', decides: 'its ignored rules and severity overrides decide what is reported' },
    { file: '.hadolint.yml', decides: 'its ignored rules and severity overrides decide what is reported' },
  ],
  actionlint: [
    { file: '.github/actionlint.yaml', decides: 'its ignore patterns silence errors' },
    { file: '.github/actionlint.yml', decides: 'its ignore patterns silence errors' },
  ],
  zizmor: [
    { file: 'zizmor.yml', decides: 'its rules can disable or ignore audits' },
    { file: '.github/zizmor.yml', decides: 'its rules can disable or ignore audits' },
  ],
  // A directory target only: explicit file targets ignore it (measured on 1.176.1).
  // `.gitignore` is not named, because it cannot hide committed code (measured
  // on 1.176.1, review of 3.0, W2E): in a git work tree a file tracked before
  // it was ignored, one under an ignored directory and one force-added were
  // all scanned — only an untracked ignored file was not; in a plain
  // directory the `.gitignore` was not applied at all.
  semgrep: [{ file: '.semgrepignore', decides: 'its patterns decide which files are scanned', nested: true }],
  // No `npm` entry: npm audit runs on a copy of the manifests and never reads
  // the project's `.npmrc` (deps_audit names it in `package_config_not_read`).
  // pip-audit installs the requirements files deps_audit hands it (`-r`) with
  // pip, which honours their index options, and those of the files they
  // include (`-r`, `-c`): which index the audited versions come from is
  // theirs to decide. Handed, not looked for: depsAudit.ts names them.
  'pip-audit': [
    {
      file: 'requirements*.txt',
      decides: "its package-index options decide which index pip-audit's resolution installs from",
      when: PIP_INDEX_OPTION,
      handed: true,
    },
  ],
  // `dotnet list package --vulnerable` asks the configured package sources.
  dotnet: NUGET_CONFIGS.map((file) => ({ file, decides: 'its package sources answer the vulnerability lookup', nested: true })),
  // The build the analyzers run in.
  'dotnet-analyzers': [
    { file: '.editorconfig', decides: 'its analyzer severities decide what is reported', nested: true },
    { file: '.globalconfig', decides: 'its analyzer severities decide what is reported' },
    { file: 'Directory.Build.props', decides: 'its build properties can switch analyzers off', nested: true },
    { file: 'Directory.Build.targets', decides: 'its build targets can switch analyzers off', nested: true },
    ...NUGET_CONFIGS.map((file) => ({ file, decides: 'its package sources are restored from', nested: true })),
  ],
  // ruff finds its configuration from each file upwards.
  ruff: [
    { file: 'ruff.toml', decides: 'its rule selection decides what is reported', nested: true },
    { file: '.ruff.toml', decides: 'its rule selection decides what is reported', nested: true },
    { file: 'pyproject.toml', decides: 'its [tool.ruff] rule selection decides what is reported', when: /^\[tool\.ruff/m, nested: true },
  ],
  // jscpd reads its config from the working directory (the project).
  jscpd: [
    { file: '.jscpd.json', decides: 'its thresholds and ignores decide what is reported' },
    { file: 'package.json', decides: 'its "jscpd" thresholds and ignores decide what is reported', when: /"jscpd"\s*:/ },
  ],
  // radon reads its config from the working directory (the project).
  radon: [
    { file: 'radon.cfg', decides: 'its excludes and ignores decide what is measured' },
    { file: 'setup.cfg', decides: 'its [radon] excludes and ignores decide what is measured', when: /^\[radon\]/m },
    { file: 'tox.ini', decides: 'its [radon] excludes and ignores decide what is measured', when: /^\[radon\]/m },
    { file: 'pyproject.toml', decides: 'its [tool.radon] excludes and ignores decide what is measured', when: /^\[tool\.radon\]/m },
  ],
  // staticcheck reads one per package directory, inherited below it.
  staticcheck: [{ file: 'staticcheck.conf', decides: 'its checks decide what is reported', nested: true }],
  // The root one only, passed with `--rcfile` (runners/shellcheckRun.ts): it wins over
  // the per-directory search, so a nested one, or the user's own, is never read.
  shellcheck: [{ file: '.shellcheckrc', decides: 'its disabled checks and options decide what is reported' }],
  // The first that exists, passed after dev-guardian's own with `--config` (runners/detektRun.ts):
  // the Gradle plugin's default place, then the root. YAML, which runs nothing.
  detekt: [
    { file: 'config/detekt/detekt.yml', decides: 'its rules, thresholds and exclusions decide what is reported' },
    { file: 'detekt.yml', decides: 'its rules, thresholds and exclusions decide what is reported' },
  ],
  // The first that exists, passed with `--project` (runners/cppcheckRun.ts): its
  // defines, include paths and files decide what cppcheck analyses.
  cppcheck: [
    { file: 'compile_commands.json', decides: 'its files, defines and include paths decide what is analysed' },
    { file: 'build/compile_commands.json', decides: 'its files, defines and include paths decide what is analysed' },
  ],
  // The root one only, passed with `--config` (runners/squawkRun.ts): squawk would otherwise look for one from its
  // working directory upwards, past the project. A nested one is never read.
  squawk: [
    {
      file: '.squawk.toml',
      decides: 'its excluded rules and paths, the Postgres version and whether each file runs in a transaction decide what is reported',
    },
  ],
  // ESLint runs only on the project's own configuration (quality_check).
  eslint: [
    ...['eslint.config.js', 'eslint.config.mjs', 'eslint.config.cjs', 'eslint.config.ts', 'eslint.config.mts', 'eslint.config.cts'].map(
      (file) => ({ file, decides: 'its rules decide what is reported' }),
    ),
    ...['.eslintrc', '.eslintrc.js', '.eslintrc.cjs', '.eslintrc.json', '.eslintrc.yaml', '.eslintrc.yml'].map((file) => ({
      file,
      decides: 'its rules decide what is reported',
      nested: true,
    })),
    { file: 'package.json', decides: 'its "eslintConfig" rules decide what is reported', when: /"eslintConfig"\s*:/ },
    { file: '.eslintignore', decides: 'its entries are not linted' },
  ],
  // dev-guardian's own: the factory applies it to every scan (scanToolFactory.ts), but for the deferral pass's findings
  // (it reads the merge base's list too) and the list's own edit (configChanged.ts#namesTheIgnoreList).
  guardian: [
    {
      file: '.guardianignore',
      decides: 'its entries are not scanned or reported, but a line a change adds hides no deferral marker in that change, nor the list its own edit',
    },
  ],
};

/**
 * The scanners spawned in `src/` that read no project configuration, and
 * why — so the table above is complete by construction (the test).
 */
export const NO_REPO_CONFIG: Readonly<Record<string, string>> = {
  syft: 'runs outside the project with -c on an empty file (syftRun.ts)',
  phpcs: 'given --standard, so no project ruleset is looked up',
  wpscan: 'runs in the report directory; scans a URL or a WordPress install, not the repository',
  cosign: 'reads an image and its registry, not the repository',
  nuclei: 'probes a URL; its configuration is the user\'s own',
  lighthouse: 'measures a URL; no configuration is loaded unless passed',
  k6: 'runs the script it is given',
  docker: 'runs the Semgrep image, which reads the project as Semgrep does (named on the semgrep run)',
  gosec: 'never given -conf, and looks for no file of its own; a `#nosec` comment is the code\'s own',
  ruby:
    "runs RuboCop, which never reads the project's .rubocop.yml, anywhere, nor its .rubocop arguments file (it runs from the report directory): their `require` and `plugins` run the project's code (measured) — dev-guardian's own configuration only; a `# rubocop:disable` comment is the code's own",
  govulncheck: 'reads the modules (go.mod, go.sum, vendor/) as go builds them, with GOWORK=off; no configuration of its own',
  php: "runs Psalm with dev-guardian's own --config and an empty --root: never the project's psalm.xml, composer.json or autoloader (psalmRun.ts)",
};

/** Names a nested file may take at any depth, bounded like the other project walks. */
const MAX_WALK_DIRS = 20_000;
/** Most files named in a reason; `honoured_config` holds at most {@link MAX_LISTED}. */
const MAX_NAMED = 5;
const MAX_LISTED = 50;
/** A file read to test `when` is read up to this size. */
const MAX_WHEN_BYTES = 1024 * 1024;
/** What one lookup may read in all, testing `when` files: a repository can hold thousands of `pyproject.toml`. */
const WHEN_BUDGET_BYTES = 64 * 1024 * 1024;
const WHEN_BUDGET_FILES = 5_000;

/** What is at a config path, typed without following it: a plain file, or what else is there. */
type ConfigEntry = 'file' | 'link' | 'other' | 'directory';

/**
 * The entry whose name matches `rel`'s EXACTLY (case included, on any file
 * system), typed without following it — or null when there is none, or its
 * directory cannot be listed. A link, a FIFO or a directory under a config's
 * name is an entry like a file: the scanner may still read it (gitleaks
 * follows a `.gitleaks.toml` link — measured: 1 finding became 0 with an
 * allow-everything config behind one), so it is never taken for "absent"
 * (review of 3.0, W2E).
 */
function entryExactly(projectPath: string, rel: string): ConfigEntry | null {
  const parts = rel.split('/');
  const name = parts.pop();
  if (name === undefined) return null;
  const entries = listProjectDirOrNull(projectPath, join(projectPath, ...parts));
  return entries?.find((e) => e.name === name)?.kind ?? null;
}

/** What checking a config found: it applies, it does not, or why it could not be checked. */
type Verdict = { applies: true } | { applies: false } | { unchecked: string };

/**
 * Whether the config at `rel` (an entry of `kind`) applies: a plain file
 * whose `when` matches (or has none); a link, followed only while it stays
 * inside the project; anything else is present and unchecked.
 */
function judge(projectPath: string, rel: string, kind: ConfigEntry, when: RegExp | undefined, budget: ReadBudget): Verdict {
  if (kind === 'directory') return { unchecked: 'present, not checked: a directory under that name' };
  if (kind === 'other') return { unchecked: 'present, not checked: not a regular file (a FIFO, a device or a socket)' };
  if (when === undefined) return { applies: true };
  const r = budget.readText(projectPath, join(projectPath, ...rel.split('/')), MAX_WHEN_BYTES);
  if (r.status === 'absent') return kind === 'link' ? { unchecked: 'present, not checked: a dangling link' } : { applies: false };
  if (r.status === 'refused') return { unchecked: `present, not checked: ${describeReadRefusal(r.reason)}` };
  return when.test(r.text) ? { applies: true } : { applies: false };
}

/** `spec`'s entry for `path`, or null when it does not apply. A link, and a config that could not be checked, say so. */
function honouredEntry(path: string, decides: string, kind: ConfigEntry, verdict: Verdict): HonouredFile | null {
  if ('unchecked' in verdict) return { path, decides: `${decides}, if it applies: ${verdict.unchecked}` };
  if (!verdict.applies) return null;
  return { path, decides: kind === 'link' ? `${decides} (a link, which the scanner follows)` : decides };
}

interface NestedFiles {
  found: Array<{ path: string; kind: ConfigEntry }>;
  /** Directories the walk could not list, or a note that it stopped — nested configs below were not looked for. */
  unlooked: HonouredFile[];
}

/** Every entry named `names` below the project: git's listing in a work tree, else a bounded walk. */
async function nestedFiles(projectPath: string, names: readonly string[]): Promise<NestedFiles> {
  const listed = await git(projectPath, [
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    ...names.map((n) => `:(glob)**/${n}`),
  ]);
  if (listed.exitCode === 0) {
    const found: NestedFiles['found'] = [];
    for (const rel of splitNul(listed.stdout)) {
      const kind = entryExactly(projectPath, rel);
      if (kind !== null) found.push({ path: rel, kind });
    }
    return { found, unlooked: [] };
  }
  const found: NestedFiles['found'] = [];
  const unlooked: HonouredFile[] = [];
  const stack: string[] = [''];
  let visited = 0;
  while (stack.length > 0) {
    if (visited >= MAX_WALK_DIRS) {
      unlooked.push({ path: '.', decides: `the walk stopped after ${MAX_WALK_DIRS} directories: nested configuration in the rest was not looked for` });
      break;
    }
    const rel = stack.pop();
    if (rel === undefined) break;
    visited += 1;
    const entries = listProjectDirOrNull(projectPath, rel === '' ? projectPath : join(projectPath, ...rel.split('/')));
    if (entries === null) {
      unlooked.push({ path: rel === '' ? '.' : `${rel}/`, decides: 'could not be listed: nested configuration below it was not looked for' });
      continue;
    }
    for (const e of entries) {
      const child = rel === '' ? e.name : `${rel}/${e.name}`;
      if (e.kind === 'directory' && !names.includes(e.name)) {
        if (!PROJECT_WALK_EXCLUDE.has(e.name) && !SCANNER_WALK_EXCLUDE.has(e.name)) stack.push(child);
      } else if (names.includes(e.name)) {
        found.push({ path: child, kind: e.kind });
      }
    }
  }
  return { found, unlooked };
}

/** A found file: its project-relative path, and the entry it answers to. */
export interface HonouredFile {
  path: string;
  decides: string;
}

/**
 * The files of `runner`'s {@link REPO_CONFIG} entry the project holds: at the
 * root (exact name), or anywhere below it for a `nested` one; a `when` file
 * only when its text matches. A config present as a link, a FIFO or a
 * directory, or one that could not be read to check its `when`, is named
 * with why — never taken for absent — and so is a directory the nested walk
 * could not list. Sorted by path.
 */
export async function honouredFiles(projectPath: string, runner: RepoConfigRunner): Promise<HonouredFile[]> {
  const specs = REPO_CONFIG[runner].filter((s) => s.handed !== true);
  const out: HonouredFile[] = [];
  const budget = new ReadBudget(WHEN_BUDGET_BYTES, WHEN_BUDGET_FILES);
  const nested = specs.filter((s) => s.nested === true);
  const walked = nested.length > 0 ? await nestedFiles(projectPath, nested.map((s) => s.file)) : { found: [], unlooked: [] };
  out.push(...walked.unlooked);
  for (const spec of specs) {
    let paths: Array<{ path: string; kind: ConfigEntry }>;
    if (spec.nested === true) {
      paths = walked.found.filter((p) => p.path === spec.file || p.path.endsWith(`/${spec.file}`));
    } else {
      const kind = entryExactly(projectPath, spec.file);
      paths = kind === null ? [] : [{ path: spec.file, kind }];
    }
    for (const { path, kind } of paths) {
      const entry = honouredEntry(path, spec.decides, kind, judge(projectPath, path, kind, spec.when, budget));
      if (entry !== null) out.push(entry);
    }
  }
  return out.sort(byPath);
}

function byPath(a: HonouredFile, b: HonouredFile): number {
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
}

/** The files at the root only (sync): for a runner none of whose files is `nested`. */
export function honouredRootFiles(projectPath: string, runner: RepoConfigRunner): HonouredFile[] {
  const budget = new ReadBudget(WHEN_BUDGET_BYTES, WHEN_BUDGET_FILES);
  return REPO_CONFIG[runner]
    .filter((spec) => spec.handed !== true)
    .flatMap((spec) => {
      const kind = entryExactly(projectPath, spec.file);
      if (kind === null) return [];
      return honouredEntry(spec.file, spec.decides, kind, judge(projectPath, spec.file, kind, spec.when, budget)) ?? [];
    });
}

/**
 * Of the project files the caller `handed` to `runner` (project-relative,
 * `/`-separated), those a `handed` entry of its {@link REPO_CONFIG} names:
 * the first whose `when` matches the file's text. Sorted by path.
 */
export function honouredHandedFiles(projectPath: string, runner: RepoConfigRunner, handed: readonly string[]): HonouredFile[] {
  const specs = REPO_CONFIG[runner].filter((s) => s.handed === true);
  const out: HonouredFile[] = [];
  const budget = new ReadBudget(WHEN_BUDGET_BYTES, WHEN_BUDGET_FILES);
  for (const path of new Set(handed)) {
    const kind = entryExactly(projectPath, path) ?? 'file';
    for (const spec of specs) {
      const entry = honouredEntry(path, spec.decides, kind, judge(projectPath, path, kind, spec.when, budget));
      if (entry === null) continue;
      out.push(entry);
      break;
    }
  }
  return out.sort(byPath);
}

/** `honoured the project's A (what it decides), B (…)` — the one wording every runner uses. */
export function honouredNote(files: readonly HonouredFile[]): string | null {
  if (files.length === 0) return null;
  const byDecides = new Map<string, string[]>();
  for (const f of files) byDecides.set(f.decides, [...(byDecides.get(f.decides) ?? []), f.path]);
  const parts: string[] = [];
  let shown = 0;
  for (const [decides, paths] of byDecides) {
    const room = Math.max(0, MAX_NAMED - shown);
    if (room === 0) break;
    const listed = paths.slice(0, room);
    shown += listed.length;
    parts.push(`${listed.join(', ')} (${decides})`);
  }
  const more = files.length > shown ? ` and ${files.length - shown} more` : '';
  return `honoured the project's ${parts.join(', ')}${more}`;
}

/**
 * `run` naming the project files it honoured: the note on its reason (once),
 * the files in `honoured_config`. Unchanged when there are none.
 */
export function withProjectConfig(run: ToolRun, files: readonly HonouredFile[]): ToolRun {
  const note = honouredNote(files);
  if (note === null) return run;
  const already = run.reason !== undefined && run.reason.includes(note);
  const reason = already ? run.reason : run.reason !== undefined && run.reason.length > 0 ? `${run.reason}; ${note}` : note;
  const listed = [...new Set([...(run.honoured_config ?? []), ...files.map((f) => f.path)])].slice(0, MAX_LISTED);
  return { ...run, ...(reason !== undefined ? { reason } : {}), honoured_config: listed };
}

/** {@link withProjectConfig} with `runner`'s files as the project holds them. */
export async function nameRepoConfig(run: ToolRun, projectPath: string, runner: RepoConfigRunner): Promise<ToolRun> {
  return withProjectConfig(run, await honouredFiles(projectPath, runner));
}
