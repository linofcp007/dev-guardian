/**
 * Every raw `node:fs` read or write left in `mcp/src`, and why it is not a
 * read or write of the scanned repository — which goes through
 * `platform/projectFs.ts` (or `hooks/configFile.ts`'s bounded reader).
 *
 * The review of 3.0.0 found about 112 raw `readFileSync` sites against three
 * uses of the hardened reader, and one of them — the startup `.gitignore`
 * upkeep — wrote through a dangling link and read `/dev/zero` until the
 * server was OOM-killed. This test is the lint that keeps the count honest:
 * it fails when a tracked `fs` call appears in a file, or in a number, this
 * list does not name, and when the list names more than the code holds (a
 * converted site must leave the list, or the list stops meaning anything).
 *
 * `kind`:
 *   - `own` — dev-guardian's own files: the plugin's shipped assets, its data
 *     directory, a temp directory it created, a report directory
 *     `ensureReportDir` verified (no link on the way) or created.
 *   - `user` — a path the operator named (a registered rule pack, `--out`,
 *     the project directory itself, a host config in the user's home).
 *   - `repo-safe` — the repository's, and safe as written: a listing typed
 *     from `Dirent`s that never descends a link, a `stat` that opens nothing,
 *     or a walk already judged link by link.
 *   - `host` — the machine's own files, outside any project: PATH directories,
 *     `/etc` release markers, the Git for Windows install.
 *
 * `existsSync`, `accessSync` and `realpathSync` are tracked too (review of 3.0,
 * W2E, round 2): each follows a link on the way — on Windows a link to
 * `\\host\share`, which blocked `existsSync` for 157 s and authenticated to
 * the host. A repository path's presence is `presentInProject`, its kind
 * `projectPathKind` / `projectEntryKindIn`, and a path repository content names
 * anywhere on disk `entryKindAnywhere` — each walks the links first.
 *
 * There used to be a fourth, `repo-deferred`: the repository's and not yet
 * converted. Its last ten sites (`runners/` and `skillaudit/`) went through
 * `platform/projectFs.ts` in review 3.0's W2E — a `package.json` linked to
 * `/dev/zero` had OOM-killed the server through `detect_stack`, and a FIFO
 * hung it — so nothing may be added under it again.
 *
 * Counted per file and per `fs` function (`readFileSync`, `statSync`, …), not
 * per line, so an unrelated edit does not move it.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { countSites, findFsCallSites, fsCallSitesIn } from '../../helpers/fsCallSites.js';
import { cleanupTempDirs, makeTempDir } from '../../helpers/tempDir.js';

afterAll(cleanupTempDirs);

const MCP = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

type Kind = 'own' | 'user' | 'repo-safe' | 'host';

interface Allowed {
  apis: Record<string, number>;
  kind: Kind;
  reason: string;
}

const ALLOWED: Record<string, Allowed> = {
  'src/ci/refConfig.ts': {
    apis: { writeFileSync: 2 },
    kind: 'repo-safe',
    reason:
      "one write copies the base ref's config into the run's own temp directory; the other is " +
      '--reset-exclusions-from (CI only, clean checkout) restoring an exclusion file after lstat-checking ' +
      'every path segment and unlinking the old one, written with flag wx; every read goes through projectFs',
  },
  'src/deps/npmPlanningCopy.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason:
      "the manifest and lock files, read through projectFs, written (flag wx) into the run's own mkdtemp " +
      'directory, where npm outdated runs without the repository .npmrc',
  },
  'src/deps/nugetCredentials.ts': {
    apis: { readdirSync: 1 },
    kind: 'user',
    reason:
      "names only, of the user's and the machine's NuGet drop-in directories (%APPDATA%\\NuGet\\config, " +
      '~/.nuget/NuGet/config, NuGet/Config); every repository directory and file goes through projectFs',
  },
  'src/dast/evidence.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: 'evidence files into the report directory ensureReportDir verified or created',
  },
  'src/fixpr/semgrepFix.ts': {
    apis: { writeFileSync: 1, statSync: 1 },
    kind: 'own',
    reason: 'writes filtered rule copies into its own mkdtemp directory; statSync of a rule config opens nothing (its read is bounded)',
  },
  'src/frameworks/projectLanguages.ts': {
    apis: { readdirSync: 1, readdir: 1 },
    kind: 'repo-safe',
    reason: 'Dirent-typed walk: descends only entries that are directories themselves, never a link; names only',
  },
  'src/hooks/dataRegistry.ts': {
    apis: { readdirSync: 1 },
    kind: 'own',
    reason: "the per-user data directory's registry listing, the hook's own guard path; never the project",
  },
  'src/hooks/guardedPath.ts': {
    apis: { statSync: 1 },
    kind: 'repo-safe',
    reason: "hooks/ (another reviewer's): a stat of an already-opened path's identity; opens nothing",
  },
  'src/hooks/configFile.ts': {
    apis: { statSync: 1 },
    kind: 'repo-safe',
    reason:
      "the bounded reader's stat before its open: a FIFO, socket, device or directory is refused without being " +
      'opened (an open of a FIFO wakes a writer waiting on it); the stat opens nothing, and a path read for the ' +
      'project was located (links walked) first',
  },
  'src/hooks/heartbeat.ts': {
    apis: { readdirSync: 1, statSync: 1, accessSync: 1 },
    kind: 'own',
    reason:
      "the per-user data directory's session marks, for health_status: the listing of hooks-heartbeat/ and the " +
      'probe of whether a mark could have been written there. Never the project: a data directory inside the ' +
      'project is not looked at at all, and one on the network, or reached through a link that leaves for it, is ' +
      'not asked about (isNetworkPath, walkLinksUnder); each mark is then read through the bounded reader',
  },
  'src/hooks/lastScan.ts': {
    apis: { writeFileSync: 1, readdirSync: 1 },
    kind: 'own',
    reason:
      "the per-user data directory's record of what ran last on a project (last-scan/): written under a temporary " +
      'name (flag wx) and renamed, the listing for the removal of year-old ones. Never the project: a data directory ' +
      'inside it, on the network, or reached through a link that leaves for it is neither written nor read; a record ' +
      'is read through the bounded reader',
  },
  'src/hooks/distCheck.ts': {
    apis: { readFileSync: 1 },
    kind: 'own',
    reason: "the plugin's own mcp/dist/engine.js, hashed against the digest the build wrote; never a project file",
  },
  'src/pkgvet/folderSpelling.ts': {
    apis: { realpathSync: 1 },
    kind: 'repo-safe',
    reason:
      'metadata of a folder that lstat saw without a link (the real path of a drive root, of a folder one name below a real path, and of a home directory): never of a ' +
      'path that isNetworkPath knows, never a read of any file; a failure gives the answer of before',
  },
  'src/pkgvet/hookDecision.ts': {
    apis: { statSync: 1, realpathSync: 1 },
    kind: 'repo-safe',
    reason:
      'whether node_modules/.bin/<name> is a FILE (npm runs only a file), after walkLinksUnder refused any link to a ' +
      'network or device path on the way; and the real path of the hook\'s working directory (where the shell already ' +
      'is) and of a cd target once lstat found no link on the way the cd names (review 12, finding 4) — never of a ' +
      'network path; a stat opens nothing',
  },
  'src/hostsetup/setup.ts': {
    apis: { readdirSync: 1, readFileSync: 3, writeFileSync: 1, existsSync: 2, realpathSync: 1 },
    kind: 'own',
    reason:
      "the plugin's own legacy templates and host-rules/ template, and a user-scope MCP config in the user's " +
      "home (the user's own file: a temp file beside it renamed over it, a dotfiles link followed to the file it " +
      'names); every project-scope file goes through projectFs',
  },
  'src/mcpaudit/launch.ts': {
    apis: { stat: 1 },
    kind: 'user',
    reason: "is-it-a-file check of a command named by the user's own MCP config; opens nothing",
  },
  'src/pkgvet/popular.ts': { apis: { readFileSync: 1 }, kind: 'own', reason: "the plugin's shipped popular-package list" },
  'src/pkgvet/privateRegistry.ts': {
    apis: { readdirSync: 2 },
    kind: 'repo-safe',
    reason: 'names only, after walkLinksUnder refused network/device links; the workspace walk descends Dirent directories only',
  },
  'src/platform/configsDir.ts': {
    apis: { readdirSync: 1, existsSync: 2 },
    kind: 'own',
    reason: "the plugin's shipped configs/ directory, and which of its two install layouts holds it",
  },
  'src/platform/customRules.ts': {
    apis: { statSync: 2 },
    kind: 'user',
    reason: 'is-it-a-directory of a path the user registered; opens nothing (the read is readSmallText, bounded)',
  },
  'src/platform/pathSpelling.ts': {
    apis: { statSync: 2 },
    kind: 'own',
    reason:
      "paths stored in the user's own registered database (startup canonicalisation, `db adopt --rehome` run by " +
      'the user); network and device paths are never looked up, and an untrusted database is never read here',
  },
  'src/platform/projectFs.ts': {
    apis: { readdirSync: 1, realpathSync: 2 },
    kind: 'repo-safe',
    reason:
      'listProjectDir itself: lists a directory realpathInProject placed inside the project, Dirent-typed; ' +
      'every realpath runs after walkLinksUnder refused a network or device link on the way',
  },
  'src/platform/projectPath.ts': {
    apis: { statSync: 1, existsSync: 1, realpathSync: 1 },
    kind: 'user',
    reason: 'the project_path argument itself: does it exist, is it a directory, its canonical spelling',
  },
  'src/platform/version.ts': { apis: { readFileSync: 1 }, kind: 'own', reason: "the plugin's own plugin.json / package.json" },
  'src/runners/gitleaksScan.ts': {
    apis: { writeFileSync: 4 },
    kind: 'own',
    reason:
      'writes into its own mkdtemp directory the uncommitted project files it read through readProjectBytes, ' +
      "and its own gitleaks config and sanitized report, and the merges' report with conflicted files renamed",
  },
  'src/runners/historyView.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: "the history pass's attributes file (`* diff`), into its own mkdtemp scratch directory",
  },
  'src/runners/projectFiles.ts': {
    apis: { readdirSync: 1 },
    kind: 'repo-safe',
    reason: "runners/ (another reviewer's): Dirent-typed walk, names only, never descends a link",
  },
  'src/runners/semgrepConfigs.ts': {
    apis: { readdirSync: 1, existsSync: 1 },
    kind: 'repo-safe',
    reason: "runners/ (another reviewer's): names at the project root only; the existsSync is the plugin's own LLM rule pack",
  },
  'src/runners/semgrepRuleIds.ts': {
    apis: { readdirSync: 2 },
    kind: 'repo-safe',
    reason:
      "names only, of a rule directory a scan loads (the plugin's own, the project's, or one the user " +
      'registered): Dirent-typed, never descends a link; each rule file is read with readSmallText (bounded, ' +
      'non-blocking, regular files only)',
  },
  'src/runners/argFile.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: "a pull request's or an issue's body, into its own mkdtemp directory for gh --body-file",
  },
  'src/runners/cppcheckRun.ts': {
    apis: { writeFileSync: 1, readFileSync: 1 },
    kind: 'own',
    reason: "cppcheck's file list into, and its XML report and its build directory's files.txt back from, the report directory ensureReportDir verified",
  },
  'src/runners/detektRun.ts': {
    apis: { writeFileSync: 1, readFileSync: 1 },
    kind: 'own',
    reason: "detekt's configuration into, and its SARIF back from, the report directory ensureReportDir verified",
  },
  'src/runners/rubocopRun.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: "RuboCop's configuration — the only one it reads — into the report directory ensureReportDir verified",
  },
  'src/runners/spotbugsRun.ts': {
    apis: { statSync: 3, readdirSync: 2, writeFileSync: 1, readFileSync: 1 },
    kind: 'repo-safe',
    reason:
      'a Dirent-typed walk of the class directories realpathInProject resolved (descends only directories, never a ' +
      "link), stats that open nothing, SpotBugs' own plugin/ directory; its filter into, and its SARIF back from, " +
      'the report directory ensureReportDir verified',
  },
  'src/runners/psalmRun.ts': {
    apis: { writeFileSync: 2, readFileSync: 1 },
    kind: 'own',
    reason:
      "Psalm's configuration and the list of files its class finder reads, into the temp directory mkdtemp just made, " +
      'and its JSON report back from the verified report directory',
  },
  'src/runners/semgrepLongDirs.ts': {
    apis: { stat: 1, readdir: 1 },
    kind: 'repo-safe',
    reason:
      "the search for Windows' long paths outside git: a listing typed from each directory's Dirents that never " +
      'descends a link (a junction included), and a stat of the scan target itself, which opens nothing',
  },
  'src/runners/semgrepRun.ts': {
    apis: { readFileSync: 1, writeFileSync: 1 },
    kind: 'own',
    reason:
      "a Semgrep run's --output report, read for its error messages and its scanned paths and written back with the " +
      "findings of the files too long for Windows read on their own: the caller's own report directory",
  },
  'src/runners/shellcheckRun.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: "the filtered copy of the project's root .shellcheckrc (read through projectFs), into a temp directory it created",
  },
  'src/runners/syftRun.ts': { apis: { writeFileSync: 1 }, kind: 'own', reason: 'its neutral config, into its own temp directory' },
  'src/runners/trivyRun.ts': {
    apis: { writeFileSync: 1, readFileSync: 1 },
    kind: 'own',
    reason: "its neutral config and Trivy's report, in its own directories",
  },
  'src/secrets/verify/rawReport.ts': {
    apis: { readdirSync: 1 },
    kind: 'own',
    reason: 'sweeps its own guardian-verify-* directories in the OS temp directory (lstat-checked)',
  },
  'src/skillaudit/ingest.ts': {
    apis: { statSync: 1, writeFileSync: 1, readdirSync: 2, existsSync: 1, realpathSync: 2 },
    kind: 'repo-safe',
    reason:
      'the skill under review is untrusted by design: its walk lists names and lstat-checks every entry before ' +
      'use, and each file is read through readProjectBytes against the ingestion root; the stat, the existsSync ' +
      'and the root realpath are of the target the user named, the write a download into its own temp directory; ' +
      'the other realpath guards an lstat-plain directory only after entryKindAnywhere found no network path; ' +
      'the second readdirSync measures its own zip-extraction temp directory, lstat only',
  },
  'src/storage/db.ts': {
    apis: { writeFileSync: 1, statSync: 1, existsSync: 3 },
    kind: 'own',
    reason:
      "storage/ (another reviewer's): its own database directory probe and size, the per-user fallback's presence, " +
      'and a project database only after locationProblem lstat-refused a link at .guardian or at the file; ' +
      'the unjudged project database is looked for with presentInProject',
  },
  'src/storage/dbRegistry.ts': {
    apis: { readdirSync: 2, writeFileSync: 1 },
    kind: 'own',
    reason: "the user's own database registry under the per-user data directory (0700, owner-checked, temp+rename)",
  },
  'src/storage/migrations/runner.ts': {
    apis: { readdirSync: 2, readFileSync: 2, existsSync: 1 },
    kind: 'own',
    reason: "storage/ (another reviewer's): the plugin's shipped migrations",
  },
  'src/selftest/canaries.ts': {
    apis: { realpathSync: 1, readdirSync: 2, existsSync: 3, readFileSync: 1, writeFileSync: 1, cpSync: 1 },
    kind: 'own',
    reason:
      "the selftest's temporary project and the plugin's shipped canaries (configs/selftest/): the canaries listed and " +
      'read, their copies written with flag wx into the mkdtemp directory just created, that directory spelled as the ' +
      'filesystem spells it, whether it is gone after its removal, and the temporary root listed for an earlier ' +
      "selftest's leftover; never a project, and nothing a project names",
  },
  'src/selftest/controls.ts': {
    apis: { readdirSync: 1, existsSync: 1 },
    kind: 'own',
    reason: "the plugin's shipped rule packs and canaries, held against the registry of controls (controlsProblems)",
  },
  'src/selftest/run.ts': {
    apis: { realpathSync: 1 },
    kind: 'own',
    reason:
      'how the filesystem spells the temporary root and the data directory, so that both spellings are taken out of a ' +
      'reason before it is printed or saved; opens no file',
  },
  'src/selftest/store.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason:
      'the selftest result, written with flag wx under a temporary name in <data directory>/selftest/ and renamed; ' +
      'read back through the bounded reader, validated',
  },
  'src/storage/userData.ts': {
    apis: { statSync: 1 },
    kind: 'own',
    reason: "the per-user data directory's own ownership and mode check",
  },
  'src/runners/semgrepInvoke.ts': {
    apis: { copyFileSync: 1 },
    kind: 'own',
    reason:
      "the Docker fallback's copy of a rule file the caller named (the plugin's route pack; a selftest's pack or probe rule), " +
      "staged into the caller's own report directory, inside the mount",
  },
  'src/surface/specDiscover.ts': {
    apis: { readdirSync: 1 },
    kind: 'repo-safe',
    reason: 'Dirent-typed walk for spec candidates, never descends a link; each candidate is read through projectFs',
  },
  'src/tools/depsAudit.ts': {
    apis: { writeFileSync: 2 },
    kind: 'own',
    reason: 'scanner output into the report directory ensureReportDir verified or created',
  },
  'src/tools/exportVex.ts': {
    apis: { writeFileSync: 1, readFileSync: 1, existsSync: 1 },
    kind: 'own',
    reason: 'the VEX document into a verified report directory, and the SBOM generate_sbom itself wrote',
  },
  'src/tools/generateSbom.ts': {
    apis: { statSync: 1, readFileSync: 1, existsSync: 2 },
    kind: 'own',
    reason: "Syft's output file in a verified report directory",
  },
  'src/tools/healthStatus.ts': { apis: { statSync: 1, existsSync: 1 }, kind: 'own', reason: 'the presence and size of the database this server opened' },
  'src/tools/perfCheck.ts': {
    apis: { readFileSync: 2, writeFileSync: 1, existsSync: 2 },
    kind: 'own',
    reason: 'Lighthouse / k6 output in a verified report directory (the k6 script is judged through projectFs)',
  },
  'src/tools/registerCustomRules.ts': {
    apis: { statSync: 3 },
    kind: 'user',
    reason: 'is-it-a-file/directory of the paths the user registers; opens nothing',
  },
  'src/tools/sbomDiff.ts': {
    apis: { readFileSync: 1, existsSync: 1 },
    kind: 'own',
    reason: 'an SBOM file generate_sbom wrote, at the path its own scan row recorded',
  },
  'src/tools/scanHelpers.ts': {
    apis: { readdirSync: 1, writeFileSync: 1 },
    kind: 'own',
    reason:
      'the .guardian/reports directory ensureReportDir just verified link-free, listed to prune older report directories; ' +
      'the owner marker written into the temp fallback directory mkdtemp just made',
  },
  'src/tools/scanIac.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: 'scanner output into a verified report directory',
  },
  'src/tools/scanSast.ts': {
    apis: { writeFileSync: 2, readFileSync: 1, readdirSync: 1 },
    kind: 'own',
    reason: "the neutral Bandit config and SARIF targets into its own directories, and the build's SARIF read back from its own mkdtemp directory",
  },
  'src/tools/scanSkill.ts': {
    apis: { writeFileSync: 2 },
    kind: 'own',
    reason: 'the audit report into the directory ensureReportDir verified or created',
  },
  'src/tools/wpVulnCheck.ts': {
    apis: { readdirSync: 1, readFileSync: 1, writeFileSync: 1, existsSync: 2 },
    kind: 'own',
    reason: "WPScan's report in its own cache directory, pruning that directory, and whether the wp_install_path the user named is on this machine",
  },
  'src/treeHash/cacheKey.ts': {
    apis: { readdirSync: 1, statSync: 1 },
    kind: 'repo-safe',
    reason: 'rule-pack keying: a Dirent-typed walk and a stat that opens nothing; the hashing is hashRegularFileSync (non-blocking, regular files only)',
  },
  'src/treeHash/computeTreeHash.ts': {
    apis: { readdir: 1, stat: 1 },
    kind: 'repo-safe',
    reason: 'Dirent-typed walk that never descends a link, and a stat of an entry already typed a regular file; the content is hashProjectFile',
  },
  'src/wordpress/vulnFeed.ts': {
    apis: { readFile: 1, writeFileSync: 1 },
    kind: 'own',
    reason: "the vulnerability feed cache in dev-guardian's own data directory",
  },
  'src/wordpress/wpCli.ts': {
    apis: { writeFileSync: 1 },
    kind: 'own',
    reason: "the empty wp-cli.yml in WP-CLI's own mkdtemp working directory (flag wx)",
  },
  'src/fingerprint/findingIdentity.ts': {
    apis: { realpathSync: 1 },
    kind: 'user',
    reason: "the project path's canonical spelling, for a finding's identity",
  },
  'src/fixpr/worktree.ts': {
    apis: { existsSync: 1, realpathSync: 1 },
    kind: 'own',
    reason: "fixpr/ (another reviewer's): the fix worktree dev-guardian created, and a path git listed for it, compared by real spelling",
  },
  'src/platform/binaryPath.ts': {
    apis: { statSync: 2, accessSync: 1 },
    kind: 'host',
    reason:
      'candidates on the PATH entries a bare command name (or a PHAR, by its exact name) is looked up in — absolute, local entries only, ' +
      'never the current directory',
  },
  'src/runners/npmCmdShim.ts': {
    apis: { statSync: 1 },
    kind: 'host',
    reason: 'is-it-a-file of the script an npm cmd-shim found on PATH names, and of node.exe beside it (the shim itself is read through one descriptor)',
  },
  'src/platform/scope.ts': {
    apis: { realpathSync: 1 },
    kind: 'repo-safe',
    reason: "the project path (the user's), and a scoped entry only after entryKindAnywhere found no network path on the way",
  },
  'src/platform/scriptsDir.ts': {
    apis: { existsSync: 2 },
    kind: 'own',
    reason: "which of the plugin's two install layouts holds its scripts/",
  },
  'src/platform/userBin.ts': {
    apis: { existsSync: 4 },
    kind: 'user',
    reason:
      "the per-user tools directory in the user's own home, cppcheck.exe where its installer puts it (%ProgramFiles%\\Cppcheck), " +
      "and SpotBugs' lib/spotbugs.jar in SPOTBUGS_HOME or the directory install_toolchain puts it in",
  },
  'src/runners/git.ts': {
    apis: { existsSync: 1 },
    kind: 'own',
    reason: "runners/git.ts (another reviewer's): the detached worktree dev-guardian itself added, after its removal",
  },
  'src/runners/stackDetect.ts': {
    apis: { existsSync: 3 },
    kind: 'host',
    reason: "the machine's /etc release markers (which Linux distribution), never the project",
  },
  'src/runners/windowsTreeKill.ts': {
    apis: { existsSync: 2 },
    kind: 'host',
    reason: "the Git for Windows install's ps.exe and grep.exe",
  },
  'src/storage/dbProvenance.ts': {
    apis: { existsSync: 1 },
    kind: 'repo-safe',
    reason: 'the project database, after the lines above lstat-refused a link or a non-directory at .guardian and a link at the file',
  },
  'src/surface/collectors/ports.ts': {
    apis: { realpathSync: 1 },
    kind: 'repo-safe',
    reason: 'a Dockerfile only after projectPathKind placed a regular file inside the project, links walked first',
  },
  'src/tools/complianceCheck.ts': {
    apis: { existsSync: 1 },
    kind: 'own',
    reason: "the plugin's shipped RGPD rule pack",
  },
  'src/tools/initProject.ts': {
    apis: { existsSync: 2 },
    kind: 'own',
    reason: "the plugin's shipped config templates and its initial-scan script",
  },
  'src/tools/qualityCheck.ts': {
    apis: { existsSync: 1 },
    kind: 'user',
    reason: "a local ESLint in the user's directories ABOVE the project; inside it the lookup is projectPathKind",
  },
  'src/wordpress/siteKeys.ts': {
    apis: { existsSync: 1 },
    kind: 'user',
    reason: 'whether a wp_install_path the user named is a directory on this machine',
  },
};

/**
 * The CLI too: it writes into the scanned project and the CI checkout — the
 * baseline, the dashboard, ci-init's pipeline, `scan --sarif` — and a
 * checkout is the pull request's. `--sarif` was a plain `writeFileSync`, and a
 * pull request committing `dev-guardian-results.sarif` as a link had the
 * report overwrite whatever the link named.
 */
const ALLOWED_CLI: Record<string, Allowed> = {
  '../cli/dev-guardian.mjs': {
    apis: { existsSync: 5, readFileSync: 3, realpathSync: 5, writeFileSync: 3 },
    kind: 'user',
    reason:
      "the temp directory of Node's compile cache, the plugin's own server, plugin.json, pinned.json and CI templates, " +
      'and its own entry point (own); the file `check --file` names and a dashboard `--out` outside the project (the ' +
      "operator's); ci-init's ancestor walk and its temp file beside the pipeline, published by link() or rename — a link " +
      'at the name is replaced, never written through. The baseline, a dashboard inside the project and the SARIF ' +
      'report go through writeProjectFile',
  },
};

describe('raw fs calls in mcp/src', () => {
  const sites = findFsCallSites(MCP, join(MCP, 'src'));
  const actual = countSites(sites);

  it('every raw read or write of a file is on the list, in the number the list says', () => {
    const unexpected: string[] = [];
    for (const [file, perApi] of actual) {
      const allowed = ALLOWED[file];
      for (const [api, n] of perApi) {
        const want = allowed?.apis[api] ?? 0;
        if (n !== want) {
          const where = sites
            .filter((s) => s.file === file && s.api === api)
            .map((s) => `    ${s.file}:${s.line}  ${s.text}`)
            .join('\n');
          unexpected.push(`${file}: ${api} x${n}, list says ${want}\n${where}`);
        }
      }
    }
    expect(
      unexpected,
      'A raw fs call of the scanned repository must go through platform/projectFs.ts ' +
        '(readProjectText / readProjectBytes / listProjectDir / writeProjectFile). If this one is ' +
        "dev-guardian's own file or a path the user named, add it to ALLOWED with the reason.",
    ).toEqual([]);
  });

  it('the list names nothing the code no longer holds', () => {
    const stale: string[] = [];
    for (const [file, allowed] of Object.entries(ALLOWED)) {
      for (const [api, want] of Object.entries(allowed.apis)) {
        const n = actual.get(file)?.get(api) ?? 0;
        if (n < want) stale.push(`${file}: ${api} list says ${want}, code has ${n}`);
      }
    }
    expect(stale, 'a converted site must leave the list').toEqual([]);
  });

  it('every entry says why', () => {
    for (const [file, allowed] of Object.entries(ALLOWED)) {
      expect(allowed.reason.length, file).toBeGreaterThan(20);
    }
  });

  it('the scan finds an aliased import and a namespace import (positive control)', () => {
    const root = makeTempDir('fs-sites-control-');
    mkdirSync(join(root, 'src'));
    writeFileSync(
      join(root, 'src', 'a.ts'),
      [
        "import { readFileSync as rf, statSync } from 'node:fs';",
        "import * as fsp from 'node:fs/promises';",
        '// readFileSync(x) in a comment is not a call',
        "const s = 'writeFileSync(y)';",
        "rf('a');",
        "void fsp.readFile('b');",
        "statSync('c');",
        'const o = { readFileSync: (x: string) => x };',
        "o.readFileSync('d');",
        "import { existsSync, realpathSync as rp } from 'node:fs';",
        "import * as fs from 'node:fs';",
        "existsSync('e');",
        "rp.native('f');",
        "fs.realpathSync.native('g');",
      ].join('\n'),
    );
    const found = findFsCallSites(root, join(root, 'src')).map((x) => `${x.api}@${x.line}`);
    expect(found).toEqual(['readFileSync@5', 'readFile@6', 'statSync@7', 'existsSync@12', 'realpathSync@13', 'realpathSync@14']);
  });
});

describe('raw fs calls in cli/dev-guardian.mjs', () => {
  const sites = fsCallSitesIn(MCP, [join(MCP, '..', 'cli', 'dev-guardian.mjs')]);

  it('every raw read or write of a file is on the list, in the number the list says — no more, no fewer', () => {
    const counted = Object.fromEntries([...countSites(sites)].map(([file, perApi]) => [file, Object.fromEntries([...perApi].sort())]));
    const listed = Object.fromEntries(Object.entries(ALLOWED_CLI).map(([file, allowed]) => [file, allowed.apis]));
    expect(
      counted,
      'A raw fs write of the scanned project or the checkout goes through writeProjectFile (engine.js exports it); ' +
        `a site that is not: add it to ALLOWED_CLI with the reason.\n${sites.map((s) => `    ${s.file}:${s.line}  ${s.text}`).join('\n')}`,
    ).toEqual(listed);
  });
});
