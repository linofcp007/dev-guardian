#!/usr/bin/env node
/**
 * dev-guardian MCP server — entry point.
 *
 * Boot sequence:
 *   0. Refuse to start, with one line on stderr and exit 1, on a Node without
 *      `node:sqlite` (< 22.13) — not a stack trace from deep in module loading.
 *   1. Resolve project_path (defaults to process.cwd()), and keep that
 *      directory out of every bare-name command search: on Windows
 *      `NoDefaultCurrentDirectoryInExePath`, everywhere no relative PATH
 *      entry (platform/binaryPath.ts).
 *   2. Open SQLite at `<project_root>/.guardian/guardian.db` when it is this
 *      user's (else the per-user fallback, or an in-memory database when
 *      neither can be used — never an exit), apply migrations. A working
 *      directory that holds no project — a filesystem root, the system folder
 *      (platform/projectPath.ts#holdsNoProject): Claude Desktop starts the
 *      server in C:\Windows\System32 — gets the per-user database, and
 *      nothing is written in it (step 5 is skipped too).
 *   3. Probe a usable bash — started after step 4, awaited before step 6
 *      attaches the tools, so its process runs beside the work between.
 *      Failure is fatal-for-scripts but the server still starts so resources
 *      and pure-SQL tools can serve data.
 *   4. Reap scans whose owning process died (storage/maintenance.ts), and
 *      rewrite suppressions and baselines stored under a 2.0.0 spelling of
 *      a project path to the canonical one. Best-effort: a failure is
 *      logged and never stops the server.
 *   5. Keep `.guardian/` out of git in the target project's `.gitignore`
 *      (every `.guardian` directory's contents, at any depth, with its
 *      `baseline.json` re-included — gitignoreGuard.ts).
 *   6. Build the McpServer, with the `instructions` it sends at initialize
 *      (tools/instructions.ts), and attach the registered TOOLS and
 *      RESOURCES.
 *   7. Connect the stdio transport. Block until the host closes it. A client
 *      that closes our stdout (EPIPE on the next write) is a disconnect, not
 *      a crash: exit 0.
 *   8. AFTER connecting, schedule scan retention in the background: short
 *      batches under a per-start work budget, so a large backlog never delays
 *      startup (storage/maintenance.ts#scheduleRetention).
 *
 * The bootstrap never logs to stdout — that channel belongs to the MCP
 * JSON-RPC stream. Everything diagnostic goes to stderr (visible to the
 * host's plugin manager, hidden from the client conversation).
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { resolve } from 'node:path';
import type { PluginContext } from './context.js';
import { hardenCommandSearch } from './platform/binaryPath.js';
import { holdsNoProject } from './platform/projectPath.js';
import { ensureGuardianIgnored } from './gitignoreGuard.js';
import { writeLastToolScan } from './hooks/lastScan.js';
import { userDataDir } from './hooks/userDataDir.js';
import { resolveScriptsDir } from './platform/scriptsDir.js';
import { probeShell } from './platform/shellProbe.js';
import { ensureUserBinOnPath } from './platform/userBin.js';
import { resolveVersion } from './platform/version.js';
import type { ProgressNotifier, ProgressPayload } from './progress/progressEmitter.js';
import { NODE_SQLITE_REQUIRED, nodeSqliteAvailable } from './storage/db.js';
import { openDatabase, Storage } from './storage/index.js';
import { SESSION_BUSY_TIMEOUT_MS } from './storage/db.js';
import { canonicalizeProjectPathsAtStartup, reapOrphanedScans, scheduleRetention } from './storage/maintenance.js';
import { setScanClockLog } from './storage/scanClock.js';
import { attachAllResources } from './resources/index.js';
import { attachAllTools, listedTools, TOOLS } from './tools/index.js';
import { SERVER_INSTRUCTIONS } from './tools/instructions.js';
import { RESOURCES } from './resources/index.js';

// Registers every tool + resource (the public MCP surface). See registerAll.ts.
import './registerAll.js';

const SERVER_NAME = 'dev-guardian';

// Single source of truth for the version we report to the host, shared with
// every SARIF `tool.driver.version` this project emits — see
// `platform/version.ts`'s own doc comment for why resolving it needs to try
// two candidate depths, not one.
const SERVER_VERSION = resolveVersion();

async function main(): Promise<void> {
  // storage/db.ts loads node:sqlite lazily precisely so this check can run.
  if (!nodeSqliteAvailable()) {
    process.stderr.write(`${NODE_SQLITE_REQUIRED}
`);
    process.exit(1);
  }

  const projectPath = resolve(process.cwd());

  // This process starts in the project root: no spawn by bare name may find a binary there
  // (platform/binaryPath.ts). Before anything spawns — the shell probe included.
  const droppedPath = hardenCommandSearch();
  if (droppedPath.length > 0) logErr(`PATH: dropped relative entries ${droppedPath.map((e) => JSON.stringify(e)).join(', ')} (they name the current directory)`);

  // Never throws for a database it cannot use: a foreign or unreadable one
  // gives way to the per-user fallback or an in-memory database, with a
  // warning every tool surfaces (storage/db.ts#openDatabase).
  // A working directory that holds no project (a root, the system folder — Claude Desktop's): the
  // per-user database, and nothing written there; every tool then refuses a missing project_path.
  const noProject = holdsNoProject(projectPath);
  const { db, path: dbPath, warning: storageWarning } = openDatabase({ projectPath, ...(noProject ? { inProject: false as const } : {}) });
  const storage = new Storage(db);
  // The date of the last scan, for the next session's briefing: it cannot open the database (hooks/lastScan.ts).
  storage.scans.onCompleted = (scan) =>
    void writeLastToolScan(userDataDir(), scan.project_path, { v: 1, at: scan.finished_at, scan_type: scan.scan_type });
  logErr(`db opened: ${dbPath}`);
  if (noProject) logErr(`working directory ${projectPath} is no project: history in ${dbPath}; every tool needs project_path`);
  if (storageWarning) logErr(`db warning: ${storageWarning}`);
  // A wall clock that stepped back past the hold, said where diagnostics go (storage/scanClock.ts).
  setScanClockLog((line) => logErr(`clock: ${line}`));

  // Reap dead processes' scans. Never fatal. (Retention runs after connect.)
  reapOrphanedScans(storage, logErr);
  // Suppressions and baselines stored under a 2.0.0 spelling of a project
  // path (`c:\…`) take the canonical one every scan uses. Never fatal.
  canonicalizeProjectPathsAtStartup(storage, logErr);
  // The startup work above may wait out another process's lock; a tool call
  // waits less, and answers database_busy (storage/db.ts#SESSION_BUSY_TIMEOUT_MS).
  db.setBusyTimeout(SESSION_BUSY_TIMEOUT_MS);

  // The per-user tools directory install_toolchain's pinned installers write
  // to, appended to this server's PATH when it is not there
  // (platform/userBin.ts): every scanner lookup and spawn then finds them.
  const userBin = ensureUserBinOnPath();
  if (userBin.added && userBin.dir !== null) logErr(`PATH: appended ${userBin.dir} (the pinned installers' directory)`);

  // Probe a usable shell once; tools read the choice from the cache later.
  // The probe runs a shell (about 70 ms on Windows): started here, it runs
  // while the synchronous start-up work below is done, and is awaited before
  // the tools that read it are attached (3.4.0).
  const shellProbe = probeShell(storage.runtimeMeta);

  // Ensure .guardian/ is git-ignored in the target project (baseline.json excepted) — never in a folder that holds none.
  const guard = noProject ? null : ensureGuardianIgnored(projectPath);
  if (guard?.updated) logErr(`.gitignore ${guard.reason} for .guardian/`);
  else if (guard?.reason === 'refused' || guard?.reason === 'unwritable') {
    logErr(`.gitignore left alone (${guard.reason}): ${guard.detail ?? 'no detail'}`);
  }

  // Build the MCP server.
  const mcp = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION }, { instructions: SERVER_INSTRUCTIONS });

  const shell = await shellProbe;
  if (shell === null) {
    logErr(
      'no usable bash found — script-invoking tools will return no_bash_shell. ' +
        'Install Git Bash or WSL, then restart.',
    );
  } else {
    logErr(`shell: ${shell.label}`);
  }

  const progressNotifier: ProgressNotifier = {
    send: (payload: ProgressPayload) => {
      // McpServer exposes the underlying low-level Server as `.server`.
      // notifications/progress is what we want; the SDK accepts a plain
      // method+params shape.
      void mcp.server.notification({
        method: 'notifications/progress',
        params: { ...payload },
      });
    },
  };

  const ctx: PluginContext = {
    storage,
    shell,
    scriptsDir: resolveScriptsDir(),
    progressNotifier,
    // The client names itself at `initialize`: undefined until then.
    clientInfo: () => {
      const client = mcp.server.getClientVersion();
      return client === undefined ? undefined : { name: client.name, version: client.version };
    },
    ...(storageWarning ? { storageWarning } : {}),
  };

  // Which host connected, in the log: health_status shows it beside the hooks' state, and it is what
  // tells a session with no hooks (a Claude Code older than 2.1.139) from a host that has none.
  mcp.server.oninitialized = (): void => {
    const client = mcp.server.getClientVersion();
    const named = client === undefined ? 'unnamed' : `${client.name} ${client.version}`;
    logErr(`client: ${named.replace(/[^ -~]/g, '?').slice(0, 120)}`);
  };

  attachAllTools(mcp, ctx);
  attachAllResources(mcp, ctx);
  logErr(
    `registered ${listedTools().length} tool(s) (+${TOOLS.length - listedTools().length} hidden alias(es)), ` +
      `${RESOURCES.length} resource(s)`,
  );

  const background = { cancel: (): void => {} };
  installShutdownHooks(mcp, storage, background);

  await mcp.connect(new StdioServerTransport());
  logErr('listening on stdio');

  background.cancel = scheduleRetention(storage, logErr);
}

function installShutdownHooks(
  mcp: McpServer,
  storage: Storage,
  background: { cancel: () => void },
): void {
  let closing = false;
  const shutdown = (reason: string, closeTransport: boolean): void => {
    if (closing) return;
    closing = true;
    logErr(`${reason}; shutting down`);
    background.cancel();
    try {
      storage.close();
    } catch {
      /* ignore */
    }
    if (!closeTransport) process.exit(0);
    void mcp.close().finally(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', () => shutdown('received SIGINT', true));
  process.on('SIGTERM', () => shutdown('received SIGTERM', true));

  // The SDK's stdio transport listens for errors on stdin only. When the
  // client closes its end of our stdout, the next write fails with EPIPE, and
  // an 'error' event nobody listens for crashes the process (exit 1, with a
  // stack trace). That is the client disconnecting: shut down cleanly.
  // Nothing more can reach the client, so the transport is not closed first.
  process.stdout.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code === 'EPIPE') {
      shutdown('stdout closed by the client (EPIPE)', false);
      return;
    }
    logErr(`fatal: stdout: ${error.stack ?? error.message}`);
    process.exit(1);
  });
  // stderr is diagnostics only; if it is gone too there is nobody left to tell.
  process.stderr.on('error', () => {});
}

function logErr(line: string): void {
  process.stderr.write(`[dev-guardian] ${line}\n`);
}

main().catch((err) => {
  // A database the server cannot use is never fatal: openDatabase answers it
  // with the per-user fallback or an in-memory database, and a warning. What
  // reaches here is a real failure.
  logErr(`fatal: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
  process.exit(1);
});
