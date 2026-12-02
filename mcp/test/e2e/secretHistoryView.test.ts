/**
 * The secrets history pass on a PUSH — no `--baseline-ref` / `--rules-ref`,
 * so no full-content pass behind it (`ci/runScans.ts`) — judged on what REAL
 * gitleaks and git report, through `runScans` as the CLI gate runs it
 * (`security_scan_full` stubbed to the real `scan_secrets`, every other step
 * a no-op, as in `secretFullContentGitleaks.test.ts`).
 *
 * `git log -p` printed "Binary files differ" for a file with a NUL byte and
 * no diff at all for a merge commit, so a one-line key in either was read by
 * no pass and the gate passed with exit 0 (measured, gitleaks 8.30.1, git
 * 2.47.3 and 2.56.0). The pass now has git show both
 * (`runners/historyView.ts`): every file as text but at a path holding a
 * file over 1 MiB, and a two-parent merge's own change as a remerge-diff.
 *
 * The keys are generated (no credential-shaped literal in this file).
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ResolvedRef } from '../../src/ci/refConfig.js';
import { runScans } from '../../src/ci/runScans.js';
import { forgetGitConfigReads } from '../../src/platform/gitSafety.js';
import { resolveProjectPath } from '../../src/platform/projectPath.js';
import { runGitleaksScan } from '../../src/runners/gitleaksScan.js';
import { TEXT_LIMIT_BYTES, unspecifiedDiff } from '../../src/runners/historyView.js';
import { TOOLS, type ToolModule } from '../../src/tools/index.js';
import type { Finding } from '../../src/types.js';
import { TREE_ATTRIBUTES_LIMIT } from '../helpers/gitVersion.js';
import { cleanupTempDirs, makeTempDir } from '../helpers/tempDir.js';
import { isInstalled } from '../helpers/toolchain.js';

afterAll(cleanupTempDirs);
vi.setConfig({ testTimeout: 180_000 });

const GITLEAKS = await isInstalled('gitleaks');

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** An AWS-access-key-shaped value from a seed: `AKIA` + 16 of [A-Z2-7]. */
const aws = (seed: string): string => {
  const d = createHash('sha256').update(`history-view-${seed}`).digest();
  return `${'AK'}${'IA'}${Array.from({ length: 16 }, (_, i) => B32[(d[i] ?? 0) % 32]).join('')}`;
};

function git(dir: string, ...args: string[]): string {
  const date = '2026-01-01T00:00:00Z';
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
  });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function write(dir: string, path: string, text: string): void {
  writeFileSync(join(dir, path), text);
}

function commit(dir: string, message: string): void {
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', message);
}

/** A repository with one commit, on `main`. */
function repo(): string {
  const dir = resolveProjectPath(makeTempDir('secret-history-view-')).path;
  git(dir, 'init', '-q', '-b', 'main');
  write(dir, 'a.js', 'console.log(1)\n');
  commit(dir, 'base');
  return dir;
}

const original = new Map<string, ToolModule['handler']>();
function stub(name: string, impl: ToolModule['handler']): void {
  const tool = TOOLS.find((t) => t.name === name);
  if (tool === undefined) throw new Error(`no tool ${name}`);
  if (!original.has(name)) original.set(name, tool.handler);
  tool.handler = impl;
}
afterEach(() => {
  for (const [name, handler] of original) {
    const tool = TOOLS.find((t) => t.name === name);
    if (tool !== undefined) tool.handler = handler;
  }
  original.clear();
});

/** The gate on a push: `runScans` with only the secrets scan real, and no ref. */
async function push(dir: string): Promise<{ findings: Finding[]; reason: string; failed: string[] }> {
  const secrets = TOOLS.find((t) => t.name === 'scan_secrets')?.handler;
  if (secrets === undefined) throw new Error('scan_secrets is not registered');
  for (const name of ['detect_stack', 'license_compatibility', 'map_attack_surface', 'validate_finding']) stub(name, async () => ({ ok: true }));
  stub('security_scan_full', async (_input, ctx) => secrets({ project_path: dir, force: true }, ctx));
  const result = await runScans({ projectPath: dir });
  const runs = result.steps.flatMap((s) => s.tools_run);
  const history = runs.find((t) => t.name === 'gitleaks');
  const failed = result.steps.filter((s) => !s.ran || s.tools_run.some((t) => t.status === 'failed')).map((s) => `${s.tool}: ${s.reason ?? JSON.stringify(s.tools_run)}`);
  return { findings: result.findings, reason: history?.reason ?? '', failed };
}

const where = (findings: readonly Finding[]): unknown[] =>
  findings.map((f) => [f.rule_id, f.file_path, f.line_start, /;commit=([0-9a-f]+)/.exec(f.snippet ?? '')?.[1]?.slice(0, 12) ?? null]);

/**
 * `git merge --no-commit …refs`, which may stop at a conflict (exit 1) for
 * the caller to resolve — so not {@link git}, but with its settings: a merge
 * under the user's `core.autocrlf=true` rewrote the files it touched, and
 * the merge then had a change of its own.
 */
function merge(dir: string, ...refs: string[]): void {
  spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'core.autocrlf=false', 'merge', '-q', '--no-commit', ...refs], { cwd: dir, encoding: 'utf8' });
}

/** A merge of a side branch, left uncommitted (`--no-commit`) for the caller to change and commit. */
function mergeSide(dir: string, side: (d: string) => void, main: (d: string) => void): void {
  git(dir, 'checkout', '-q', '-b', 'side');
  side(dir);
  commit(dir, 'side');
  git(dir, 'checkout', '-q', 'main');
  main(dir);
  commit(dir, 'main');
  merge(dir, '--no-ff', 'side');
}

describe.skipIf(!GITLEAKS)('a push run: the history pass reads what `git log -p` left out', () => {
  it('a key in a file git reads as binary by its content (a NUL byte) is found, at its commit', async () => {
    const dir = repo();
    write(dir, 'blob.js', `// \0\nconst AWS_KEY = "${aws('nul')}";\n`);
    commit(dir, 'nul');
    const at = git(dir, 'rev-parse', 'HEAD').slice(0, 12);
    const { findings, failed } = await push(dir);
    expect(failed).toEqual([]);
    expect(where(findings)).toEqual([['aws-access-token', 'blob.js', 2, at]]);
  });

  // The tree's `.gitattributes` decide nothing, on any git: from 2.40 the pass
  // sets them aside (GIT_ATTR_SOURCE); on an older one it starts git from an
  // empty directory (`secretHistoryOldGit.test.ts`). Until that existed this
  // test asserted, on Debian 12's git 2.39.5, that the key was NOT found and
  // that the pass named the limit.
  it('T-03 a NUL byte AND the tree marking the file binary: found, on any git (the tree decides nothing), and no limit is named', async () => {
    const dir = repo();
    write(dir, '.gitattributes', 'blob.js binary\n');
    write(dir, 'blob.js', `\0const AWS_KEY = "${aws('both')}";\n`);
    commit(dir, 'nul, marked binary');
    const { findings, reason, failed } = await push(dir);
    expect(failed).toEqual([]);
    expect(where(findings)).toEqual([['aws-access-token', 'blob.js', 1, git(dir, 'rev-parse', 'HEAD').slice(0, 12)]]);
    expect(reason).not.toMatch(TREE_ATTRIBUTES_LIMIT);
  });

  it('a key only the merge commit adds (an evil merge) is found, at the merge', async () => {
    const dir = repo();
    mergeSide(
      dir,
      (d) => write(d, 'b.txt', 'b\n'),
      (d) => write(d, 'c.txt', 'c\n'),
    );
    write(dir, 'evil.js', `const AWS_KEY = "${aws('evil')}";\n`);
    commit(dir, 'merge');
    const { findings, failed } = await push(dir);
    expect(failed).toEqual([]);
    expect(where(findings)).toEqual([['aws-access-token', 'evil.js', 1, git(dir, 'rev-parse', 'HEAD').slice(0, 12)]]);
  });

  // gitleaks' diff parser stops a file's header at remerge-diff's `remerge
  // CONFLICT` line and names the file `b/f.txt` (measured): named as git does.
  it('a key a conflicted merge resolves into its file is found, at the merge, under the file\'s own path', async () => {
    const dir = repo();
    write(dir, 'f.txt', 'a\nb\nc\n');
    commit(dir, 'f');
    mergeSide(
      dir,
      (d) => write(d, 'f.txt', 'a\nSIDE\nc\n'),
      (d) => write(d, 'f.txt', 'a\nMAIN\nc\n'),
    );
    write(dir, 'f.txt', `a\nkey = "${aws('conflict')}"\nc\n`);
    commit(dir, 'merge');
    const { findings } = await push(dir);
    expect(where(findings)).toEqual([['aws-access-token', 'f.txt', 2, git(dir, 'rev-parse', 'HEAD').slice(0, 12)]]);
  });

  // The control: a remerge-diff shows what the merge itself added, never the
  // side branch again — `--diff-merges=first-parent` re-read it under the
  // merge's commit, where a `.gitleaksignore` entry naming the side commit
  // no longer matched.
  it('a key a side branch added, merged cleanly: read once, at the side commit — and its .gitleaksignore entry still holds', async () => {
    const dir = repo();
    mergeSide(
      dir,
      (d) => write(d, 'side.env', `KEY = "${aws('side')}"\n`),
      (d) => write(d, 'm.txt', 'm\n'),
    );
    commit(dir, 'merge');
    const side = git(dir, 'rev-parse', 'side');
    const once = await push(dir);
    expect(where(once.findings)).toEqual([['aws-access-token', 'side.env', 1, side.slice(0, 12)]]);
    write(dir, '.gitleaksignore', `${side}:side.env:aws-access-token:1\n`);
    commit(dir, 'accept the fixture key');
    expect(where((await push(dir)).findings)).toEqual([]);
  });

  it("an octopus merge's own key is not read, and the run says so", async () => {
    const dir = repo();
    for (const b of ['x', 'y']) {
      git(dir, 'checkout', '-q', '-b', b, 'main');
      write(dir, `${b}.txt`, `${b}\n`);
      commit(dir, b);
    }
    git(dir, 'checkout', '-q', 'main');
    // A commit of main's own, or git fast-forwards to x and merges y alone: two parents.
    write(dir, 'm.txt', 'm\n');
    commit(dir, 'main');
    merge(dir, 'x', 'y');
    write(dir, 'octo.js', `const AWS_KEY = "${aws('octopus')}";\n`);
    commit(dir, 'octopus');
    const { findings, reason, failed } = await push(dir);
    expect(failed).toEqual([]);
    expect(where(findings)).toEqual([]);
    expect(reason).toContain("1 octopus merge(s)' own changes were not read");
  });

  it('a path holding a file over 1 MiB is left to git: binary by content is not read (named), text is', async () => {
    const dir = repo();
    const pad = `${'x'.repeat(79)}\n`.repeat(Math.ceil(TEXT_LIMIT_BYTES / 80) + 1);
    write(dir, 'big.txt', `${pad}const AWS_KEY = "${aws('big-text')}";\n`);
    write(dir, 'big nul.dat', `\0${pad}const AWS_KEY = "${aws('big-nul')}";\n`);
    write(dir, 'small.dat', `\0\nconst AWS_KEY = "${aws('small-nul')}";\n`);
    commit(dir, 'files');
    const { findings, reason } = await push(dir);
    expect(where(findings).map((w) => (w as unknown[])[1]).sort()).toEqual(['big.txt', 'small.dat']);
    expect(reason).toContain('2 path(s) holding a file over 1 MiB in some commit were read as git decides');
  });

  it('git writes nothing in the repository: the remerge-diffs go to a scratch object directory', async () => {
    const dir = repo();
    mergeSide(
      dir,
      (d) => write(d, 'b.txt', 'b\n'),
      (d) => write(d, 'c.txt', 'c\n'),
    );
    commit(dir, 'merge');
    const objects = join(dir, '.git', 'objects');
    const before = readdirSync(objects).sort();
    await push(dir);
    expect(readdirSync(objects).sort()).toEqual(before);
  });

  // Measured on node:22-trixie: with git's own temporary object directory
  // inside `.git/objects`, a read-only repository's history pass printed
  // "unable to create temporary object directory" and scanned 0 commits.
  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)('a repository the scan cannot write is read in full', async () => {
    const dir = repo();
    mergeSide(
      dir,
      (d) => write(d, 'b.txt', 'b\n'),
      (d) => write(d, 'c.txt', 'c\n'),
    );
    write(dir, 'evil.js', `const AWS_KEY = "${aws('read-only')}";\n`);
    commit(dir, 'merge');
    const objects = join(dir, '.git', 'objects');
    const lock = (mode: number): void => {
      for (const entry of readdirSync(objects)) if (existsSync(join(objects, entry))) chmodSync(join(objects, entry), mode);
      chmodSync(objects, mode);
    };
    lock(0o555);
    try {
      const { findings, failed } = await push(dir);
      expect(failed).toEqual([]);
      expect(where(findings).map((w) => (w as unknown[])[1])).toEqual(['evil.js']);
    } finally {
      lock(0o755);
    }
  });
});

// SX (3.20.0): under git's own documented `*.ps1 text working-tree-encoding=UTF-16LE eol=CRLF`, a new `.ps1` saved
// as UTF-8 (VS Code's and PowerShell 7's default) is stored as CJK, and so is any UTF-8 file a UTF-16 or EBCDIC
// declaration covers: the history pass read no key in it, the push gate exit 0, the PR gate dropped one on line 1 (read
// "in a hunk"), while a checkout writes the key back. The working-tree pass now reads every tracked file under the
// attribute as a checkout writes it, whatever its bytes (fix round 1 of 3.20.0: a Windows-1252 script, a stray byte, a
// NUL pair, a mark under `UTF-16` — the byte filter's namesakes), and a key the history pass also reports there is
// reported once, at its commit (`runners/git.ts#encodedTracked`; the copies each pass makes:
// `integration/secretsReencoded.test.ts`). git is isolated in every row (an empty global configuration, no system one,
// HOME in the row's folder, no inherited GIT_*).
describe.skipIf(!GITLEAKS)('SX: a key in a file git stores re-encoded', () => {
  const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  /** A generic API token from a seed: 32 of a mixed alphabet (no provider's prefix). */
  const token = (seed: string): string => {
    const d = createHash('sha256').update(`reencoded-${seed}`).digest();
    return Array.from({ length: 32 }, (_, i) => ALNUM[(d[i] ?? 0) % ALNUM.length]).join('');
  };
  const DOC = '*.ps1 text working-tree-encoding=UTF-16LE eol=CRLF\n';
  /** `b`, padded to an even length (an odd one is refused by `git add` under UTF-16LE: loud). */
  const evenBytes = (b: Buffer): Buffer => (b.length % 2 === 0 ? b : Buffer.concat([b, Buffer.from(' ')]));
  const even = (s: string): Buffer => evenBytes(Buffer.from(s, 'utf8'));
  const script =(seed: string, onLine1 = false): Buffer =>
    even(onLine1 ? `$apiToken = "${token(seed)}"\nWrite-Host "deploy"\n` : `# deploy script\n$apiToken = "${token(seed)}"\nWrite-Host "deploy"\n`);
  const put = (dir: string, rel: string, data: string | Buffer): void => {
    mkdirSync(join(dir, rel, '..'), { recursive: true });
    writeFileSync(join(dir, rel), data);
  };

  beforeEach(() => {
    const home = makeTempDir('secret-reencoded-home-');
    const global = join(home, 'global.gitconfig');
    writeFileSync(global, '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
    forgetGitConfigReads();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  /** The gate (`runScans`, the secrets scan real), and the working-tree pass's entry. */
  async function gate(dir: string, changedSince?: ResolvedRef): Promise<{ findings: Finding[]; working: string }> {
    const secrets = TOOLS.find((t) => t.name === 'scan_secrets')?.handler;
    if (secrets === undefined) throw new Error('scan_secrets is not registered');
    for (const name of ['detect_stack', 'license_compatibility', 'map_attack_surface', 'validate_finding']) stub(name, async () => ({ ok: true }));
    stub('security_scan_full', async (_input, ctx) => secrets({ project_path: dir, force: true }, ctx));
    const result = await runScans({ projectPath: dir, ...(changedSince !== undefined ? { changedSince } : {}) });
    const failed = result.steps.filter((s) => !s.ran || s.tools_run.some((t) => t.status === 'failed'));
    expect(failed).toEqual([]);
    const working = result.steps.flatMap((s) => s.tools_run).find((t) => t.name === 'gitleaks-working-tree');
    return { findings: result.findings, working: `${working?.status ?? ''}: ${working?.reason ?? ''}` };
  }

  /** git's documented `.ps1` line with a genuine UTF-16LE script in the base, then `files` committed. */
  function documented(files: Record<string, string | Buffer>): { dir: string; base: string } {
    const dir = repo();
    put(dir, '.gitattributes', DOC);
    put(dir, 'old.ps1', Buffer.from('Write-Host "old"\r\n', 'utf16le'));
    commit(dir, 'the documented line');
    const base = git(dir, 'rev-parse', 'HEAD');
    for (const [p, b] of Object.entries(files)) put(dir, p, b);
    commit(dir, 'change');
    return { dir, base };
  }

  const NOTE = (files: string): string =>
    `tracked file(s) under a working-tree-encoding attribute (${files}): also read from the working tree, as a checkout writes them; ` +
    'a secret one held in a commit and no longer holds may be read by no pass';
  /** A working-tree finding's location in a tracked file under the attribute. */
  const TRACKED =
    'location: working_tree — in a tracked file under a working-tree-encoding attribute, read as a checkout writes it; its commits may hold the secret in a re-encoded form, rotate it';
  const tip = (dir: string): string => git(dir, 'rev-parse', 'HEAD').slice(0, 12);

  it('X1 a new deploy.ps1 saved as UTF-8, its key on line 2: found on a push, from the working tree, and the run says so', async () => {
    const { dir } = documented({ 'deploy.ps1': script('x1') });
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'deploy.ps1', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
    expect(working).toBe(`ok: working tree: 2 file(s) under a working-tree-encoding scanned; 2 ${NOTE('deploy.ps1, old.ps1')}`);
  });

  it('X2 its key on line 1, under --baseline-ref: found once (the full-content step had dropped it as read in a hunk)', async () => {
    const { dir, base } = documented({ 'deploy.ps1': script('x2', true) });
    const { findings } = await gate(dir, { ref: 'BASE', commit: base, prefix: '' });
    expect(where(findings)).toEqual([['generic-api-key', 'deploy.ps1', 1, null]]);
  });

  it('X3 a change that adds config/*.env working-tree-encoding=UTF-16BE beside a UTF-8 .env: found', async () => {
    const dir = repo();
    put(dir, '.gitattributes', 'config/*.env working-tree-encoding=UTF-16BE\n');
    put(dir, 'config/prod.env', even(`# prod\nAPI_TOKEN="${token('x3')}"\n`));
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'config/prod.env', 2, null]]);
  });

  it('X4 (the stated limit) the key removed by a later commit: read by no pass, and the run names the file', async () => {
    const { dir } = documented({ 'deploy.ps1': script('x4') });
    put(dir, 'deploy.ps1', even('# deploy script\nWrite-Host "deploy"\n'));
    commit(dir, 'remove the key');
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([]);
    expect(working).toBe(`ok: working tree: 2 file(s) under a working-tree-encoding scanned; 2 ${NOTE('deploy.ps1, old.ps1')}`);
  });

  it("X5 control: a key in a genuine UTF-16LE deploy.ps1 is the history's, once (read from the working tree too: nothing there)", async () => {
    const { dir } = documented({ 'deploy.ps1': Buffer.from(`# deploy script\r\n$apiToken = "${token('x5')}"\r\n`, 'utf16le') });
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'deploy.ps1', 2, tip(dir)]]);
    expect(working).toBe(`ok: working tree: 2 file(s) under a working-tree-encoding scanned; 2 ${NOTE('deploy.ps1, old.ps1')}`);
  });

  // R1-ENC-03: read from the working tree too, the key the history pass reports is reported once, at its commit.
  it.each([
    ['X6', '*.cfg text working-tree-encoding=ISO-8859-1\n', true],
    ['X7', '*.cfg working-tree-encoding=UTF-8\n', false],
  ] as const)("%s an ASCII key under %j (CRLF on disk: %s), read from the working tree too: the history's, once", async (id, line, crlf) => {
    const dir = repo();
    put(dir, '.gitattributes', line);
    const text = `# app\nAPI_TOKEN="${token(id)}"\n`;
    put(dir, 'app.cfg', text);
    commit(dir, 'change');
    // A checkout's CRLF line ends (core.autocrlf=true, Git for Windows' default).
    if (crlf) put(dir, 'app.cfg', text.replace(/\n/g, '\r\n'));
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'app.cfg', 2, tip(dir)]]);
    expect(working).toBe(`ok: working tree: 1 file(s) under a working-tree-encoding scanned; 1 ${NOTE('app.cfg')}`);
  });

  // R1-ENC-01: the byte shapes the 3.20.0 filter (well-formed UTF-8, no NUL) left unread under git's documented line —
  // git stores each as CJK, a checkout writes the key back. Each is found, from the working tree, once.
  const shapes: ReadonlyArray<readonly [string, string, (seed: string) => Buffer]> = [
    ['X11', 'a Windows-1252 script (Windows PowerShell 5.1 Set-Content, one accented comment)', (s) =>
      evenBytes(Buffer.from(`# configura${String.fromCharCode(0xe7)}${String.fromCharCode(0xe3)}o\n$apiToken = "${token(s)}"\nWrite-Host "deploy"\n`, 'latin1'))],
    ['X12', 'a UTF-8 script with a NUL pair', (s) => Buffer.concat([script(s), Buffer.from([0, 0])])],
    ['X13', 'a UTF-8 script with one stray invalid byte in a comment', (s) =>
      evenBytes(Buffer.concat([Buffer.from('# x', 'utf8'), Buffer.from([0xff]), Buffer.from(`\n$apiToken = "${token(s)}"\nWrite-Host "deploy"\n`, 'utf8')]))],
  ];
  it.each(shapes)('%s %s under the documented line: found from the working tree, once', async (id, _what, bytes) => {
    const { dir } = documented({ 'deploy.ps1': bytes(id) });
    const { findings } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'deploy.ps1', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
  });

  it('X14 a byte-order mark over UTF-8 text under the UTF-16 label: found from the working tree', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.env working-tree-encoding=UTF-16\n');
    put(dir, 'prod.env', evenBytes(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`# prod\nAPI_TOKEN="${token('x14')}"\n`, 'utf8')])));
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'prod.env', 2, null]]);
  });

  // R1-ENC-05: a finding only the working tree reads, in a tracked file under the attribute, is located as tracked
  // whatever the local edit, rename or scope — never "not (yet) in any commit".
  it('X15 the file also edited locally: the tracked location, not the uncommitted one', async () => {
    const { dir } = documented({ 'deploy.ps1': script('x15') });
    put(dir, 'deploy.ps1', even(`# deploy script, edited\n$apiToken = "${token('x15')}"\nWrite-Host "deploy"\n`));
    const { findings } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'deploy.ps1', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
  });

  it('X16 the file renamed and staged: the tracked location', async () => {
    const { dir } = documented({ 'deploy.ps1': script('x16') });
    git(dir, 'mv', 'deploy.ps1', 'deploy-renamed.ps1');
    const { findings } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'deploy-renamed.ps1', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
  });

  it('X17 a paths scope (no history pass): the tracked location', async () => {
    const { dir } = documented({ 'deploy.ps1': script('x17') });
    const reportDir = makeTempDir('secret-reencoded-paths-');
    const r = await runGitleaksScan({
      projectPath: dir,
      reportDir,
      scope: { kind: 'scoped', history: null, files: ['deploy.ps1'], scopeFiles: ['deploy.ps1'] },
      env: process.env,
      signal: new AbortController().signal,
    });
    const found = r.parser_inputs.flatMap((p) => p.parser.parse(p.input, { project_path: dir }).findings);
    expect(where(found)).toEqual([['generic-api-key', 'deploy.ps1', 2, null]]);
    expect(found[0]?.message).toBe(TRACKED);
  });

  // R1-ENC-03: shapes whose stored text is faithful where the key is — the key in both readings, reported once, at its
  // commit (the history's location: committed, rotate it).
  it('X18 an ASCII C file with a backslash under SHIFT_JIS (git stores the backslash as a yen sign): once, the history', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.c text working-tree-encoding=SHIFT_JIS\n');
    put(dir, 'cfg.c', `/* cfg */\nconst char *sep = "${String.fromCharCode(92, 92)}";\nconst char *API_TOKEN = "${token('x18')}";\n`);
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'cfg.c', 3, tip(dir)]]);
  });

  it('X19 a UTF-8 .properties with an accented comment under ISO-8859-1: once, the history', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.properties text working-tree-encoding=ISO-8859-1\n');
    put(dir, 'application.properties', `# caf${String.fromCharCode(0xe9)}\napi.token=${token('x19')}\n`);
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'application.properties', 2, tip(dir)]]);
  });

  it('X20 the documented line added over a committed UTF-8 script, then git add --renormalize: once, at the plain commit', async () => {
    const dir = repo();
    put(dir, 'deploy.ps1', script('x20'));
    commit(dir, 'plain ps1');
    const plain = tip(dir);
    put(dir, '.gitattributes', DOC);
    git(dir, 'add', '--renormalize', '.');
    commit(dir, 'the documented line, renormalized');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'deploy.ps1', 2, plain]]);
  });

  it('X21 control (3.19.0): an edited file with no attribute keeps its history finding and its working-tree one (beside a declared file)', async () => {
    const dir = repo();
    // Something declared, so the dedupe runs: the file with no attribute is still left alone.
    put(dir, '.gitattributes', DOC);
    put(dir, 'old.ps1', Buffer.from('Write-Host "old"\r\n', 'utf16le'));
    put(dir, 'app.cfg', `# app\nAPI_TOKEN="${token('x21')}"\n`);
    commit(dir, 'change');
    const c = tip(dir);
    put(dir, 'app.cfg', `# app, edited\nAPI_TOKEN="${token('x21')}"\n`);
    expect(where((await gate(dir)).findings).sort((a, b) => String(a).localeCompare(String(b)))).toEqual([
      ['generic-api-key', 'app.cfg', 2, null],
      ['generic-api-key', 'app.cfg', 2, c],
    ]);
  });

  it('X22 a second key the working tree adds beside a committed one, in a declared file: both reported (the committed one once)', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(dir, 'app.cfg', `# app\nAPI_TOKEN="${token('x22a')}"\n`);
    commit(dir, 'change');
    const c = tip(dir);
    put(dir, 'app.cfg', `# app\nAPI_TOKEN="${token('x22a')}"\nOTHER_TOKEN="${token('x22b')}"\n`);
    expect(where((await gate(dir)).findings).sort((a, b) => String(a).localeCompare(String(b)))).toEqual([
      ['generic-api-key', 'app.cfg', 2, c],
      ['generic-api-key', 'app.cfg', 3, null],
    ]);
  });

  // The reviewers' B4 / B4r1 and the push shapes of review 3 (R3-SEC-01): 2,001 faithful declared files sort before the
  // UTF-8 script a change adds under git's documented line. Fix round 3 took the 2,000-file bound out: every declared
  // file is read on every whole-project scan, whatever the push's shape; the PR gate's full-content step reads the
  // change's whole, and a declared file's line is taken as read in a hunk only where its hunk held the secret.
  const fillers = (dir: string): void => {
    for (let i = 0; i < 2001; i += 1) put(dir, `a/C${String(i).padStart(4, '0')}.java`, `class C${String(i)} {}\n`);
  };
  const legacy = (): { dir: string; base: string } => {
    const dir = repo();
    put(dir, '.gitattributes', `*.java text working-tree-encoding=ISO-8859-1\n${DOC}`);
    fillers(dir);
    commit(dir, 'legacy tree');
    return { dir, base: git(dir, 'rev-parse', 'HEAD') };
  };
  const pushFound = async (dir: string): Promise<void> => {
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'zz/deploy.ps1', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
    expect(working.startsWith('ok: working tree: 2002 file(s) under a working-tree-encoding scanned; ')).toBe(true);
    expect(working).not.toMatch(/past the first|were not read/);
  };

  it('X23 the push gate: the R1 script the last commit adds is read beside 2,001 unchanged declared files (2,002 read), no note', async () => {
    const { dir } = legacy();
    put(dir, 'zz/deploy.ps1', script('x23'));
    commit(dir, 'change: a UTF-8 script under the documented line');
    await pushFound(dir);
  });

  it('X30 the push gate: a push of several commits (a fast-forward), the key in the first, a trivial last commit: found', async () => {
    const { dir } = legacy();
    put(dir, 'zz/deploy.ps1', script('x30'));
    commit(dir, 'commit 1: the key');
    write(dir, 'a.js', 'console.log(2)\n');
    commit(dir, 'commit 2: trivial');
    await pushFound(dir);
  });

  it("X31 the push gate: git pull's merge before the push (the local commit adds the key, the merge brings a colleague's): found", async () => {
    const { dir } = legacy();
    git(dir, 'checkout', '-q', '-b', 'upstream');
    write(dir, 'b.js', 'console.log("a colleague")\n');
    commit(dir, "a colleague's commit");
    git(dir, 'checkout', '-q', 'main');
    put(dir, 'zz/deploy.ps1', script('x31'));
    commit(dir, 'local: the key');
    git(dir, 'merge', '-q', '-m', "Merge branch 'main' of origin", 'upstream');
    expect(git(dir, 'rev-list', '--parents', '-n', '1', 'HEAD').split(' ')).toHaveLength(3);
    await pushFound(dir);
  });

  it("X32 the push gate: a repository's first commit imports the key beside 2,001 declared files: found", async () => {
    const dir = resolveProjectPath(makeTempDir('secret-history-view-root-')).path;
    git(dir, 'init', '-q', '-b', 'main');
    put(dir, '.gitattributes', `*.java text working-tree-encoding=ISO-8859-1\n${DOC}`);
    fillers(dir);
    // (Seed `x32b`: gitleaks' generic rule skips a token with no digit, which `x32`'s is.)
    put(dir, 'zz/deploy.ps1', script('x32b'));
    commit(dir, 'initial import');
    const { findings } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'zz/deploy.ps1', 2, null]]);
  });

  it('X33 the push gate in a depth-1 shallow clone (no parent): the key past 2,001 declared files is found', async () => {
    const { dir } = legacy();
    put(dir, 'zz/deploy.ps1', script('x33'));
    commit(dir, 'the key');
    const clone = resolveProjectPath(makeTempDir('secret-history-view-clone-')).path;
    rmSync(clone, { recursive: true, force: true });
    git(dir, 'clone', '-q', '--depth', '1', '--config', 'core.autocrlf=false', `file:///${dir.split('\\').join('/').replace(/^\/+/, '')}`, clone);
    expect(git(clone, 'rev-parse', '--is-shallow-repository')).toBe('true');
    const { findings } = await gate(clone);
    expect(where(findings)).toEqual([['generic-api-key', 'zz/deploy.ps1', 2, null]]);
  });

  it("X24 the PR gate: the key on line 1 of an R1 script an earlier commit of the change adds, past the bound: found once (it was dropped as read in a hunk)", async () => {
    const { dir, base } = legacy();
    put(dir, 'zz/deploy.ps1', script('x24', true));
    commit(dir, 'change: a UTF-8 script under the documented line, its key on line 1');
    write(dir, 'a.js', 'console.log(2)\n');
    commit(dir, 'change: the last commit touches another file');
    const { findings } = await gate(dir, { ref: 'BASE', commit: base, prefix: '' });
    expect(where(findings)).toEqual([['generic-api-key', 'zz/deploy.ps1', 1, null]]);
  });

  // Fix round 2 (R2-SEC-02): one key, two readings that did not agree on its value — the working tree's reported again.
  /** A checkout of `file` with CRLF line ends (core.autocrlf=true, Git for Windows' default). */
  const crlfCheckout = (dir: string, file: string): void => {
    git(dir, 'config', 'core.autocrlf', 'true');
    rmSync(join(dir, file));
    git(dir, '-c', 'core.autocrlf=true', 'checkout', '--', file);
    expect(readFileSync(join(dir, file)).includes('\r\n')).toBe(true);
  };
  const properties = (seed: string): string => `# app\napi.token=${token(seed)}\nserver.port=8080\n`;
  /** A Latin-1 Java line with an accented comment BEFORE the key (gitleaks counts its bytes, not git's UTF-8). */
  const latin1Java = (seed: string): Buffer =>
    Buffer.from(`class Config {\n  /* configura${String.fromCharCode(0xe7, 0xe3)}o */ String apiToken = "${token(seed)}";\n}\n`, 'latin1');

  it('X25 an ISO-8859-1 .properties, its key unquoted at a line end, on a CRLF checkout: once, the history (the push gate)', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.properties text working-tree-encoding=ISO-8859-1\n');
    put(dir, 'application.properties', properties('x25'));
    commit(dir, 'change');
    crlfCheckout(dir, 'application.properties');
    const { findings, working } = await gate(dir);
    expect(where(findings)).toEqual([['generic-api-key', 'application.properties', 2, tip(dir)]]);
    expect(working).toBe(`ok: working tree: 1 file(s) under a working-tree-encoding scanned; 1 ${NOTE('application.properties')}`);
  });

  it('X26 a Latin-1 Java file under ISO-8859-1, an accented comment before the key on its line: once, the history (the push gate)', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.java text working-tree-encoding=ISO-8859-1\n');
    put(dir, 'src/Config.java', latin1Java('x26'));
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'src/Config.java', 2, tip(dir)]]);
  });

  it.each([
    ['X27', 'application.properties', '*.properties text working-tree-encoding=ISO-8859-1\n', 2, true],
    ['X28', 'src/Config.java', '*.java text working-tree-encoding=ISO-8859-1\n', 2, false],
  ] as const)('%s the PR gate: %s, the change adding it (CRLF checkout: %s): once, the history', async (id, file, line, at, crlf) => {
    const dir = repo();
    put(dir, '.gitattributes', line);
    commit(dir, 'the declaration');
    const base = git(dir, 'rev-parse', 'HEAD');
    put(dir, file, crlf ? properties(id) : latin1Java(id));
    commit(dir, 'change');
    if (crlf) crlfCheckout(dir, file);
    expect(where((await gate(dir, { ref: 'BASE', commit: base, prefix: '' })).findings)).toEqual([['generic-api-key', file, at, tip(dir)]]);
  });

  it('X29 control (3.19.0): an undeclared Latin-1 file its tree marks binary, an accented comment before the key, the PR gate: once, the history', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.java binary\n');
    commit(dir, 'the attribute');
    const base = git(dir, 'rev-parse', 'HEAD');
    put(dir, 'src/Config.java', latin1Java('x29'));
    commit(dir, 'change');
    expect(where((await gate(dir, { ref: 'BASE', commit: base, prefix: '' })).findings)).toEqual([['generic-api-key', 'src/Config.java', 2, tip(dir)]]);
  });

  it('X8 a change that adds *.env working-tree-encoding=IBM037 (EBCDIC) beside a UTF-8 .env: found', async () => {
    const dir = repo();
    put(dir, '.gitattributes', '*.env working-tree-encoding=IBM037\n');
    put(dir, 'prod.env', `# prod\nAPI_TOKEN="${token('x8')}"\n`);
    commit(dir, 'change');
    expect(where((await gate(dir)).findings)).toEqual([['generic-api-key', 'prod.env', 2, null]]);
  });

  it('X10 review_pr with its head checked out: the key the range added is found', async () => {
    const { dir, base } = documented({ 'deploy.ps1': script('x10') });
    const reportDir = makeTempDir('secret-reencoded-review-');
    const head = git(dir, 'rev-parse', 'HEAD');
    const r = await runGitleaksScan({ projectPath: dir, reportDir, scope: { kind: 'range', base, head, workingTree: true }, env: process.env, signal: new AbortController().signal });
    const found = r.parser_inputs.flatMap((p) => p.parser.parse(p.input, { project_path: dir }).findings);
    expect(where(found)).toEqual([['generic-api-key', 'deploy.ps1', 2, null]]);
  });

  // Fix round 3 (R3-SEC-02): a key the project accepted in the history stays accepted when its file is declared — a
  // `.gitleaksignore` history fingerprint (gitleaks' own way to accept a committed fixture key) or a `.gitleaks.toml`
  // commit allowlist. The working-tree pass read it and said "rotate it" on every whole-project scan; 3.19.0 said nothing.
  const PROPS = '*.properties text working-tree-encoding=ISO-8859-1\n';
  const JAVA = '*.java text working-tree-encoding=ISO-8859-1\n';
  /** A fixture key committed in a declared file (a faithful `.properties`, or a Latin-1 Java line with an accent before it). */
  const fixture = (seed: string, accent: boolean): { dir: string; c1: string; file: string } => {
    const dir = repo();
    put(dir, '.gitattributes', `${JAVA}${PROPS}`);
    const file = accent ? 'src/Config.java' : 'application.properties';
    put(dir, file, accent ? latin1Java(seed) : `# app\napi.token="${token(seed)}"\nserver.port=8080\n`);
    commit(dir, 'fixture key');
    // The full id: gitleaks matches a fingerprint's commit as it prints it.
    return { dir, c1: git(dir, 'rev-parse', 'HEAD'), file };
  };
  /** The fixture accepted by its history fingerprint (`<commit>:<file>:<rule>:<line>`), committed: the PR gate's base. */
  const fingerprinted = (seed: string, accent: boolean): { dir: string; base: ResolvedRef; file: string; c1: string } => {
    const { dir, c1, file } = fixture(seed, accent);
    put(dir, '.gitleaksignore', `${c1}:${file}:generic-api-key:2\n`);
    commit(dir, 'accept the fixture key');
    return { dir, base: { ref: 'BASE', commit: git(dir, 'rev-parse', 'HEAD'), prefix: '' }, file, c1 };
  };
  /** The fixture accepted by a commit allowlist, committed. */
  const allowlisted = (seed: string): { dir: string; base: ResolvedRef } => {
    const { dir, c1 } = fixture(seed, false);
    put(dir, '.gitleaks.toml', `[extend]\nuseDefault = true\n\n[allowlist]\ndescription = "the fixture commit"\ncommits = ["${c1}"]\n`);
    commit(dir, 'accept the fixture commit');
    return { dir, base: { ref: 'BASE', commit: git(dir, 'rev-parse', 'HEAD'), prefix: '' } };
  };
  /** A pull request editing another line of `file` (`edit` maps its text). */
  const prEdits = (dir: string, file: string, edit: (text: string) => string): void => {
    put(dir, file, Buffer.from(edit(readFileSync(join(dir, file)).toString('latin1')), 'latin1'));
    commit(dir, 'pr: another line');
  };

  it.each([
    ['X34', false],
    ['X35', true],
  ] as const)('%s a history fingerprint accepts the fixture key (accent before it: %s): the push gate reports nothing, as 3.19.0', async (id, accent) => {
    const { dir } = fingerprinted(id, accent);
    expect(where((await gate(dir)).findings)).toEqual([]);
  });

  it.each([
    ['X36', false],
    ['X37', true],
  ] as const)('%s the same, a pull request editing another line of the file (accent: %s): the PR gate reports nothing', async (id, accent) => {
    const { dir, base, file } = fingerprinted(id, accent);
    prEdits(dir, file, (t) => (accent ? t.replace('class Config {', 'class Config { // v2') : t.replace('8080', '8081')));
    expect(where((await gate(dir, base)).findings)).toEqual([]);
  });

  it('X38 a .gitleaks.toml commit allowlist accepts the commit adding the key: the push gate reports nothing, as 3.19.0', async () => {
    const { dir } = allowlisted('x38');
    expect(where((await gate(dir)).findings)).toEqual([]);
  });

  it('X39 the same, a pull request editing another line: the PR gate reports nothing', async () => {
    const { dir, base } = allowlisted('x39');
    prEdits(dir, 'application.properties', (t) => t.replace('8080', '8081'));
    expect(where((await gate(dir, base)).findings)).toEqual([]);
  });

  it('X40 the same, a pull request inserting a line above the key (blame: its commit, line 2): the PR gate reports nothing', async () => {
    const { dir, base } = allowlisted('x40');
    prEdits(dir, 'application.properties', (t) => t.replace('# app\n', '# app\n# a note\n'));
    expect(where((await gate(dir, base)).findings)).toEqual([]);
  });

  /** The secrets pass over a scope's commits `base..HEAD` and its files (`/guardian-scan --unpushed`, `--since`). */
  const scopedFindings = async (dir: string, base: string, files: string[]): Promise<Finding[]> => {
    const r = await runGitleaksScan({
      projectPath: dir,
      reportDir: makeTempDir('secret-reencoded-scoped-'),
      scope: { kind: 'scoped', history: { base, head: git(dir, 'rev-parse', 'HEAD') }, files: [], scopeFiles: files },
      env: process.env,
      signal: new AbortController().signal,
    });
    return r.parser_inputs.flatMap((p) => p.parser.parse(p.input, { project_path: dir }).findings);
  };

  it("X41 a scope after the key's commit, editing the file elsewhere: the key is reported (no accept — the scope's history did not read it)", async () => {
    const { dir, c1, file } = fixture('x41', false);
    prEdits(dir, file, (t) => t.replace('8080', '8081'));
    expect(where(await scopedFindings(dir, c1, [file]))).toEqual([['generic-api-key', file, 2, null]]);
  });

  it('X42 the same scope over a key a history fingerprint accepts: nothing reported', async () => {
    const { dir, c1, file } = fingerprinted('x42', false);
    prEdits(dir, file, (t) => t.replace('8080', '8081'));
    expect(where(await scopedFindings(dir, c1, [file]))).toEqual([]);
  });

  // 3.21.0 (S1): a declared line is the history's where its stored line holds what the rule MATCHED, the secret in it,
  // never the secret alone. A project rule whose match holds a non-ASCII character, its file UTF-8 under an ISO-8859-1
  // declaration: git stores `ç` as `Ã§`, the history rule matches nothing, the stored line keeps the ASCII key — and
  // the working-tree finding was dropped as "judged": the push gate reported nothing.
  it('X43 a project rule whose match holds a character the stored text converts: the push gate reports it, tracked', async () => {
    const cedilla = String.fromCharCode(0xe7);
    const dir = repo();
    put(dir, '.gitattributes', '*.cfg text working-tree-encoding=ISO-8859-1\n');
    put(
      dir,
      '.gitleaks.toml',
      `[extend]\nuseDefault = true\n\n[[rules]]\nid = "senha-pt"\ndescription = "fixture rule"\nregex = '''senha_de_acesso_${cedilla}\\s*=\\s*"([A-Za-z0-9]{24,})"'''\nkeywords = ["senha_de_acesso"]\n`,
    );
    put(dir, 'app.cfg', Buffer.from(`# app\nsenha_de_acesso_${cedilla} = "${token('x43')}"\n`, 'utf8'));
    commit(dir, 'change');
    const { findings } = await gate(dir);
    expect(where(findings)).toEqual([['senha-pt', 'app.cfg', 2, null]]);
    expect(findings[0]?.message).toBe(TRACKED);
  });
});

// 3.21.0: gitleaks' own walk (`--diff-filter=tuxdb`, `sources/git.go`) leaves out type changes. A commit whose only
// change turns a link into a file holding a key was in no hunk: the push gate and the PR gate passed with exit 0,
// coverage full (measured, gitleaks 8.30.1, git 2.56). The history pass now walks type changes (GITLEAKS_WALK). The
// links are written straight into the index (`update-index --cacheinfo 120000,…`): no `core.symlinks` needed.
describe.skipIf(!GITLEAKS)('a type change: a link turned into a file holding a key', () => {
  const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  /** A generic API token from a seed: 32 of a mixed alphabet (no provider's prefix). */
  const token = (seed: string): string => {
    const d = createHash('sha256').update(`typechange-${seed}`).digest();
    return Array.from({ length: 32 }, (_, i) => ALNUM[(d[i] ?? 0) % ALNUM.length]).join('');
  };

  beforeEach(() => {
    const home = makeTempDir('secret-typechange-home-');
    const global = join(home, 'global.gitconfig');
    writeFileSync(global, '');
    for (const k of Object.keys(process.env)) if (/^GIT_/i.test(k)) vi.stubEnv(k, undefined);
    for (const [k, v] of Object.entries({ GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: '1', HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config') })) vi.stubEnv(k, v);
    forgetGitConfigReads();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    forgetGitConfigReads();
  });

  /** `text` as a blob in the repository's objects. */
  const blob = (dir: string, text: string): string => {
    const r = spawnSync('git', ['hash-object', '-w', '--stdin'], { cwd: dir, input: text, encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`git hash-object: ${r.stderr}`);
    return r.stdout.trim();
  };
  /** `path` set in the index to `mode` (120000: a link, its target `text`; 100644: a file holding `text`). */
  const indexed = (dir: string, mode: '120000' | '100644', path: string, text: string): void => {
    git(dir, 'update-index', '--add', '--cacheinfo', `${mode},${blob(dir, text)},${path}`);
  };
  const env = (seed: string, debug = '0'): string => `API_TOKEN="${token(seed)}"\nDEBUG=${debug}\n`;
  /** c1 commits `app.env` as a link; c2's only change turns it into a file holding a key (a T pair in `git log --raw`). */
  const typeChange = (seed: string): { dir: string; c1: string; c2: string } => {
    const dir = repo();
    indexed(dir, '120000', 'app.env', 'shared/app.env');
    git(dir, 'commit', '-q', '-m', 'c1: a link');
    const c1 = git(dir, 'rev-parse', 'HEAD');
    indexed(dir, '100644', 'app.env', env(seed));
    git(dir, 'commit', '-q', '-m', 'c2: the link becomes a file');
    git(dir, 'checkout', '-f', '-q', 'HEAD');
    expect(git(dir, 'log', '-1', '--raw', '--format=', '--no-abbrev')).toMatch(/^:120000 100644 [0-9a-f]+ [0-9a-f]+ T\tapp\.env$/);
    return { dir, c1, c2: git(dir, 'rev-parse', 'HEAD') };
  };
  /** The gate (`runScans`, the secrets scan real): on a push with no `changedSince`, on a pull request with it. */
  async function gate(dir: string, changedSince?: ResolvedRef): Promise<Finding[]> {
    const secrets = TOOLS.find((t) => t.name === 'scan_secrets')?.handler;
    if (secrets === undefined) throw new Error('scan_secrets is not registered');
    for (const name of ['detect_stack', 'license_compatibility', 'map_attack_surface', 'validate_finding']) stub(name, async () => ({ ok: true }));
    stub('security_scan_full', async (_input, ctx) => secrets({ project_path: dir, force: true }, ctx));
    const result = await runScans({ projectPath: dir, ...(changedSince !== undefined ? { changedSince } : {}) });
    const failed = result.steps.filter((s) => !s.ran || s.tools_run.some((t) => t.status === 'failed'));
    expect(failed).toEqual([]);
    return result.findings;
  }

  it('TC-push the push gate: the key is found, at the commit that turned the link into a file', async () => {
    const { dir, c2 } = typeChange('tc-push');
    expect(where(await gate(dir))).toEqual([['generic-api-key', 'app.env', 1, c2.slice(0, 12)]]);
  });

  it('TC2-push the same with a later commit editing another line of the file: found at the type change', async () => {
    const { dir, c2 } = typeChange('tc2-push');
    write(dir, 'app.env', env('tc2-push', '1'));
    commit(dir, 'c3: another line');
    expect(where(await gate(dir))).toEqual([['generic-api-key', 'app.env', 1, c2.slice(0, 12)]]);
  });

  it('TC-PR the PR gate (the base is the link): reported once, at the type change (it was dropped as read in a hunk)', async () => {
    const { dir, c1, c2 } = typeChange('tc-pr');
    expect(where(await gate(dir, { ref: 'BASE', commit: c1, prefix: '' }))).toEqual([['generic-api-key', 'app.env', 1, c2.slice(0, 12)]]);
  });

  it("TC-merge an evil merge whose own change turns the link into a file holding a key: found, at the merge (the merges pass's walk)", async () => {
    const dir = repo();
    indexed(dir, '120000', 'app.env', 'shared/app.env');
    git(dir, 'commit', '-q', '-m', 'c1: a link');
    // On disk too (a link, or its target text under core.symlinks=false): the branches' `add -A` keeps it a link.
    git(dir, 'checkout', '-f', '-q', 'HEAD');
    mergeSide(
      dir,
      (d) => write(d, 'side.txt', 'side\n'),
      (d) => write(d, 'main.txt', 'main\n'),
    );
    indexed(dir, '100644', 'app.env', env('tc-merge'));
    git(dir, 'commit', '-q', '-m', 'evil merge: the link becomes a file');
    git(dir, 'checkout', '-f', '-q', 'HEAD');
    const at = git(dir, 'rev-parse', 'HEAD').slice(0, 12);
    expect(git(dir, 'rev-list', '--parents', '-1', 'HEAD').split(' ')).toHaveLength(3);
    expect(where(await gate(dir))).toEqual([['generic-api-key', 'app.env', 1, at]]);
  });
});

describe('the attributes line leaving a large path to git (historyView.unspecifiedDiff)', () => {
  it.each([
    ['assets/model.bin', '/assets/model.bin !diff'],
    ['a*b?[c].dat', '/a\\*b\\?\\[c\\].dat !diff'],
    ['big nul.bin', '"/big nul.bin" !diff'],
    ['quote"d.bin', '"/quote\\"d.bin" !diff'],
    ['tab\there.bin', '"/tab\\011here.bin" !diff'],
    ['back\\slash *.bin', '"/back\\\\\\\\slash \\\\*.bin" !diff'],
  ])('%j -> %s', (path, line) => {
    expect(unspecifiedDiff(path)).toBe(line);
  });
});
