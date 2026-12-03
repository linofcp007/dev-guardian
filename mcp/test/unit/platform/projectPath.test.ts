import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, parse, relative } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import {
  holdsNoProject,
  InvalidProjectPathError,
  isNetworkPath,
  isSystemFolder,
  projectPathErrorCode,
  resolveProjectPath,
} from '../../../src/platform/projectPath.js';
import { makeTempDir, cleanupTempDirs, rmDirOrDefer } from '../../helpers/tempDir.js';
import { hangBound } from '../../helpers/timing.js';

afterAll(cleanupTempDirs);

function tempProject(): string {
  return makeTempDir('dev-guardian-test-');
}

const isWindows = process.platform === 'win32';

describe('resolveProjectPath', () => {
  it('defaults to process.cwd() when input is missing', () => {
    const r = resolveProjectPath();
    expect(r.path).toBe(realpathSync.native(process.cwd()));
  });

  it('accepts a valid existing directory', () => {
    const dir = tempProject();
    expect(resolveProjectPath(dir).path).toBe(realpathSync.native(dir));
  });

  it('rejects a path that does not exist', () => {
    expect(() => resolveProjectPath(join(tmpdir(), 'nope-' + Date.now()))).toThrowError(
      InvalidProjectPathError,
    );
  });

  it('rejects a path that points at a file', () => {
    const dir = tempProject();
    const file = join(dir, 'README');
    writeFileSync(file, 'hi');
    expect(() => resolveProjectPath(file)).toThrowError(InvalidProjectPathError);
  });

  it('rejects the filesystem root', () => {
    const root = parse(process.cwd()).root;
    expect(() => resolveProjectPath(root)).toThrowError(InvalidProjectPathError);
  });

  it('rejects the user-home root', () => {
    expect(() => resolveProjectPath(homedir())).toThrowError(InvalidProjectPathError);
  });

  // A direct child of home, not of tmpdir (on Linux /tmp is not under home) —
  // so `makeTempDir` cannot make it, and it is removed here. Without this, every
  // run left one `~/dev-guardian-test-<ms>` behind: 377 had piled up.
  it('accepts subdirectories of home', () => {
    const sub = mkdtempSync(join(homedir(), 'dev-guardian-test-'));
    try {
      expect(resolveProjectPath(sub).path).toBe(realpathSync.native(sub));
    } finally {
      rmDirOrDefer(sub);
    }
  });
});

// Every scan, finding and snapshot is keyed by the project_path string. The
// live database held the same project twice — `C:\Users\FIXTUR~1\…` and
// `C:\Users\fixture-user\…` — so a project's history split in two, and a
// project-scoped lookup through one spelling missed everything stored under
// the other.
describe('resolveProjectPath returns one canonical spelling per project', () => {
  it('resolves a link (symlink / junction) to the directory it points at', () => {
    const base = tempProject();
    const real = join(base, 'real-project');
    const link = join(base, 'linked-project');
    mkdirSync(real);
    symlinkSync(real, link, 'junction');

    expect(resolveProjectPath(link).path).toBe(resolveProjectPath(real).path);
    expect(resolveProjectPath(link).path).toBe(realpathSync.native(real));
  });

  // os.tmpdir() is itself an 8.3 short name on many Windows machines
  // (C:\Users\FIXTUR~1\…), and a symlink on macOS. test/setup/canonicalTmpdir.ts
  // canonicalises it for the suite and keeps the original spelling here; where
  // the OS has no such alias the case cannot arise, and the test is skipped.
  const rawTmpdir = process.env['GUARDIAN_TEST_RAW_TMPDIR'];
  it.skipIf(rawTmpdir === undefined)('resolves the OS temp-dir alias (8.3 short name / symlink) to the canonical path', () => {
    const dir = tempProject();
    const viaAlias = join(rawTmpdir ?? '', relative(tmpdir(), dir));
    expect(viaAlias).not.toBe(dir);
    expect(resolveProjectPath(viaAlias).path).toBe(realpathSync.native(dir));
    expect(resolveProjectPath(viaAlias).path).toBe(resolveProjectPath(dir).path);
  });

  it.runIf(isWindows)('upper-cases the drive letter', () => {
    const dir = tempProject();
    const lower = dir.replace(/^([A-Za-z]):/, (_m, d: string) => `${d.toLowerCase()}:`);
    expect(resolveProjectPath(lower).path).toMatch(/^[A-Z]:\\/);
    expect(resolveProjectPath(lower).path).toBe(resolveProjectPath(dir).path);
  });

  it.runIf(isWindows)('normalises forward slashes to backslashes', () => {
    const dir = tempProject();
    const forward = dir.replace(/\\/g, '/');
    expect(resolveProjectPath(forward).path).not.toContain('/');
    expect(resolveProjectPath(forward).path).toBe(resolveProjectPath(dir).path);
  });

  it('refuses the home directory reached through a different spelling', () => {
    const home = homedir();
    const spelled = isWindows ? home.replace(/\\/g, '/') : `${home}/.`;
    expect(() => resolveProjectPath(spelled)).toThrowError(InvalidProjectPathError);
  });
});

// Review 8, finding 8: `existsSync` / `statSync` / `realpathSync` on a UNC path
// whose host does not answer block the event loop for about 21 s each — the
// whole server froze on one `detect_stack`. The path is refused on its spelling,
// before any file-system call.
describe('a network (UNC) project_path is refused before any file-system call', () => {
  it('reads two leading separators as a network path on Windows only', () => {
    for (const p of ['\\\\host\\share\\proj', '//host/share/proj', '\\/host/share', '\\\\?\\C:\\x', '\\\\.\\pipe\\x']) {
      expect(isNetworkPath(p, 'win32')).toBe(true);
      expect(isNetworkPath(p, 'linux')).toBe(false);
    }
    for (const p of ['C:\\Users\\x', 'C:/Users/x', '\\Users\\x', 'relative\\dir', '/home/x']) {
      expect(isNetworkPath(p, 'win32')).toBe(false);
    }
  });

  // A non-routable address: a regression (an fs call first) blocks ~21 s and
  // fails on the test's timeout rather than on its assertion.
  it.runIf(isWindows)('refuses \\\\host\\share with reason network_path, without touching it', () => {
    for (const p of ['\\\\10.255.255.7\\share\\proj', '//10.255.255.7/share/proj']) {
      let error: unknown;
      try {
        resolveProjectPath(p);
      } catch (e) {
        error = e;
      }
      expect(error).toBeInstanceOf(InvalidProjectPathError);
      expect((error as InvalidProjectPathError).reason).toBe('network_path');
      expect((error as Error).message).toMatch(/network \(UNC\) path/);
      expect(projectPathErrorCode(error)).toBe('unsupported_target');
    }
  }, 5_000);

  // Review 10: a local link to an unreachable share held the call 42 s
  // (existsSync, then statSync, ~21 s each) and then said "does not exist".
  it.runIf(isWindows)('refuses a local path whose link leads to a share — the link read, never followed', () => {
    const dir = tempProject();
    const link = join(dir, 'unc-link');
    try {
      symlinkSync('\\\\10.255.255.7\\share\\', link, 'dir');
    } catch {
      return; // creating a directory symlink needs the privilege; nothing to measure here
    }
    for (const p of [link, join(link, 'proj')]) {
      const started = Date.now();
      let error: unknown;
      try {
        resolveProjectPath(p);
      } catch (e) {
        error = e;
      }
      expect(Date.now() - started).toBeLessThan(hangBound(2_000));
      expect(error).toBeInstanceOf(InvalidProjectPathError);
      expect((error as InvalidProjectPathError).reason).toBe('network_path');
      expect((error as Error).message).toContain(`through the link ${link}`);
    }
  }, 60_000);
});

// Review 8, finding 16: every tool answered a refused project_path with
// `not_a_git_repo`, a cause none of these has.
describe('projectPathErrorCode', () => {
  it('names a missing path target_not_found and an unusable one unsupported_target', () => {
    const dir = tempProject();
    const file = join(dir, 'README');
    writeFileSync(file, 'hi');
    const codeOf = (p: string): string => {
      try {
        resolveProjectPath(p);
      } catch (e) {
        return projectPathErrorCode(e);
      }
      return 'resolved';
    };
    expect(codeOf(join(dir, 'missing'))).toBe('target_not_found');
    expect(codeOf(file)).toBe('unsupported_target');
    expect(codeOf(homedir())).toBe('unsupported_target');
    expect(codeOf(parse(process.cwd()).root)).toBe('unsupported_target');
    expect(projectPathErrorCode(new Error('anything else'))).toBe('unsupported_target');
  });
});

// 3.21.1: Claude Desktop starts a plugin's MCP server in its own working
// directory — C:\Windows\System32 for the Store app, / on macOS — and names
// no project. 3.21.0 defaulted every project_path to it: it opened
// System32\.guardian\guardian.db and scanned System32, which an elevated
// account can write. The system folder is %SystemRoot% or %windir%; here a
// stand-in under the temp directory (the real one is never touched).
describe("the operating system's own folder, and a project_path that was not given (3.21.1)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  /**
   * `<base>\Windows\System32`, canonical, and a sibling `<base>\Windows.old`.
   * Home moves to `<base>\home`: the temp directory lies in the real one, and
   * a folder below the running account's home is never the system folder.
   */
  function standIn(): { base: string; win: string; sys32: string } {
    const base = realpathSync.native(tempProject());
    const win = join(base, 'Windows');
    const sys32 = join(win, 'System32');
    mkdirSync(join(sys32, 'drivers'), { recursive: true });
    mkdirSync(join(base, 'Windows.old'));
    mkdirSync(join(base, 'home'));
    vi.stubEnv('USERPROFILE', join(base, 'home'));
    return { base, win, sys32 };
  }

  function refusalOf(fn: () => unknown): InvalidProjectPathError | 'resolved' {
    try {
      fn();
      return 'resolved';
    } catch (e) {
      if (e instanceof InvalidProjectPathError) return e;
      throw e;
    }
  }

  const ASK = 'Ask the user which folder the project is in and pass it as project_path on every call';

  it.runIf(isWindows)('refuses %SystemRoot% and every folder below it as system_folder (unsupported_target)', () => {
    const { win, sys32 } = standIn();
    vi.stubEnv('SystemRoot', win);
    for (const p of [win, sys32, join(sys32, 'drivers')]) {
      const r = refusalOf(() => resolveProjectPath(p));
      expect(r, p).toBeInstanceOf(InvalidProjectPathError);
      if (r === 'resolved') return;
      expect(r.reason).toBe('system_folder');
      expect(r.message).toContain("the operating system's own folder: dev-guardian does not scan it");
      expect(r.message).not.toContain('was not given');
      expect(projectPathErrorCode(r)).toBe('unsupported_target');
    }
  });

  it.runIf(isWindows)('refuses below %windir% too, whatever SystemRoot names (a child process can be given only that one)', () => {
    const { sys32 } = standIn();
    vi.stubEnv('windir', join(sys32, '..'));
    expect(isSystemFolder(sys32)).toBe(true);
    const r = refusalOf(() => resolveProjectPath(sys32));
    expect(r === 'resolved' ? r : r.reason).toBe('system_folder');
  });

  it.runIf(isWindows)('refuses the folder, yet accepts a sibling that only shares its prefix and an ordinary folder', () => {
    const { base, win } = standIn();
    vi.stubEnv('windir', win);
    const ordinary = join(base, 'proj');
    mkdirSync(ordinary);
    expect(refusalOf(() => resolveProjectPath(win))).not.toBe('resolved');
    for (const p of [join(base, 'Windows.old'), ordinary]) expect(resolveProjectPath(p).path).toBe(realpathSync.native(p));
  });

  // Jenkins run as LocalSystem keeps its workspaces in that account's profile,
  // C:\Windows\System32\config\systemprofile\AppData\Local\Jenkins\.jenkins.
  it.runIf(isWindows)("accepts a folder below the running account's own home, even inside the system folder", () => {
    const { win, sys32 } = standIn();
    const profile = join(sys32, 'config', 'systemprofile');
    const workspace = join(profile, 'AppData', 'Local', 'Jenkins', '.jenkins', 'workspace', 'shop');
    mkdirSync(workspace, { recursive: true });
    vi.stubEnv('windir', win);
    vi.stubEnv('USERPROFILE', profile);
    expect(resolveProjectPath(workspace).path).toBe(realpathSync.native(workspace));
    const home = refusalOf(() => resolveProjectPath(profile));
    expect(home === 'resolved' ? home : home.reason).toBe('root_or_home');
    expect(refusalOf(() => resolveProjectPath(join(sys32, 'drivers')))).not.toBe('resolved');
  });

  // Review of 3.21.1 (R2): the home exempted whatever it held, so a home at or above the system folder (the drive
  // root, the Windows folder, a junction to it) took the whole rule away; the same holds of the temp folder.
  it.runIf(isWindows)('a home or temp folder at or above the system folder exempts nothing', () => {
    const { base, win, sys32 } = standIn();
    const realTemp = tmpdir();
    vi.stubEnv('windir', win);
    const junction = join(base, 'junction-home');
    symlinkSync(win, junction, 'junction');
    for (const [variable, folder] of [
      ['USERPROFILE', parse(base).root],
      ['USERPROFILE', win],
      ['USERPROFILE', junction],
      ['TEMP', win],
      ['TEMP', parse(base).root],
    ] as const) {
      vi.stubEnv(variable, folder);
      if (variable === 'TEMP') vi.stubEnv('TMP', folder);
      const r = refusalOf(() => resolveProjectPath(sys32));
      expect(r === 'resolved' ? r : r.reason, `${variable}=${folder}`).toBe('system_folder');
      vi.stubEnv('USERPROFILE', join(base, 'home'));
      vi.stubEnv('TEMP', realTemp);
      vi.stubEnv('TMP', realTemp);
    }
    // A relative temp folder names none — never the working directory it would resolve against — and a home Node
    // cannot read (it throws on a relative USERPROFILE) exempts nothing, and never stops the check.
    vi.spyOn(process, 'cwd').mockReturnValue(sys32);
    vi.stubEnv('TEMP', '.');
    vi.stubEnv('TMP', '.');
    const r = refusalOf(() => resolveProjectPath(join(sys32, 'drivers')));
    expect(r === 'resolved' ? r : r.reason).toBe('system_folder');
    vi.stubEnv('TEMP', realTemp);
    vi.stubEnv('TMP', realTemp);
    vi.stubEnv('USERPROFILE', '.');
    expect(holdsNoProject(sys32)).toBe(true);
  });

  // R2's other half: the home is compared by its real path — a profile reached through a junction is that profile.
  it.runIf(isWindows)("a home spelled through a junction exempts what lies below its real folder", () => {
    const { base, win, sys32 } = standIn();
    const profile = join(sys32, 'config', 'systemprofile');
    const workspace = join(profile, 'ws');
    mkdirSync(workspace, { recursive: true });
    const viaJunction = join(base, 'profile-link');
    symlinkSync(profile, viaJunction, 'junction');
    vi.stubEnv('windir', win);
    vi.stubEnv('USERPROFILE', viaJunction);
    expect(resolveProjectPath(workspace).path).toBe(realpathSync.native(workspace));
    expect(resolveProjectPath(join(viaJunction, 'ws')).path).toBe(realpathSync.native(workspace));
    expect(refusalOf(() => resolveProjectPath(join(sys32, 'drivers')))).not.toBe('resolved');
  });

  it.runIf(isWindows)('a variable that names no absolute path names nothing; the absolute one does', () => {
    const { base, win, sys32 } = standIn();
    vi.spyOn(process, 'cwd').mockReturnValue(base);
    vi.stubEnv('windir', 'Windows');
    expect(resolveProjectPath(sys32).path).toBe(sys32);
    vi.stubEnv('windir', win);
    expect(refusalOf(() => resolveProjectPath(sys32))).not.toBe('resolved');
  });

  it.runIf(isWindows)('with project_path not given, the working directory is refused and the refusal says what to do', () => {
    const { win, sys32 } = standIn();
    vi.stubEnv('windir', win);
    vi.spyOn(process, 'cwd').mockReturnValue(sys32);
    for (const given of [undefined, '']) {
      const r = refusalOf(() => resolveProjectPath(given));
      expect(r).toBeInstanceOf(InvalidProjectPathError);
      if (r === 'resolved') return;
      expect(r.reason).toBe('system_folder');
      expect(r.message).toContain(
        "project_path was not given, so this is the server's working directory: the host started dev-guardian " +
          'outside any project (Claude Desktop does)',
      );
      expect(r.message).toContain(ASK);
    }
    const named = refusalOf(() => resolveProjectPath(undefined, 'target'));
    expect(named === 'resolved' ? named : named.message).toContain(
      'target was not given, so this is the server',
    );
    expect(named === 'resolved' ? named : named.message).toContain('pass it as target on every call');
  });

  it('a root or home working directory, defaulted to, says the same; named, it does not', () => {
    for (const dir of [homedir(), parse(tmpdir()).root]) {
      const spy = vi.spyOn(process, 'cwd').mockReturnValue(dir);
      const defaulted = refusalOf(() => resolveProjectPath());
      spy.mockRestore();
      expect(defaulted === 'resolved' ? defaulted : defaulted.reason, dir).toBe('root_or_home');
      expect(defaulted === 'resolved' ? defaulted : defaulted.message).toContain(ASK);
      const named = refusalOf(() => resolveProjectPath(dir));
      expect(named === 'resolved' ? named : named.reason).toBe('root_or_home');
      expect(named === 'resolved' ? named : named.message).not.toContain('was not given');
    }
  });

  it('holdsNoProject: a filesystem root and the system folder, never home or an ordinary folder', () => {
    expect(holdsNoProject(parse(tmpdir()).root)).toBe(true);
    expect(holdsNoProject(homedir())).toBe(false);
    expect(holdsNoProject(tempProject())).toBe(false);
    if (isWindows) {
      const { win, sys32 } = standIn();
      vi.stubEnv('windir', win);
      expect(holdsNoProject(sys32)).toBe(true);
    }
  });

  it.runIf(!isWindows)('there is no system folder on POSIX, whatever the variables say', () => {
    const dir = tempProject();
    const below = join(dir, 'System32');
    mkdirSync(below);
    vi.stubEnv('SystemRoot', dir);
    vi.stubEnv('windir', dir);
    expect(isSystemFolder(below)).toBe(false);
    expect(resolveProjectPath(below).path).toBe(realpathSync.native(below));
  });
});
