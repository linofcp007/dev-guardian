/**
 * Which word of a simple command names the program it runs — past `VAR=x`
 * assignments, redirections and runners (`sudo`, `env`, `timeout 30`,
 * cmd's `start`, `flock FILE`, …) read with their own options — and the small readers that
 * needs: a word's last path segment, its first redirection, a cmd.exe switch
 * in Git Bash's `//x` spelling. Moved out of `bashGuard.ts`, shared with the
 * install vetting's parser.
 *
 * Pure functions. No I/O.
 */

import type { ShellWord } from './split.js';
import { nameTable } from '../../platform/nameTable.js';

export function basename(value: string): string {
  const parts = value.split(/[\\/]/);
  const last = parts[parts.length - 1];
  return last === undefined || last.length === 0 ? value : last;
}

/** Commands whose job is to run another command, so the real one follows. */
const RUNNERS = new Set([
  'sudo',
  'doas',
  'env',
  'command',
  'exec',
  'builtin',
  'nohup',
  'nice',
  'time',
  'timeout',
  'setsid',
  'stdbuf',
  'xargs',
  'watch',
  // More wrappers that run the command after their own options (review of
  // 3.6.0, finding 7): BusyBox's applet, `ionice -c3 CMD`, `unbuffer CMD`,
  // GNU `parallel CMD ::: args`.
  'busybox',
  'ionice',
  'unbuffer',
  'parallel',
  // cmd's `start [/b] ["title"] PROGRAM` (fix round 2).
  'start',
]);

/**
 * Each runner's own options that consume a value — short letters (also at the
 * end of a cluster: `-Eu root`) and long names (`--user root`, `--user=root`).
 * Per runner, never one table for all: a shared set made `-n`, `-i`, `-s` and
 * `-k` take a value, which they do for `nice`, `xargs` or `timeout` but not
 * for `sudo` or `env` — so `sudo -n rm -rf /` read `rm` as the value of `-n`
 * and only warned as sudo, and `env -i rm -rf /` was ok (review I1). Options
 * whose value is optional and attached (`xargs -i[R]`, `-e[EOF]`) take none.
 */
const RUNNER_VALUED: Readonly<Record<string, { short: string; long: ReadonlySet<string> }>> = nameTable({
  sudo: {
    short: 'CDgpRrTtUu',
    long: new Set(['user', 'group', 'host', 'prompt', 'close-from', 'chdir', 'chroot', 'role', 'type', 'other-user', 'command-timeout']),
  },
  doas: { short: 'uC', long: new Set() },
  env: { short: 'uCSa', long: new Set(['unset', 'chdir', 'split-string', 'argv0']) },
  exec: { short: 'a', long: new Set() },
  nice: { short: 'n', long: new Set(['adjustment']) },
  time: { short: 'fo', long: new Set(['format', 'output']) },
  timeout: { short: 'sk', long: new Set(['signal', 'kill-after']) },
  stdbuf: { short: 'ioe', long: new Set(['input', 'output', 'error']) },
  xargs: {
    // `J` is BSD's `-J replstr`.
    short: 'adEIJLnPs',
    long: new Set(['arg-file', 'delimiter', 'max-args', 'max-procs', 'max-chars', 'process-slot-var']),
  },
  watch: { short: 'nq', long: new Set(['interval', 'equexit']) },
  // `ionice -c class -n num -p pid CMD` (review of 3.6.0, finding 7).
  ionice: { short: 'cnp', long: new Set(['class', 'classdata', 'pid']) },
  // GNU `parallel`'s commonest valued options; its command template follows them.
  parallel: { short: 'jPNnLSX', long: new Set(['jobs', 'max-args', 'max-replace-args', 'max-lines', 'sshlogin', 'results', 'colsep', 'retries']) },
});

/** How many words a runner's option takes: 1 for a switch or an attached value, 2 when the value is the next word. */
export function runnerOptionWords(runner: string, option: string): number {
  const valued = RUNNER_VALUED[runner];
  if (valued === undefined) return 1;
  if (option.startsWith('--')) {
    return !option.includes('=') && valued.long.has(option.slice(2)) ? 2 : 1;
  }
  // A short cluster: the first letter that takes a value takes the rest of the
  // cluster, or — when it is the last letter — the next word.
  for (let k = 1; k < option.length; k += 1) {
    if (valued.short.includes(option.charAt(k))) return k === option.length - 1 ? 2 : 1;
  }
  return 1;
}

export const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** A `-c` script handed on (`-c`, a cluster ending in it, `--command`, `--command=…`): a nested script, never a command's words. */
function handsScript(word: ShellWord | undefined): boolean {
  if (word === undefined || word.quoted) return false;
  return /^-[A-Za-z]*c$/.test(word.value) || word.value === '--command' || word.value.startsWith('--command=');
}

/** A long option `--x` / `--x=v` that names one of `names`, spelled whole or as a prefix of it (getopt's). */
function longNames(option: string, names: readonly string[]): boolean {
  const name = option.slice(2).replace(/=.*$/s, '');
  return name !== '' && names.some((n) => n.startsWith(name));
}

/**
 * The index of the lock file (or descriptor) of `flock [opts] FILE …` whose
 * options start at `from` — past those that take a value (`-w SECS`, `-E
 * CODE`, at the end of a cluster too, and `--timeout`, `--wait`,
 * `--conflict-exit-code` or a prefix of one) and a `--` — or `words.length`
 * when none follows them.
 */
export function flockLockFile(words: readonly ShellWord[], from: number): number {
  for (let i = from; i < words.length; i += 1) {
    const v = words[i]?.value ?? '';
    if (v === '--') return i + 1;
    if (!v.startsWith('-') || v === '-') return i;
    const valued = v.startsWith('--') ? !v.includes('=') && longNames(v, ['timeout', 'wait', 'conflict-exit-code']) : /[wE]$/.test(v);
    if (valued) i += 1;
  }
  return words.length;
}

/**
 * Where the command `flock [opts] FILE CMD…` runs starts, right after the lock
 * file ({@link flockLockFile}) — `undefined` when it runs none that way: a
 * `-c` script (`flock FILE -c '…'`, a nested script) or a lock alone (`flock
 * -n 9`).
 */
function flockCommand(words: readonly ShellWord[], from: number): number | undefined {
  const file = flockLockFile(words, from);
  for (let i = from; i < file; i += 1) if (handsScript(words[i])) return undefined;
  const command = file + 1;
  return command >= words.length || handsScript(words[command]) ? undefined : command;
}

/** runuser's options that take a value, short and long; `u` / `user` also make it run a command directly. */
const RUNUSER_VALUED = { short: 'gGsuw', long: ['group', 'supp-group', 'shell', 'user', 'whitelist-environment'] } as const;

/**
 * Where the command `runuser [opts] -u USER [--] CMD…` runs starts — or, as
 * the shell guard always read it, the words after a `--` (`runuser bob --
 * CMD`) — `undefined` when it runs none that way: a `-c` / `--command` /
 * `--session-command` script (a nested script), or a login shell (`runuser -
 * bob`).
 */
function runuserCommand(words: readonly ShellWord[], from: number): number | undefined {
  let user = false;
  let i = from;
  for (; i < words.length; i += 1) {
    const word = words[i];
    const v = word?.value ?? '';
    if (v === '--') return i + 1 < words.length ? i + 1 : undefined;
    if (!v.startsWith('-') || v === '-') {
      if (v === '-') continue;
      break;
    }
    if (handsScript(word) || (v.startsWith('--') && longNames(v, ['session-command']))) return undefined;
    if (v.startsWith('--')) {
      if (longNames(v, ['user'])) user = true;
      if (!v.includes('=') && longNames(v, RUNUSER_VALUED.long)) i += 1;
      continue;
    }
    // A short cluster: the first letter that takes a value takes the rest, or the next word.
    for (let k = 1; k < v.length; k += 1) {
      const letter = v.charAt(k);
      if (letter === 'c' || letter === 'C') return undefined;
      if (!RUNUSER_VALUED.short.includes(letter)) continue;
      if (letter === 'u') user = true;
      if (k === v.length - 1) i += 1;
      break;
    }
  }
  if (i >= words.length) return undefined;
  if (user) return i;
  // `runuser USER ARGS…` hands its arguments to the user's shell; a `--` among them was read as a command before.
  for (let j = i + 1; j < words.length; j += 1) {
    if (handsScript(words[j])) return undefined;
    if (words[j]?.value === '--') return j + 1 < words.length ? j + 1 : undefined;
  }
  return undefined;
}

/**
 * The runners that hand their command on as its own words, past their lock
 * file or user: `flock FILE CMD…` and `runuser -u USER -- CMD…` (a residual of
 * 3.6.1 — their words were joined and re-read as a script, so `flock /tmp/l
 * rm -rf "/ x"` read as `rm -rf / x`, and `flock /tmp/l bash -c 'rm -rf ~'`
 * lost its script). Their `-c` forms stay nested scripts.
 */
const CARRIERS: ReadonlyMap<string, (words: readonly ShellWord[], from: number) => number | undefined> = new Map([
  ['flock', flockCommand],
  ['runuser', runuserCommand],
]);

/**
 * Walks past `VAR=x` assignments and runner prefixes (`sudo`, `env`, `xargs`,
 * `timeout 30`, `flock FILE`, `runuser -u USER --`, …) to the index of the
 * word that actually names the command, reporting on the way whether
 * privilege was elevated. `through`, when given, limits the runners walked
 * past to those named (the rest end the walk).
 */
export function resolveCommand(words: readonly ShellWord[], through?: ReadonlySet<string>): { index: number; elevated: boolean } {
  let i = 0;
  let elevated = false;
  // No hop cap: every pass consumes at least one word, so this is linear —
  // and a cap of 32 made `nice` x40 + `rm -rf /` a silent ok (fix round 4).
  while (i < words.length) {
    const word = words[i];
    if (word === undefined) break;
    if (ASSIGNMENT.test(word.value)) {
      i += 1;
      continue;
    }
    // A redirection may come before the command name: `2>/dev/null rm -rf /`
    // runs `rm` (fix round 4). Its target, when it is the next word, goes too.
    const redirect = parseRedirect(word);
    if (redirect !== null && /^(?:\d*|&|\{[A-Za-z_]\w*\})$/.test(redirect.prefix)) {
      i += redirect.inline === '' ? 2 : 1;
      continue;
    }
    const name = basename(word.value);
    const carrier = through === undefined || through.has(name) ? CARRIERS.get(name) : undefined;
    if (carrier !== undefined) {
      const command = carrier(words, i + 1);
      if (command === undefined) break;
      i = command;
      continue;
    }
    if (!RUNNERS.has(name) || (through !== undefined && !through.has(name))) break;
    if (name === 'sudo' || name === 'doas') elevated = true;
    i += 1;
    if (name === 'start') {
      // Its `/x` switches (`/d DIR` takes a value) and one quoted title.
      let titled = false;
      while (i < words.length) {
        const arg = words[i];
        if (arg === undefined) break;
        if (!titled && arg.quoted) {
          titled = true;
          i += 1;
        } else if (/^\/[A-Za-z]+$/.test(cmdSwitch(arg.value))) i += /^\/d$/i.test(cmdSwitch(arg.value)) ? 2 : 1;
        else break;
      }
      continue;
    }
    while (i < words.length) {
      const arg = words[i];
      if (arg === undefined) break;
      if (ASSIGNMENT.test(arg.value)) {
        i += 1;
        continue;
      }
      if (arg.value === '--') {
        i += 1;
        break;
      }
      if (arg.value.startsWith('-') && arg.value.length > 1) {
        i += runnerOptionWords(name, arg.value);
        continue;
      }
      // `env -` is `env -i`.
      if (name === 'env' && arg.value === '-') {
        i += 1;
        continue;
      }
      if ((name === 'timeout' || name === 'watch') && /^\d+(?:\.\d+)?[smhd]?$/.test(arg.value)) {
        i += 1;
        continue;
      }
      break;
    }
  }
  return { index: i, elevated };
}

/**
 * The index of the word that names the command, past `VAR=x` and runner
 * prefixes read with their own options (`sudo -n`, `env -i`, `timeout 30`,
 * …) — for the install parser, which must find the same command the shell
 * guard does.
 */
export function commandWordIndex(words: readonly ShellWord[]): number {
  return resolveCommand(words).index;
}

/**
 * A cmd.exe switch as cmd receives it from Git Bash (review 8, item 2): MSYS
 * turns an argument that starts with `//` into one that starts with `/`, which
 * is why `cmd //c …` is the form that runs there — `cmd /c` is path-converted
 * to `cmd C:/` and opens an interactive cmd. Read the same way from either
 * tool: it can only add a reading.
 */
export function cmdSwitch(word: string): string {
  return /^\/\/[A-Za-z?]/.test(word) ? word.slice(1) : word;
}

/**
 * The switches one cmd.exe word holds, lower-cased and without their `/`:
 * `/s` is `['s']`, and `/s/q` or `/Q/S` — cmd's built-ins (`rd`, `del`) take
 * switches stacked in one word — `['s', 'q']` (review of 3.6.0, finding 3:
 * `rd /s/q` read as no `/s` at all). Git Bash's `//s/q` too ({@link
 * cmdSwitch}). `undefined` for a word that is not only switches (`/c/Users`).
 */
export function cmdSwitches(word: string): string[] | undefined {
  const w = cmdSwitch(word);
  if (!/^(?:\/[A-Za-z?](?::[^/\s]*)?)+$/.test(w)) return undefined;
  return w
    .split('/')
    .filter((s) => s !== '')
    .map((s) => s.toLowerCase());
}

interface Redirect {
  /** What precedes the operator in the same word: `''`, an fd number, `&`, or an ordinary word (`x>f`). */
  prefix: string;
  /** `>`, `>>`, `>|`, `>&`, `<`, `<>`, `<<<`, `<&`, … */
  op: string;
  /** The operand written in the same word (`>f`), or `''` when it is the next word. */
  inline: string;
}

/** The first unquoted redirection in `word`, if it has one. */
export function parseRedirect(word: ShellWord): Redirect | null {
  const at = word.redirectAt?.[0];
  if (at === undefined) return null;
  const tail = word.value.slice(at);
  const op = /^[<>]+[|&]?/.exec(tail)?.[0] ?? tail.charAt(0);
  return { prefix: word.value.slice(0, at), op, inline: tail.slice(op.length) };
}

/** A PowerShell `-Name value` / `-Name:value` parameter's value, by any of `names`. */
export function psParam(args: readonly string[], names: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const m = /^-([A-Za-z]+)(?::(.*))?$/.exec(args[i] ?? '');
    if (m === null || !names.includes((m[1] ?? '').toLowerCase())) continue;
    return m[2] !== undefined ? m[2] : args[i + 1];
  }
  return undefined;
}

/** A command word's name: its last path segment, lower-cased, without `.exe`. */
export function commandName(word: string): string {
  return basename(word).toLowerCase().replace(/\.exe$/, '');
}
