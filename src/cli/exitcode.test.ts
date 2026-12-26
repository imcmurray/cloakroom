import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, readFile, readdir, writeFile, chmod, realpath } from 'node:fs/promises';
import { EXIT_MARKER, rewriteForExitCode } from './exitcode';
import { hookGuard, hookSanitize } from './commands';

const INSERT = ` || ${EXIT_MARKER}`;
const SENTINEL = 'zq9SENTINEL';
const SLOW = { timeout: 60000 };

let dir: string;
let savedGitBash: string | undefined;

beforeEach(async () => {
  savedGitBash = process.env.CLAUDE_CODE_GIT_BASH_PATH;
  delete process.env.CLAUDE_CODE_GIT_BASH_PATH;
  dir = await realpath(await mkdtemp(join(tmpdir(), 'cloak-exit-')));
});
afterEach(async () => {
  if (savedGitBash === undefined) delete process.env.CLAUDE_CODE_GIT_BASH_PATH;
  else process.env.CLAUDE_CODE_GIT_BASH_PATH = savedGitBash;
  await rm(dir, { recursive: true, force: true });
});

function rewritten(command: string): string {
  const r = rewriteForExitCode(command);
  expect(r, JSON.stringify(command)).toMatchObject({ kind: 'rewritten' });
  return (r as { command: string }).command;
}

function reasonFor(command: string): string {
  const r = rewriteForExitCode(command);
  expect(r, JSON.stringify(command)).toMatchObject({ kind: 'refused' });
  return (r as { reason: string }).reason;
}

/** Runs a command the way Claude Code's harness does. */
function harness(command: string, cwd: string) {
  const cwdFile = join(cwd, '.cwd');
  const r = spawnSync('bash', ['-c', 'eval "$1" < /dev/null && pwd -P >| "$2"', '_', command, cwdFile], {
    cwd,
    encoding: 'utf8',
    timeout: 20000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, cwdFile };
}

async function freshDir(): Promise<string> {
  const d = await mkdtemp(join(dir, 'run-'));
  await mkdir(join(d, 'sub'));
  return d;
}

const lastLine = (s: string): string => s.split('\n').filter((l) => l !== '').at(-1) ?? '';

describe('exit marker and insertion point', () => {
  it('uses the documented marker text', () => {
    expect(EXIT_MARKER).toBe('echo -e "\\n[exit code $?]"');
  });

  it('appends the marker to a simple command', () => {
    expect(rewritten('git push')).toBe('git push || echo -e "\\n[exit code $?]"');
  });

  // [command, text before the marker]; the rest of the command must follow the marker.
  const placements: Array<[string, string]> = [
    ['make; # build', 'make'],
    ['make;', 'make'],
    ['make\n\n  ', 'make'],
    ['make # build', 'make'],
    ['cd a\nls -l\n# done\n', 'cd a\nls -l'],
    ['cat <<EOF\nbody\nEOF', 'cat <<EOF'],
    ['cat <<EOF\nbody\nEOF\n', 'cat <<EOF'],
    ["cat <<'EOF' # note\nexit 1\nEOF", "cat <<'EOF'"],
    ['cat <<-EOF\n\tbody\n\tEOF', 'cat <<-EOF'],
    ['cat <<A <<"B C"\nset -e\nA\nexit\nB C', 'cat <<A <<"B C"'],
    ['cat <<EOF; echo b\nbody\nEOF', 'cat <<EOF; echo b'],
    ['cat <<EOF | wc -l\nbody\nEOF', 'cat <<EOF | wc -l'],
    ['cat <<EOF |\nbody\nEOF\nwc -l', 'cat <<EOF |\nbody\nEOF\nwc -l'],
    ['cat <<EOF\nbody\nEOF\necho done', 'cat <<EOF\nbody\nEOF\necho done'],
    ['cat <<\\EOF\n$(set -e)\nEOF', 'cat <<\\EOF'],
    ['cat <<<exit', 'cat <<<exit'],
    ['cat <<< "a b"; # c', 'cat <<< "a b"'],
    ['echo $((1<<2))', 'echo $((1<<2))'],
    ['((x = 1 << 2))\necho $x', '((x = 1 << 2))\necho $x'],
    ['a[1<<2]=5\necho hi', 'a[1<<2]=5\necho hi'],
    ['ls > out.txt 2>&1', 'ls > out.txt 2>&1'],
    ['ls &> out.txt;', 'ls &> out.txt'],
    ['{ echo a; } > f # g', '{ echo a; } > f'],
    ['while read x; do echo $x; done <<EOF\na\nEOF', 'while read x; do echo $x; done <<EOF'],
    ['a &\nb', 'a &\nb'],
    ['ls \\\n', 'ls'],
  ];

  it.each(placements)('places the marker after the last command of %j', (command, before) => {
    expect(rewritten(command)).toBe(before + INSERT + command.slice(before.length));
  });

  it.each(['', '   ', '\n\n', '# just a comment', '  # a\n# b\n', 'sleep 0 &', 'sleep 1 & # later', 'echo a; sleep 1 &\n'])(
    'leaves %j unchanged',
    (command) => {
      expect(rewriteForExitCode(command)).toEqual({ kind: 'unchanged' });
    },
  );
});

describe('refused constructs', () => {
  // [command, text the reason must name]
  const refused: Array<[string, string]> = [
    ['exit 3', 'exit'],
    ['exit', 'exit'],
    ['if true; then exit 1; fi', 'exit'],
    ['if false; then :; else exit 2; fi', 'exit'],
    ['if false; then :; elif exit; then :; fi', 'exit'],
    ['while true; do exit; done', 'exit'],
    ['until exit; do :; done', 'exit'],
    ['for i in 1 2; do exit; done', 'exit'],
    ['for i do exit; done', 'exit'],
    ['for ((i=0;i<1;i++)); do exit; done', 'exit'],
    ['case x in a) echo;; x) exit 1;; esac', 'exit'],
    ['case x in (x) exit ;; esac', 'exit'],
    ['{ exit 1; }', 'exit'],
    ['f() { exit 1; }; f', 'exit'],
    ['function f { exit 1; }; f', 'exit'],
    ['true && exit', 'exit'],
    ['false || exit 1', 'exit'],
    ['echo a; exit', 'exit'],
    ['echo a\nexit', 'exit'],
    ['! exit 1', 'exit'],
    ['time exit', 'exit'],
    ['time -p exit', 'exit'],
    ['FOO=1 exit', 'exit'],
    ['>log exit', 'exit'],
    ['2>/dev/null exit', 'exit'],
    ['exit>log', 'exit'],
    ['command exit', 'exit'],
    ['builtin exit', 'exit'],
    ['\\exit 3', 'exit'],
    ['e"x"it', 'exit'],
    ["$'exit' 1", 'exit'],
    ['ex\\\nit', 'exit'],
    ['[[ -n a ]] && exit 1', 'exit'],
    ['(( 1 )) && exit 1', 'exit'],
    ["echo $'a\\'b'; exit", 'exit'],
    ['echo ${x:-"}"}; exit', 'exit'],
    ['echo $((1<<2))\nexit', 'exit'],
    ['cat <<EOF\nbody\nEOF\nexit 1', 'exit'],
    ['cat <<EOF && exit\nbody\nEOF', 'exit'],
    ['exit 3 &', 'exit'],
    ['time -- exit', 'exit'],
    ['time -p -- exit', 'exit'],
    ['a[b[0]]=1 exit', 'exit'],
    ['echo ${x[${i}]:?no}', '?'],
    ['echo ${x[y[0]]:?no}', '?'],
    ['echo ${x[${y[0]}]?no}', '?'],
    ['echo "${x[${i}]:?no}"', '?'],
    ['set -o "$opt"', 'set'],
    ['(set -o "$opt"; ls)', 'set'],
    ['shopt -so "$opt"', 'shopt'],
    ['exec ls', 'exec'],
    ['eval "ls"', 'eval'],
    ['set -u; ls', 'set'],
    ['set -n', 'set'],
    ['set -o nounset', 'nounset'],
    ['set -o noexec', 'noexec'],
    ['kill $$', 'kill'],
    ['kill -TERM "$$"', 'kill'],
    ['kill -s INT ${$}', 'kill'],
    ['echo ${x:?no}', '?'],
    ['echo ${x?no}', '?'],
    ['echo "${x:?no}"', '?'],
    [': ${arr[0]:?}', '?'],
    ['[[ -n ${x:?} ]]', '?'],
    ['trap "exit 1" INT', 'trap'],
    ["trap 'echo; exit' TERM", 'trap'],
    ['trap cleanup ERR', 'trap'],
    // errexit, at every nesting level
    ['set -e; make', 'set -e'],
    ['set -euo pipefail', 'set -e'],
    ['set -eu\nmake', 'set -e'],
    ['set -x -e', 'set -e'],
    ['set -o errexit', 'errexit'],
    ['set -o pipefail -e', 'set -e'],
    ['set -oe pipefail', 'set -e'],
    ['set -xo errexit', 'errexit'],
    ['command set -e', 'set -e'],
    ["'set' -e", 'set -e'],
    ['(set -e; false; echo x)', 'set -e'],
    ['echo $(set -e; echo)', 'set -e'],
    ['echo "$(set -e; echo)"', 'set -e'],
    ['echo `set -e`', 'set -e'],
    ['cat <(set -e; ls)', 'set -e'],
    ['echo ${x:-$(set -e)}', 'set -e'],
    ['( ( set -o errexit ) )', 'errexit'],
    ['set -e; sleep 1 &', 'set -e'],
  ];

  it.each(refused)('refuses %j, naming it and suggesting a child shell', SLOW, (command, name) => {
    const reason = reasonFor(command);
    expect(reason).toContain(name);
    expect(reason).toContain('bash -c');
  });

  const allowed = [
    '(exit 3)',
    "bash -c 'exit 3'",
    "bash -c 'set -e; false'",
    'echo exit',
    'grep -rn exit src',
    'npm run exit',
    'set -x',
    'set -o pipefail',
    'set +e',
    'set -- -e',
    'source venv/bin/activate && pytest',
    "cat <<'EOF'\nexit 1\nset -e\nEOF",
    'bash <<EOF\nset -e\nexit 1\nEOF',
    "echo 'a; exit'",
    'echo "set -e"',
    'echo "a\\"; exit"',
    'ls # ; exit',
    'echo a#b',
    'echo $(echo ")")',
    'x=$(exit 1)',
    'trap cleanup EXIT',
    'kill 1234',
    'command -v exit',
    '[[ "]]" == x ]]',
    '[[ $x =~ ^(a|b)$ ]] && echo y',
    "echo '${x:?}'",
    'time ls',
    'time -p ls',
    'time -- ls',
    'time -p -- ls',
    'echo "${x[0]#\'}\'}"',
    'echo "${x[@]}" ${#x[@]} ${!x[@]}',
    'echo "${x[${i}]:-none}" ${x[y[0]]}',
    'a[b[0]]=1; echo ok',
  ];

  it.each(allowed)('rewrites %j', SLOW, (command) => {
    const out = rewritten(command);
    expect(out.replace(INSERT, '')).toBe(command);
  });

  it.each([
    `echo "${SENTINEL}`,
    `echo '${SENTINEL}`,
    `${SENTINEL} &&`,
    `if true; then ${SENTINEL}`,
    `${SENTINEL} )`,
    ')',
    `cat <<EOF\n${SENTINEL}`,
    `echo $(${SENTINEL}`,
    `echo \`${SENTINEL}`,
    `echo \${${SENTINEL}`,
    `echo ${SENTINEL} \\`,
    `echo ${SENTINEL}\0`,
    `${SENTINEL} | | wc`,
  ])('refuses unreadable input %j without quoting it', SLOW, (command) => {
    const reason = reasonFor(command);
    expect(reason.length).toBeGreaterThan(0);
    expect(reason).not.toContain(SENTINEL);
  });

  it('never quotes the command in a construct refusal', () => {
    expect(reasonFor(`echo ${SENTINEL}; exit 1`)).not.toContain(SENTINEL);
  });
});

describe('syntax check', () => {
  async function fakeBash(body: string): Promise<void> {
    const path = join(dir, 'fake-bash');
    await writeFile(path, `#!/bin/sh\n${body}\n`);
    await chmod(path, 0o755);
    process.env.CLAUDE_CODE_GIT_BASH_PATH = path;
  }

  it('does not execute the command', async () => {
    const marks = join(dir, 'marks');
    await mkdir(marks);
    rewritten(`touch ${marks}/a; echo x > ${marks}/b; echo $(touch ${marks}/c)`);
    expect(await readdir(marks)).toEqual([]);
  });

  it('passes the command on stdin, not argv, with a cleaned environment', async () => {
    const args = join(dir, 'args');
    const stdin = join(dir, 'stdin');
    const env = join(dir, 'env');
    await fakeBash(`echo "$@" >> '${args}'\ncat >> '${stdin}'\nenv >> '${env}'`);
    const names = ['BASH_ENV', 'ENV', 'BASHOPTS', 'CLOAK_PASS'];
    const saved = names.map((n) => process.env[n]);
    try {
      for (const n of names) process.env[n] = SENTINEL;
      rewritten('echo hidden-value');
    } finally {
      names.forEach((n, i) => {
        if (saved[i] === undefined) delete process.env[n];
        else process.env[n] = saved[i];
      });
    }
    const argv = await readFile(args, 'utf8');
    expect(argv).toContain('--noprofile --norc -n');
    expect(argv).not.toContain('hidden-value');
    expect(await readFile(stdin, 'utf8')).toContain('echo hidden-value');
    const childEnv = await readFile(env, 'utf8');
    expect(childEnv).toContain('LC_ALL=C');
    expect(childEnv).not.toContain(SENTINEL);
  });

  it('refuses on any stderr output without passing it on', async () => {
    await fakeBash(`cat >/dev/null\necho ${SENTINEL} >&2`);
    expect(reasonFor('ls')).not.toContain(SENTINEL);
  });

  it('refuses when bash cannot be started', () => {
    process.env.CLAUDE_CODE_GIT_BASH_PATH = join(dir, 'no-such-bash');
    expect(reasonFor('ls')).toContain('could not be started');
  });

  it('refuses when bash does not answer within the time limit', SLOW, async () => {
    await fakeBash('exec sleep 30');
    expect(reasonFor('ls')).toContain('timed out');
  });
});

describe('rewritten commands in a real bash', () => {
  async function run(command: string) {
    const cwd = await freshDir();
    return { ...harness(rewritten(command), cwd), cwd };
  }

  it('keeps the output of a failing command and reports the same status', SLOW, async () => {
    const command = 'echo out; echo err >&2; ls /nonexistent-dir';
    const plain = harness(command, await freshDir());
    const r = await run(command);
    expect(plain.status).not.toBe(0);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('out');
    expect(r.stderr).toContain('err');
    expect(lastLine(r.stdout)).toBe(`[exit code ${plain.status}]`);
  });

  it('puts the marker on its own line when output lacks a final newline', SLOW, async () => {
    expect((await run('printf foo; false')).stdout).toBe('foo\n[exit code 1]\n');
  });

  it('leaves the output of a successful command untouched', SLOW, async () => {
    expect((await run('echo ok')).stdout).toBe('ok\n');
  });

  it('keeps the working directory change', SLOW, async () => {
    const ok = await run('cd sub');
    expect((await readFile(ok.cwdFile, 'utf8')).trim()).toBe(join(ok.cwd, 'sub'));
    const bad = await run('cd sub && false');
    expect((await readFile(bad.cwdFile, 'utf8')).trim()).toBe(join(bad.cwd, 'sub'));
    expect(lastLine(bad.stdout)).toBe('[exit code 1]');
  });

  // Differential: rewritten output must be the original output, plus the marker on failure.
  const corpus: Array<[string, number]> = [
    ['false # trailing comment', 1],
    ['false;', 1],
    ['cat <<EOF\nheredoc $((1+1)) body\nEOF\nfalse', 1],
    ['cat <<EOF; false\nkept "as" is\nEOF', 1],
    ["grep nomatch <<'EOF'\nexit 1\n$HOME\nEOF", 1],
    ['cat <<-EOF && false\n\ttabbed\n\tEOF', 1],
    ['cat <<A <<B; false\none\nA\ntwo\nB', 1],
    ['echo "$(cat <<EOF\ninside ) "quote\nEOF\n)"; false', 1],
    ['x="$(cat <<\'EOF\'\nit\'s here\nEOF\n)"\necho "$x"\nfalse', 1],
    ['echo one\necho two\nfalse', 1],
    ['if true; then\n  echo in\n  false\nfi', 1],
    ['echo a | grep b', 1],
    ['set -o pipefail; false | true', 1],
    ['(exit 3)', 3],
    ["bash -c 'echo c; exit 4'", 4],
    ['{ echo g; false; }', 1],
    ['for i in 1 2; do echo $i; done; false', 1],
    ['case a in a) false ;; esac', 1],
    ['f() { echo f; return 5; }\nf', 5],
    ['[[ a == b ]]', 1],
    ['(( 0 ))', 1],
    ['echo x |\n  grep y', 1],
    ['true &&\n  false', 1],
    ['echo \'multi\nline\' && false', 1],
    ['false \\\n  || false', 1],
    ['echo `echo bt`; false', 1],
    ['cat <(echo ps); false', 1],
    ['false > f', 1],
    ['! true', 1],
    ['time false', 1],
    ['false; true', 0],
    ['x=(a b); echo "${x[1]}" "${x[0]#\'}\'}"; false', 1],
    ['i=1; x=(a b); echo ${x[${i}]:-none} ${x[y[0]]}; false', 1],
    ['time -p -- false', 1],
    ['cat <<EOF\nonly body\nEOF', 0],
  ];

  it.each(corpus)('behaves like the original plus a marker: %j', SLOW, async (command, status) => {
    const plain = harness(command, await freshDir());
    expect(plain.status).toBe(status);
    const r = await run(command);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(status === 0 ? plain.stdout : `${plain.stdout}\n[exit code ${status}]\n`);
  });
});

// A command that fails must either be refused or, once rewritten, end in 0 with
// the marker. Anything else skips the PostToolUse hooks.
describe('shell-ending commands in less common spellings', () => {
  it.each([
    'echo before; time -- exit 3',
    'i=0; echo before; echo ${x[${i}]:?no}',
    'opt=nounset; echo before; set -o "$opt"; echo "$zq_unset_variable"',
  ])('refuses %j or still reports its exit code', SLOW, async (command) => {
    const result = rewriteForExitCode(command);
    if (result.kind === 'refused') return;
    expect(result.kind).toBe('rewritten');
    const r = harness((result as { command: string }).command, await freshDir());
    expect({ status: r.status, lastLine: lastLine(r.stdout) }).toEqual({
      status: 0,
      lastLine: expect.stringMatching(/^\[exit code \d+\]$/),
    });
  });
});

describe('rewritten failing command followed by the PostToolUse hooks', () => {
  const SECRET = 'connect 10.9.9.9 as admin@bank.com';
  const saved: Record<string, string | undefined> = {};

  beforeEach(() => {
    for (const n of ['CLOAK_SESSION_BRIDGE', 'CLOAK_PASS', 'CLOAK_PACKS']) saved[n] = process.env[n];
    delete process.env.CLOAK_PACKS;
    process.env.CLOAK_SESSION_BRIDGE = join(dir, 'session.cloak');
    process.env.CLOAK_PASS = 'exit-test';
  });
  afterEach(() => {
    for (const [n, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
  });

  async function failingEvent() {
    const r = harness(rewritten(`echo '${SECRET}'; false`), await freshDir());
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(SECRET);
    return { hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_response: { stdout: r.stdout, stderr: r.stderr } };
  }

  it('guard withholds the output', SLOW, async () => {
    const resp: any = await hookGuard(await failingEvent());
    const out = resp.hookSpecificOutput.updatedToolOutput.stdout as string;
    expect(out).toContain('withheld');
    expect(out).not.toContain('10.9.9.9');
    expect(out).not.toContain('admin@bank.com');
  });

  it('sanitize replaces the values and keeps the exit code line', SLOW, async () => {
    const resp: any = await hookSanitize(await failingEvent());
    const out = resp.hookSpecificOutput.updatedToolOutput.stdout as string;
    expect(out).not.toContain('10.9.9.9');
    expect(out).not.toContain('admin@bank.com');
    expect(out).not.toContain('withheld');
    expect(lastLine(out)).toBe('[exit code 1]');
  });
});
