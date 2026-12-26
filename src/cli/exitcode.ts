// Turn a failing Bash command into one that reports its exit code as output.
//
// Claude Code runs PostToolUse hooks only for commands that succeed, so the
// text of a failing one would skip the hooks. Appending `|| echo …` makes the
// call end in 0 and keeps the status as a last line of the output.
//
// The scanner below is not a bash parser. It reads just enough to find where
// the last top-level command ends and to spot constructs that end the shell
// before the appended `echo` can run. When it cannot tell, it refuses.

import { spawnSync } from 'node:child_process';

/** Appended to a command. The $? is expanded by the shell, not by us. */
export const EXIT_MARKER = 'echo -e "\\n[exit code $?]"';

export type RewriteResult =
  | { kind: 'rewritten'; command: string }
  | { kind: 'unchanged' } // nothing to do: empty, comment-only, or ends in &
  | { kind: 'refused'; reason: string }; // reason is fixed text, never any part of the command

/** Thrown inside the scanner. The message is always fixed text. */
class Refusal extends Error {}

const CHILD_HINT = "Run it in its own process instead, e.g. bash -c '...' or bash <<'EOF'.";

const unreadable = (what: string): Refusal =>
  new Refusal(`the command could not be read (${what}), so its exit code cannot be reported. ${CHILD_HINT}`);

const endsShell = (construct: string): Refusal =>
  new Refusal(`${construct} can end the shell before its exit code is reported. ${CHILD_HINT}`);

const errexit = (): Refusal =>
  new Refusal(`\`set -e\` / errexit would stop working if the exit code were reported. ${CHILD_HINT}`);

const variableOptions = (builtin: 'set' | 'shopt'): Refusal =>
  new Refusal(`\`${builtin}\` with options held in a variable cannot be checked. ${CHILD_HINT}`);

interface Word {
  /** The word with quotes and backslashes removed. */
  value: string;
  /** The word as written. */
  raw: string;
  quoted: boolean;
  /** Holds an expansion, so `value` is not what the shell will see. */
  expands: boolean;
  /** Starts with an expansion. */
  dynamicStart: boolean;
  /** Expands `$$`. */
  pid: boolean;
}

interface Heredoc {
  delimiter: string;
  quoted: boolean;
  stripTabs: boolean;
}

type ListEnd = 'eof' | 'paren' | 'case';

const OPERATORS = [';;&', '&>>', '<<<', '<<-', '&&', '||', ';;', ';&', '&>', '|&', '<<', '<&', '<>', '>>', '>&', '>|', ';', '&', '|', '<', '>', '(', ')'];
const METACHARS = new Set([' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>']);
const KEEP_POSITION = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', '{', '}', 'fi', 'done', 'esac']);
// The subscript may hold brackets of its own, as in `a[b[0]]=1`.
const ASSIGNMENT = /^[A-Za-z_]\w*(\[.*\])?\+?=/s;
const MAX_NESTING = 200;

class Scanner {
  /** Offset just past the last significant token. */
  lastEnd = 0;
  /** Is that token `&`? */
  lastIsAmp = false;

  private pos = 0;
  /** Offset just past the last consumed character. */
  private end = 0;
  private steps = 0;
  private nesting = 0;
  private heredocs: Heredoc[] = [];

  constructor(
    private readonly src: string,
    /** How many subshells / substitutions surround the text being read. */
    private sub = 0,
  ) {}

  scan(): void {
    this.list('eof');
    if (this.heredocs.length > 0) throw unreadable('unterminated heredoc');
  }

  // ---- cursor: a backslash-newline is invisible outside literal text ----

  private skipFrom(i: number): number {
    while (this.src[i] === '\\' && this.src[i + 1] === '\n') i += 2;
    return i;
  }

  private peek(k = 0): string {
    let i = this.skipFrom(this.pos);
    for (; k > 0; k--) i = this.skipFrom(i + 1);
    return this.src[i] ?? '';
  }

  private next(): string {
    this.pos = this.skipFrom(this.pos);
    return this.rawNext();
  }

  private rawNext(): string {
    // Bounds the re-reading that `((` backtracking can cause.
    if (++this.steps > this.src.length * 20 + 1000) throw unreadable('too deeply nested');
    const c = this.src[this.pos] ?? '';
    if (c) this.end = ++this.pos;
    return c;
  }

  private mark(isAmp = false): void {
    this.lastEnd = this.end;
    this.lastIsAmp = isAmp;
  }

  private blanks(): void {
    while (this.peek() === ' ' || this.peek() === '\t') this.next();
  }

  private comment(): void {
    while (this.pos < this.src.length && this.src[this.pos] !== '\n') this.rawNext();
  }

  /** Blanks, comments and newlines (with any heredoc bodies that follow). */
  private gap(): void {
    for (;;) {
      this.blanks();
      if (this.peek() === '#') this.comment();
      else if (this.peek() === '\n') this.newline();
      else return;
    }
  }

  private newline(): void {
    this.next();
    for (const h of this.heredocs.splice(0)) this.heredocBody(h);
  }

  private heredocBody(h: Heredoc): void {
    let line = '';
    while (this.pos < this.src.length) {
      const nl = this.src.indexOf('\n', this.pos);
      const stop = nl === -1 ? this.src.length : nl;
      line += this.src.slice(this.pos, stop);
      this.pos = nl === -1 ? stop : stop + 1;
      // In an unquoted heredoc a trailing backslash joins the next line.
      if (!h.quoted && /(^|[^\\])(\\\\)*\\$/.test(line)) {
        line = line.slice(0, -1);
        continue;
      }
      if ((h.stripTabs ? line.replace(/^\t+/, '') : line) === h.delimiter) return;
      line = '';
    }
    throw unreadable('unterminated heredoc');
  }

  private operator(): string {
    const ahead = this.peek() + this.peek(1) + this.peek(2);
    const op = OPERATORS.find((o) => ahead.startsWith(o));
    if (!op) return '';
    for (let i = 0; i < op.length; i++) this.next();
    return op;
  }

  // ---- command lists ----

  private nested(fn: () => void): void {
    if (++this.nesting > MAX_NESTING) throw unreadable('too deeply nested');
    fn();
    this.nesting--;
  }

  private subshell(): void {
    this.sub++;
    this.nested(() => this.list('paren'));
    this.sub--;
  }

  /** `$(…)`, `<(…)`: a subshell with its own heredocs. */
  private substitution(): void {
    const outer = this.heredocs;
    this.heredocs = [];
    this.subshell();
    if (this.heredocs.length > 0) throw unreadable('unterminated heredoc');
    this.heredocs = outer;
  }

  private list(until: ListEnd): 'next' | 'done' {
    let words: Word[] = [];
    const flush = (): void => {
      this.check(words);
      words = [];
    };

    for (;;) {
      this.blanks();
      const c = this.peek();
      if (c === '') {
        flush();
        if (until !== 'eof') throw unreadable('unclosed construct');
        return 'done';
      }
      if (c === '#') {
        this.comment();
        continue;
      }
      if (c === '\n') {
        flush();
        this.newline();
        continue;
      }

      const procSub = (c === '<' || c === '>') && this.peek(1) === '(';
      if (METACHARS.has(c) && !procSub) {
        if (c === '(') {
          flush();
          this.paren();
          continue;
        }
        const op = this.operator();
        if (op === ')') {
          flush();
          if (until !== 'paren') throw unreadable('unmatched `)`');
          this.mark();
          return 'done';
        }
        if (op === ';;' || op === ';&' || op === ';;&') {
          flush();
          if (until !== 'case') throw unreadable('unexpected `;;`');
          this.mark();
          return 'next';
        }
        if (op === '<<' || op === '<<-') {
          this.heredocStart(op === '<<-');
        } else if (op.includes('<') || op.includes('>')) {
          this.mark();
          this.blanks();
          this.word();
          this.mark();
        } else {
          flush();
          if (op !== ';') this.mark(op === '&');
        }
        continue;
      }

      const word = this.word(words.length === 0);
      this.mark();
      // `2>file`, `{fd}>file`: part of the redirection, not a word.
      const after = this.peek();
      if ((after === '<' || after === '>') && this.peek(1) !== '(' && /^(\d+|\{\w+\})$/.test(word.raw)) continue;

      if (words.length === 0) {
        if (ASSIGNMENT.test(word.raw)) continue;
        if (!word.quoted) {
          const keyword = word.raw;
          if (keyword === 'esac' && until === 'case') return 'done';
          if (KEEP_POSITION.has(keyword)) continue;
          if (keyword === 'time') {
            this.optionalWord('-p');
            this.optionalWord('--');
            continue;
          }
          if (keyword === '[[') {
            this.conditional();
            continue;
          }
          if (keyword === 'case') {
            this.nested(() => this.caseStatement());
            continue;
          }
          if (keyword === 'for' || keyword === 'select') {
            this.blanks();
            if (this.peek() === '(') this.paren();
            else {
              this.word();
              this.mark();
            }
            continue;
          }
          if (keyword === 'function') {
            this.blanks();
            this.word();
            this.mark();
            continue;
          }
          if (keyword === 'coproc') {
            this.blanks();
            const [pos, end] = [this.pos, this.end];
            this.word();
            this.blanks();
            if (this.peek() !== '{' && this.peek() !== '(') [this.pos, this.end] = [pos, end];
            continue;
          }
        }
      }
      words.push(word);
    }
  }

  /** Consume the next word only when it is exactly `text`. */
  private optionalWord(text: string): void {
    this.blanks();
    const [pos, end] = [this.pos, this.end];
    if (this.word().raw === text) this.mark();
    else [this.pos, this.end] = [pos, end];
  }

  /** At a `(` in a command list: `f()`, `((…))` or a subshell. */
  private paren(): void {
    this.next();
    this.blanks();
    if (this.peek() === ')') {
      this.next();
      this.mark();
      return;
    }
    if (this.peek() === '(') {
      const [pos, end] = [this.pos, this.end];
      this.next();
      if (this.arithmetic('(', ')')) {
        this.mark();
        return;
      }
      [this.pos, this.end] = [pos, end];
    }
    this.mark();
    this.subshell();
  }

  private heredocStart(stripTabs: boolean): void {
    this.blanks();
    const word = this.word();
    if (!word.raw || word.expands) throw unreadable('unsupported heredoc delimiter');
    this.mark();
    this.heredocs.push({ delimiter: word.value, quoted: word.quoted, stripTabs });
  }

  private conditional(): void {
    for (;;) {
      this.blanks();
      const c = this.peek();
      if (c === '') throw unreadable('unclosed `[[`');
      if (c === '\n') this.newline();
      else if (c === '#' && /\s/.test(this.src[this.pos - 1] ?? '')) this.comment();
      else if (METACHARS.has(c)) this.next();
      else if (this.word().raw === ']]') break;
    }
    this.mark();
  }

  private caseStatement(): void {
    this.blanks();
    this.word();
    this.gap();
    if (this.word().raw !== 'in') throw unreadable('malformed `case`');
    for (;;) {
      this.gap();
      if (this.peek() === '(') this.next();
      else {
        const [pos, end] = [this.pos, this.end];
        if (this.word().raw === 'esac') break;
        [this.pos, this.end] = [pos, end];
      }
      for (;;) {
        this.gap();
        if (!this.word().raw) throw unreadable('malformed `case`');
        this.blanks();
        const c = this.next();
        if (c === ')') break;
        if (c !== '|') throw unreadable('malformed `case`');
      }
      this.mark();
      if (this.list('case') === 'done') break;
    }
    this.mark();
  }

  // ---- words, quoting and expansions ----

  private word(commandPosition = false): Word {
    const word: Word = { value: '', raw: '', quoted: false, expands: false, dynamicStart: false, pid: false };
    this.pos = this.skipFrom(this.pos);
    const start = this.pos;
    let end = start;
    for (;;) {
      const c = this.peek();
      if (c === '') break;
      if ((c === '<' || c === '>') && end === start && this.peek(1) === '(') {
        this.next();
        this.next();
        this.expansionSeen(word);
        this.substitution();
      } else if (c === '(' && /^[A-Za-z_]\w*(\[[^\]]*\])?\+?=$/.test(this.src.slice(start, end))) {
        this.array();
      } else if (METACHARS.has(c)) {
        break;
      } else if (c === '[' && commandPosition && /^[A-Za-z_]\w*$/.test(this.src.slice(start, end))) {
        // An array subscript: `<<` in there is a shift, not a heredoc.
        this.next();
        const [pos, after] = [this.pos, this.end];
        if (!this.arithmetic('[', ']')) [this.pos, this.end] = [pos, after];
        word.value += '[';
      } else {
        this.next();
        if (c === '\\') {
          const escaped = this.rawNext();
          if (!escaped) throw unreadable('trailing backslash');
          word.value += escaped;
          word.quoted = true;
        } else if (c === "'") {
          word.value += this.singleQuoted();
          word.quoted = true;
        } else if (c === '"') {
          this.doubleQuoted(word);
          word.quoted = true;
        } else if (c === '`') {
          this.expansionSeen(word);
          this.backticks();
        } else if (c === '$') {
          this.dollar(word, false);
        } else {
          word.value += c;
        }
      }
      end = this.end;
    }
    word.raw = this.src.slice(start, end);
    return word;
  }

  private expansionSeen(word: Word): void {
    if (word.value === '') word.dynamicStart = true;
    word.expands = true;
  }

  private singleQuoted(): string {
    const close = this.src.indexOf("'", this.pos);
    if (close === -1) throw unreadable('unclosed quote');
    const text = this.src.slice(this.pos, close);
    this.end = this.pos = close + 1;
    return text;
  }

  private ansiQuoted(): string {
    let body = '';
    for (;;) {
      const c = this.rawNext();
      if (!c) throw unreadable('unclosed quote');
      if (c === "'") break;
      body += c === '\\' ? c + this.rawNext() : c;
    }
    const named: Record<string, string> = { n: '\n', t: '\t', r: '\r', "'": "'", '"': '"', '\\': '\\' };
    return body.replace(
      /\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|([0-7]{1,3})|([\s\S]))/g,
      (all, hex, uni, oct, other) => {
        if (hex || uni) return String.fromCharCode(parseInt(hex ?? uni, 16));
        if (oct) return String.fromCharCode(parseInt(oct, 8));
        return named[other as string] ?? all;
      },
    );
  }

  /** After the opening `"`. */
  private doubleQuoted(word: Word): void {
    for (;;) {
      const c = this.next();
      if (!c) throw unreadable('unclosed quote');
      if (c === '"') return;
      if (c === '\\') {
        const escaped = this.rawNext();
        word.value += '$`"\\'.includes(escaped) ? escaped : c + escaped;
      } else if (c === '`') {
        this.expansionSeen(word);
        this.backticks(true);
      } else if (c === '$') {
        this.dollar(word, true);
      } else {
        word.value += c;
      }
    }
  }

  /** After a `$`. */
  private dollar(word: Word, inDouble: boolean): void {
    const c = this.peek();
    if (c === '(') {
      this.next();
      this.expansionSeen(word);
      if (this.peek() === '(') {
        const [pos, end] = [this.pos, this.end];
        this.next();
        if (this.arithmetic('(', ')')) return;
        [this.pos, this.end] = [pos, end];
      }
      this.substitution();
    } else if (c === '{') {
      this.next();
      this.expansionSeen(word);
      this.nested(() => this.parameter(word, inDouble));
    } else if (c === '[') {
      this.next();
      this.expansionSeen(word);
      if (!this.arithmetic('[', ']')) throw unreadable('unclosed `$[`');
    } else if (c === "'" && !inDouble) {
      this.next();
      word.value += this.ansiQuoted();
      word.quoted = true;
    } else if (c === '"' && !inDouble) {
      // $"…" is an ordinary double-quoted string here.
    } else if (c === '$') {
      this.next();
      this.expansionSeen(word);
      word.pid = true;
      word.value += '$$';
    } else if (/^[\w@*#?!-]$/.test(c)) {
      this.expansionSeen(word);
      word.value += '$';
      this.next();
      if (/[A-Za-z_]/.test(c)) while (/^\w$/.test(this.peek())) this.next();
    } else {
      word.value += '$';
    }
  }

  /** After `${`. */
  private parameter(word: Word, inDouble: boolean): void {
    const named = this.parameterName(word);
    // `${x?…}` and `${x:?…}` end a non-interactive shell when x is unset.
    const required = this.peek() === '?' || (this.peek() === ':' && this.peek(1) === '?');
    if (this.sub === 0 && named && required) throw endsShell('`${var?}` / `${var:?}`');
    // Inside double quotes a `'` is ordinary text, except in pattern operators.
    const literalQuote = inDouble && !(named && /^[#%/^,]$/.test(this.peek()));
    const inner: Word = { value: '', raw: '', quoted: false, expands: false, dynamicStart: false, pid: false };
    for (;;) {
      const c = this.next();
      if (!c) throw unreadable('unclosed `${`');
      if (c === '}') break;
      if (c === '\\') this.rawNext();
      else if (c === "'" && !literalQuote) this.singleQuoted();
      else if (c === '"') this.doubleQuoted(inner);
      else if (c === '`') this.backticks(inDouble);
      else if (c === '$') this.dollar(inner, inDouble);
    }
    if (inner.pid) word.pid = true;
  }

  /**
   * After `${`: consume `!` / `#`, the parameter name and any subscript, so that
   * the operator comes next. False when there is no name.
   */
  private parameterName(word: Word): boolean {
    if ((this.peek() === '!' || this.peek() === '#') && /[A-Za-z_0-9@*]/.test(this.peek(1))) this.next();
    const first = this.peek();
    if (/^[A-Za-z_]$/.test(first)) {
      while (/^\w$/.test(this.peek())) this.next();
    } else if (/^\d$/.test(first)) {
      while (/^\d$/.test(this.peek())) this.next();
    } else if (/^[@*#?!-]$/.test(first)) {
      this.next();
    } else if (first === '$' && !['(', '{', "'", '"'].includes(this.peek(1))) {
      this.next();
      word.pid = true;
    } else {
      return false;
    }
    // The subscript is scanned, since it can hold `}` and brackets of its own.
    if (this.peek() === '[') {
      this.next();
      if (!this.arithmetic('[', ']')) throw unreadable('unclosed subscript');
    }
    return true;
  }

  /** After `((`, `$((`, `$[` or `name[`. False when it does not close as arithmetic. */
  private arithmetic(open: '(' | '[', close: ')' | ']'): boolean {
    const scratch: Word = { value: '', raw: '', quoted: false, expands: false, dynamicStart: false, pid: false };
    let depth = 0;
    for (;;) {
      const c = this.next();
      if (!c) return false;
      if (c === '\\') this.rawNext();
      else if (c === "'") this.singleQuoted();
      else if (c === '"') this.doubleQuoted(scratch);
      else if (c === '`') this.backticks();
      else if (c === '$') this.nested(() => this.dollar(scratch, false));
      else if (c === open) depth++;
      else if (c === close) {
        if (depth > 0) depth--;
        else if (close === ']') return true;
        else if (this.peek() === ')') {
          this.next();
          return true;
        } else return false;
      }
    }
  }

  /** After an opening backtick: the body is unescaped, then read on its own. */
  private backticks(inDouble = false): void {
    let body = '';
    for (;;) {
      const c = this.rawNext();
      if (!c) throw unreadable('unclosed backquote');
      if (c === '`') break;
      if (c === '\\') {
        const escaped = this.rawNext();
        body += escaped === '`' || escaped === '\\' || escaped === '$' || (inDouble && escaped === '"') ? escaped : c + escaped;
      } else body += c;
    }
    if (this.nesting >= MAX_NESTING) throw unreadable('too deeply nested');
    const inner = new Scanner(body, this.sub + 1);
    inner.nesting = this.nesting + 1;
    inner.scan();
  }

  /** At the `(` of `name=(…)`. */
  private array(): void {
    this.next();
    for (;;) {
      this.gap();
      const c = this.peek();
      if (c === ')') break;
      if (!this.word().raw) throw unreadable('malformed array');
    }
    this.next();
  }

  // ---- the refused commands ----

  /** `words` is one simple command without its assignments and redirections. */
  private check(words: Word[]): void {
    let i = 0;
    while (words[i]?.value === 'command' || words[i]?.value === 'builtin') {
      const prefix = words[i++]!.value;
      while (words[i]?.value.startsWith('-')) {
        // `command -v exit` only looks the name up.
        if (prefix === 'command' && /[vV]/.test(words[i]!.value)) return;
        i++;
      }
    }
    const name = words[i]?.value;
    const args = words.slice(i + 1);
    const top = this.sub === 0;
    if (top && (name === 'exit' || name === 'exec' || name === 'eval')) throw endsShell(`\`${name}\``);
    if (name === 'set') this.checkSet(args);
    if (name === 'shopt' && args.some((a) => /^-\w*o/.test(a.value)) && args.some((a) => /^-\w*s/.test(a.value))) {
      for (const a of args) {
        if (a.expands) throw variableOptions('shopt');
        this.checkOption(a.value);
      }
    }
    if (top && name === 'kill' && args.some((a) => a.pid)) throw endsShell('`kill` on the shell itself (`$$`)');
    if (top && name === 'trap' && args.some((a) => /\bexit\b|\bERR\b/.test(a.value) || a.value.toUpperCase() === 'ERR')) {
      throw endsShell('a `trap` that uses `exit` or `ERR`');
    }
  }

  private checkOption(option: string): void {
    if (option === 'errexit') throw errexit();
    if (this.sub === 0 && (option === 'nounset' || option === 'noexec')) throw endsShell(`\`set -o ${option}\``);
  }

  private checkSet(args: Word[]): void {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!;
      if (arg.dynamicStart || (arg.expands && /^[-+]/.test(arg.value))) {
        throw variableOptions('set');
      }
      const option = /^([-+])([A-Za-z]+)$/.exec(arg.value);
      if (!option) return; // `--`, `-` or the first positional argument
      const [, sign, flags] = option;
      for (const flag of flags!) {
        if (flag === 'o') {
          // `set -o "$opt"` could turn on any option, errexit included.
          if (sign === '-' && args[i + 1]?.expands) throw variableOptions('set');
          const value = args[i + 1]?.value;
          if (value === undefined || /^[-+]/.test(value)) continue;
          i++;
          if (sign === '-') this.checkOption(value);
        } else if (sign === '-') {
          if (flag === 'e') throw errexit();
          if (this.sub === 0 && (flag === 'u' || flag === 'n')) throw endsShell(`\`set -${flag}\``);
        }
      }
    }
  }
}

/**
 * `bash -n`: parse without running. The command goes in on stdin, never argv,
 * since it may hold restored values, and bash's messages are dropped because
 * they can quote it.
 */
function syntaxCheck(command: string): void {
  const env: NodeJS.ProcessEnv = { ...process.env, LC_ALL: 'C' };
  for (const name of ['BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS', 'CLOAK_PASS']) delete env[name];
  const r = spawnSync(process.env.CLAUDE_CODE_GIT_BASH_PATH || 'bash', ['--noprofile', '--norc', '-n'], {
    input: command,
    env,
    timeout: 5000,
    encoding: 'utf8',
  });
  if (r.status === null) {
    throw new Refusal('bash could not be started or timed out, so the command could not be checked.');
  }
  if (r.status !== 0 || r.stderr) throw unreadable('bash reports a syntax problem');
}

export function rewriteForExitCode(command: string): RewriteResult {
  try {
    if (command.includes('\0')) throw unreadable('NUL byte');
    const scanner = new Scanner(command);
    scanner.scan();
    if (scanner.lastEnd === 0 || scanner.lastIsAmp) return { kind: 'unchanged' };
    syntaxCheck(command);
    const rewritten = `${command.slice(0, scanner.lastEnd)} || ${EXIT_MARKER}${command.slice(scanner.lastEnd)}`;
    syntaxCheck(rewritten);
    return { kind: 'rewritten', command: rewritten };
  } catch (e) {
    if (e instanceof Refusal) return { kind: 'refused', reason: e.message };
    throw e;
  }
}
