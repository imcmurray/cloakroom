import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { tmpdir, hostname } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { writeFileSync, readFileSync, statSync, unlinkSync, existsSync } from 'node:fs';
import { mkdtemp, rm, readdir, writeFile, readFile, utimes } from 'node:fs/promises';
import { build } from 'esbuild';
import { withSessionLock, SessionLockError, loadSessionMapping, saveSessionMapping } from './session';
import { hookSanitize, hookRestore } from './commands';

// The session lock. Parallel behaviour is checked with separate processes of the
// bundled CLI; the lock's own contract is checked in-process.

let buildDir: string;
let cli: string;
let dir: string;
let bridge: string;
let env: Record<string, string>;

const PASS = 'session-lock-test';
const LONG = ['--deadline', '60'];
const SLOW = 90_000;

beforeAll(async () => {
  buildDir = await mkdtemp(join(tmpdir(), 'cloak-lock-build-'));
  cli = join(buildDir, 'cloak.mjs');
  await build({
    entryPoints: ['src/cli/index.ts'],
    outfile: cli,
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'esm',
    banner: { js: '#!/usr/bin/env node' },
    logLevel: 'silent',
  });
}, 30000);
afterAll(async () => {
  await rm(buildDir, { recursive: true, force: true });
});

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cloak-lock-'));
  bridge = join(dir, 'session.cloak');
  env = { CLOAK_SESSION_BRIDGE: bridge, CLOAK_PASS: PASS };
  process.env.CLOAK_SESSION_BRIDGE = bridge;
  process.env.CLOAK_PASS = PASS;
});
afterEach(async () => {
  delete process.env.CLOAK_SESSION_BRIDGE;
  delete process.env.CLOAK_PASS;
  await rm(dir, { recursive: true, force: true });
});

interface Result {
  status: number | null;
  out: any;
  stderr: string;
}

/** Start one hook process. The process is spawned before this returns. */
function hook(mode: string, evt: unknown, extra: string[] = []): Promise<Result> {
  const child = spawn('node', [cli, 'hook', mode, ...extra], { env: { ...process.env, ...env } });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8').on('data', (d) => (stdout += d));
  child.stderr.setEncoding('utf8').on('data', (d) => (stderr += d));
  child.stdin.end(JSON.stringify(evt));
  return new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, out: stdout ? JSON.parse(stdout) : null, stderr }));
  });
}

const postEvt = (stdout: string) => ({
  hook_event_name: 'PostToolUse',
  tool_name: 'Bash',
  tool_response: { stdout, stderr: '' },
});
const writeEvt = (content: string) => ({
  hook_event_name: 'PreToolUse',
  tool_name: 'Write',
  tool_input: { file_path: '/tmp/x', content },
});
const emitted = (out: any): string => out.hookSpecificOutput.updatedToolOutput.stdout;

const secretFor = (n: number) => `connect 10.9.9.${n} as user${n}@bank.com`;

async function sanitizeInParallel(secrets: string[]): Promise<string[]> {
  const results = await Promise.all(secrets.map((s) => hook('sanitize', postEvt(s), LONG)));
  return results.map((r, i) => {
    expect(r.status, r.stderr).toBe(0);
    const text = emitted(r.out);
    expect(text).not.toContain('withheld');
    for (const real of secrets[i]!.match(/10\.9\.9\.\d+|\w+@bank\.com/g)!) expect(text).not.toContain(real);
    return text;
  });
}

async function expectRestores(texts: string[], originals: string[]): Promise<void> {
  // In-process: restore reads the bridge the child processes wrote.
  for (const [i, text] of texts.entries()) {
    const res = await hookRestore(writeEvt(text));
    expect((res as any)?.hookSpecificOutput.updatedInput.content).toBe(originals[i]);
  }
}

const leftovers = async () => (await readdir(dir)).filter((f) => f.includes('.lock') || f.endsWith('.tmp'));

function deadPid(): number {
  return spawnSync('node', ['-e', '']).pid!;
}

interface LockFields {
  pid?: number;
  host?: string;
  expiresAt?: number;
}

/** Plant a lock file in the documented format. Defaults: held by this live process. */
function plantLock(fields: LockFields = {}): string {
  const content = JSON.stringify({
    v: 1,
    pid: process.pid,
    host: hostname(),
    token: randomUUID(),
    expiresAt: Date.now() + 3_600_000,
    ...fields,
  });
  writeFileSync(bridge + '.lock', content, { mode: 0o600 });
  return content;
}

const lockText = () => readFileSync(bridge + '.lock', 'utf8');

describe('parallel hooks on one session bridge (bundled CLI)', () => {
  it(
    'AC1+AC2+AC12: cold and warm parallel rounds restore every decoy and leave no lock or temp file',
    async () => {
      const first = Array.from({ length: 8 }, (_, i) => secretFor(i + 1));
      const firstOut = await sanitizeInParallel(first);
      expect(await leftovers()).toEqual([]);
      await expectRestores(firstOut, first);

      const second = Array.from({ length: 8 }, (_, i) => secretFor(i + 101));
      const secondOut = await sanitizeInParallel(second);
      expect(await leftovers()).toEqual([]);
      await expectRestores(secondOut, second);
      await expectRestores(firstOut, first);
    },
    SLOW,
  );

  it(
    'AC3: parallel hooks give a shared value the same decoy',
    async () => {
      const inputs = Array.from({ length: 8 }, (_, i) => `shared ops@shared-corp.com own user${i}@bank.com`);
      const results = await Promise.all(inputs.map((s) => hook('sanitize', postEvt(s), LONG)));
      const shared = results.map((r) => {
        const text = emitted(r.out);
        expect(text).not.toContain('withheld');
        expect(text).not.toContain('ops@shared-corp.com');
        return text.match(/^shared (\S+) own /)![1];
      });
      expect(new Set(shared).size).toBe(1);
      await expectRestores(results.map((r) => emitted(r.out)), inputs);
    },
    SLOW,
  );

  it(
    'AC7+AC12: parallel hooks recover one dead-process lock and every decoy restores',
    async () => {
      plantLock({ pid: deadPid() });
      const inputs = Array.from({ length: 8 }, (_, i) => secretFor(i + 1));
      const outputs = await sanitizeInParallel(inputs);
      expect(await leftovers()).toEqual([]);
      await expectRestores(outputs, inputs);
    },
    SLOW,
  );

  it.each([
    ['AC4: a lock of an exited process on this host', () => plantLock({ pid: deadPid() })],
    ['AC5: an expired lock with a live pid', () => plantLock({ expiresAt: Date.now() - 1000 })],
    ['edge 6: an expired lock from another host', () => plantLock({ host: 'elsewhere.invalid', expiresAt: Date.now() - 1000 })],
  ])(
    '%s is recovered',
    async (_name, plant) => {
      plant();
      const [out] = await sanitizeInParallel([secretFor(7)]);
      expect(await leftovers()).toEqual([]);
      await expectRestores([out!], [secretFor(7)]);
    },
    SLOW,
  );

  it.each([
    ['an empty', ''],
    ['an invalid', '{"v":1,"pid":'],
    ['a non-UUID token', JSON.stringify({ v: 1, pid: 1, host: 'h', token: '../x', expiresAt: 0 })],
  ])(
    'AC6: %s lock older than 10 s is recovered',
    async (_name, content) => {
      await writeFile(bridge + '.lock', content);
      const old = new Date(Date.now() - 60_000);
      await utimes(bridge + '.lock', old, old);
      await sanitizeInParallel([secretFor(6)]);
      expect(await leftovers()).toEqual([]);
    },
    SLOW,
  );

  it(
    'edge 7: a claim file older than 10 s does not stop recovery',
    async () => {
      const token = JSON.parse(plantLock({ pid: deadPid() })).token as string;
      const claim = `${bridge}.lock.${token}.claim`;
      await writeFile(claim, '');
      const old = new Date(Date.now() - 60_000);
      await utimes(claim, old, old);
      await sanitizeInParallel([secretFor(5)]);
      expect(await leftovers()).toEqual([]);
    },
    SLOW,
  );

  it(
    'edge 7: a fresh claim file leaves the stale lock to its claimant',
    async () => {
      const content = plantLock({ pid: deadPid() });
      await writeFile(`${bridge}.lock.${JSON.parse(content).token}.claim`, '');
      const resp = await hookSanitize(postEvt(secretFor(5)), undefined, Date.now() + 500);
      expect(emitted(resp)).toContain('withheld');
      expect(lockText()).toBe(content);
    },
  );

  it.each([
    ['AC6: a fresh empty lock', () => (writeFileSync(bridge + '.lock', ''), '')],
    ['AC8: a lock of a live process', () => plantLock()],
    ['edge 6: an unexpired lock from another host', () => plantLock({ host: 'elsewhere.invalid', pid: deadPid() })],
  ])(
    '%s makes sanitize withhold and stays untouched',
    async (_name, plant) => {
      await sanitizeInParallel([secretFor(1)]);
      const before = await readFile(bridge);
      const content = plant();
      const r = await hook('sanitize', postEvt(secretFor(2)), ['--deadline', '2']);
      expect(r.status).toBe(0);
      expect(emitted(r.out)).toContain('withheld');
      expect(emitted(r.out)).not.toContain('10.9.9.2');
      expect(emitted(r.out)).not.toContain('user2@bank.com');
      expect((await readFile(bridge)).equals(before)).toBe(true);
      expect(lockText()).toBe(content);
    },
    SLOW,
  );

  it(
    'AC9: restore denies the call while the lock is held',
    async () => {
      const [text] = await sanitizeInParallel([secretFor(3)]);
      const content = plantLock();
      const r = await hook('restore', writeEvt(text!), ['--deadline', '2']);
      expect(r.status).toBe(0);
      expect(r.out.hookSpecificOutput.permissionDecision).toBe('deny');
      expect(r.out.hookSpecificOutput.updatedInput).toBeUndefined();
      expect(lockText()).toBe(content);
    },
    SLOW,
  );

  it(
    'AC14: guard and command answer without waiting while the lock is held',
    async () => {
      const content = plantLock();
      const started = Date.now();
      const [guard, command] = await Promise.all([
        hook('guard', postEvt(secretFor(1)), LONG),
        hook('command', { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git push' } }, LONG),
      ]);
      // Waiting for this lock would take the whole 60 s deadline.
      expect(Date.now() - started).toBeLessThan(30_000);
      expect(emitted(guard.out)).toContain('cloak guard');
      expect(command.out.hookSpecificOutput.updatedInput.command).toContain('git push');
      expect(command.out.hookSpecificOutput.permissionDecision).toBeUndefined();
      expect(lockText()).toBe(content);
    },
    SLOW,
  );
});

describe('hooks in-process against a held lock', () => {
  it('AC10: sanitize withholds and restore denies, both naming the busy session bridge', async () => {
    plantLock();
    const san = await hookSanitize(postEvt(secretFor(1)), undefined, Date.now() + 500);
    const message = emitted(san);
    expect(message).toContain('withheld');
    expect(message).toContain('session bridge is in use by another hook');
    expect(message).toContain('did not become free in time');

    const res = (await hookRestore(writeEvt('x'), Date.now() + 500)) as any;
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(res.hookSpecificOutput.updatedInput).toBeUndefined();
    const reason = res.hookSpecificOutput.permissionDecisionReason as string;
    expect(reason).toContain('session bridge is in use by another hook and did not become free in time');
    expect(reason).toMatch(/try again/i);
    expect(reason).not.toContain('$CLOAK_PASS');
    expect(reason).not.toContain('$CLOAK_SESSION_BRIDGE');
  });

  it('edge 3: calls that need no session state do not wait for the lock', async () => {
    plantLock();
    const far = Date.now() + 3_600_000;
    expect(await hookRestore({ tool_name: 'Read', tool_input: { file_path: '/tmp/x' } }, far)).toBeNull();
    expect(await hookSanitize({ hook_event_name: 'PostToolUse', tool_name: 'Bash' }, undefined, far)).toBeNull();
    expect(await hookSanitize({ hook_event_name: 'PostToolUseFailure', error: 'boom' }, undefined, far)).not.toBeNull();
    expect(await hookRestore({ hook_event_name: 'PostToolUseFailure', error: 'boom' }, far)).not.toBeNull();
    delete process.env.CLOAK_PASS;
    const res = (await hookRestore(writeEvt('x'), far)) as any;
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('edge 4/5: a free lock is taken even when the deadline is already past', async () => {
    await expect(withSessionLock(bridge, Date.now() - 1000, async () => 'ran')).resolves.toBe('ran');
  });

  it('edge 13: concurrent calls in one process take turns', async () => {
    let inside = 0;
    let most = 0;
    await Promise.all(
      Array.from({ length: 6 }, () =>
        withSessionLock(bridge, Date.now() + 25_000, async () => {
          most = Math.max(most, ++inside);
          await new Promise((r) => setTimeout(r, 20));
          inside--;
        }),
      ),
    );
    expect(most).toBe(1);
  });

  it('AC11: a replaced lock stops the save and is left in place', async () => {
    let replacement = '';
    await withSessionLock(bridge, Date.now() + 20_000, async (lock) => {
      const { crypto: sc } = await loadSessionMapping(bridge, PASS);
      lock.assertHeld();
      unlinkSync(bridge + '.lock');
      replacement = plantLock();
      await expect(saveSessionMapping(bridge, sc, [], lock)).rejects.toBeInstanceOf(SessionLockError);
    });
    expect(existsSync(bridge)).toBe(false);
    expect(lockText()).toBe(replacement);
  });

  it('AC12: release removes the lock after success and after an error, which is passed on unchanged', async () => {
    await withSessionLock(bridge, Date.now() + 5000, async () => undefined);
    expect(await leftovers()).toEqual([]);
    const boom = new Error('boom');
    await expect(
      withSessionLock(bridge, Date.now() + 5000, async () => {
        throw boom;
      }),
    ).rejects.toBe(boom);
    expect(await leftovers()).toEqual([]);
  });

  it('edge 9: a release that cannot complete keeps the result of fn', async () => {
    // A fresh claim on this holder's token means the release cannot remove the lock.
    const result = await withSessionLock(bridge, Date.now() + 5000, async () => {
      await writeFile(`${bridge}.lock.${JSON.parse(lockText()).token}.claim`, '');
      return 'done';
    });
    expect(result).toBe('done');
    expect(existsSync(bridge + '.lock')).toBe(true);
  });

  it('AC13: the lock file is 0600 and holds exactly the documented keys', async () => {
    const deadlineAt = Date.now() + 5000;
    await withSessionLock(bridge, deadlineAt, async () => {
      expect(statSync(bridge + '.lock').mode & 0o777).toBe(0o600);
      const lock = JSON.parse(lockText());
      expect(Object.keys(lock).sort()).toEqual(['expiresAt', 'host', 'pid', 'token', 'v']);
      expect(lock).toMatchObject({ v: 1, pid: process.pid, host: hostname(), expiresAt: deadlineAt + 2000 });
      expect(lock.token).toMatch(/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
    });
  });

  it('AC15: a missing bridge directory withholds well before the deadline', async () => {
    process.env.CLOAK_SESSION_BRIDGE = join(dir, 'no-such-dir', 'session.cloak');
    const started = Date.now();
    const resp = await hookSanitize(postEvt(secretFor(1)), undefined, Date.now() + 25_000);
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(emitted(resp)).toContain('withheld');
    expect(emitted(resp)).not.toContain('10.9.9.1');
    expect(emitted(resp)).not.toContain('in use by another hook');
  });
});
