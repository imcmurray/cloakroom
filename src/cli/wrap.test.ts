import { describe, it, expect, afterEach, beforeAll, afterAll } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { writeFile, readFile, rm, mkdtemp } from 'node:fs/promises';
import { build } from 'esbuild';
import { engine, decryptBridge } from '../core/index';
import { childEnv, makeLineRestorer } from './wrap';
import { loadPacks, packPaths } from './packs';
import { parseArgs } from './args';
import { cmdScan } from './commands';
import { readBridge } from './io';

describe('wrap line restorer', () => {
  it('restores decoys across arbitrary chunk boundaries, streaming line by line', () => {
    const r = engine.sanitize('peer 10.9.9.9 mail admin@bank.com');
    const decoyed = r.sanitized;
    let out = '';
    const restorer = makeLineRestorer(
      () => r.mapping,
      (s) => (out += s),
    );
    // Feed the child's output in awkward chunks, splitting mid-decoy.
    const reply = `Root cause: ${decoyed}\nRotate credentials now.\nDone`;
    for (let i = 0; i < reply.length; i += 7) restorer.push(reply.slice(i, i + 7));
    restorer.flush();
    expect(out).toBe('Root cause: peer 10.9.9.9 mail admin@bank.com\nRotate credentials now.\nDone');
  });
});

describe('wrap child environment', { timeout: 60000 }, () => {
  const PASS = 'fictional-passphrase-for-tests';
  const TERM = 'Project Marmalade Falcon';
  const PROBE = `
import { writeFileSync, readFileSync } from 'node:fs';
const stdin = readFileSync(0, 'utf8');
writeFileSync('seen.json', JSON.stringify({ env: process.env, argv: process.argv.slice(2), stdin }));
process.stdout.write(stdin);
process.exitCode = Number(process.env.PROBE_EXIT ?? 0);
`;

  let dir: string;
  let cli: string;
  let pack: string;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'cloak-wrapenv-'));
    cli = join(dir, 'cloak.mjs');
    pack = join(dir, 'pack.json');
    await writeFile(pack, JSON.stringify({ customTerms: [{ value: TERM, type: 'CUSTOM' }] }));
    await writeFile(join(dir, 'probe.mjs'), PROBE);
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
  }, 60000);
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  /** The test process's environment without any CLOAK_* variable. */
  const baseEnv = () =>
    Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('CLOAK_'))) as Record<string, string>;

  const run = (args: string[], env: Record<string, string>, input = '') =>
    spawnSync(process.execPath, [cli, ...args], { cwd: dir, env, input, encoding: 'utf8', timeout: 45000 });

  async function wrap(env: Record<string, string>, input = '', flags: string[] = [], probeArgs: string[] = []) {
    await rm(join(dir, 'seen.json'), { force: true });
    const r = run(['wrap', ...flags, '--', 'node', 'probe.mjs', ...probeArgs], env, input);
    const seen = JSON.parse(await readFile(join(dir, 'seen.json'), 'utf8')) as {
      env: Record<string, string>;
      argv: string[];
      stdin: string;
    };
    return { ...r, seen };
  }

  const cloakKeys = (env: Record<string, string>) => Object.keys(env).filter((k) => k.startsWith('CLOAK_'));

  const cloakEnv = () => ({
    CLOAK_PASS: PASS,
    CLOAK_SESSION_BRIDGE: join(dir, 'session.cloak'),
    CLOAK_PACKS: pack,
    CLOAK_EXAMPLE: 'anything',
    CLOAK_EMPTY: '',
  });

  it('starts the command without any CLOAK_* variable, including empty ones', async () => {
    const r = await wrap({ ...baseEnv(), ...cloakEnv() });
    expect(r.status).toBe(0);
    expect(cloakKeys(r.seen.env)).toEqual([]);
  });

  it('passes other variables on with their exact names and values', async () => {
    const keep = {
      WRAP_TEST_KEEP: 'some value  with = signs, "quotes" and 10.9.9.9',
      WRAP_TEST_EMPTY: '',
      CLOAKROOM_HOME: join(dir, 'home'),
      CLOAK: 'bare',
      MY_CLOAK_VAR: 'mine',
      cloak_lower: 'lower',
    };
    const env: Record<string, string> = { ...baseEnv(), ...keep };
    const r = await wrap({ ...env, ...cloakEnv() });
    expect(r.status).toBe(0);
    for (const [k, v] of Object.entries(keep)) {
      // Windows-only case folding does not apply elsewhere.
      if (process.platform === 'win32' && k === 'cloak_lower') continue;
      expect(r.seen.env[k], k).toBe(v);
    }
    expect(r.seen.env.PATH).toBe(env.PATH);
  });

  it('gives the command an environment equal to the parent when no CLOAK_* is set', async () => {
    const env = { ...baseEnv(), WRAP_TEST_KEEP: 'some value' };
    const r = await wrap(env);
    expect(r.status).toBe(0);
    expect(r.seen.env).toEqual(env);
  });

  it('childEnv drops CLOAK_ names by prefix and leaves its input alone', () => {
    const input = { CLOAK_PASS: 'x', CLOAK_EMPTY: '', CLOAK: 'a', CLOAKROOM_HOME: 'b', MY_CLOAK_VAR: 'c', cloak_pass: 'd' };
    const copy = { ...input };
    const out = childEnv(input, 'linux');
    expect(out).toEqual({ CLOAK: 'a', CLOAKROOM_HOME: 'b', MY_CLOAK_VAR: 'c', cloak_pass: 'd' });
    expect(out).not.toBe(input);
    expect(input).toEqual(copy);
  });

  it('childEnv matches names case-insensitively on win32 only', () => {
    expect(childEnv({ Cloak_Pass: 'x', cloak_packs: 'y', Path: 'p' }, 'win32')).toEqual({ Path: 'p' });
    expect(childEnv({ Cloak_Pass: 'x', cloak_packs: 'y', Path: 'p' }, 'darwin')).toEqual({
      Cloak_Pass: 'x',
      cloak_packs: 'y',
      Path: 'p',
    });
  });

  it('childEnv defaults to a copy of process.env and does not modify it', () => {
    const name = 'CLOAK_WRAP_DEFAULT_ARG_TEST';
    process.env[name] = 'set';
    try {
      const before = { ...process.env };
      const out = childEnv();
      expect(out).not.toBe(process.env);
      expect(out[name]).toBeUndefined();
      expect(out.PATH).toBe(process.env.PATH);
      expect({ ...process.env }).toEqual(before);
    } finally {
      delete process.env[name];
    }
  });

  it('still applies $CLOAK_PACKS terms to stdin and arguments, restoring stdout', async () => {
    const input = `status of ${TERM} today\n`;
    const r = await wrap({ ...baseEnv(), CLOAK_PACKS: pack }, input, [], [`about ${TERM}`]);
    expect(r.status).toBe(0);
    expect(r.seen.stdin).not.toContain(TERM);
    expect(r.seen.stdin).toContain('status of ');
    expect(r.seen.argv).toHaveLength(1);
    expect(r.seen.argv[0]).not.toContain(TERM);
    expect(r.stdout).toBe(input);
    expect(cloakKeys(r.seen.env)).toEqual([]);
  });

  it('still takes the --bridge passphrase from $CLOAK_PASS, with and without --merge', async () => {
    const bridge = join(dir, 'wrap-bridge.cloak');
    await rm(bridge, { force: true });
    const env = { ...baseEnv(), CLOAK_PASS: PASS };
    const originals = async () => (await decryptBridge(await readBridge(bridge), PASS)).mapping.map((m) => m.original);

    const first = await wrap(env, 'peer 10.9.9.9\n', ['--bridge', bridge]);
    expect(first.status).toBe(0);
    expect(cloakKeys(first.seen.env)).toEqual([]);
    expect(first.seen.stdin).not.toContain('10.9.9.9');
    expect(await originals()).toContain('10.9.9.9');

    const merged = await wrap(env, 'mail admin@bank.com\n', ['--bridge', bridge, '--merge']);
    expect(merged.status).toBe(0);
    expect(cloakKeys(merged.seen.env)).toEqual([]);
    expect(await originals()).toEqual(expect.arrayContaining(['10.9.9.9', 'admin@bank.com']));
  });

  it("returns the command's exit code", async () => {
    const r = await wrap({ ...baseEnv(), ...cloakEnv(), PROBE_EXIT: '7' });
    expect(r.status).toBe(7);
  });

  it("keeps the Cannot run '<cmd>' error", () => {
    const r = run(['wrap', '--', 'wrap-test-no-such-command'], { ...baseEnv(), ...cloakEnv() });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain("Cannot run 'wrap-test-no-such-command'");
  });

  it('says in cloak help that the command is started without CLOAK_* variables', () => {
    const r = run(['help'], baseEnv());
    expect(r.status).toBe(0);
    expect(r.stdout + r.stderr).toMatch(/without\s+(any\s+)?CLOAK_\*/);
  });
});

describe('term packs', () => {
  let dir: string;
  afterEach(async () => {
    if (dir) await rm(dir, { recursive: true, force: true });
    delete process.env.CLOAK_PACKS;
  });

  it('loads and merges packs from flag and env; bare strings become CUSTOM terms', async () => {
    dir = await mkdtemp(join(tmpdir(), 'cloak-pack-'));
    const a = join(dir, 'a.json');
    const b = join(dir, 'b.json');
    await writeFile(a, JSON.stringify({ customTerms: [{ value: 'Judge Kwan', type: 'PERSON' }, 'UTB-CMS'] }));
    await writeFile(b, JSON.stringify({ whitelist: ['pacer.uscourts.gov'] }));
    process.env.CLOAK_PACKS = a;
    const merged = await loadPacks(packPaths(b));
    expect(merged.customTerms).toEqual([{ value: 'Judge Kwan', type: 'PERSON' }, { value: 'UTB-CMS', type: undefined }]);
    expect(merged.whitelist).toEqual(['pacer.uscourts.gov']);
  });

  it('pack terms are replaced and pack whitelist is respected end-to-end', async () => {
    dir = await mkdtemp(join(tmpdir(), 'cloak-pack-'));
    const p = join(dir, 'moss.json');
    await writeFile(
      p,
      JSON.stringify({ customTerms: [{ value: 'Judge Kwan', type: 'PERSON' }], whitelist: ['pacer.uscourts.gov'] }),
    );
    const packs = await loadPacks([p]);
    const r = engine.sanitize('Judge Kwan filed via pacer.uscourts.gov', {
      customTerms: packs.customTerms,
      whitelist: packs.whitelist,
    });
    expect(r.sanitized).not.toContain('Judge Kwan');
    expect(r.sanitized).toContain('pacer.uscourts.gov');
  });

  it('throws a clear error on an unreadable pack (never silently skips terms)', async () => {
    await expect(loadPacks(['/nonexistent/pack.json'])).rejects.toThrow(/term pack/i);
  });
});

describe('scan with multiple files (pre-commit contract)', () => {
  it('exits 3 if ANY file has secrets, 0 when all clean', async () => {
    const dir2 = await mkdtemp(join(tmpdir(), 'cloak-scan-'));
    const clean = join(dir2, 'clean.txt');
    const dirty = join(dir2, 'dirty.txt');
    await writeFile(clean, 'nothing here');
    await writeFile(dirty, 'ssh root@10.0.0.1');
    expect(await cmdScan(parseArgs(['scan', clean, dirty, '--json']))).toBe(3);
    expect(await cmdScan(parseArgs(['scan', clean, '--json']))).toBe(0);
    await rm(dir2, { recursive: true, force: true });
  });
});
