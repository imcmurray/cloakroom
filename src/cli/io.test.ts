import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { existsSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { removeLeftoverTemps, writeFileAtomic } from './io';
import { dropSessionKey } from './session';

// Errors to inject. Everything not listed here uses the real file system.
const fault = vi.hoisted(() => ({
  write: null as Error | null,
  close: null as Error | null,
  rename: null as Error | null,
  unlink: new Map<string, Error>(),
}));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  const open = async (...args: Parameters<typeof actual.open>) => {
    const handle = await actual.open(...args);
    const { write, close } = fault;
    if (write) {
      handle.writeFile = async () => {
        throw write;
      };
    }
    if (close) {
      const realClose = handle.close.bind(handle);
      handle.close = async () => {
        await realClose();
        throw close;
      };
    }
    return handle;
  };
  const rename = async (...args: Parameters<typeof actual.rename>) => {
    if (fault.rename) throw fault.rename;
    return actual.rename(...args);
  };
  const unlink = async (...args: Parameters<typeof actual.unlink>) => {
    const injected = fault.unlink.get(String(args[0])) ?? fault.unlink.get('*');
    if (injected) throw injected;
    return actual.unlink(...args);
  };
  return { ...actual, default: { ...actual, open, rename, unlink }, open, rename, unlink };
});

const UUID_A = '11111111-2222-4333-8444-555555555555';
const UUID_B = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

const failure = (code: string): Error => Object.assign(new Error(`injected ${code}`), { code });
const tmpEntries = async (d: string) => (await readdir(d)).filter((n) => n.endsWith('.tmp'));
const mode = async (p: string) => (await stat(p)).mode & 0o777;

let dir: string;
let target: string;
let uuidSpy: { mockRestore(): void } | undefined;

const fixUuid = () => {
  uuidSpy = vi.spyOn(crypto, 'randomUUID').mockReturnValue(UUID_A);
};

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cloak-io-'));
  target = join(dir, 'session.cloak.key');
});
afterEach(async () => {
  uuidSpy?.mockRestore();
  uuidSpy = undefined;
  fault.write = fault.close = fault.rename = null;
  fault.unlink.clear();
  await rm(dir, { recursive: true, force: true });
});

describe('writeFileAtomic', () => {
  it('writes a new file with the exact content and mode 0600', async () => {
    const data = 'línea ✓\n\0end';
    await writeFileAtomic(target, data);
    expect(await readFile(target, 'utf8')).toBe(data);
    expect(await mode(target)).toBe(0o600);
    expect(await tmpEntries(dir)).toEqual([]);
  });

  it('replaces an existing 0644 file and leaves it 0600', async () => {
    await writeFile(target, 'a much longer previous value');
    await chmod(target, 0o644);
    await writeFileAtomic(target, 'new');
    expect(await readFile(target, 'utf8')).toBe('new');
    expect(await mode(target)).toBe(0o600);
    expect(await tmpEntries(dir)).toEqual([]);
  });

  it('leaves an existing file at the temp name unchanged and rejects with EEXIST', async () => {
    await writeFile(target, 'old');
    const tmp = `${target}.${UUID_A}.tmp`;
    await writeFile(tmp, 'someone else');
    fixUuid();
    await expect(writeFileAtomic(target, 'new')).rejects.toMatchObject({ code: 'EEXIST' });
    expect(await readFile(tmp, 'utf8')).toBe('someone else');
    expect(await readFile(target, 'utf8')).toBe('old');
  });

  it('leaves a symbolic link at the temp name and its target unchanged', async () => {
    await writeFile(target, 'old');
    const other = join(dir, 'other');
    await writeFile(other, 'untouched');
    const tmp = `${target}.${UUID_A}.tmp`;
    await symlink(other, tmp);
    fixUuid();
    await expect(writeFileAtomic(target, 'new')).rejects.toMatchObject({ code: 'EEXIST' });
    expect((await lstat(tmp)).isSymbolicLink()).toBe(true);
    expect(await readFile(other, 'utf8')).toBe('untouched');
    expect(await readFile(target, 'utf8')).toBe('old');
  });

  it('rejects with the rename error and leaves no temp file when the path is a directory', async () => {
    await mkdir(target);
    await expect(writeFileAtomic(target, 'new')).rejects.toMatchObject({ code: 'EISDIR', syscall: 'rename' });
    expect(await tmpEntries(dir)).toEqual([]);
  });

  it.each(['write', 'close', 'rename'] as const)(
    'removes the temp file and rethrows the original error when %s fails',
    async (step) => {
      await writeFile(target, 'old');
      const error = failure('EIO');
      fault[step] = error;
      await expect(writeFileAtomic(target, 'new')).rejects.toBe(error);
      expect(await readFile(target, 'utf8')).toBe('old');
      expect(await tmpEntries(dir)).toEqual([]);
    },
  );

  it('keeps the original error when removing the temp file also fails', async () => {
    const error = failure('EIO');
    fault.rename = error;
    fault.unlink.set('*', failure('EPERM'));
    await expect(writeFileAtomic(target, 'new')).rejects.toBe(error);
  });

  it('resolves twenty parallel writes and holds one complete value', async () => {
    const values = Array.from({ length: 20 }, (_, i) => String.fromCharCode(97 + i).repeat(50_000 + i));
    await Promise.all(values.map((v) => writeFileAtomic(target, v)));
    expect(values).toContain(await readFile(target, 'utf8'));
    expect(await tmpEntries(dir)).toEqual([]);
  }, 30_000);
});

describe('removeLeftoverTemps', () => {
  const put = async (name: string) => {
    const p = join(dir, name);
    await writeFile(p, 'x');
    return p;
  };

  it('deletes both temp name forms and returns the count', async () => {
    const a = await put(`session.cloak.key.${UUID_A}.tmp`);
    const b = await put('session.cloak.key.987654-12.tmp');
    const keep = await put('session.cloak.key');
    expect(await removeLeftoverTemps(target)).toBe(2);
    expect([existsSync(a), existsSync(b), existsSync(keep)]).toEqual([false, false, true]);
  });

  it('keeps names that only resemble the pattern', async () => {
    const names = [
      `session.cloak.key.${UUID_B.toUpperCase()}.tmp`,
      `session.cloak.key.${UUID_A}.TMP`,
      `session.cloak.key.x${UUID_A}.tmp`,
      `session.cloak.key..${UUID_A}.tmp`,
      'session.cloak.key.1234.tmp',
      'session.cloak.key.1234-0-1.tmp',
      'session.cloak.key.-0.tmp',
      'session.cloak.key.1234-0.tmpx',
      'session.cloak.key.tmp',
      `sessionXcloak.key.${UUID_A}.tmp`,
    ];
    for (const n of names) await put(n);
    expect(await removeLeftoverTemps(target)).toBe(0);
    expect((await readdir(dir)).sort()).toEqual([...names].sort());
  });

  it('compares the file name as plain text, not as a regular expression', async () => {
    const odd = join(dir, 'a+(b)[1].key');
    const own = await put(`a+(b)[1].key.${UUID_A}.tmp`);
    expect(await removeLeftoverTemps(odd)).toBe(1);
    expect(existsSync(own)).toBe(false);
  });

  it('unlinks a symbolic link without touching its target', async () => {
    const other = await put('other');
    const link = `${target}.${UUID_A}.tmp`;
    await symlink(other, link);
    expect(await removeLeftoverTemps(target)).toBe(1);
    await expect(lstat(link)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(other, 'utf8')).toBe('x');
  });

  it('returns 0 when the directory does not exist', async () => {
    expect(await removeLeftoverTemps(join(dir, 'missing', 'session.cloak.key'))).toBe(0);
  });

  it('throws other directory listing errors', async () => {
    const file = await put('plain');
    await expect(removeLeftoverTemps(join(file, 'session.cloak.key'))).rejects.toMatchObject({ code: 'ENOTDIR' });
  });

  it('ignores an entry that disappears before its unlink', async () => {
    const gone = await put(`session.cloak.key.${UUID_A}.tmp`);
    await put(`session.cloak.key.${UUID_B}.tmp`);
    fault.unlink.set(gone, failure('ENOENT'));
    expect(await removeLeftoverTemps(target)).toBe(1);
  });

  it('continues past an unlink error and then throws the first one', async () => {
    const first = await put('session.cloak.key.1-0.tmp');
    const second = await put('session.cloak.key.2-0.tmp');
    const third = await put('session.cloak.key.3-0.tmp');
    const errors = [failure('EPERM'), failure('EACCES')];
    // Which of the two is "first" depends on the listing order.
    fault.unlink.set(first, errors[0]);
    fault.unlink.set(second, errors[1]);
    const thrown = await removeLeftoverTemps(target).catch((e: unknown) => e);
    expect(errors).toContain(thrown);
    expect(existsSync(third)).toBe(false);
  });
});

describe('dropSessionKey', () => {
  const bridge = () => join(dir, 'session.cloak');

  it('returns false when there is nothing to delete', async () => {
    expect(await dropSessionKey(bridge())).toBe(false);
  });

  it('returns true when only a leftover temp file was deleted', async () => {
    await writeFile(`${target}.${UUID_A}.tmp`, 'x');
    expect(await dropSessionKey(bridge())).toBe(true);
    expect(await readdir(dir)).toEqual([]);
  });

  it('accepts a relative bridge path', async () => {
    await writeFile(target, 'x');
    await writeFile(`${target}.${UUID_A}.tmp`, 'x');
    expect(await dropSessionKey(relative(process.cwd(), bridge()))).toBe(true);
    expect(await readdir(dir)).toEqual([]);
  });

  it('still deletes the keyfile when a temp file cannot be deleted, then throws', async () => {
    const tmp = `${target}.${UUID_A}.tmp`;
    await writeFile(target, 'x');
    await writeFile(tmp, 'x');
    const error = failure('EPERM');
    fault.unlink.set(tmp, error);
    await expect(dropSessionKey(bridge())).rejects.toBe(error);
    expect(existsSync(target)).toBe(false);
  });
});
