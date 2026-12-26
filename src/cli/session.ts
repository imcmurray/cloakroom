// Session key cache for the Claude Code hooks.
//
// The hooks run as a fresh process on EVERY tool call, and the bridge's
// passphrase→key derivation is deliberately expensive (PBKDF2, 600k
// iterations). Without a cache each hook call pays that twice (decrypt +
// re-encrypt) — roughly a second of added latency per Read/Bash. So the first
// hook call derives once and stores the RAW derived key in `<bridge>.key`
// (mode 0600) next to the session bridge; later calls import it in ~1ms.
//
// Security trade-off, stated plainly: the keyfile lets anyone who can read it
// decrypt the session bridge without the passphrase. For the HOOK use-case
// this adds ~zero marginal risk — the same user already has $CLOAK_PASS in the
// process environment and can read the original files being sanitized. The
// interactive CLI commands (sanitize/restore/inspect) never create keyfiles;
// exported bridges you share remain passphrase-only. `cloak hook end` (wired to
// Claude Code's SessionEnd) deletes the keyfile and any leftover temp files of
// it when the session ends; the bridge stays, so a resumed session derives the
// key once more.
//
// Claude Code runs tool calls in parallel, so hooks take turns on the bridge: a
// hook holds the exclusive lock file `<bridge>.lock` from load to save
// (`withSessionLock`). The file holds a process id, host name, random token and
// expiry time. A lock whose process is gone, or which is past its expiry, is
// recovered by the next hook that wants it.

import { closeSync, existsSync, fstatSync, openSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { readFile, unlink } from 'node:fs/promises';
import { hostname } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  decryptBridgeWithKey,
  deriveBridgeKey,
  encryptBridgeWithKey,
  exportBridgeKey,
  importBridgeKey,
  readBridgeSalt,
  type MappingEntry,
} from '../core/index';
import { removeLeftoverTemps, writeFileAtomic } from './io';

export interface SessionCrypto {
  key: CryptoKey;
  salt: Uint8Array;
}

const cachePathFor = (bridgePath: string): string => bridgePath + '.key';

async function deriveAndCache(bridgePath: string, pass: string): Promise<SessionCrypto> {
  // Reuse the existing bridge's salt so the derived key can decrypt it.
  const salt = existsSync(bridgePath)
    ? readBridgeSalt(await readFile(bridgePath, 'utf8'))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveBridgeKey(pass, salt, true);
  await writeFileAtomic(
    cachePathFor(bridgePath),
    JSON.stringify({ v: 1, salt: Buffer.from(salt).toString('base64'), key: await exportBridgeKey(key) }),
  );
  return { key, salt };
}

async function cachedCrypto(bridgePath: string): Promise<SessionCrypto | null> {
  const cachePath = cachePathFor(bridgePath);
  if (!existsSync(cachePath)) return null;
  try {
    const c = JSON.parse(await readFile(cachePath, 'utf8')) as { salt: string; key: string };
    return { key: await importBridgeKey(c.key), salt: new Uint8Array(Buffer.from(c.salt, 'base64')) };
  } catch {
    return null; // corrupt cache → caller re-derives
  }
}

/** The session lock could not be had in time, or is no longer held. */
export class SessionLockError extends Error {}

export interface SessionLock {
  /** Throws SessionLockError unless the lock file on disk is still this holder's. */
  assertHeld(): void;
}

/** A holder's lock expires this long after its own deadline. */
const EXPIRY_GRACE_MS = 2000;
/** Waiting stops this long before the deadline, which leaves time to answer. */
const ANSWER_MARGIN_MS = 250;
/** Age at which an unreadable lock, or a claim file, counts as left over. */
const LEFTOVER_MS = 10_000;
const RETRY_MS = 25;
const RETRY_JITTER_MS = 10;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const errorCode = (e: unknown): string | undefined => (e as NodeJS.ErrnoException).code;

function unlinkIfThere(path: string): void {
  try {
    unlinkSync(path);
  } catch (e) {
    if (errorCode(e) !== 'ENOENT') throw e;
  }
}

/**
 * Exclusively create `path` with `content`. False if it already exists. All
 * synchronous, so nothing in this process runs between creating and writing.
 */
function createExclusive(path: string, content: string): boolean {
  let fd: number;
  try {
    fd = openSync(path, 'wx', 0o600);
  } catch (e) {
    if (errorCode(e) === 'EEXIST') return false;
    throw e;
  }
  try {
    try {
      writeFileSync(fd, content);
    } finally {
      closeSync(fd);
    }
  } catch (e) {
    unlinkIfThere(path);
    throw e;
  }
  return true;
}

function processExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return errorCode(e) !== 'ESRCH'; // EPERM: alive, but another user's
  }
}

interface LockState {
  /** The holder's token, or an id made from the file itself if unreadable. */
  id: string;
  stale: boolean;
}

function parseLock(text: string): { pid: number; host: string; token: string; expiresAt: number } | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (!v || typeof v !== 'object') return null;
  const { pid, host, token, expiresAt } = v as Record<string, unknown>;
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return null;
  if (typeof host !== 'string') return null;
  if (typeof token !== 'string' || !UUID.test(token)) return null; // used in a file name
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) return null;
  return { pid, host, token, expiresAt };
}

/** The lock file on disk, or null if there is none. */
function readLock(lockPath: string): LockState | null {
  let fd: number;
  try {
    fd = openSync(lockPath, 'r');
  } catch (e) {
    if (errorCode(e) === 'ENOENT') return null;
    throw e;
  }
  try {
    const { ino, mtimeMs } = fstatSync(fd);
    const lock = parseLock(readFileSync(fd, 'utf8'));
    if (!lock) {
      return { id: `x${ino}-${Math.floor(mtimeMs)}`, stale: Date.now() - mtimeMs > LEFTOVER_MS };
    }
    const stale = lock.expiresAt < Date.now() || (lock.host === hostname() && !processExists(lock.pid));
    return { id: lock.token, stale };
  } finally {
    closeSync(fd);
  }
}

/**
 * Remove the lock `id`, for recovery and release alike. Several hooks can judge
 * one lock stale, so only the holder of the claim file for that id may unlink
 * it, and only while the lock still has that id. Returns false if another
 * process has the claim, true if it is worth trying for the lock at once.
 */
function removeLock(lockPath: string, id: string): boolean {
  const claim = `${lockPath}.${id}.claim`;
  if (!createExclusive(claim, '')) {
    try {
      if (Date.now() - statSync(claim).mtimeMs <= LEFTOVER_MS) return false;
    } catch (e) {
      if (errorCode(e) === 'ENOENT') return true;
      throw e;
    }
    unlinkIfThere(claim);
    return true;
  }
  try {
    if (readLock(lockPath)?.id === id) unlinkIfThere(lockPath);
  } finally {
    unlinkIfThere(claim);
  }
  return true;
}

/**
 * Run `fn` while holding the exclusive lock file `<bridgePath>.lock`.
 * `deadlineAt` is the hook's own deadline in epoch milliseconds. Not
 * re-entrant: do not nest it.
 */
export async function withSessionLock<T>(
  bridgePath: string,
  deadlineAt: number,
  fn: (lock: SessionLock) => Promise<T>,
): Promise<T> {
  const lockPath = bridgePath + '.lock';
  const token = crypto.randomUUID();
  const content = JSON.stringify({
    v: 1,
    pid: process.pid,
    host: hostname(),
    token,
    expiresAt: deadlineAt + EXPIRY_GRACE_MS,
  });

  while (!createExclusive(lockPath, content)) {
    const current = readLock(lockPath);
    let retryNow = current === null;
    if (current?.stale) retryNow = removeLock(lockPath, current.id);
    if (Date.now() >= deadlineAt - ANSWER_MARGIN_MS) {
      throw new SessionLockError('The session lock did not become free in time.');
    }
    await sleep(retryNow ? 0 : RETRY_MS + Math.random() * RETRY_JITTER_MS);
  }

  const lock: SessionLock = {
    assertHeld() {
      if (readLock(lockPath)?.id !== token) {
        throw new SessionLockError('The session lock is no longer held.');
      }
    },
  };
  try {
    return await fn(lock);
  } finally {
    try {
      removeLock(lockPath, token);
    } catch {
      // The result stands; the lock expires by itself.
    }
  }
}

/**
 * Load the session mapping using the key cache, deriving (once) on a cold
 * start. Must be called with the session lock held. If a cached key fails to
 * decrypt the bridge (stale cache — e.g. the bridge was recreated under a
 * different passphrase), the cache is discarded and one full re-derive is
 * attempted before giving up.
 */
export async function loadSessionMapping(
  bridgePath: string,
  pass: string,
): Promise<{ mapping: MappingEntry[]; crypto: SessionCrypto }> {
  let sc = (await cachedCrypto(bridgePath)) ?? (await deriveAndCache(bridgePath, pass));
  if (!existsSync(bridgePath)) return { mapping: [], crypto: sc };

  const blob = await readFile(bridgePath, 'utf8');
  try {
    return { mapping: (await decryptBridgeWithKey(blob, sc.key)).mapping, crypto: sc };
  } catch {
    // Stale cache? Re-derive from the passphrase against the blob's own salt.
    await unlink(cachePathFor(bridgePath)).catch(() => {});
    sc = await deriveAndCache(bridgePath, pass);
    return { mapping: (await decryptBridgeWithKey(blob, sc.key)).mapping, crypto: sc };
  }
}

/**
 * Delete the session keyfile and any leftover temp files of it. Returns whether
 * anything was deleted. Both are attempted; then the first error is thrown.
 */
export async function dropSessionKey(bridgePath: string): Promise<boolean> {
  const keyPath = cachePathFor(bridgePath);
  let deleted = false;
  let failure: { error: unknown } | undefined;
  // Temp files go first: one renamed into place meanwhile is then still caught
  // by the keyfile's unlink.
  try {
    deleted = (await removeLeftoverTemps(keyPath)) > 0;
  } catch (e) {
    failure = { error: e };
  }
  try {
    await unlink(keyPath);
    deleted = true;
  } catch (e) {
    if (errorCode(e) !== 'ENOENT') failure ??= { error: e };
  }
  if (failure) throw failure.error;
  return deleted;
}

/** Re-encrypt and persist the session mapping with the (cached) session key. */
export async function saveSessionMapping(
  bridgePath: string,
  sc: SessionCrypto,
  mapping: MappingEntry[],
  lock: SessionLock,
): Promise<void> {
  const blob = await encryptBridgeWithKey(mapping, sc.key, sc.salt, 'realistic');
  lock.assertHeld();
  await writeFileAtomic(bridgePath, blob);
}
