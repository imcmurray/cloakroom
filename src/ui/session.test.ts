import { describe, it, expect } from 'vitest';
import {
  SESSION_KEY, newSessionKey, saveSession, peekSession, unlockSession, forgetSession,
  isWorthSaving, type SessionPayload, type StorageLike,
} from './session';
import { engine } from '../core/engine';
import { keepPresent, recordIssued, resanitizeOptions } from './review';

function memStorage(): StorageLike & { map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => void map.set(k, v),
    removeItem: (k) => void map.delete(k),
  };
}

const PAYLOAD: SessionPayload = {
  v: 1,
  mode: 'realistic',
  terms: 'Judge Kwan | PERSON',
  whitelist: '127.0.0.1',
  activeIndex: 1,
  docs: [
    {
      original: 'login from 10.1.2.3', aiResponse: '', result: {
        sanitized: 'login from 192.0.2.7',
        mapping: [{ type: 'IPV4', original: '10.1.2.3', placeholder: '192.0.2.7', count: 1 }],
        audit: [],
      }, outboundOpen: true, inboundOpen: false, imported: false,
    },
    { original: 'second doc', aiResponse: 'a reply', result: null, outboundOpen: true, inboundOpen: true, imported: false },
  ],
};

describe('encrypted session restore', () => {
  it('round-trips: save → peek → unlock with the right passphrase', async () => {
    const storage = memStorage();
    const kp = await newSessionKey('open sesame');
    await saveSession(storage, kp, PAYLOAD);

    const peek = peekSession(storage);
    expect(peek).toMatchObject({ state: 'present', tabCount: 2 });

    const { payload, kp: kp2 } = await unlockSession(storage, 'open sesame');
    expect(payload).toEqual(PAYLOAD);
    // the re-derived key keeps working for subsequent saves
    await saveSession(storage, kp2, { ...PAYLOAD, terms: 'changed' });
    expect((await unlockSession(storage, 'open sesame')).payload.terms).toBe('changed');
  });

  it('secrets are NOT in localStorage plaintext; only savedAt/tabCount are', async () => {
    const storage = memStorage();
    await saveSession(storage, await newSessionKey('pw'), PAYLOAD);
    const raw = storage.map.get(SESSION_KEY)!;
    expect(raw).not.toContain('10.1.2.3');
    expect(raw).not.toContain('Judge Kwan');
    const stored = JSON.parse(raw);
    expect(Object.keys(stored).sort()).toEqual(['blob', 'savedAt', 'tabCount', 'v']);
  });

  it('wrong passphrase throws (GCM auth), session stays intact', async () => {
    const storage = memStorage();
    await saveSession(storage, await newSessionKey('right'), PAYLOAD);
    await expect(unlockSession(storage, 'wrong')).rejects.toThrow();
    expect(peekSession(storage).state).toBe('present');
  });

  it('expires after the TTL and deletes on sight; forget() is immediate', async () => {
    const storage = memStorage();
    await saveSession(storage, await newSessionKey('pw'), PAYLOAD);
    const eightDays = new Date(Date.now() + 8 * 86_400_000);
    expect(peekSession(storage, eightDays).state).toBe('expired');
    expect(storage.map.has(SESSION_KEY)).toBe(false); // deleted on sight

    await saveSession(storage, await newSessionKey('pw'), PAYLOAD);
    forgetSession(storage);
    expect(peekSession(storage).state).toBe('none');
  });

  it('unreadable stored data is discarded, not fatal', () => {
    const storage = memStorage();
    storage.setItem(SESSION_KEY, '{corrupt');
    expect(peekSession(storage).state).toBe('none');
    expect(storage.map.has(SESSION_KEY)).toBe(false);
  });

  it('keeps the issued list across save and unlock, and continuing from it stays consistent', async () => {
    const first = keepPresent(
      engine.sanitize('from 10.1.2.3 to 10.9.9.9', { ...resanitizeOptions([], 'token', []) }),
    );
    const issued = [
      ...recordIssued([], first.mapping, 'token'),
      { type: 'EMAIL' as const, original: 'a@corp.com', placeholder: '«EMAIL_1»', count: 0 },
    ];
    const payload: SessionPayload = { ...PAYLOAD, docs: [{ ...PAYLOAD.docs[0], issued }] };
    const storage = memStorage();
    await saveSession(storage, await newSessionKey('pw'), payload);
    expect(storage.map.get(SESSION_KEY)).not.toContain('10.9.9.9');
    const { payload: back } = await unlockSession(storage, 'pw');
    expect(back).toEqual(payload);

    const restored = back.docs[0].issued!;
    const next = keepPresent(
      engine.sanitize('to 10.9.9.9 via 10.7.7.7', { ...resanitizeOptions(restored, 'token', []) }),
    );
    expect(next.sanitized).toBe('to «IPV4_2» via «IPV4_3»');
    const all = recordIssued(restored, next.mapping, 'token');
    expect(new Set(all.map((e) => e.placeholder)).size).toBe(all.length);
    expect(engine.desanitize(first.sanitized, all)).toBe('from 10.1.2.3 to 10.9.9.9');
  });

  it('isWorthSaving counts a document that only has issued placeholders', () => {
    const empty = { original: '', aiResponse: '', result: null, outboundOpen: true, inboundOpen: false, imported: false };
    const entry = { type: 'IPV4' as const, original: '10.1.2.3', placeholder: '192.0.2.7', count: 0 };
    const only = (issued: typeof entry[]) => ({ ...PAYLOAD, terms: '', whitelist: '', docs: [{ ...empty, issued }] });
    expect(isWorthSaving(only([entry]))).toBe(true);
    expect(isWorthSaving(only([]))).toBe(false);
  });

  it('isWorthSaving rejects an all-empty workspace', () => {
    expect(isWorthSaving({ ...PAYLOAD, docs: [{ original: ' ', aiResponse: '', result: null, outboundOpen: true, inboundOpen: false, imported: false }] })).toBe(false);
    expect(isWorthSaving(PAYLOAD)).toBe(true);
  });
});
