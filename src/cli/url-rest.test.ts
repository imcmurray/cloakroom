import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeFile, rm, mkdtemp } from 'node:fs/promises';
import { engine, generateRealistic } from '../core/index';
import { parseArgs } from './args';
import { cmdScan, hookGuard } from './commands';

let dir: string;
let counter = 0;
let savedPacks: string | undefined;

beforeEach(async () => {
  savedPacks = process.env.CLOAK_PACKS;
  delete process.env.CLOAK_PACKS;
  dir = await mkdtemp(join(tmpdir(), 'cloak-urlrest-'));
});
afterEach(async () => {
  vi.restoreAllMocks();
  delete process.env.CLOAK_PACKS;
  if (savedPacks !== undefined) process.env.CLOAK_PACKS = savedPacks;
  await rm(dir, { recursive: true, force: true });
});

async function file(text: string): Promise<string> {
  const path = join(dir, `f${counter++}.txt`);
  await writeFile(path, text);
  return path;
}

async function packFile(pack: { customTerms?: unknown[]; whitelist?: string[] }): Promise<string> {
  const path = join(dir, `pack${counter++}.json`);
  await writeFile(path, JSON.stringify(pack));
  return path;
}

const guardOutput = (text: string, pack?: string) =>
  hookGuard({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_response: { stdout: text, stderr: '' } }, pack);

async function guardRead(text: string, pack?: string) {
  return hookGuard(
    { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: await file(text) } },
    pack,
  );
}

/** The message and type list of a withheld output or a denied read. */
function report(resp: unknown): { message: string; types: string[]; count: number } {
  expect(resp).not.toBeNull();
  const h = (resp as any).hookSpecificOutput;
  const message: string = h.hookEventName === 'PostToolUse' ? h.updatedToolOutput.stdout : h.permissionDecisionReason;
  if (h.hookEventName === 'PreToolUse') expect(h.permissionDecision).toBe('deny');
  const m = /(\d+) PII\/secret value\(s\) \(([^)]*)\)/.exec(message);
  expect(m, message).not.toBeNull();
  return { message, types: m![2].split(', '), count: Number(m![1]) };
}

/** Both guard paths report `type`, and neither message holds `value`. */
async function expectReported(text: string, type: string, value?: string, pack?: string) {
  for (const resp of [await guardOutput(text, pack), await guardRead(text, pack)]) {
    const r = report(resp);
    expect(r.types).toContain(type);
    if (value) expect(r.message).not.toContain(value);
  }
}

async function expectPasses(text: string, pack?: string) {
  expect(await guardOutput(text, pack)).toBeNull();
  expect(await guardRead(text, pack)).toBeNull();
}

interface Item {
  type: string;
  count: number;
  preview: string;
  placeholder: string;
  detector: string;
  confidence: number;
}

async function scan(text: string, ...flags: string[]) {
  let stdout = '';
  const spy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => {
    stdout += String(chunk);
    return true;
  }) as typeof process.stdout.write);
  let code: number;
  try {
    code = await cmdScan(parseArgs(['scan', await file(text), '--json', ...flags]));
  } finally {
    spy.mockRestore();
  }
  const parsed = JSON.parse(stdout) as { found: number; files: Array<{ audit: Item[] }> };
  return { code, found: parsed.found, audit: parsed.files[0].audit, stdout };
}

const CASES: Array<{ url: string; type: string; value: string; term?: string }> = [
  { url: 'https://example.com/?ip=10.1.2.3', type: 'IPV4', value: '10.1.2.3' },
  { url: 'https://example.com/?ssn=528-41-7730', type: 'SSN', value: '528-41-7730' },
  { url: 'https://example.com/?u=real.person@corp.gov', type: 'EMAIL', value: 'real.person@corp.gov' },
  { url: 'https://example.com/?next=https://files.corp.io/x', type: 'URL', value: 'files.corp.io' },
  { url: 'https://app.test/x?password=Winter2026!xyz', type: 'SECRET', value: 'Winter2026!xyz' },
  { url: 'https://example.com/clients/UTB-CMS/x', type: 'CUSTOM', value: 'UTB-CMS', term: 'UTB-CMS' },
];

describe('guard: values after a reserved host', () => {
  it.each(CASES)('AC1/AC16 reports $type found after the host of $url', async ({ url, type, value, term }) => {
    const pack = term ? await packFile({ customTerms: [term] }) : undefined;
    await expectReported(url, type, value, pack);
  });
});

describe('scan: values after a reserved host', () => {
  it.each(CASES)('AC2 adds a $type item for $url beside the URL item', async ({ url, type, value, term }) => {
    const flags = term ? ['--pack', await packFile({ customTerms: [term] })] : [];
    const r = await scan(url, ...flags);
    expect(r.code).toBe(3);
    const types = r.audit.map((a) => a.type);
    expect(types).toContain('URL');
    if (type === 'URL') expect(types.filter((t) => t === 'URL')).toHaveLength(2);
    else expect(types).toContain(type);
    expect(r.audit.length).toBeGreaterThanOrEqual(2);
    expect(r.found).toBe(r.audit.length);
    // The added item is masked like the others.
    expect(r.stdout).not.toContain(value === 'files.corp.io' ? 'https://files.corp.io/x' : value);
  });

  it('gives an added item the documented fields', async () => {
    const r = await scan('https://example.com/?ip=10.1.2.3');
    const item = r.audit.find((a) => a.type === 'IPV4')!;
    expect(item).toMatchObject({ detector: 'mixed', confidence: 1, count: 1, preview: '10████.3' });
    expect(item.placeholder).not.toContain('10.1.2.3');
  });

  it('prints the added item in the text output', async () => {
    let stderr = '';
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      stderr += String(chunk);
      return true;
    }) as typeof process.stderr.write);
    const code = await cmdScan(parseArgs(['scan', await file('https://example.com/?ip=10.1.2.3')]));
    expect(code).toBe(3);
    expect(stderr).toContain('Detected 2 distinct value(s)');
    expect(stderr).toContain('IPV4');
    expect(stderr).not.toContain('10.1.2.3');
  });
});

const PLAIN = [
  'https://example.com/abcdefgh',
  'https://example.com/abcdefgh-3',
  'https://example.com/docs/page?x=1#top',
  'https://example.com:8080/x',
];

describe('URLs with nothing sensitive after the host', () => {
  it.each([...PLAIN, 'https://example.com', 'https://example.com/'])('AC3 guard passes %s', async (url) => {
    await expectPasses(url);
  });

  it.each(PLAIN)('AC4 scan gives one URL item and exit 3 for %s', async (url) => {
    const r = await scan(url);
    expect(r.code).toBe(3);
    expect(r.audit.map((a) => a.type)).toEqual(['URL']);
  });

  const decoys = Array.from({ length: 300 }, (_, i) => generateRealistic('URL', `https://real-${i}.corp.io/p`, i));

  it('AC5 passes 300 URL decoys checked one at a time', async () => {
    for (const d of decoys) {
      expect(await guardOutput(d), d).toBeNull();
      expect(await guardRead(d), d).toBeNull();
    }
  }, 30000);

  it('AC5 passes 300 URL decoys in one text', async () => {
    await expectPasses(decoys.join('\n'));
  });

  it('AC6 passes a sanitized document', async () => {
    const doc = [
      'Server https://intranet.corp.gov/reports/q3?id=7 at 10.20.30.40',
      'mirror http://files.acme.io:8443/a/b#c and 172.16.5.9',
      'contact real.person@corp.gov or jane@acme.io, SSN 528-41-7730',
      'hosts pacer.uscourts.gov and www.internal-thing.io',
    ].join('\n');
    for (let seed = 0; seed < 20; seed++) {
      const { sanitized } = engine.sanitize(doc, { seed });
      expect(sanitized).not.toContain('10.20.30.40');
      expect(sanitized).not.toContain('corp.gov');
      await expectPasses(sanitized);
    }
  });
});

describe('where the check looks', () => {
  it.each([
    'https://example.com?ip=10.1.2.3',
    'https://example.com#10.1.2.3',
    'https://example.com:8080/10.1.2.3',
    'https://example.com./?ip=10.1.2.3',
    'http://EXAMPLE.COM/?ip=10.1.2.3',
    'https://sub.example.org/?ip=10.1.2.3',
  ])('AC7 reports IPV4 for %s', async (url) => {
    await expectReported(url, 'IPV4', '10.1.2.3');
  });

  it('AC8 reports a phone number in the port position', async () => {
    await expectReported('https://example.com:5285551234/x', 'PHONE', '5285551234');
  });

  it('AC9 reports an IP at the end of a chain of nested reserved-host URLs', async () => {
    const chain = (ip: string) => `https://example.com/?a=https://app.test/?b=https://example.org/?ip=${ip}`;
    await expectReported(chain('10.1.2.3'), 'IPV4', '10.1.2.3');
    await expectPasses(chain('203.0.113.9'));
  });

  it('AC10 passes reserved-range values after the host', async () => {
    await expectPasses('https://example.com/?ip=203.0.113.9&u=alex.chen@example.org&next=https://acme.example.net/x');
  });

  it('AC11 reports a hostname in the path unless the pack whitelists it', async () => {
    const url = 'https://example.com/pacer.uscourts.gov/x';
    await expectReported(url, 'HOSTNAME', 'pacer.uscourts.gov');
    await expectPasses(url, await packFile({ whitelist: ['pacer.uscourts.gov'] }));
  });

  it('reads pack terms from $CLOAK_PACKS for the check after the host', async () => {
    const pack = await packFile({ customTerms: ['UTB-CMS'] });
    process.env.CLOAK_PACKS = pack;
    await expectReported('https://example.com/clients/UTB-CMS/x', 'CUSTOM', 'UTB-CMS');
  });

  it('AC12 counts a value seen in plain text and after the host once', async () => {
    const text = '10.1.2.3 https://example.com/?ip=10.1.2.3';
    const read = report(await guardRead(text));
    expect(read.count).toBe(1);
    expect(read.types).toEqual(['IPV4']);
    const out = report(await guardOutput(text));
    expect(out.count).toBe(1);

    const r = await scan(text);
    const ips = r.audit.filter((a) => a.type === 'IPV4');
    expect(ips).toHaveLength(1);
    expect(ips[0].count).toBe(2);
    expect(r.found).toBe(2);
  });

  it('adds up a value found after the host of two different URLs', async () => {
    const r = await scan('https://example.com/a?ip=10.1.2.3 https://example.com/b?ip=10.1.2.3');
    const ips = r.audit.filter((a) => a.type === 'IPV4');
    expect(ips).toHaveLength(1);
    expect(ips[0].count).toBe(2);
  });

  it('gives different values different placeholders in scan', async () => {
    const r = await scan('10.9.9.9 https://example.com/?ip=10.1.2.3');
    const ips = r.audit.filter((a) => a.type === 'IPV4');
    expect(ips).toHaveLength(2);
    expect(new Set(ips.map((a) => a.placeholder)).size).toBe(2);
  });

  it('AC13 does not join two URLs into one match', async () => {
    await expectPasses('<https://example.com/?password=> <https://example.com/abcdefgh>');
  });

  it('still reports the plain-text secret match across whitespace', async () => {
    await expectReported('https://example.com/?password= https://example.com/abcdefgh', 'SECRET');
  });

  it('AC14 reports a URL that follows a malformed scheme inside a path', async () => {
    await expectReported(
      'https://example.com/?x=https:/https://example.com/files.corp.io/https://files.corp.io/y',
      'URL',
      'https://files.corp.io/y',
    );
  });

  it('AC14 reports the URL left over from a doubled scheme', async () => {
    await expectReported('https://example.com/?x=https://https://example.com/?ip=10.1.2.3', 'URL', '10.1.2.3');
  });

  it('reports a secret assignment whose value is a nested reserved-host URL', async () => {
    await expectReported('https://example.com/?password=https://app.test/abcdefgh', 'SECRET');
  });

  it('does not decode percent-encoded text', async () => {
    // The raw text `40corp.gov` still reads as a host name; the address is never decoded.
    const r = report(await guardOutput('https://example.com/?u=real.person%40corp.gov'));
    expect(r.types).not.toContain('EMAIL');
  });

  it('leaves a URL with userinfo or a non-reserved host as one URL value', async () => {
    for (const url of ['https://user@example.com/?ip=10.1.2.3', 'https://files.corp.io/?ip=10.1.2.3']) {
      const r = await scan(url);
      expect(r.audit.filter((a) => a.type === 'IPV4'), url).toHaveLength(0);
    }
    await expectReported('https://files.corp.io/?ip=10.1.2.3', 'URL', 'files.corp.io');
  });

  it('applies --types to the check after the host', async () => {
    const r = await scan('https://example.com/?ip=10.1.2.3&ssn=528-41-7730', '--types', 'URL,SSN');
    expect(r.audit.map((a) => a.type).sort()).toEqual(['SSN', 'URL']);
  });

  it('applies --min-confidence to the check after the host', async () => {
    const r = await scan('https://example.com/?ip=10.1.2.3', '--min-confidence', '1.01');
    expect(r.audit).toHaveLength(0);
    expect(r.code).toBe(0);
  });

  it('makes a second engine call only when there is a reserved-host URL', async () => {
    const spy = vi.spyOn(engine, 'sanitize');
    // A Read checks one string, so the calls count per text.
    for (const text of ['', 'nothing here', 'connect 10.1.2.3', 'https://files.corp.io/x']) {
      spy.mockClear();
      await guardRead(text);
      expect(spy, text).toHaveBeenCalledTimes(1);
    }
    spy.mockClear();
    await guardRead('https://example.com/a https://example.com/b https://app.test/c');
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it('fails closed when the check after the host throws', async () => {
    const real = engine.sanitize.bind(engine);
    let calls = 0;
    vi.spyOn(engine, 'sanitize').mockImplementation((text, opts) => {
      if (++calls > 1) throw new Error('boom 10.1.2.3');
      return real(text, opts);
    });
    const resp = await guardOutput('https://example.com/?ip=10.1.2.3');
    expect(resp).not.toBeNull();
    expect(JSON.stringify(resp)).toContain('internal error');
    expect(JSON.stringify(resp)).not.toContain('10.1.2.3');
  });
});

describe('AC15 speed', () => {
  async function timedReport(text: string, pack?: string) {
    for (const run of [() => guardOutput(text, pack), () => guardRead(text, pack)]) {
      const started = performance.now();
      const resp = await run();
      const elapsed = performance.now() - started;
      expect(report(resp).types).toContain('IPV4');
      expect(elapsed).toBeLessThan(5000);
    }
  }
  const lines = Array.from({ length: 20000 }, (_, i) =>
    i === 19999 ? `https://example.com/p${i}?ip=10.1.2.3` : `https://example.com/p${i}`,
  ).join('\n');

  it('handles a chain of 20,000 nested URLs', async () => {
    await timedReport('https://example.com/?a='.repeat(20000) + '10.1.2.3');
  }, 60000);

  it('handles 20,000 distinct URLs', async () => {
    await timedReport(lines);
  }, 60000);

  it('handles 20,000 distinct URLs with a pack of 200 terms', async () => {
    const pack = await packFile({ customTerms: Array.from({ length: 200 }, (_, i) => `Fictional Term ${i}`) });
    await timedReport(lines, pack);
  }, 60000);
});
