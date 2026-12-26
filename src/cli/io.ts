// Node I/O helpers for the CLI: stdin slurp, hidden passphrase prompt, and the
// bridge-file read/write. Deliberately Node-only — kept out of src/core so the
// core stays environment-agnostic.

import { readFile, rename, writeFile } from 'node:fs/promises';
import { threadId } from 'node:worker_threads';
import { createInterface } from 'node:readline';
import { decodeInput, refusalReason } from './decode';

async function readStdinBytes(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

/** Read all of stdin as UTF-8. */
export async function readStdin(): Promise<string> {
  return (await readStdinBytes()).toString('utf8');
}

/**
 * Resolve the input text: a file path, '-' / undefined for stdin. UTF-8 and
 * UTF-16 are decoded; a PDF or anything unreadable as text is a CliError.
 */
export async function readInput(input?: string): Promise<string> {
  const path = input === '-' ? undefined : input;
  const bytes = path === undefined ? await readStdinBytes() : await readFile(path);
  const decoded = decodeInput(bytes, path);
  if (decoded.kind !== 'text') throw new CliError(refusalReason(decoded.kind, path ?? 'stdin'));
  return decoded.text;
}

/**
 * Resolve the passphrase used to encrypt/decrypt a bridge file.
 * Priority: $CLOAK_PASS (for non-interactive pipelines) → hidden TTY prompt.
 * Never accepted as a CLI flag, to keep it out of shell history and `ps`.
 */
export async function resolvePassphrase(purpose: 'encrypt' | 'decrypt'): Promise<string> {
  const fromEnv = process.env.CLOAK_PASS;
  if (fromEnv && fromEnv.length > 0) return fromEnv;

  if (!process.stdin.isTTY) {
    throw new CliError(
      'A bridge passphrase is required but no TTY is available. ' +
        'Set $CLOAK_PASS for non-interactive use.',
    );
  }
  const verb = purpose === 'encrypt' ? 'Create' : 'Enter';
  return promptHidden(`${verb} bridge passphrase: `);
}

/** Prompt on the TTY without echoing keystrokes. */
function promptHidden(prompt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    // Mute echo: overwrite readline's output writer while the prompt is active.
    const origWrite = (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput;
    (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = function (s: string) {
      if (s.includes(prompt)) origWrite.call(rl, s);
      // swallow the echoed characters
    };
    rl.question(prompt, (answer) => {
      rl.close();
      process.stderr.write('\n');
      resolve(answer);
    });
    rl.on('error', reject);
  });
}

/** Read a bridge file's raw encrypted blob from disk. */
export async function readBridge(path: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch {
    throw new CliError(`Cannot read bridge file: ${path}`);
  }
}

/**
 * Write a 0600 file via a temp file + rename. A hook worker terminated at its
 * deadline mid-write must never leave a truncated session bridge (every later
 * hook would then fail closed and the mapping would be lost), and rename also
 * gives an existing file 0600 — writeFile's mode only applies on creation.
 */
export async function writeFileAtomic(path: string, data: string): Promise<void> {
  const tmp = `${path}.${process.pid}-${threadId}.tmp`;
  await writeFile(tmp, data, { encoding: 'utf8', mode: 0o600 });
  await rename(tmp, path);
}

/** Write a bridge file's encrypted blob to disk. */
export async function writeBridge(path: string, blob: string): Promise<void> {
  await writeFileAtomic(path, blob);
}

/** A user-facing error whose message is printed without a stack trace. */
export class CliError extends Error {}

export function out(s: string): void {
  process.stdout.write(s);
}
export function err(s: string): void {
  process.stderr.write(s + '\n');
}
