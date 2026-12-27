import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { cp, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { isBuiltin } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Offline checks on what the dependency set may look like and on what the CLI
// build script produces with it. No exact versions are pinned here.

const root = fileURLToPath(new URL('../../', import.meta.url));
const json = (path: string): any => JSON.parse(readFileSync(join(root, path), 'utf8'));

const pkg = json('package.json');
const lock = json('package-lock.json');
const entries = Object.entries<any>(lock.packages).filter(([path]) => path !== '');

describe('dependencies', () => {
  it('package.json declares no runtime, optional or peer dependencies', () => {
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
      expect(pkg).not.toHaveProperty(field);
      expect(lock.packages['']).not.toHaveProperty(field);
    }
  });

  it('every locked package is for development or optional', () => {
    expect(entries.length).toBeGreaterThan(0);
    const runtime = entries.filter(([, e]) => !(e.dev || e.devOptional || e.optional));
    expect(runtime.map(([path]) => path)).toEqual([]);
  });

  it('every locked package comes from the public npm registry', () => {
    const elsewhere = entries.filter(
      ([, e]) => !String(e.resolved).startsWith('https://registry.npmjs.org/'),
    );
    expect(elsewhere.map(([path]) => path)).toEqual([]);
  });
});

describe('CLI bundle from scripts/build-cli.mjs', () => {
  // The script's paths are relative, so it runs on a copy of the sources and
  // leaves the repository's dist-cli/ alone.
  let dir: string;
  let bundle: string;

  const node = (...args: string[]) =>
    spawnSync(process.execPath, args, { cwd: dir, encoding: 'utf8', timeout: 45000 });

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'cloak-dist-'));
    await cp(join(root, 'src'), join(dir, 'src'), { recursive: true });
    await cp(join(root, 'package.json'), join(dir, 'package.json'));
    const built = node(join(root, 'scripts/build-cli.mjs'));
    expect(built.status, built.stderr).toBe(0);
    bundle = readFileSync(join(dir, 'dist-cli/cloak.mjs'), 'utf8');
  }, 60000);

  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('starts with the Node shebang', () => {
    expect(bundle.split('\n')[0]).toBe('#!/usr/bin/env node');
  });

  it('imports only Node built-in modules', () => {
    const imported = [
      ...bundle.matchAll(/^(?:import|export)\b[^'"\n]*?(?:from\s*)?["']([^"']+)["'];/gm),
      ...bundle.matchAll(/^} from ["']([^"']+)["'];/gm),
      ...bundle.matchAll(/\b(?:import|__require|require)\(\s*["']([^"'\n]+)["']\s*\)/g),
    ].map((m) => m[1]);
    expect(imported.length).toBeGreaterThan(0);
    expect(imported.filter((name) => !isBuiltin(name))).toEqual([]);
  });

  it('reports the package version', () => {
    const run = node('dist-cli/cloak.mjs', '--version');
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(pkg.version);
  }, 60000);

  it('scan exits 3 on a file with secrets', async () => {
    await writeFile(join(dir, 'smoke.txt'), 'connect 10.0.0.1 as a@b.com\n');
    const run = node('dist-cli/cloak.mjs', 'scan', 'smoke.txt');
    expect(run.status, run.stderr).toBe(3);
  }, 60000);
});
