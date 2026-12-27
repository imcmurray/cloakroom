import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';

// The release version is written out in several places by hand. package.json is
// the reference; everything else has to agree with it.

const read = (path: string): string =>
  readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');

const version: string = JSON.parse(read('package.json')).version;

describe('version consistency', () => {
  it('package.json has a version', () => {
    expect(version).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('both root versions in package-lock.json match', () => {
    const lock = JSON.parse(read('package-lock.json'));
    expect(lock.version).toBe(version);
    expect(lock.packages[''].version).toBe(version);
  });

  // Read as text: importing the file would start the CLI.
  it('the VERSION constant of the CLI matches', () => {
    const found = read('src/cli/index.ts').match(/^const VERSION = '([^']*)';/m);
    expect(found?.[1]).toBe(version);
  });

  // release.yml takes the notes from the section that starts with this prefix.
  it('CHANGELOG.md has exactly one non-empty, dated section for it', () => {
    const lines = read('CHANGELOG.md').split(/\r?\n/);
    const prefix = `## [${version}]`;
    const headings = lines.filter((line) => line.startsWith(prefix));
    expect(headings).toHaveLength(1);
    expect(headings[0].slice(prefix.length)).toMatch(/^ — \d{4}-\d{2}-\d{2}$/);

    const rest = lines.slice(lines.indexOf(headings[0]) + 1);
    const end = rest.findIndex((line) => line.startsWith('## ['));
    const body = end === -1 ? rest : rest.slice(0, end);
    expect(body.join('\n').trim()).not.toBe('');
  });
});
