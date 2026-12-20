/**
 * The guard against a missing or stale `dist/` for tests that run the compiled SDK
 * (test/helpers/compiled-sdk.ts). Runs on every platform; it does not need a build.
 */
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { compiledSdkProblems } from './helpers/compiled-sdk.js';

let root = '';

function layout(): { src: string; dist: string } {
  root = mkdtempSync(join(tmpdir(), 'solqrypt-compiled-'));
  const src = join(root, 'src');
  const dist = join(root, 'dist');
  mkdirSync(join(src, 'native'), { recursive: true });
  mkdirSync(join(dist, 'native'), { recursive: true });
  const old = new Date('2026-01-01T00:00:00Z');
  const recent = new Date('2026-01-02T00:00:00Z');
  for (const name of ['node.ts', 'native/verified-load.ts']) {
    writeFileSync(join(src, name), 'source');
    utimesSync(join(src, name), old, old);
    const compiled = join(dist, name.replace(/\.ts$/, '.js'));
    writeFileSync(compiled, 'compiled');
    utimesSync(compiled, recent, recent);
  }
  writeFileSync(join(src, 'types.d.ts'), 'declarations only');
  return { src, dist };
}

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('compiledSdkProblems', () => {
  it('accepts a build that is newer than every source (declaration files need no output)', () => {
    const { src, dist } = layout();
    expect(compiledSdkProblems(src, dist)).toEqual([]);
  });

  it('reports a missing dist directory', () => {
    const { src } = layout();
    expect(compiledSdkProblems(src, join(root, 'absent'))).toEqual([
      `${join(root, 'absent')} does not exist`,
    ]);
  });

  it('reports a source file without compiled output, also in a subdirectory', () => {
    const { src, dist } = layout();
    rmSync(join(dist, 'native', 'verified-load.js'));
    expect(compiledSdkProblems(src, dist)).toEqual([
      `${join('native', 'verified-load.js')} is missing`,
    ]);
  });

  it('reports compiled output that is older than its source (a source changed after the build)', () => {
    const { src, dist } = layout();
    const later = new Date('2026-01-03T00:00:00Z');
    utimesSync(join(src, 'node.ts'), later, later);
    expect(compiledSdkProblems(src, dist)).toEqual(['node.js is older than its source']);
  });
});
