/**
 * Regression tests for the package layout: the entry points, the runtime export
 * list of the root module, and the rule that only the Node.js entry may import
 * Node.js built-ins.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { ALGORITHMS } from '../src/index.js';
import { IMPLEMENTED_ALGORITHMS } from '../src/capabilities.js';
import { SOLQRYPT_ERROR_CODES } from '../src/errors.js';

const SOURCE = new URL('../src/', import.meta.url);
const sources = readdirSync(SOURCE).filter((name) => name.endsWith('.ts'));

describe('package surface', () => {
  it('declares the root, node and wasm entry points and the WebAssembly artifact subpaths', () => {
    const manifest = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
    ) as { exports: Record<string, unknown> };
    expect(Object.keys(manifest.exports)).toEqual([
      '.',
      './node',
      './wasm',
      './wasm/glue',
      './wasm/module',
      './package.json',
    ]);
  });

  it('keeps Node.js built-ins out of every module except the Node.js entry and its environment', () => {
    // Milestone M4.2.1b phase 3 moved the Node.js wiring of the verified loader into
    // native/node-environment.ts, which only node.ts imports. Every other module, including
    // everything else under native/, stays free of Node.js built-ins.
    const allowed = ['node.ts', 'native/node-environment.ts'];
    const all = readdirSync(SOURCE, { recursive: true })
      .map((name) => String(name).replaceAll('\\', '/'))
      .filter((name) => name.endsWith('.ts'));
    expect(all).toEqual(expect.arrayContaining(['native/verified-load.ts', ...sources]));
    for (const name of all) {
      const code = readFileSync(new URL(name, SOURCE), 'utf8');
      const importsBuiltin = /from\s+'node:/.test(code);
      expect(importsBuiltin, name).toBe(name === 'native/node-environment.ts');
      const importsEnvironment =
        /from\s+'\.\/native\/node-environment\.js'|from\s+'\.\/node-environment\.js'/.test(code);
      expect(importsEnvironment, name).toBe(name === 'node.ts');
      if (!allowed.includes(name)) {
        expect(/require\(|process\.dlopen/.test(code), name).toBe(false);
      }
    }
  });

  it('does not import the runtime entry points from the root module', () => {
    const code = readFileSync(new URL('index.ts', SOURCE), 'utf8');
    expect(/from\s+'\.\/(node|wasm|runtime-backend)\.js'/.test(code)).toBe(false);
  });

  it('only implements algorithms that the SDK knows', () => {
    const known: readonly string[] = Object.keys(ALGORITHMS);
    for (const algorithm of IMPLEMENTED_ALGORITHMS) {
      expect(known).toContain(algorithm);
    }
    expect([...IMPLEMENTED_ALGORITHMS].sort()).toEqual([...known].sort());
    expect(IMPLEMENTED_ALGORITHMS).toHaveLength(14);
    expect(known.filter((name) => name.startsWith('SLH-DSA-'))).toHaveLength(12);
  });

  it('keeps the error codes unique', () => {
    expect(new Set(SOLQRYPT_ERROR_CODES).size).toBe(SOLQRYPT_ERROR_CODES.length);
  });
});
