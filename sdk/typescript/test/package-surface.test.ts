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
  it('declares the root, node and wasm entry points', () => {
    const manifest = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
    ) as { exports: Record<string, unknown> };
    expect(Object.keys(manifest.exports)).toEqual(['.', './node', './wasm', './package.json']);
  });

  it('keeps Node.js built-ins out of every module except node.ts', () => {
    for (const name of sources) {
      const code = readFileSync(new URL(name, SOURCE), 'utf8');
      const importsBuiltin = /from\s+'node:/.test(code);
      expect(importsBuiltin, name).toBe(name === 'node.ts');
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
