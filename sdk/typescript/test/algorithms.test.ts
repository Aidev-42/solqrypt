import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { ALGORITHMS, expectedLength, parseAlgorithmName, type ObjectKind } from '../src/index.js';

const OBJECTS: readonly ObjectKind[] = [
  'publicKey',
  'privateKey',
  'signature',
  'ciphertext',
  'sharedSecret',
  'expandedPrivateKey',
];

const fixture = readFileSync(
  new URL('../../../tests/fixtures/algorithms.tsv', import.meta.url),
  'utf8',
)
  .split('\n')
  .filter((line) => line !== '' && !line.startsWith('#'));

describe('algorithm registry', () => {
  it('matches the fixture shared with the Rust core', () => {
    const actual = Object.entries(ALGORITHMS).map(([name, info]) => {
      const sizes = OBJECTS.map((object) =>
        String(expectedLength(parseAlgorithmName(name), object) ?? '-'),
      );
      return [name, info.kind, info.standard, ...sizes].join('\t');
    });
    expect(actual).toEqual(fixture);
  });

  it.each(['', 'ml-dsa-65', 'ML-DSA-65 ', 'Ed25519', 'toString', '__proto__'])(
    'rejects %j',
    (name) => {
      expect(() => parseAlgorithmName(name)).toThrow(
        expect.objectContaining({ code: 'UNKNOWN_ALGORITHM' }),
      );
    },
  );

  it('cannot be mutated at runtime', () => {
    expect(Object.isFrozen(ALGORITHMS)).toBe(true);
    expect(Object.isFrozen(ALGORITHMS['ML-DSA-65'].sizes)).toBe(true);
  });
});
