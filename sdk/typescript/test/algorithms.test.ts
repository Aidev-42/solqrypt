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
  // The checkout may use CRLF line endings (for example on Windows).
  .split(/\r?\n/)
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

  it('lists the 14 algorithms in the order of the fixture', () => {
    expect(Object.keys(ALGORITHMS)).toEqual(fixture.map((line) => line.split('\t')[0]));
  });

  it.each(fixture.filter((line) => line.split('\t')[2] === 'FIPS 205'))(
    'defines the FIPS 205 row %j consistently',
    (line) => {
      const [name = '', kind, standard, publicKey, privateKey, signature] = line.split('\t');
      const info = ALGORITHMS[parseAlgorithmName(name)];
      expect(info.kind).toBe(kind);
      expect(info.standard).toBe(standard);
      expect(info.sizes.publicKey).toBe(Number(publicKey));
      expect(info.sizes.privateKey).toBe(Number(privateKey));
      expect(info.sizes).toHaveProperty('signature', Number(signature));
    },
  );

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
