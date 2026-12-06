import { ALGORITHMS, type AlgorithmName } from './algorithms.js';
import { SolQryptError } from './errors.js';

export type ObjectKind =
  'publicKey' | 'privateKey' | 'expandedPrivateKey' | 'signature' | 'ciphertext' | 'sharedSecret';

/** Encoded length of an object, or `undefined` if the algorithm has no such object. */
export function expectedLength(algorithm: AlgorithmName, object: ObjectKind): number | undefined {
  const sizes: Partial<Record<ObjectKind, number>> = ALGORITHMS[algorithm].sizes;
  return sizes[object];
}

/**
 * Throws unless `bytes` has the required length. This is a precondition for
 * decoding, not proof that the encoding is valid.
 */
export function assertLength(
  algorithm: AlgorithmName,
  object: ObjectKind,
  bytes: Uint8Array,
): void {
  const expected = expectedLength(algorithm, object);
  if (expected === undefined) {
    throw new SolQryptError('UNSUPPORTED_OBJECT', `${algorithm} has no ${object}`);
  }
  if (bytes.length !== expected) {
    throw new SolQryptError(
      'INVALID_LENGTH',
      `invalid ${object} length for ${algorithm}: expected ${String(expected)} bytes, got ${String(bytes.length)}`,
    );
  }
}
