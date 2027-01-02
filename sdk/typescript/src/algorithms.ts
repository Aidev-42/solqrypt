/**
 * Algorithm identification. Mirrors `solqrypt-core`; both are checked against
 * `tests/fixtures/algorithms.tsv`. Listing an algorithm does not implement it.
 */

import { SolQryptError } from './errors.js';

export type Standard = 'FIPS 203' | 'FIPS 204' | 'FIPS 205';

export interface SignatureAlgorithmInfo {
  readonly kind: 'signature';
  readonly standard: Standard;
  readonly sizes: {
    readonly publicKey: number;
    readonly privateKey: number;
    readonly signature: number;
  };
}

export interface KemAlgorithmInfo {
  readonly kind: 'kem';
  readonly standard: Standard;
  readonly sizes: {
    readonly publicKey: number;
    /** Canonical private key: the 64-byte seed `d || z`. The only form exported or stored. */
    readonly privateKey: number;
    /**
     * Expanded decapsulation key defined by FIPS 203. Informational: SolQrypt
     * neither exports nor imports this form.
     */
    readonly expandedPrivateKey: number;
    readonly ciphertext: number;
    readonly sharedSecret: number;
  };
}

export type AlgorithmInfo = SignatureAlgorithmInfo | KemAlgorithmInfo;

function signature(
  standard: Standard,
  publicKey: number,
  privateKey: number,
  signatureLength: number,
): SignatureAlgorithmInfo {
  const sizes = Object.freeze({ publicKey, privateKey, signature: signatureLength });
  return Object.freeze({ kind: 'signature', standard, sizes });
}

function kem(
  standard: Standard,
  publicKey: number,
  privateKey: number,
  expandedPrivateKey: number,
  ciphertext: number,
  sharedSecret: number,
): KemAlgorithmInfo {
  const sizes = Object.freeze({
    publicKey,
    privateKey,
    expandedPrivateKey,
    ciphertext,
    sharedSecret,
  });
  return Object.freeze({ kind: 'kem', standard, sizes });
}

export const ALGORITHMS = Object.freeze({
  'ML-DSA-65': signature('FIPS 204', 1952, 4032, 3309),
  'ML-DSA-44': signature('FIPS 204', 1312, 2560, 2420),
  'SLH-DSA-SHA2-128s': signature('FIPS 205', 32, 64, 7856),
  'SLH-DSA-SHAKE-128s': signature('FIPS 205', 32, 64, 7856),
  'SLH-DSA-SHA2-128f': signature('FIPS 205', 32, 64, 17088),
  'SLH-DSA-SHAKE-128f': signature('FIPS 205', 32, 64, 17088),
  'SLH-DSA-SHA2-192s': signature('FIPS 205', 48, 96, 16224),
  'SLH-DSA-SHAKE-192s': signature('FIPS 205', 48, 96, 16224),
  'SLH-DSA-SHA2-192f': signature('FIPS 205', 48, 96, 35664),
  'SLH-DSA-SHAKE-192f': signature('FIPS 205', 48, 96, 35664),
  'SLH-DSA-SHA2-256s': signature('FIPS 205', 64, 128, 29792),
  'SLH-DSA-SHAKE-256s': signature('FIPS 205', 64, 128, 29792),
  'SLH-DSA-SHA2-256f': signature('FIPS 205', 64, 128, 49856),
  'SLH-DSA-SHAKE-256f': signature('FIPS 205', 64, 128, 49856),
  'ML-KEM-768': kem('FIPS 203', 1184, 64, 2400, 1088, 32),
});

export type AlgorithmName = keyof typeof ALGORITHMS;

type NamesOfKind<K extends AlgorithmInfo['kind']> = {
  [N in AlgorithmName]: (typeof ALGORITHMS)[N]['kind'] extends K ? N : never;
}[AlgorithmName];

export type SignatureAlgorithmName = NamesOfKind<'signature'>;
export type KemAlgorithmName = NamesOfKind<'kem'>;

/** Exact, case-sensitive membership test. */
export function isAlgorithmName(name: string): name is AlgorithmName {
  return Object.hasOwn(ALGORITHMS, name);
}

/** Returns `name` typed as an {@link AlgorithmName}, or throws. */
export function parseAlgorithmName(name: string): AlgorithmName {
  if (!isAlgorithmName(name)) {
    throw new SolQryptError('UNKNOWN_ALGORITHM', 'unknown algorithm');
  }
  return name;
}
