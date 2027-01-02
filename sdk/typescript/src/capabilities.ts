import { ALGORITHMS, type AlgorithmName } from './algorithms.js';
import type { SolQryptErrorCode } from './errors.js';

/** Which implementation a backend runs on. */
export type RuntimeKind = 'node-native' | 'wasm';

/**
 * What a backend can do for one algorithm, from least to most specific.
 *
 * `known` contains `implemented`, which contains `available`, which contains `runtimeSupported`. Only the last level
 * says anything about the machine the code is running on.
 */
export interface AlgorithmCapability {
  readonly algorithm: AlgorithmName;
  /** The algorithm is in the SolQrypt registry. Always true for listed entries. */
  readonly known: true;
  /** A cryptographic backend for it exists in this version of SolQrypt. */
  readonly implemented: boolean;
  /** That backend is linked into the artifact that was loaded (addon or module). */
  readonly available: boolean;
  /**
   * A real round trip (key generation, sign/verify or encapsulate/decapsulate) ran
   * successfully in this runtime, which also proves a secure source of randomness.
   */
  readonly runtimeSupported: boolean;
  /** Why `runtimeSupported` is false, when the artifact is linked but the check failed. */
  readonly unsupportedReason?: SolQryptErrorCode;
}

/**
 * Algorithms with a cryptographic backend in this version: all 15 registry entries
 * (ML-DSA-65, ML-DSA-44, ML-KEM-768 and the 12 SLH-DSA variants). Implementation support is not
 * a FIPS validation or certification. It must equal what the Rust workspace links; a
 * test compares it with the loaded artifact.
 */
export const IMPLEMENTED_ALGORITHMS: readonly AlgorithmName[] = Object.freeze(
  Object.keys(ALGORITHMS) as AlgorithmName[],
);
