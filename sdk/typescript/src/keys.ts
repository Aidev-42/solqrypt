import type { AlgorithmName } from './algorithms.js';

export interface PublicKey<A extends AlgorithmName = AlgorithmName> {
  readonly algorithm: A;
  readonly bytes: Uint8Array;
}

/**
 * Opaque handle to a private key. Key bytes are intentionally not part of this
 * interface, so that a future backend can keep them in Rust-owned memory.
 */
export interface PrivateKeyHandle<A extends AlgorithmName = AlgorithmName> {
  readonly algorithm: A;
  /** Releases and wipes the key. The handle is unusable afterwards. */
  destroy(): void;
}

export interface KeyPair<A extends AlgorithmName = AlgorithmName> {
  readonly publicKey: PublicKey<A>;
  readonly privateKey: PrivateKeyHandle<A>;
}
