import type { AlgorithmName } from './algorithms.js';

export interface PublicKey<A extends AlgorithmName = AlgorithmName> {
  readonly algorithm: A;
  readonly bytes: Uint8Array;
}

/**
 * Opaque handle to a private key held in memory owned by the Rust core. The key
 * bytes are not part of this interface and cannot be read through it.
 *
 * A handle is tied to the backend that created it; using it with another backend
 * fails with `FOREIGN_HANDLE`. Persist a key with `Keystore.seal`.
 */
export interface PrivateKeyHandle<A extends AlgorithmName = AlgorithmName> {
  readonly algorithm: A;
  /** Whether {@link PrivateKeyHandle.destroy} has been called. */
  readonly isDestroyed: boolean;
  /**
   * Wipes and releases the key. Calling it again has no effect. Every later
   * operation with the handle fails with `HANDLE_DESTROYED`.
   *
   * JavaScript offers no deterministic cleanup, so call this explicitly: relying
   * on garbage collection leaves the key in memory for an unbounded time.
   */
  destroy(): void;
}

export interface KeyPair<A extends AlgorithmName = AlgorithmName> {
  readonly publicKey: PublicKey<A>;
  readonly privateKey: PrivateKeyHandle<A>;
}
