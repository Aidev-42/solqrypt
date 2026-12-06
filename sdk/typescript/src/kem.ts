import type { KemAlgorithmName } from './algorithms.js';
import type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';

/**
 * A KEM shared secret held in memory owned by the Rust core.
 *
 * Reading the bytes is an explicit step. **Every call to {@link SharedSecret.expose}
 * creates an additional copy in JavaScript memory.** `destroy()` zeroes the copies
 * that `expose()` handed out and are still reachable, and wipes the Rust-side
 * secret, but complete erasure cannot be guaranteed: the JavaScript engine may have
 * moved or duplicated the bytes (garbage collection, JIT), and in WebAssembly the
 * linear memory is never returned to the host. Never log or persist the bytes.
 */
export interface SharedSecret<A extends KemAlgorithmName = KemAlgorithmName> {
  readonly algorithm: A;
  /** Whether {@link SharedSecret.destroy} has been called. */
  readonly isDestroyed: boolean;
  /**
   * Returns a new copy of the secret bytes. Throws `HANDLE_DESTROYED` after
   * {@link SharedSecret.destroy}.
   */
  expose(): Uint8Array;
  /** Wipes the secret and the copies returned by `expose()`. Safe to call again. */
  destroy(): void;
}

export interface Encapsulation<A extends KemAlgorithmName = KemAlgorithmName> {
  readonly ciphertext: Uint8Array;
  readonly sharedSecret: SharedSecret<A>;
}

/** A key-encapsulation mechanism, backed by the Rust core. */
export interface KeyEncapsulation<A extends KemAlgorithmName = KemAlgorithmName> {
  readonly algorithm: A;
  generateKeyPair(): Promise<KeyPair<A>>;
  encapsulate(publicKey: PublicKey<A>): Promise<Encapsulation<A>>;
  /**
   * ML-KEM uses implicit rejection: a modified ciphertext of the correct length
   * does not fail but yields an unrelated secret. Only malformed input (wrong
   * length, destroyed key) is reported as an error.
   */
  decapsulate(privateKey: PrivateKeyHandle<A>, ciphertext: Uint8Array): Promise<SharedSecret<A>>;
}
