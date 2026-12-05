import type { SignatureAlgorithmName } from './algorithms.js';
import type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';

/** A digital signature scheme. The SDK ships no implementation of it. */
export interface SignatureScheme<A extends SignatureAlgorithmName = SignatureAlgorithmName> {
  readonly algorithm: A;
  generateKeyPair(): Promise<KeyPair<A>>;
  sign(
    privateKey: PrivateKeyHandle<A>,
    message: Uint8Array,
    context?: Uint8Array,
  ): Promise<Uint8Array>;
  /** Resolves if valid; rejects with `VERIFICATION_FAILED` otherwise. */
  verify(
    publicKey: PublicKey<A>,
    message: Uint8Array,
    signature: Uint8Array,
    context?: Uint8Array,
  ): Promise<void>;
}
