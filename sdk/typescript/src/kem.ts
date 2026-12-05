import type { KemAlgorithmName } from './algorithms.js';
import type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';

export interface Encapsulation {
  readonly ciphertext: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

/** A key-encapsulation mechanism. The SDK ships no implementation of it. */
export interface KeyEncapsulation<A extends KemAlgorithmName = KemAlgorithmName> {
  readonly algorithm: A;
  generateKeyPair(): Promise<KeyPair<A>>;
  encapsulate(publicKey: PublicKey<A>): Promise<Encapsulation>;
  decapsulate(privateKey: PrivateKeyHandle<A>, ciphertext: Uint8Array): Promise<Uint8Array>;
}
