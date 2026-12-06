/**
 * Shape of the Node.js native addon (`packages/node`). Handwritten, because the
 * addon is built without the napi-rs CLI that would generate declarations.
 *
 * Every failure is thrown as an `Error` whose message starts with a stable code
 * and a colon (for example `VERIFICATION_FAILED: ...`); the SDK converts these
 * into `SolQryptError`. This file is internal and not part of the public API.
 */

export interface NativeSharedSecret {
  readonly isDestroyed: boolean;
  /** Returns a copy of the secret bytes that Rust can no longer wipe. */
  expose(): Uint8Array;
  destroy(): void;
}

export interface NativePrivateKey {
  readonly algorithm: string;
  readonly isDestroyed: boolean;
  destroy(): void;
  sign(message: Uint8Array, context: Uint8Array): Uint8Array;
  decapsulate(ciphertext: Uint8Array): NativeSharedSecret;
  /** Runs Argon2id on a worker thread. */
  seal(password: Uint8Array): Promise<Uint8Array>;
}

export interface NativeKeyPair {
  readonly publicKey: Uint8Array;
  /** Moves the private key out; it can be taken only once. */
  takePrivateKey(): NativePrivateKey;
}

export interface NativeEncapsulation {
  readonly ciphertext: Uint8Array;
  /** Moves the shared secret out; it can be taken only once. */
  takeSharedSecret(): NativeSharedSecret;
}

export interface NativeCapability {
  readonly algorithm: string;
  readonly linked: boolean;
}

export interface NativeAddon {
  capabilities(): NativeCapability[];
  selfTest(algorithm: string): void;
  generateKeyPair(algorithm: string): NativeKeyPair;
  verify(
    algorithm: string,
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context: Uint8Array,
  ): void;
  encapsulate(algorithm: string, publicKey: Uint8Array): NativeEncapsulation;
  /** Runs Argon2id on a worker thread. */
  openPrivateKey(encrypted: Uint8Array, password: Uint8Array): Promise<NativePrivateKey>;
  peekKeystoreAlgorithm(encrypted: Uint8Array): string;
  nativeVersion(): string;
}
