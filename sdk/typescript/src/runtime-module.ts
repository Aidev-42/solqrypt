/**
 * Shape shared by the two low-level modules produced from the Rust runtime: the
 * Node.js native addon (`packages/node`) and the WebAssembly module
 * (`packages/wasm`). Both export the same functions; they differ only in that the
 * addon returns `Buffer` and does keystore work asynchronously, while the
 * WebAssembly module returns plain `Uint8Array` and works synchronously. The
 * unions below cover both, so a single adapter serves both.
 *
 * Internal. Not part of the public API.
 */

type MaybePromise<T> = T | Promise<T>;

export interface RuntimeSharedSecret {
  readonly isDestroyed: boolean;
  /** Returns a copy of the secret bytes. */
  expose(): Uint8Array;
  destroy(): void;
}

export interface RuntimePrivateKey {
  readonly algorithm: string;
  readonly isDestroyed: boolean;
  destroy(): void;
  sign(message: Uint8Array, context: Uint8Array): Uint8Array;
  decapsulate(ciphertext: Uint8Array): RuntimeSharedSecret;
  seal(password: Uint8Array): MaybePromise<Uint8Array>;
}

export interface RuntimeKeyPair {
  readonly publicKey: Uint8Array;
  /** Moves the private key out; it can be taken only once. */
  takePrivateKey(): RuntimePrivateKey;
}

export interface RuntimeEncapsulation {
  readonly ciphertext: Uint8Array;
  /** Moves the shared secret out; it can be taken only once. */
  takeSharedSecret(): RuntimeSharedSecret;
}

export interface RuntimeCapability {
  readonly algorithm: string;
  readonly linked: boolean;
}

export interface RuntimeModule {
  capabilities(): readonly RuntimeCapability[];
  selfTest(algorithm: string): void;
  generateKeyPair(algorithm: string): RuntimeKeyPair;
  verify(
    algorithm: string,
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context: Uint8Array,
  ): void;
  encapsulate(algorithm: string, publicKey: Uint8Array): RuntimeEncapsulation;
  openPrivateKey(encrypted: Uint8Array, password: Uint8Array): MaybePromise<RuntimePrivateKey>;
  peekKeystoreAlgorithm(encrypted: Uint8Array): string;
}

/** Names every function a loaded module must export, checked when loading. */
export const REQUIRED_MODULE_FUNCTIONS = [
  'capabilities',
  'selfTest',
  'generateKeyPair',
  'verify',
  'encapsulate',
  'openPrivateKey',
  'peekKeystoreAlgorithm',
] as const;
