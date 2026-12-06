import type { KemAlgorithmName, SignatureAlgorithmName } from './algorithms.js';
import type { AlgorithmCapability, RuntimeKind } from './capabilities.js';
import type { KeyEncapsulation } from './kem.js';
import type { Keystore } from './keystore.js';
import type { SignatureScheme } from './signature.js';

/**
 * Entry point to the cryptographic operations. Every backend runs the same Rust
 * implementation and exposes exactly this interface, so code written against it is
 * independent of the runtime. Create one with `loadNodeBackend` from
 * `@solqrypt/sdk/node` or `loadWasmBackend` from `@solqrypt/sdk/wasm`.
 */
export interface Backend {
  readonly runtime: RuntimeKind;
  /**
   * Reports, for every known algorithm, what this backend can do. It runs a real
   * round trip per linked algorithm the first time it is called and caches the result.
   */
  capabilities(): Promise<readonly AlgorithmCapability[]>;
  /** Rejects with `ALGORITHM_NOT_IMPLEMENTED` if the algorithm is not linked. */
  signatureScheme<A extends SignatureAlgorithmName>(algorithm: A): Promise<SignatureScheme<A>>;
  /** Rejects with `ALGORITHM_NOT_IMPLEMENTED` if the algorithm is not linked. */
  keyEncapsulation<A extends KemAlgorithmName>(algorithm: A): Promise<KeyEncapsulation<A>>;
  readonly keystore: Keystore;
}
