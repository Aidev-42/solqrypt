import type { KemAlgorithmName, SignatureAlgorithmName } from './algorithms.js';
import type { KeyEncapsulation } from './kem.js';
import type { SignatureScheme } from './signature.js';

/**
 * Seam for future bindings to the Rust core (for example WebAssembly or a
 * native addon). No backend exists yet.
 */
export interface Backend {
  signatureScheme<A extends SignatureAlgorithmName>(algorithm: A): Promise<SignatureScheme<A>>;
  keyEncapsulation<A extends KemAlgorithmName>(algorithm: A): Promise<KeyEncapsulation<A>>;
}
