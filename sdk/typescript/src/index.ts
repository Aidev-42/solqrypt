/**
 * SolQrypt TypeScript SDK.
 *
 * This entry point holds the algorithm registry, validation helpers, error type and
 * the interfaces of the cryptographic API. It contains no cryptographic
 * implementation and no runtime-specific code: cryptography is performed by the Rust
 * core, reached through a backend that you load explicitly:
 *
 * - `@solqrypt/sdk/node` — Node.js native addon (`loadNodeBackend`)
 * - `@solqrypt/sdk/wasm` — WebAssembly for browsers and other runtimes (`loadWasmBackend`)
 *
 * Both return the same {@link Backend}.
 *
 * @packageDocumentation
 */

export {
  ALGORITHMS,
  isAlgorithmName,
  parseAlgorithmName,
  type AlgorithmInfo,
  type AlgorithmName,
  type KemAlgorithmInfo,
  type KemAlgorithmName,
  type SignatureAlgorithmInfo,
  type SignatureAlgorithmName,
  type Standard,
} from './algorithms.js';
export type { Backend } from './backend.js';
export type { AlgorithmCapability, RuntimeKind } from './capabilities.js';
export { assertContext, MAX_CONTEXT_LENGTH } from './context.js';
export { SolQryptError, type SolQryptErrorCode } from './errors.js';
export type { Encapsulation, KeyEncapsulation, SharedSecret } from './kem.js';
export type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';
export type { Keystore } from './keystore.js';
export { assertLength, expectedLength, type ObjectKind } from './serialization.js';
export type { SignatureScheme } from './signature.js';
