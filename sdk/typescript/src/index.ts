/**
 * SolQrypt TypeScript SDK, foundation stage. Contains no cryptographic
 * implementations: nothing here can generate keys, sign, verify or encapsulate.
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
export { assertContext, MAX_CONTEXT_LENGTH } from './context.js';
export { SolQryptError, type SolQryptErrorCode } from './errors.js';
export type { Encapsulation, KeyEncapsulation } from './kem.js';
export type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';
export { assertLength, expectedLength, type ObjectKind } from './serialization.js';
export type { SignatureScheme } from './signature.js';
