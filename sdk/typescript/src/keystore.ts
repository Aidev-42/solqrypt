import type { AlgorithmName } from './algorithms.js';
import type { PrivateKeyHandle } from './keys.js';

/**
 * Password-protected storage of private keys in the Keystore v1 format
 * (Argon2id and AES-256-GCM). The format is identical in every runtime, so a file
 * written by one can be opened by another.
 *
 * Passwords are byte arrays on purpose: a JavaScript string cannot be wiped. Zero
 * the array after use. The SDK never keeps a reference to it.
 *
 * Key derivation uses 64 MiB of memory and takes noticeable time. In a browser,
 * call these methods from a Web Worker to keep the page responsive.
 */
export interface Keystore {
  /** Encrypts a private key. Resolves with the file contents. */
  seal(privateKey: PrivateKeyHandle, password: Uint8Array): Promise<Uint8Array>;
  /**
   * Decrypts a keystore file into a new handle. The algorithm is read from the file.
   * A wrong password and a modified file are indistinguishable by design and both
   * fail with `KEYSTORE_AUTHENTICATION_FAILED`.
   */
  open(encrypted: Uint8Array, password: Uint8Array): Promise<PrivateKeyHandle>;
  /**
   * Reads the algorithm a keystore file declares, without a password. The result
   * is a routing hint and is **not authenticated**; `open` authenticates it.
   */
  peekAlgorithm(encrypted: Uint8Array): AlgorithmName;
}
