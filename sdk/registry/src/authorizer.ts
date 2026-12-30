/**
 * ML-DSA-65 authorizers. An authorizer holds a public key and signs 162-byte registry messages;
 * the signing itself is done by `@solqrypt/sdk` (Rust core through the native addon or WASM).
 *
 * `backendAuthorizer` never exposes the private-key handle: it is captured in a closure, is not
 * a property of the returned object, and does not appear in `JSON.stringify` or `util.inspect`
 * output. It signs only well-formed registry messages (strict decoding first), never for the
 * Mainnet network id, and, when bound, only for one network, program and owner.
 *
 * @packageDocumentation
 */

import type { Address } from '@solana/kit';
import type { KeyPair, SignatureScheme } from '@solqrypt/sdk';

import { equalBytes } from './bytes.js';
import {
  MESSAGE_BYTES,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
} from './constants.js';
import { RegistryError } from './errors.js';
import { decodeRegistryMessage } from './message.js';
import { isMainnetNetworkId } from './network.js';

export interface RegistryAuthorizer {
  /** The 1,952-byte ML-DSA-65 public key (a copy). */
  readonly publicKey: Uint8Array;
  /** Signs a 162-byte registry message with an empty context; returns 3,309 bytes. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export interface AuthorizerBinding {
  readonly networkId?: Uint8Array;
  readonly programId?: Address;
  readonly owner?: Address;
}

/**
 * Wraps an SDK signature scheme and an ML-DSA-65 key pair (for example from
 * `backend.signatureScheme('ML-DSA-65').generateKeyPair()` or a keystore) as an authorizer.
 */
export function backendAuthorizer(
  scheme: SignatureScheme<'ML-DSA-65'>,
  keyPair: KeyPair<'ML-DSA-65'>,
  binding: AuthorizerBinding = {},
): RegistryAuthorizer {
  // Run-time checks for JavaScript callers; the types already require ML-DSA-65.
  if (
    (scheme.algorithm as string) !== 'ML-DSA-65' ||
    (keyPair.publicKey.algorithm as string) !== 'ML-DSA-65'
  ) {
    throw new RegistryError('INVALID_ARGUMENT', 'the registry requires ML-DSA-65');
  }
  if (keyPair.publicKey.bytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new RegistryError('INVALID_ARGUMENT', 'an ML-DSA-65 public key is 1,952 bytes');
  }
  const publicKey = Uint8Array.from(keyPair.publicKey.bytes);
  const privateKey = keyPair.privateKey;
  const networkId = binding.networkId ? Uint8Array.from(binding.networkId) : undefined;
  const { programId, owner } = binding;

  async function sign(message: Uint8Array): Promise<Uint8Array> {
    if (!(message instanceof Uint8Array) || message.length !== MESSAGE_BYTES) {
      throw new RegistryError('AUTHORIZER_REFUSED', 'only 162-byte registry messages are signed');
    }
    let fields;
    try {
      fields = decodeRegistryMessage(message);
    } catch {
      throw new RegistryError('AUTHORIZER_REFUSED', 'not a well-formed registry message');
    }
    if (isMainnetNetworkId(fields.networkId)) {
      throw new RegistryError('MAINNET_REJECTED', 'refusing to sign for the Mainnet network id');
    }
    if (networkId && !equalBytes(fields.networkId, networkId)) {
      throw new RegistryError('AUTHORIZER_REFUSED', 'message for another network');
    }
    if (programId !== undefined && fields.programId !== programId) {
      throw new RegistryError('AUTHORIZER_REFUSED', 'message for another program');
    }
    if (owner !== undefined && fields.owner !== owner) {
      throw new RegistryError('AUTHORIZER_REFUSED', 'message for another owner');
    }
    const signature = await scheme.sign(privateKey, Uint8Array.from(message));
    if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
      throw new RegistryError('AUTHORIZER_REFUSED', 'the backend returned a malformed signature');
    }
    return signature;
  }

  const authorizer: RegistryAuthorizer & { toJSON(): unknown } = {
    get publicKey() {
      return publicKey.slice();
    },
    sign,
    toJSON: () => ({ type: 'RegistryAuthorizer', algorithm: 'ML-DSA-65' }),
  };
  Object.defineProperty(authorizer, Symbol.for('nodejs.util.inspect.custom'), {
    value: () => '[RegistryAuthorizer ML-DSA-65]',
    enumerable: false,
  });
  return Object.freeze(authorizer);
}
