/**
 * Cross-runtime interoperability checks.
 *
 * One runtime produces a bundle (public keys, a signature, a KEM ciphertext, and
 * Keystore v1 files). A different runtime consumes it. Both directions are run, so
 * every artifact crosses the runtime boundary. Nothing is mocked.
 *
 * Shared secrets never appear in a bundle. Only their SHA-256 digest does, which is
 * enough to prove that both sides derived the same 32 bytes.
 */

import type { Backend, PrivateKeyHandle } from '../../src/index.js';
import { check, equalBytes } from './assert.js';

export interface InteropBundle {
  /** Which runtime produced the bundle. Informational. */
  readonly producer: string;
  readonly password: string;
  readonly message: string;
  readonly context: string;
  readonly mlDsa65: {
    readonly publicKey: string;
    readonly signature: string;
    readonly keystore: string;
  };
  readonly mlKem768: {
    readonly publicKey: string;
    readonly ciphertext: string;
    readonly sharedSecretSha256: string;
    readonly keystore: string;
  };
}

const encoder = new TextEncoder();
/** A throw-away password for the interop keystores. It protects nothing real. */
const PASSWORD = 'interop test password, not a secret';
const MESSAGE = 'SolQrypt cross-runtime interoperability message';
const CONTEXT = 'interop';

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function fromHexString(text: string): Uint8Array {
  check(text.length % 2 === 0 && !/[^0-9a-f]/.test(text), 'hexadecimal text');
  const bytes = new Uint8Array(text.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes);
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', copy)));
}

export async function produceBundle(backend: Backend): Promise<InteropBundle> {
  const password = encoder.encode(PASSWORD);
  const message = encoder.encode(MESSAGE);
  const context = encoder.encode(CONTEXT);

  const scheme = await backend.signatureScheme('ML-DSA-65');
  const signing = await scheme.generateKeyPair();
  const signature = await scheme.sign(signing.privateKey, message, context);
  const signingKeystore = await backend.keystore.seal(signing.privateKey, password);
  signing.privateKey.destroy();

  const kem = await backend.keyEncapsulation('ML-KEM-768');
  const agreement = await kem.generateKeyPair();
  const encapsulation = await kem.encapsulate(agreement.publicKey);
  const secretDigest = await sha256Hex(encapsulation.sharedSecret.expose());
  encapsulation.sharedSecret.destroy();
  const agreementKeystore = await backend.keystore.seal(agreement.privateKey, password);
  agreement.privateKey.destroy();

  return {
    producer: backend.runtime,
    password: PASSWORD,
    message: MESSAGE,
    context: CONTEXT,
    mlDsa65: {
      publicKey: toHex(signing.publicKey.bytes),
      signature: toHex(signature),
      keystore: toHex(signingKeystore),
    },
    mlKem768: {
      publicKey: toHex(agreement.publicKey.bytes),
      ciphertext: toHex(encapsulation.ciphertext),
      sharedSecretSha256: secretDigest,
      keystore: toHex(agreementKeystore),
    },
  };
}

/** Verifies everything in a bundle that another runtime produced. Throws on any mismatch. */
export async function consumeBundle(backend: Backend, bundle: InteropBundle): Promise<void> {
  const password = encoder.encode(bundle.password);
  const message = encoder.encode(bundle.message);
  const context = encoder.encode(bundle.context);

  // Signature: verify with the foreign public key, then reopen the foreign keystore,
  // sign again, and verify that new signature against the same public key.
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const publicKey = {
    algorithm: 'ML-DSA-65' as const,
    bytes: fromHexString(bundle.mlDsa65.publicKey),
  };
  await scheme.verify(publicKey, message, fromHexString(bundle.mlDsa65.signature), context);

  const signingKeystore = fromHexString(bundle.mlDsa65.keystore);
  check(backend.keystore.peekAlgorithm(signingKeystore) === 'ML-DSA-65', 'declared algorithm');
  const reopened = await backend.keystore.open(signingKeystore, password);
  const fresh = await scheme.sign(reopened as PrivateKeyHandle<'ML-DSA-65'>, message, context);
  await scheme.verify(publicKey, message, fresh, context);
  reopened.destroy();

  // KEM: reopen the foreign keystore, decapsulate the foreign ciphertext, and compare
  // the digest of the secret with the one the producer recorded.
  const kem = await backend.keyEncapsulation('ML-KEM-768');
  const kemKeystore = fromHexString(bundle.mlKem768.keystore);
  check(backend.keystore.peekAlgorithm(kemKeystore) === 'ML-KEM-768', 'declared algorithm');
  const agreementKey = await backend.keystore.open(kemKeystore, password);
  const secret = await kem.decapsulate(
    agreementKey as PrivateKeyHandle<'ML-KEM-768'>,
    fromHexString(bundle.mlKem768.ciphertext),
  );
  const digest = await sha256Hex(secret.expose());
  secret.destroy();
  check(digest === bundle.mlKem768.sharedSecretSha256, 'the shared secret digests match');

  // The foreign public key must also work for this runtime: encapsulate to it, and
  // let the foreign private key (reopened above) recover the same secret.
  const encapsulation = await kem.encapsulate({
    algorithm: 'ML-KEM-768',
    bytes: fromHexString(bundle.mlKem768.publicKey),
  });
  const recovered = await kem.decapsulate(
    agreementKey as PrivateKeyHandle<'ML-KEM-768'>,
    encapsulation.ciphertext,
  );
  equalBytes(recovered.expose(), encapsulation.sharedSecret.expose(), 'foreign public key works');
  recovered.destroy();
  encapsulation.sharedSecret.destroy();
  agreementKey.destroy();
}
