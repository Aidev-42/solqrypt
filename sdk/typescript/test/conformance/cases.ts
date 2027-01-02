/**
 * Conformance cases that every backend must pass identically.
 *
 * The cases use only the public {@link Backend} API and have no dependency on a test
 * framework or on Node.js: Vitest runs them for the Node.js addon and for the
 * WebAssembly module under Node.js, and a page runs them for the WebAssembly module
 * inside a real browser. Nothing is mocked; every operation reaches the Rust
 * implementation.
 */

import {
  ALGORITHMS,
  type AlgorithmName,
  type SignatureAlgorithmName,
  type Backend,
  type PrivateKeyHandle,
  type RuntimeKind,
  type SolQryptError,
} from '../../src/index.js';
import { IMPLEMENTED_ALGORITHMS } from '../../src/capabilities.js';
import { allZero, check, differentBytes, equalBytes, rejectsWith, throwsWith } from './assert.js';

/** Keystore v1 test vectors written by the code that existed before Milestone 2. */
export interface V1Vectors {
  readonly password: Uint8Array;
  readonly message: Uint8Array;
  readonly context: Uint8Array;
  readonly mlKem768: {
    readonly keystore: Uint8Array;
    readonly ciphertext: Uint8Array;
    readonly sharedSecret: Uint8Array;
  };
  readonly mlDsa65: {
    readonly keystore: Uint8Array;
    readonly publicKey: Uint8Array;
    readonly signature: Uint8Array;
  };
}

export interface ConformanceContext {
  readonly backend: Backend;
  readonly expectedRuntime: RuntimeKind;
  readonly vectors: V1Vectors;
}

export interface ConformanceCase {
  readonly name: string;
  run(context: ConformanceContext): Promise<void>;
}

/** Every FIPS 205 entry of the registry, in registry order (12 variants). */
const SLH_DSA_ALGORITHMS = (Object.keys(ALGORITHMS) as AlgorithmName[]).filter(
  (name): name is SignatureAlgorithmName => ALGORITHMS[name].standard === 'FIPS 205',
);

const encoder = new TextEncoder();
const text = (value: string): Uint8Array => encoder.encode(value);

/** Compares names as plain strings, which the type checker cannot fold into a constant. */
function sameName(actual: string, expected: string): boolean {
  return actual === expected;
}

const PASSWORD = text('a conformance test password that is long enough');
const MESSAGE = text('SolQrypt conformance message');

async function signatureKeys<A extends SignatureAlgorithmName = 'ML-DSA-65'>(
  backend: Backend,
  algorithm: A = 'ML-DSA-65' as A,
) {
  const scheme = await backend.signatureScheme(algorithm);
  return { scheme, pair: await scheme.generateKeyPair() };
}

async function kemKeys(backend: Backend) {
  const kem = await backend.keyEncapsulation('ML-KEM-768');
  return { kem, pair: await kem.generateKeyPair() };
}

export const conformanceCases: readonly ConformanceCase[] = [
  {
    name: 'reports the runtime kind it was loaded for',
    run({ backend, expectedRuntime }) {
      check(backend.runtime === expectedRuntime, `runtime is ${backend.runtime}`);
      return Promise.resolve();
    },
  },
  {
    name: 'capabilities distinguish known, implemented, available and runtime-supported',
    async run({ backend }) {
      const capabilities = await backend.capabilities();
      check(
        capabilities.length === Object.keys(ALGORITHMS).length,
        'one entry per known algorithm',
      );

      for (const entry of capabilities) {
        check(entry.known, `${entry.algorithm} is known`);
        const implemented = IMPLEMENTED_ALGORITHMS.includes(entry.algorithm);
        check(entry.implemented === implemented, `${entry.algorithm} implemented flag`);
        check(entry.available === implemented, `${entry.algorithm} available flag`);
        check(entry.runtimeSupported === implemented, `${entry.algorithm} runtimeSupported flag`);
        check(entry.unsupportedReason === undefined, `${entry.algorithm} has no failure reason`);
      }

      const names = capabilities.map((entry) => entry.algorithm).sort();
      check(
        JSON.stringify(names) === JSON.stringify(Object.keys(ALGORITHMS).sort()),
        'every registry algorithm is listed once',
      );
    },
  },
  {
    name: 'capabilities are computed once and cached',
    async run({ backend }) {
      check(
        (await backend.capabilities()) === (await backend.capabilities()),
        'same result object',
      );
    },
  },
  {
    name: 'unknown algorithm names are rejected',
    async run({ backend }) {
      await rejectsWith(
        backend.signatureScheme('ML-DSA-87' as 'ML-DSA-65'),
        'UNKNOWN_ALGORITHM',
        'ML-DSA-87 is outside the registry',
      );
    },
  },
  {
    name: 'ML-DSA-65 signs and verifies with the documented sizes',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      check(sameName(pair.publicKey.algorithm, 'ML-DSA-65'), 'public key algorithm');
      check(
        pair.publicKey.bytes.length === ALGORITHMS['ML-DSA-65'].sizes.publicKey,
        'public key size',
      );
      check(sameName(pair.privateKey.algorithm, 'ML-DSA-65'), 'private key algorithm');
      check(!pair.privateKey.isDestroyed, 'new handle is alive');

      const signature = await scheme.sign(pair.privateKey, MESSAGE);
      check(signature.length === ALGORITHMS['ML-DSA-65'].sizes.signature, 'signature size');
      check(signature.constructor === Uint8Array, 'signature is a plain Uint8Array');
      check(pair.publicKey.bytes.constructor === Uint8Array, 'public key is a plain Uint8Array');
      await scheme.verify(pair.publicKey, MESSAGE, signature);
      pair.privateKey.destroy();
    },
  },
  {
    name: 'ML-DSA-44 signs, enforces context and restores a working keystore key',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend, 'ML-DSA-44');
      const context = text('ML-DSA-44 conformance');
      try {
        check(sameName(pair.publicKey.algorithm, 'ML-DSA-44'), 'public algorithm');
        check(sameName(pair.privateKey.algorithm, 'ML-DSA-44'), 'private algorithm');
        check(pair.publicKey.bytes.length === 1312, 'public key size');
        const signature = await scheme.sign(pair.privateKey, MESSAGE, context);
        check(signature.length === 2420, 'signature size');
        await scheme.verify(pair.publicKey, MESSAGE, signature, context);
        await rejectsWith(
          scheme.verify(pair.publicKey, text('different message'), signature, context),
          'VERIFICATION_FAILED',
          'modified message',
        );
        await rejectsWith(
          scheme.verify(pair.publicKey, MESSAGE, signature, text('other context')),
          'VERIFICATION_FAILED',
          'modified context',
        );
        await rejectsWith(
          scheme.verify(pair.publicKey, MESSAGE, signature.slice(1), context),
          'INVALID_LENGTH',
          'short signature',
        );
        const sealed = await backend.keystore.seal(pair.privateKey, PASSWORD);
        check(backend.keystore.peekAlgorithm(sealed) === 'ML-DSA-44', 'declared algorithm');
        const restored = await backend.keystore.open(sealed, PASSWORD);
        try {
          check(restored.algorithm === 'ML-DSA-44', 'restored algorithm');
          const fresh = await scheme.sign(
            restored as PrivateKeyHandle<'ML-DSA-44'>,
            MESSAGE,
            context,
          );
          await scheme.verify(pair.publicKey, MESSAGE, fresh, context);
        } finally {
          restored.destroy();
        }
      } finally {
        pair.privateKey.destroy();
      }
    },
  },
  {
    name: 'All 12 SLH-DSA variants sign and verify with the documented sizes',
    async run({ backend }) {
      for (const algorithm of SLH_DSA_ALGORITHMS) {
        const { scheme, pair } = await signatureKeys(backend, algorithm);

        check(sameName(pair.publicKey.algorithm, algorithm), `${algorithm} public key algorithm`);
        check(
          pair.publicKey.bytes.length === ALGORITHMS[algorithm].sizes.publicKey,
          `${algorithm} public key size`,
        );
        check(sameName(pair.privateKey.algorithm, algorithm), `${algorithm} private key algorithm`);
        check(!pair.privateKey.isDestroyed, `${algorithm} handle is alive`);

        const context = text('SLH-DSA conformance');
        const signature = await scheme.sign(pair.privateKey, MESSAGE, context);

        check(
          signature.length === ALGORITHMS[algorithm].sizes.signature,
          `${algorithm} signature size`,
        );
        check(signature.constructor === Uint8Array, `${algorithm} signature is a plain Uint8Array`);

        await scheme.verify(pair.publicKey, MESSAGE, signature, context);

        await rejectsWith(
          scheme.verify(pair.publicKey, text('modified message'), signature, context),
          'VERIFICATION_FAILED',
          `${algorithm} modified message`,
        );

        pair.privateKey.destroy();
      }
    },
  },
  {
    name: 'verification rejects a wrong message, signature, key and context',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const other = await scheme.generateKeyPair();
      const context = text('context A');
      const signature = await scheme.sign(pair.privateKey, MESSAGE, context);

      await scheme.verify(pair.publicKey, MESSAGE, signature, context);
      await rejectsWith(
        scheme.verify(pair.publicKey, text('other'), signature, context),
        'VERIFICATION_FAILED',
        'message',
      );
      await rejectsWith(
        scheme.verify(pair.publicKey, MESSAGE, signature, text('context B')),
        'VERIFICATION_FAILED',
        'context',
      );
      await rejectsWith(
        scheme.verify(pair.publicKey, MESSAGE, signature),
        'VERIFICATION_FAILED',
        'missing context',
      );
      await rejectsWith(
        scheme.verify(other.publicKey, MESSAGE, signature, context),
        'VERIFICATION_FAILED',
        'other key',
      );

      const flipped = signature.slice();
      flipped[0] = (flipped[0] ?? 0) ^ 0x01;
      await rejectsWith(
        scheme.verify(pair.publicKey, MESSAGE, flipped, context),
        'VERIFICATION_FAILED',
        'flipped bit',
      );

      pair.privateKey.destroy();
      other.privateKey.destroy();
    },
  },
  {
    name: 'the signing context is limited to 255 bytes',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const longest = new Uint8Array(255).fill(7);
      const signature = await scheme.sign(pair.privateKey, MESSAGE, longest);
      await scheme.verify(pair.publicKey, MESSAGE, signature, longest);
      await rejectsWith(
        scheme.sign(pair.privateKey, MESSAGE, new Uint8Array(256)),
        'CONTEXT_TOO_LONG',
        'sign',
      );
      await rejectsWith(
        scheme.verify(pair.publicKey, MESSAGE, signature, new Uint8Array(256)),
        'CONTEXT_TOO_LONG',
        'verify',
      );
      pair.privateKey.destroy();
    },
  },
  {
    name: 'malformed lengths are rejected before any cryptography runs',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const signature = await scheme.sign(pair.privateKey, MESSAGE);
      await rejectsWith(
        scheme.verify(pair.publicKey, MESSAGE, signature.slice(1)),
        'INVALID_LENGTH',
        'short signature',
      );
      await rejectsWith(
        scheme.verify(
          { algorithm: 'ML-DSA-65', bytes: pair.publicKey.bytes.slice(1) },
          MESSAGE,
          signature,
        ),
        'INVALID_LENGTH',
        'short public key',
      );
      pair.privateKey.destroy();
    },
  },
  {
    name: 'a destroyed private key handle is unusable and destroy is idempotent',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      pair.privateKey.destroy();
      check(pair.privateKey.isDestroyed, 'isDestroyed after destroy');
      pair.privateKey.destroy();
      check(sameName(pair.privateKey.algorithm, 'ML-DSA-65'), 'algorithm remains readable');
      await rejectsWith(
        scheme.sign(pair.privateKey, MESSAGE),
        'HANDLE_DESTROYED',
        'sign after destroy',
      );
      await rejectsWith(
        backend.keystore.seal(pair.privateKey, PASSWORD),
        'HANDLE_DESTROYED',
        'seal after destroy',
      );
    },
  },
  {
    name: 'handles of another algorithm or forged handles are rejected',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const kem = await kemKeys(backend);

      await rejectsWith(
        scheme.sign(kem.pair.privateKey as unknown as PrivateKeyHandle<'ML-DSA-65'>, MESSAGE),
        'ALGORITHM_MISMATCH',
        'KEM key used for signing',
      );
      const forged = { algorithm: 'ML-DSA-65', isDestroyed: false, destroy: () => undefined };
      await rejectsWith(
        scheme.sign(forged as PrivateKeyHandle<'ML-DSA-65'>, MESSAGE),
        'FOREIGN_HANDLE',
        'forged handle',
      );
      await rejectsWith(
        backend.keystore.seal(forged as PrivateKeyHandle, PASSWORD),
        'FOREIGN_HANDLE',
        'forged seal',
      );

      pair.privateKey.destroy();
      kem.pair.privateKey.destroy();
    },
  },
  {
    name: 'a public key of another algorithm is rejected',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const kem = await kemKeys(backend);
      const signature = await scheme.sign(pair.privateKey, MESSAGE);
      await rejectsWith(
        scheme.verify(kem.pair.publicKey as unknown as typeof pair.publicKey, MESSAGE, signature),
        'ALGORITHM_MISMATCH',
        'KEM public key used for verification',
      );
      pair.privateKey.destroy();
      kem.pair.privateKey.destroy();
    },
  },
  {
    name: 'ML-KEM-768 encapsulates and decapsulates to the same 32-byte secret',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      check(
        pair.publicKey.bytes.length === ALGORITHMS['ML-KEM-768'].sizes.publicKey,
        'public key size',
      );

      const encapsulation = await kem.encapsulate(pair.publicKey);
      check(
        encapsulation.ciphertext.length === ALGORITHMS['ML-KEM-768'].sizes.ciphertext,
        'ciphertext size',
      );
      const received = await kem.decapsulate(pair.privateKey, encapsulation.ciphertext);

      const sent = encapsulation.sharedSecret.expose();
      check(sent.length === ALGORITHMS['ML-KEM-768'].sizes.sharedSecret, 'secret size');
      check(sent.constructor === Uint8Array, 'secret is a plain Uint8Array');
      equalBytes(received.expose(), sent, 'both sides derive the same secret');

      encapsulation.sharedSecret.destroy();
      received.destroy();
      pair.privateKey.destroy();
    },
  },
  {
    name: 'ML-KEM-768 uses implicit rejection for a modified ciphertext',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      const encapsulation = await kem.encapsulate(pair.publicKey);
      const modified = encapsulation.ciphertext.slice();
      modified[10] = (modified[10] ?? 0) ^ 0xff;

      const rejected = await kem.decapsulate(pair.privateKey, modified);
      differentBytes(
        rejected.expose(),
        encapsulation.sharedSecret.expose(),
        'an unrelated secret is returned',
      );

      rejected.destroy();
      encapsulation.sharedSecret.destroy();
      pair.privateKey.destroy();
    },
  },
  {
    name: 'ML-KEM-768 rejects malformed input and wrong handles',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      const signature = await signatureKeys(backend);
      const encapsulation = await kem.encapsulate(pair.publicKey);

      await rejectsWith(
        kem.decapsulate(pair.privateKey, encapsulation.ciphertext.slice(1)),
        'INVALID_LENGTH',
        'short ciphertext',
      );
      await rejectsWith(
        kem.encapsulate({ algorithm: 'ML-KEM-768', bytes: pair.publicKey.bytes.slice(1) }),
        'INVALID_LENGTH',
        'short public key',
      );
      await rejectsWith(
        kem.decapsulate(
          signature.pair.privateKey as unknown as typeof pair.privateKey,
          encapsulation.ciphertext,
        ),
        'ALGORITHM_MISMATCH',
        'signature key used for decapsulation',
      );

      pair.privateKey.destroy();
      signature.pair.privateKey.destroy();
      encapsulation.sharedSecret.destroy();
      await rejectsWith(
        kem.decapsulate(pair.privateKey, encapsulation.ciphertext),
        'HANDLE_DESTROYED',
        'destroyed key',
      );
    },
  },
  {
    name: 'every encapsulation is fresh',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      const first = await kem.encapsulate(pair.publicKey);
      const second = await kem.encapsulate(pair.publicKey);
      differentBytes(first.ciphertext, second.ciphertext, 'ciphertexts differ');
      differentBytes(first.sharedSecret.expose(), second.sharedSecret.expose(), 'secrets differ');
      first.sharedSecret.destroy();
      second.sharedSecret.destroy();
      pair.privateKey.destroy();
    },
  },
  {
    name: 'shared secret expose() returns independent copies and destroy() wipes them',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      const { sharedSecret } = await kem.encapsulate(pair.publicKey);

      const first = sharedSecret.expose();
      const second = sharedSecret.expose();
      check(first !== second, 'each call returns a new array');
      equalBytes(first, second, 'copies hold the same bytes');
      first[0] = (first[0] ?? 0) ^ 0xff;
      check(!allZero(second), 'the copy is non-zero before destroy');
      differentBytes(sharedSecret.expose(), first, 'mutating a copy does not affect the secret');

      sharedSecret.destroy();
      check(sharedSecret.isDestroyed, 'isDestroyed after destroy');
      check(allZero(first) && allZero(second), 'copies handed out are zeroed');
      throwsWith(() => sharedSecret.expose(), 'HANDLE_DESTROYED', 'expose after destroy');
      sharedSecret.destroy();

      pair.privateKey.destroy();
    },
  },
  {
    name: 'a keystore round trip preserves an ML-DSA-65 key',
    async run({ backend }) {
      const { scheme, pair } = await signatureKeys(backend);
      const encrypted = await backend.keystore.seal(pair.privateKey, PASSWORD);
      check(backend.keystore.peekAlgorithm(encrypted) === 'ML-DSA-65', 'declared algorithm');

      const restored = await backend.keystore.open(encrypted, PASSWORD);
      check(restored.algorithm === 'ML-DSA-65', 'restored algorithm');
      const signature = await scheme.sign(restored as PrivateKeyHandle<'ML-DSA-65'>, MESSAGE);
      await scheme.verify(pair.publicKey, MESSAGE, signature);

      pair.privateKey.destroy();
      restored.destroy();
    },
  },
  {
    name: 'Keystore v1 round trips preserve the keys of all 12 SLH-DSA variants',
    async run({ backend }) {
      for (const algorithm of SLH_DSA_ALGORITHMS) {
        const { scheme, pair } = await signatureKeys(backend, algorithm);

        const encrypted = await backend.keystore.seal(pair.privateKey, PASSWORD);

        check(
          backend.keystore.peekAlgorithm(encrypted) === algorithm,
          `${algorithm} declared algorithm`,
        );

        const restored = await backend.keystore.open(encrypted, PASSWORD);

        check(restored.algorithm === algorithm, `${algorithm} restored algorithm`);

        const signature = await scheme.sign(
          restored as PrivateKeyHandle<typeof algorithm>,
          MESSAGE,
        );

        await scheme.verify(pair.publicKey, MESSAGE, signature);

        pair.privateKey.destroy();
        restored.destroy();
      }
    },
  },
  {
    name: 'a keystore round trip preserves an ML-KEM-768 key',
    async run({ backend }) {
      const { kem, pair } = await kemKeys(backend);
      const encapsulation = await kem.encapsulate(pair.publicKey);

      const encrypted = await backend.keystore.seal(pair.privateKey, PASSWORD);
      check(backend.keystore.peekAlgorithm(encrypted) === 'ML-KEM-768', 'declared algorithm');
      const restored = await backend.keystore.open(encrypted, PASSWORD);
      const received = await kem.decapsulate(
        restored as PrivateKeyHandle<'ML-KEM-768'>,
        encapsulation.ciphertext,
      );
      equalBytes(
        received.expose(),
        encapsulation.sharedSecret.expose(),
        'restored key recovers the secret',
      );

      received.destroy();
      encapsulation.sharedSecret.destroy();
      pair.privateKey.destroy();
      restored.destroy();
    },
  },
  {
    name: 'keystore failures use stable codes and leak nothing',
    async run({ backend }) {
      const { pair } = await signatureKeys(backend);
      const encrypted = await backend.keystore.seal(pair.privateKey, PASSWORD);
      const wrong = text('the wrong password, but long enough');

      const failure: SolQryptError = await rejectsWith(
        backend.keystore.open(encrypted, wrong),
        'KEYSTORE_AUTHENTICATION_FAILED',
        'wrong password',
      );
      check(!failure.message.includes('wrong password'), 'the message does not echo the password');

      const tampered = encrypted.slice();
      tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0x01;
      await rejectsWith(
        backend.keystore.open(tampered, PASSWORD),
        'KEYSTORE_AUTHENTICATION_FAILED',
        'tampered file',
      );
      await rejectsWith(
        backend.keystore.open(encrypted.slice(0, 20), PASSWORD),
        'KEYSTORE_INVALID_FORMAT',
        'truncated file',
      );
      await rejectsWith(
        backend.keystore.open(encrypted, new Uint8Array()),
        'INVALID_PASSWORD',
        'empty password',
      );
      throwsWith(
        () => backend.keystore.peekAlgorithm(text('definitely not a keystore')),
        'KEYSTORE_INVALID_FORMAT',
        'peek',
      );

      const unsupported = encrypted.slice();
      unsupported[9] = 2;
      throwsWith(
        () => backend.keystore.peekAlgorithm(unsupported),
        'KEYSTORE_UNSUPPORTED_VERSION',
        'peek version',
      );

      pair.privateKey.destroy();
    },
  },
  {
    name: 'opens the Keystore v1 test vectors written before Milestone 2',
    async run({ backend, vectors }) {
      check(
        backend.keystore.peekAlgorithm(vectors.mlKem768.keystore) === 'ML-KEM-768',
        'ML-KEM peek',
      );
      check(
        backend.keystore.peekAlgorithm(vectors.mlDsa65.keystore) === 'ML-DSA-65',
        'ML-DSA peek',
      );

      const kem = await backend.keyEncapsulation('ML-KEM-768');
      const kemKey = await backend.keystore.open(vectors.mlKem768.keystore, vectors.password);
      const secret = await kem.decapsulate(
        kemKey as PrivateKeyHandle<'ML-KEM-768'>,
        vectors.mlKem768.ciphertext,
      );
      equalBytes(secret.expose(), vectors.mlKem768.sharedSecret, 'ML-KEM vector secret');

      const scheme = await backend.signatureScheme('ML-DSA-65');
      const publicKey = { algorithm: 'ML-DSA-65', bytes: vectors.mlDsa65.publicKey } as const;
      await scheme.verify(publicKey, vectors.message, vectors.mlDsa65.signature, vectors.context);
      const dsaKey = await backend.keystore.open(vectors.mlDsa65.keystore, vectors.password);
      const fresh = await scheme.sign(
        dsaKey as PrivateKeyHandle<'ML-DSA-65'>,
        vectors.message,
        vectors.context,
      );
      await scheme.verify(publicKey, vectors.message, fresh, vectors.context);

      secret.destroy();
      kemKey.destroy();
      dsaKey.destroy();
    },
  },
];
