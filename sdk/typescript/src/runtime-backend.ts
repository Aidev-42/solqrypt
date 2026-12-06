/**
 * The single adapter between the low-level Rust runtime module and the public
 * {@link Backend} interface. The Node.js and WebAssembly backends both use it, which
 * is what keeps their behaviour identical. It performs no cryptography: it validates
 * arguments, converts errors, and manages handles.
 */

import {
  ALGORITHMS,
  parseAlgorithmName,
  type AlgorithmName,
  type KemAlgorithmName,
  type SignatureAlgorithmName,
} from './algorithms.js';
import type { Backend } from './backend.js';
import {
  IMPLEMENTED_ALGORITHMS,
  type AlgorithmCapability,
  type RuntimeKind,
} from './capabilities.js';
import { assertContext } from './context.js';
import { SOLQRYPT_ERROR_CODES, SolQryptError, type SolQryptErrorCode } from './errors.js';
import type { Encapsulation, KeyEncapsulation, SharedSecret } from './kem.js';
import type { KeyPair, PrivateKeyHandle, PublicKey } from './keys.js';
import type { Keystore } from './keystore.js';
import {
  REQUIRED_MODULE_FUNCTIONS,
  type RuntimeModule,
  type RuntimePrivateKey,
  type RuntimeSharedSecret,
} from './runtime-module.js';
import { assertLength } from './serialization.js';
import type { SignatureScheme } from './signature.js';

const EMPTY = new Uint8Array(0);
const KNOWN_CODES: ReadonlySet<string> = new Set(SOLQRYPT_ERROR_CODES);
const NATIVE_MESSAGE = /^([A-Z][A-Z0-9_]*): ([\s\S]*)$/;

function isErrorCode(value: string): value is SolQryptErrorCode {
  return KNOWN_CODES.has(value);
}

/**
 * Converts anything thrown by a low-level module into a {@link SolQryptError}.
 *
 * Low-level modules throw `Error`s whose message is `CODE: description`. Anything
 * else becomes a generic `BACKEND` error **without** the original message, because
 * an unexpected failure could carry data that must not be forwarded.
 */
export function toSolQryptError(error: unknown): SolQryptError {
  if (error instanceof SolQryptError) {
    return error;
  }
  if (error instanceof Error) {
    const match = NATIVE_MESSAGE.exec(error.message);
    const code = match?.[1];
    if (code !== undefined && isErrorCode(code)) {
      return new SolQryptError(code, match?.[2] ?? '');
    }
  }
  return new SolQryptError('BACKEND', 'the cryptographic backend reported an unexpected failure');
}

/** Runs an operation and reports every failure as a {@link SolQryptError}. */
async function run<T>(operation: () => T | Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    throw toSolQryptError(error);
  }
}

/** Bytes that are not secret: returned as a plain `Uint8Array`, copying a `Buffer`. */
function plainBytes(bytes: Uint8Array): Uint8Array {
  return bytes.constructor === Uint8Array ? bytes : new Uint8Array(bytes);
}

/**
 * Secret bytes: returned as a plain `Uint8Array`. If the source is a `Buffer`, it is
 * copied and the source is zeroed, so no second readable copy stays behind.
 */
function secretBytes(bytes: Uint8Array): Uint8Array {
  if (bytes.constructor === Uint8Array) {
    return bytes;
  }
  const copy = new Uint8Array(bytes);
  bytes.fill(0);
  return copy;
}

/**
 * Rejects a public key of another algorithm. The static types already forbid this, so
 * the check guards callers that bypass them (plain JavaScript, casts).
 */
function assertPublicKeyAlgorithm(publicKey: PublicKey, expected: AlgorithmName): void {
  if (publicKey.algorithm !== expected) {
    throw new SolQryptError(
      'ALGORITHM_MISMATCH',
      `the public key is for ${publicKey.algorithm}, not ${expected}`,
    );
  }
}

class SharedSecretImpl<A extends KemAlgorithmName> implements SharedSecret<A> {
  readonly #native: RuntimeSharedSecret;
  readonly #copies = new Set<WeakRef<Uint8Array>>();

  constructor(
    readonly algorithm: A,
    native: RuntimeSharedSecret,
  ) {
    this.#native = native;
  }

  get isDestroyed(): boolean {
    return this.#native.isDestroyed;
  }

  expose(): Uint8Array {
    let copy: Uint8Array;
    try {
      copy = secretBytes(this.#native.expose());
    } catch (error) {
      throw toSolQryptError(error);
    }

    for (const reference of this.#copies) {
      if (reference.deref() === undefined) {
        this.#copies.delete(reference);
      }
    }
    this.#copies.add(new WeakRef(copy));
    return copy;
  }

  destroy(): void {
    for (const reference of this.#copies) {
      reference.deref()?.fill(0);
    }
    this.#copies.clear();
    this.#native.destroy();
  }
}

class PrivateKeyImpl<A extends AlgorithmName> implements PrivateKeyHandle<A> {
  constructor(
    readonly algorithm: A,
    readonly native: RuntimePrivateKey,
  ) {}

  get isDestroyed(): boolean {
    return this.native.isDestroyed;
  }

  destroy(): void {
    this.native.destroy();
  }
}

/**
 * Builds a {@link Backend} on top of a loaded low-level module.
 *
 * @throws SolQryptError `RUNTIME_UNAVAILABLE` if the module lacks a required function.
 */
export function createRuntimeBackend(module: RuntimeModule, runtime: RuntimeKind): Backend {
  for (const name of REQUIRED_MODULE_FUNCTIONS) {
    if (typeof (module as unknown as Record<string, unknown>)[name] !== 'function') {
      throw new SolQryptError('RUNTIME_UNAVAILABLE', `the loaded module does not export ${name}`);
    }
  }

  const linked = new Set(
    module
      .capabilities()
      .filter((capability) => capability.linked)
      .map((capability) => capability.algorithm),
  );

  // Handles created by this backend instance. Anything else is rejected, including
  // objects that merely look like handles.
  const ownedKeys = new WeakMap<object, PrivateKeyImpl<AlgorithmName>>();

  function requireLinked(algorithm: AlgorithmName): void {
    // Rejects names outside the registry (reachable only from untyped callers).
    parseAlgorithmName(algorithm);
    if (!linked.has(algorithm)) {
      throw new SolQryptError(
        'ALGORITHM_NOT_IMPLEMENTED',
        `${algorithm} is not implemented in this build`,
      );
    }
  }

  function adopt<A extends AlgorithmName>(
    algorithm: A,
    native: RuntimePrivateKey,
  ): PrivateKeyHandle<A> {
    const handle = new PrivateKeyImpl(algorithm, native);
    ownedKeys.set(handle, handle);
    return handle;
  }

  function resolveOwned(handle: PrivateKeyHandle): PrivateKeyImpl<AlgorithmName> {
    const owned = ownedKeys.get(handle);
    if (owned === undefined) {
      throw new SolQryptError(
        'FOREIGN_HANDLE',
        'the private key handle was not created by this backend',
      );
    }
    return owned;
  }

  function resolveKey(
    handle: PrivateKeyHandle,
    expected: AlgorithmName,
  ): PrivateKeyImpl<AlgorithmName> {
    const owned = resolveOwned(handle);
    if (owned.algorithm !== expected) {
      throw new SolQryptError(
        'ALGORITHM_MISMATCH',
        `the private key is for ${owned.algorithm}, not ${expected}`,
      );
    }
    return owned;
  }

  function generate<A extends AlgorithmName>(algorithm: A): Promise<KeyPair<A>> {
    return run(() => {
      const pair = module.generateKeyPair(algorithm);
      const publicKey: PublicKey<A> = { algorithm, bytes: plainBytes(pair.publicKey) };
      return { publicKey, privateKey: adopt(algorithm, pair.takePrivateKey()) };
    });
  }

  function signatureScheme<A extends SignatureAlgorithmName>(
    algorithm: A,
  ): Promise<SignatureScheme<A>> {
    return run(() => {
      requireLinked(algorithm);
      const scheme: SignatureScheme<A> = {
        algorithm,
        generateKeyPair: () => generate(algorithm),
        sign: (privateKey, message, context = EMPTY) =>
          run(() => {
            assertContext(context);
            const key = resolveKey(privateKey, algorithm);
            return plainBytes(key.native.sign(message, context));
          }),
        verify: (publicKey, message, signature, context = EMPTY) =>
          run(() => {
            assertPublicKeyAlgorithm(publicKey, algorithm);
            assertLength(algorithm, 'publicKey', publicKey.bytes);
            assertLength(algorithm, 'signature', signature);
            assertContext(context);
            module.verify(algorithm, publicKey.bytes, message, signature, context);
          }),
      };
      return scheme;
    });
  }

  function keyEncapsulation<A extends KemAlgorithmName>(
    algorithm: A,
  ): Promise<KeyEncapsulation<A>> {
    return run(() => {
      requireLinked(algorithm);
      const kem: KeyEncapsulation<A> = {
        algorithm,
        generateKeyPair: () => generate(algorithm),
        encapsulate: (publicKey): Promise<Encapsulation<A>> =>
          run(() => {
            assertPublicKeyAlgorithm(publicKey, algorithm);
            assertLength(algorithm, 'publicKey', publicKey.bytes);
            const result = module.encapsulate(algorithm, publicKey.bytes);
            return {
              ciphertext: plainBytes(result.ciphertext),
              sharedSecret: new SharedSecretImpl(algorithm, result.takeSharedSecret()),
            };
          }),
        decapsulate: (privateKey, ciphertext): Promise<SharedSecret<A>> =>
          run(() => {
            const key = resolveKey(privateKey, algorithm);
            assertLength(algorithm, 'ciphertext', ciphertext);
            return new SharedSecretImpl(algorithm, key.native.decapsulate(ciphertext));
          }),
      };
      return kem;
    });
  }

  const keystore: Keystore = {
    seal: (privateKey, password) =>
      run(async () => {
        const key = resolveOwned(privateKey);
        return plainBytes(await key.native.seal(password));
      }),
    open: (encrypted, password) =>
      run(async () => {
        const native = await module.openPrivateKey(encrypted, password);
        return adopt(parseAlgorithmName(native.algorithm), native);
      }),
    peekAlgorithm: (encrypted) => {
      try {
        return parseAlgorithmName(module.peekKeystoreAlgorithm(encrypted));
      } catch (error) {
        throw toSolQryptError(error);
      }
    },
  };

  let cachedCapabilities: Promise<readonly AlgorithmCapability[]> | undefined;

  function computeCapabilities(): Promise<readonly AlgorithmCapability[]> {
    return run(() =>
      (Object.keys(ALGORITHMS) as AlgorithmName[]).map((algorithm): AlgorithmCapability => {
        const implemented = IMPLEMENTED_ALGORITHMS.includes(algorithm);
        const available = linked.has(algorithm);
        if (!available) {
          return { algorithm, known: true, implemented, available, runtimeSupported: false };
        }
        try {
          module.selfTest(algorithm);
          return { algorithm, known: true, implemented, available, runtimeSupported: true };
        } catch (error) {
          return {
            algorithm,
            known: true,
            implemented,
            available,
            runtimeSupported: false,
            unsupportedReason: toSolQryptError(error).code,
          };
        }
      }),
    );
  }

  return {
    runtime,
    capabilities: () => (cachedCapabilities ??= computeCapabilities()),
    signatureScheme,
    keyEncapsulation,
    keystore,
  };
}
