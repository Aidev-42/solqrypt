/**
 * Tests the compiled Node.js addon directly, below the SDK layer.
 *
 * Everything here runs the real Rust backends through the real addon. Nothing is
 * mocked. These tests check behaviour that only shows up at the FFI boundary, in
 * particular that failures are thrown rather than returned.
 */
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { ALGORITHMS, type AlgorithmName } from '../src/index.js';

import { loadAddon, nativeErrorCode } from './helpers/native-node.js';
import { V1_CONTEXT, V1_FIXTURE_PASSWORD, V1_MESSAGE, loadV1Fixture } from './helpers/fixtures.js';

const addon = loadAddon();
const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const EMPTY = new Uint8Array();
// Self tests run key generation and signing for every variant, including SLH-DSA-256s.
const SLOW_TEST_TIMEOUT_MS = 120_000;
const PASSWORD = text('a native test password that is long enough');

// Every registry entry is linked: ML-DSA-65, ML-DSA-44, ML-KEM-768 and the 12 SLH-DSA variants.
const LINKED_ALGORITHMS = Object.keys(ALGORITHMS) as AlgorithmName[];
const SLH_DSA_ALGORITHMS = LINKED_ALGORITHMS.filter(
  (name) => ALGORITHMS[name].standard === 'FIPS 205',
);

function failureCode(operation: () => unknown): string | undefined {
  try {
    operation();
  } catch (error) {
    return nativeErrorCode(error);
  }
  return 'DID_NOT_THROW';
}

async function rejectionCode(operation: Promise<unknown>): Promise<string | undefined> {
  try {
    await operation;
  } catch (error) {
    return nativeErrorCode(error);
  }
  return 'DID_NOT_RESOLVE_WITH_AN_ERROR';
}

describe('native addon surface', () => {
  it('exports exactly the expected functions and classes', () => {
    expect(Object.keys(addon).sort()).toEqual([
      'NativeEncapsulation',
      'NativeKeyPair',
      'NativePrivateKey',
      'NativeSharedSecret',
      'capabilities',
      'encapsulate',
      'generateKeyPair',
      'nativeVersion',
      'openPrivateKey',
      'peekKeystoreAlgorithm',
      'selfTest',
      'verify',
    ]);
  });

  it('reports the SDK version shared by both runtime crates', () => {
    const sdk = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      version: string;
    };

    for (const runtime of ['node', 'wasm']) {
      const cargo = readFileSync(
        new URL(`../../../packages/${runtime}/Cargo.toml`, import.meta.url),
        'utf8',
      );
      const packageSection = /^\[package\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(cargo)?.[1];
      expect(packageSection).toBeDefined();

      const crateName = /^name\s*=\s*"([^"]+)"\s*$/m.exec(packageSection ?? '')?.[1];
      const crateVersion = /^version\s*=\s*"([^"]+)"\s*$/m.exec(packageSection ?? '')?.[1];

      expect(crateName).toBe(`solqrypt-${runtime}`);
      expect(crateVersion).toBe(sdk.version);
    }

    expect(addon.nativeVersion()).toBe(sdk.version);
  });

  it('links exactly all 15 implemented algorithms', () => {
    const linked = addon
      .capabilities()
      .filter((capability) => capability.linked)
      .map((capability) => capability.algorithm);

    expect(linked.sort()).toEqual([...LINKED_ALGORITHMS].sort());
    expect(addon.capabilities().map((capability) => capability.algorithm)).toHaveLength(15);
  });

  it(
    'passes its own round-trip self test for every linked algorithm',
    () => {
      for (const algorithm of LINKED_ALGORITHMS) {
        expect(
          failureCode(() => {
            addon.selfTest(algorithm);
          }),
          `${algorithm} self-test`,
        ).toBe('DID_NOT_THROW');
      }
    },
    SLOW_TEST_TIMEOUT_MS,
  );

  it('links all 12 SLH-DSA variants', () => {
    expect(SLH_DSA_ALGORITHMS).toHaveLength(12);
  });

  it(
    'generates SLH-DSA key pairs through the native boundary',
    () => {
      for (const algorithm of SLH_DSA_ALGORITHMS) {
        const pair = addon.generateKeyPair(algorithm);
        const key = pair.takePrivateKey();

        expect(pair.publicKey).toHaveLength(ALGORITHMS[algorithm].sizes.publicKey);
        expect(key.algorithm).toBe(algorithm);
        expect(key.isDestroyed).toBe(false);

        key.destroy();
        expect(key.isDestroyed).toBe(true);
      }
    },
    SLOW_TEST_TIMEOUT_MS,
  );
});

describe('errors cross the boundary as exceptions', () => {
  // Regression test: behind a type alias the napi macro returned the error object
  // as a normal value, so a failed verification looked like success.
  it('throws instead of returning an error object', () => {
    const pair = addon.generateKeyPair('ML-DSA-65');
    const key = pair.takePrivateKey();
    const signature = key.sign(text('message'), EMPTY);

    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('message'), signature, EMPTY);
      }),
    ).toBe('DID_NOT_THROW');
    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('other'), signature, EMPTY);
      }),
    ).toBe('VERIFICATION_FAILED');
    expect(failureCode(() => addon.generateKeyPair('nope'))).toBe('UNKNOWN_ALGORITHM');
    expect(failureCode(() => addon.peekKeystoreAlgorithm(text('not a keystore')))).toBe(
      'KEYSTORE_INVALID_FORMAT',
    );

    key.destroy();
  });

  it('never leaks caller input into messages', () => {
    const secretLooking = 'ThisPasswordMustNeverAppearInErrors';
    const pair = addon.generateKeyPair('ML-KEM-768');
    const key = pair.takePrivateKey();
    let message = '';
    return key
      .seal(text(secretLooking))
      .then((sealed) => addon.openPrivateKey(sealed, text('a different wrong password')))
      .catch((error: unknown) => {
        message = error instanceof Error ? error.message : '';
      })
      .then(() => {
        expect(message).toMatch(/^KEYSTORE_AUTHENTICATION_FAILED: /);
        expect(message).not.toContain('different');
        expect(message).not.toContain(secretLooking);
      });
  });
});

describe('ML-DSA-65', () => {
  it('generates, signs and verifies with registry sizes', () => {
    const pair = addon.generateKeyPair('ML-DSA-65');
    expect(pair.publicKey).toHaveLength(1952);

    const key = pair.takePrivateKey();
    expect(key.algorithm).toBe('ML-DSA-65');
    expect(key.isDestroyed).toBe(false);

    const signature = key.sign(text('hello'), text('ctx'));
    expect(signature).toHaveLength(3309);
    addon.verify('ML-DSA-65', pair.publicKey, text('hello'), signature, text('ctx'));
    key.destroy();
  });

  it('rejects modified messages, contexts and signatures', () => {
    const pair = addon.generateKeyPair('ML-DSA-65');
    const key = pair.takePrivateKey();
    const signature = key.sign(text('hello'), text('ctx'));

    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('hellp'), signature, text('ctx'));
      }),
    ).toBe('VERIFICATION_FAILED');
    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('hello'), signature, text('other'));
      }),
    ).toBe('VERIFICATION_FAILED');

    const tampered = Uint8Array.from(signature);
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('hello'), tampered, text('ctx'));
      }),
    ).toBe('VERIFICATION_FAILED');
    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey, text('hello'), signature.slice(1), text('ctx'));
      }),
    ).toBe('INVALID_LENGTH');
    expect(
      failureCode(() => {
        addon.verify('ML-DSA-65', pair.publicKey.slice(1), text('hello'), signature, text('ctx'));
      }),
    ).toBe('INVALID_LENGTH');
    key.destroy();
  });

  it('enforces the 255-byte context limit', () => {
    const key = addon.generateKeyPair('ML-DSA-65').takePrivateKey();
    expect(failureCode(() => key.sign(text('m'), new Uint8Array(255)))).toBe('DID_NOT_THROW');
    expect(failureCode(() => key.sign(text('m'), new Uint8Array(256)))).toBe('CONTEXT_TOO_LONG');
    key.destroy();
  });

  it('refuses every operation after destroy, and destroy is idempotent', () => {
    const key = addon.generateKeyPair('ML-DSA-65').takePrivateKey();
    key.destroy();
    key.destroy();

    expect(key.isDestroyed).toBe(true);
    expect(key.algorithm).toBe('ML-DSA-65');
    expect(failureCode(() => key.sign(text('m'), EMPTY))).toBe('HANDLE_DESTROYED');
    return expect(rejectionCode(key.seal(PASSWORD))).resolves.toBe('HANDLE_DESTROYED');
  });

  it('refuses KEM operations on a signature key and the reverse', () => {
    const signing = addon.generateKeyPair('ML-DSA-65').takePrivateKey();
    const kem = addon.generateKeyPair('ML-KEM-768');
    const encapsulation = addon.encapsulate('ML-KEM-768', kem.publicKey);

    expect(failureCode(() => signing.decapsulate(encapsulation.ciphertext))).toBe(
      'ALGORITHM_MISMATCH',
    );
    expect(failureCode(() => kem.takePrivateKey().sign(text('m'), EMPTY))).toBe(
      'ALGORITHM_MISMATCH',
    );
    expect(
      failureCode(() => {
        addon.verify('ML-KEM-768', kem.publicKey, text('m'), new Uint8Array(3309), EMPTY);
      }),
    ).toBe('ALGORITHM_MISMATCH');
    signing.destroy();
  });

  it('generates different keys each time', () => {
    const first = addon.generateKeyPair('ML-DSA-65').publicKey;
    const second = addon.generateKeyPair('ML-DSA-65').publicKey;
    expect(Buffer.from(first).equals(Buffer.from(second))).toBe(false);
  });

  it('allows the private key to be taken only once', () => {
    const pair = addon.generateKeyPair('ML-DSA-65');
    pair.takePrivateKey();
    expect(failureCode(() => pair.takePrivateKey())).toBe('HANDLE_DESTROYED');
  });
});

describe('ML-KEM-768', () => {
  it('encapsulates and decapsulates to the same 32-byte secret', () => {
    const pair = addon.generateKeyPair('ML-KEM-768');
    expect(pair.publicKey).toHaveLength(1184);
    const key = pair.takePrivateKey();

    const encapsulation = addon.encapsulate('ML-KEM-768', pair.publicKey);
    expect(encapsulation.ciphertext).toHaveLength(1088);

    const sent = encapsulation.takeSharedSecret();
    const received = key.decapsulate(encapsulation.ciphertext);
    expect(sent.expose()).toHaveLength(32);
    expect(Buffer.from(sent.expose()).equals(Buffer.from(received.expose()))).toBe(true);
    sent.destroy();
    received.destroy();
    key.destroy();
  });

  it('uses implicit rejection for modified ciphertexts and checks lengths', () => {
    const pair = addon.generateKeyPair('ML-KEM-768');
    const key = pair.takePrivateKey();
    const encapsulation = addon.encapsulate('ML-KEM-768', pair.publicKey);
    const sent = encapsulation.takeSharedSecret();

    const modified = Uint8Array.from(encapsulation.ciphertext);
    modified[0] = (modified[0] ?? 0) ^ 1;
    const rejected = key.decapsulate(modified);
    expect(Buffer.from(rejected.expose()).equals(Buffer.from(sent.expose()))).toBe(false);

    expect(failureCode(() => key.decapsulate(modified.slice(1)))).toBe('INVALID_LENGTH');
    expect(failureCode(() => addon.encapsulate('ML-KEM-768', pair.publicKey.slice(1)))).toBe(
      'INVALID_LENGTH',
    );
    key.destroy();
  });

  it('makes the shared secret unreadable after destroy and takes it only once', () => {
    const pair = addon.generateKeyPair('ML-KEM-768');
    const encapsulation = addon.encapsulate('ML-KEM-768', pair.publicKey);
    const secret = encapsulation.takeSharedSecret();

    expect(secret.isDestroyed).toBe(false);
    secret.destroy();
    secret.destroy();
    expect(secret.isDestroyed).toBe(true);
    expect(failureCode(() => secret.expose())).toBe('HANDLE_DESTROYED');
    expect(failureCode(() => encapsulation.takeSharedSecret())).toBe('HANDLE_DESTROYED');
  });
});

describe('keystore', () => {
  it('seals and reopens both algorithms asynchronously', async () => {
    const signing = addon.generateKeyPair('ML-DSA-65');
    const signingKey = signing.takePrivateKey();
    const sealed = await signingKey.seal(PASSWORD);

    expect(addon.peekKeystoreAlgorithm(sealed)).toBe('ML-DSA-65');
    const reopened = await addon.openPrivateKey(sealed, PASSWORD);
    expect(reopened.algorithm).toBe('ML-DSA-65');
    const signature = reopened.sign(text('after reopening'), EMPTY);
    addon.verify('ML-DSA-65', signing.publicKey, text('after reopening'), signature, EMPTY);

    const kem = addon.generateKeyPair('ML-KEM-768');
    const kemKey = kem.takePrivateKey();
    const encapsulation = addon.encapsulate('ML-KEM-768', kem.publicKey);
    const sent = encapsulation.takeSharedSecret();
    const kemSealed = await kemKey.seal(PASSWORD);
    // 55-byte header (10-byte algorithm name) + 64-byte seed + 16-byte tag.
    expect(kemSealed).toHaveLength(135);

    const kemReopened = await addon.openPrivateKey(kemSealed, PASSWORD);
    const received = kemReopened.decapsulate(encapsulation.ciphertext);
    expect(Buffer.from(received.expose()).equals(Buffer.from(sent.expose()))).toBe(true);
  });

  it('rejects wrong passwords, modified files and invalid passwords', async () => {
    const key = addon.generateKeyPair('ML-KEM-768').takePrivateKey();
    const sealed = await key.seal(PASSWORD);

    expect(await rejectionCode(addon.openPrivateKey(sealed, text('a wrong password')))).toBe(
      'KEYSTORE_AUTHENTICATION_FAILED',
    );

    const modified = Uint8Array.from(sealed);
    modified[modified.length - 1] = (modified[modified.length - 1] ?? 0) ^ 1;
    expect(await rejectionCode(addon.openPrivateKey(modified, PASSWORD))).toBe(
      'KEYSTORE_AUTHENTICATION_FAILED',
    );

    expect(await rejectionCode(addon.openPrivateKey(sealed, EMPTY))).toBe('INVALID_PASSWORD');
    expect(await rejectionCode(key.seal(new Uint8Array(1025)))).toBe('INVALID_PASSWORD');
    expect(await rejectionCode(addon.openPrivateKey(sealed.slice(0, 20), PASSWORD))).toBe(
      'KEYSTORE_INVALID_FORMAT',
    );
  });

  it('does not modify the password buffer it is given', async () => {
    const key = addon.generateKeyPair('ML-DSA-65').takePrivateKey();
    const password = text('a password that must stay intact');
    const copy = Uint8Array.from(password);
    await key.seal(password);
    expect(password).toEqual(copy);
  });

  it('keeps the event loop responsive while Argon2id runs', async () => {
    const key = addon.generateKeyPair('ML-KEM-768').takePrivateKey();
    let ticks = 0;
    const timer = setInterval(() => {
      ticks += 1;
    }, 2);
    try {
      await Promise.all([key.seal(PASSWORD), key.seal(PASSWORD), key.seal(PASSWORD)]);
    } finally {
      clearInterval(timer);
    }
    expect(ticks).toBeGreaterThan(0);
  });

  it('opens the Keystore v1 fixtures written before Milestone 2', async () => {
    const kemKey = await addon.openPrivateKey(loadV1Fixture('ml-kem-768.sqk'), V1_FIXTURE_PASSWORD);
    const secret = kemKey.decapsulate(loadV1Fixture('ml-kem-768.ciphertext'));
    // The addon returns a Node.js Buffer; compare the bytes, not the container type.
    expect(Uint8Array.from(secret.expose())).toEqual(loadV1Fixture('ml-kem-768.shared-secret'));

    const dsaKey = await addon.openPrivateKey(loadV1Fixture('ml-dsa-65.sqk'), V1_FIXTURE_PASSWORD);
    const publicKey = loadV1Fixture('ml-dsa-65.public');
    addon.verify(
      'ML-DSA-65',
      publicKey,
      V1_MESSAGE,
      loadV1Fixture('ml-dsa-65.signature'),
      V1_CONTEXT,
    );
    const fresh = dsaKey.sign(V1_MESSAGE, V1_CONTEXT);
    addon.verify('ML-DSA-65', publicKey, V1_MESSAGE, fresh, V1_CONTEXT);

    expect(addon.peekKeystoreAlgorithm(loadV1Fixture('ml-kem-768.sqk'))).toBe('ML-KEM-768');
  });
});
