// A network-free ML-DSA-65 example. Run inside the detached consumer.
import assert from 'node:assert/strict';
import console from 'node:console';
import process from 'node:process';
import { TextEncoder } from 'node:util';
import { loadPreviewBackend } from './load-backend.mjs';

async function main() {
  const [mode, ...rest] = process.argv.slice(2);
  assert(!rest.length && (mode === 'native' || mode === 'wasm'));
  const backend = await loadPreviewBackend(mode);
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const pair = await scheme.generateKeyPair();
  try {
    const message = new TextEncoder().encode('SolQrypt private developer preview');
    const signature = await scheme.sign(pair.privateKey, message);
    await scheme.verify(pair.publicKey, message, signature);
    assert.equal(pair.publicKey.bytes.length, 1952);
    assert.equal(signature.length, 3309);
    const changed = new Uint8Array(message);
    changed[0] ^= 1;
    await assert.rejects(() => scheme.verify(pair.publicKey, changed, signature), {
      code: 'VERIFICATION_FAILED',
    });
    console.log(
      JSON.stringify({
        runtime: backend.runtime,
        algorithm: scheme.algorithm,
        publicKeyBytes: pair.publicKey.bytes.length,
        signatureBytes: signature.length,
        verified: true,
        changedMessageRejected: true,
      }),
    );
  } finally {
    pair.privateKey.destroy();
  }
}

try {
  await main();
} catch {
  console.error('STOP: offline crypto example failed');
  process.exitCode = 1;
}
