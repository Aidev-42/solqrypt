import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import type { Backend } from '../src/index.js';
import { loadNodeBackend } from '../src/node.js';
import { loadWasmBackend } from '../src/wasm.js';
import { loadWasmArtifacts } from './helpers/wasm-node.js';

// Synthetic IDs in order: genesis hash, program, key account, counter account.
const nonce = 0x0102030405060708n;
const expiry = 0x1112131415161718n;
const max = (1n << 64n) - 1n;

function intent(): Uint8Array {
  const message = new Uint8Array(162);
  message.set(new TextEncoder().encode('SolQrypt/counter'));
  message[16] = 1;
  for (let i = 0; i < 4; i++) message.fill(i + 1, 17 + i * 32, 49 + i * 32);
  message[145] = 1;
  const view = new DataView(message.buffer);
  view.setBigUint64(146, nonce, true);
  view.setBigUint64(154, expiry, true);
  return message;
}

async function exercise(producer: Backend, consumer: Backend) {
  const message = intent();
  const fixture = readFileSync(
    new URL('../../../experiments/rattle/counter.hex', import.meta.url),
    'utf8',
  ).trim();
  expect(Buffer.from(message).toString('hex')).toBe(fixture);
  const signer = await producer.signatureScheme('ML-DSA-65');
  const verifier = await consumer.signatureScheme('ML-DSA-65');
  const pair = await signer.generateKeyPair();
  try {
    const signature = await signer.sign(pair.privateKey, message);
    const verify = (bytes: Uint8Array) => verifier.verify(pair.publicKey, bytes, signature);
    await verify(message);
    for (const offset of [0, 16, 17, 49, 81, 113, 145, 146, 154]) {
      const changed = message.slice();
      changed[offset] = (changed[offset] ?? 0) ^ 1;
      await expect(verify(changed)).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' });
    }
    await expect(verify(message.slice(0, -1))).rejects.toMatchObject({
      code: 'VERIFICATION_FAILED',
    });
    const other = await verifier.generateKeyPair();
    try {
      await expect(verifier.verify(other.publicKey, message, signature)).rejects.toMatchObject({
        code: 'VERIFICATION_FAILED',
      });
    } finally {
      other.privateKey.destroy();
    }
    // Simulate an atomic compare-and-increment against the verified bytes.
    const signed = new DataView(message.buffer);
    const apply = async (current: bigint, slot: bigint) => {
      await verify(message);
      if (
        current !== signed.getBigUint64(146, true) ||
        slot > signed.getBigUint64(154, true) ||
        current === max
      )
        return current;
      return current + 1n;
    };
    const next = await apply(nonce, expiry);
    expect(next).toBe(nonce + 1n);
    expect(await apply(next, expiry)).toBe(next);
    expect(await apply(nonce, expiry + 1n)).toBe(nonce);
  } finally {
    pair.privateKey.destroy();
  }
}

async function wasmBackend() {
  const { glue, bytes } = await loadWasmArtifacts();
  return loadWasmBackend({ glue, wasm: bytes });
}

it('checks the counter fixture with WebAssembly', async () => {
  const wasm = await wasmBackend();
  await exercise(wasm, wasm);
}, 30000);
it('checks signed counter intents in both native and WebAssembly directions', async () => {
  const native = await loadNodeBackend();
  const wasm = await wasmBackend();
  await exercise(native, wasm);
  await exercise(wasm, native);
}, 30000);
