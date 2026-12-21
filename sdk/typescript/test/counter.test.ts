import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import type { Backend } from '../src/index.js';
import { loadNodeBackend } from '../src/node.js';
import { loadWasmBackend } from '../src/wasm.js';
import { loadWasmArtifacts } from './helpers/wasm-node.js';

import { transport } from './experiments/transport.js';
import { intent, localCounter } from './experiments/counter.js';

// Synthetic IDs in order: genesis hash, program, key account, counter account.
const nonce = 0x0102030405060708n;
const expiry = 0x1112131415161718n;
const max = (1n << 64n) - 1n;

const binding = {
  genesis: new Uint8Array(32).fill(1),
  program: new Uint8Array(32).fill(2),
  keyAccount: new Uint8Array(32).fill(3),
  counterAccount: new Uint8Array(32).fill(4),
};
it('rejects invalid identifiers and integers before encoding', () => {
  expect(() => intent({ ...binding, program: new Uint8Array(31) }, 0n, 0n)).toThrow(RangeError);
  expect(() => intent(binding, -1n, 0n)).toThrow(RangeError);
  expect(() => intent(binding, 0n, max + 1n)).toThrow(RangeError);
});

async function exercise(producer: Backend, consumer: Backend) {
  const message = intent(binding, nonce, expiry);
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
    let slot = expiry;
    const counter = localCounter(verifier, pair.publicKey, binding, nonce, () => slot);
    const submit = () => counter.submit(nonce, expiry, signature);
    for (const field of ['genesis', 'program', 'keyAccount', 'counterAccount'] as const) {
      const foreign = intent({ ...binding, [field]: new Uint8Array(32).fill(5) }, nonce, expiry);
      const wrong = await signer.sign(pair.privateKey, foreign);
      await expect(counter.submit(nonce, expiry, wrong)).rejects.toMatchObject({
        code: 'VERIFICATION_FAILED',
      });
    }
    await expect(counter.submit(nonce, expiry + 1n, signature)).rejects.toMatchObject({
      code: 'VERIFICATION_FAILED',
    });
    await expect(counter.submit(nonce, expiry, signature.slice(1))).rejects.toThrow();
    expect(counter.value()).toBe(nonce);
    const pending = submit();
    slot += 1n;
    await expect(pending).rejects.toThrow('Expired');
    expect(counter.value()).toBe(nonce);

    const live = localCounter(verifier, pair.publicKey, binding, nonce, () => expiry);
    const session = transport(binding, nonce, expiry);
    const packets = session.pack(signature);
    expect(packets.map((p) => p.length)).toEqual([1232, 1232, 1232, 769]);
    expect(() => session.unpack(packets.slice(1))).toThrow();
    expect(() => session.unpack(packets.slice(0, -1))).toThrow();
    expect(() => session.unpack([...packets, ...packets])).toThrow();
    expect(() => session.unpack([...packets].reverse())).toThrow();
    expect(() => transport(binding, nonce, expiry).unpack(packets)).toThrow();
    const damaged = packets.map((p) => Buffer.from(p));
    for (const p of damaged) p[p.length - 1] = p.readUInt8(p.length - 1) ^ 1;
    expect(() => session.unpack(damaged)).toThrow();
    // A valid payer signature cannot authorize a different ML-DSA signature.
    const foreign = session.unpack(session.pack(new Uint8Array(signature.length)));
    await expect(live.submit(nonce, expiry, foreign)).rejects.toThrow();
    expect(live.value()).toBe(nonce);
    const restored = session.unpack(packets);
    expect(restored.equals(signature)).toBe(true);
    const attempt = () => live.submit(nonce, expiry, restored);
    const results = await Promise.allSettled([attempt(), attempt()]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(live.value()).toBe(nonce + 1n);
    await expect(attempt()).rejects.toThrow('Unexpected nonce');
    expect(live.value()).toBe(nonce + 1n);
    const next = await signer.sign(pair.privateKey, intent(binding, nonce + 1n, expiry));
    expect(await live.submit(nonce + 1n, expiry, next)).toBe(nonce + 2n);
    const full = localCounter(verifier, pair.publicKey, binding, max, () => expiry);
    const last = await signer.sign(pair.privateKey, intent(binding, max, expiry));
    await expect(full.submit(max, expiry, last)).rejects.toThrow('Counter exhausted');
    expect(full.value()).toBe(max);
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
