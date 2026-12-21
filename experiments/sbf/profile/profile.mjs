// M5.4.0 interoperability check: the SDK WASM backend must agree with the deterministic
// corpus. Every vector must verify, its message must equal the SDK intent encoding for the
// vector's nonce and expiry, and simple mutations must be rejected.
// Usage: node experiments/sbf/profile/profile.mjs CORPUS.json
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { log } from 'node:console';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import process from 'node:process';
import { loadWasmBackend } from '../../../sdk/typescript/dist/wasm.js';
import * as glue from '../../../sdk/typescript/wasm/solqrypt_wasm.js';
import { intent } from '../../../sdk/typescript/test/experiments/counter.ts';

const path = process.argv[2];
assert.ok(path, 'usage: profile.mjs CORPUS.json');
const raw = await readFile(path);
const corpus = JSON.parse(raw.toString('utf8'));
assert.equal(corpus.algorithm, 'ML-DSA-65');
assert.ok(corpus.vectors.length >= 25);

const wasmPath = join(import.meta.dirname, '../../../sdk/typescript/wasm/solqrypt_wasm_bg.wasm');
const wasm = await readFile(wasmPath);
const backend = await loadWasmBackend({ glue, wasm });
const scheme = await backend.signatureScheme('ML-DSA-65');
const binding = {
  genesis: Buffer.alloc(32, 1),
  program: Buffer.alloc(32, 2),
  keyAccount: Buffer.alloc(32, 3),
  counterAccount: Buffer.alloc(32, 4),
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const seen = { key: new Set(), message: new Set(), signature: new Set() };
const rows = [];
for (const [index, vector] of corpus.vectors.entries()) {
  const key = { algorithm: 'ML-DSA-65', bytes: Buffer.from(vector.key, 'hex') };
  const message = Buffer.from(vector.message, 'hex');
  const signature = Buffer.from(vector.signature, 'hex');
  assert.equal(key.bytes.length, 1952);
  assert.equal(signature.length, 3309);
  assert.deepEqual(
    Buffer.from(intent(binding, BigInt(vector.nonce), BigInt(vector.expiry))),
    message,
  );
  await scheme.verify(key, message, signature);

  const changedSignature = Buffer.from(signature);
  changedSignature[0] ^= 1;
  const changedMessage = Buffer.from(message);
  changedMessage[message.length - 1] ^= 1;
  const otherKey = {
    algorithm: 'ML-DSA-65',
    bytes: Buffer.from(corpus.vectors[(index + 1) % corpus.vectors.length].key, 'hex'),
  };
  for (const [k, m, s] of [
    [key, message, changedSignature],
    [key, changedMessage, signature],
    [otherKey, message, signature],
  ]) {
    await assert.rejects(scheme.verify(k, m, s), { code: 'VERIFICATION_FAILED' });
  }
  for (const [name, bytes] of [
    ['key', key.bytes],
    ['message', message],
    ['signature', signature],
  ]) {
    seen[name].add(sha256(bytes));
  }
  rows.push({ id: vector.id, accepted: true, negativesRejected: 3 });
}
for (const name of Object.keys(seen))
  assert.equal(seen[name].size, corpus.vectors.length, `${name} not distinct`);

log(
  JSON.stringify({
    format: 'solqrypt-m540-interop/1',
    corpusSha256: sha256(raw),
    wasmSha256: sha256(wasm),
    vectors: rows.length,
    distinct: { keys: seen.key.size, messages: seen.message.size, signatures: seen.signature.size },
    rows,
  }),
);
