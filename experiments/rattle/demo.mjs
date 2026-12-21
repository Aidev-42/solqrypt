import { Buffer } from 'node:buffer';
import { argv } from 'node:process';
import { receive } from './host.mjs';
import { transport } from '../../sdk/typescript/test/experiments/transport.ts';
import assert from 'node:assert/strict';
import { log } from 'node:console';
import { readFile } from 'node:fs/promises';
import { URL } from 'node:url';
import { loadWasmBackend } from '../../sdk/typescript/dist/wasm.js';
import * as glue from '../../sdk/typescript/wasm/solqrypt_wasm.js';
import { intent, localCounter } from '../../sdk/typescript/test/experiments/counter.ts';

const wasm = await readFile(
  new URL('../../sdk/typescript/wasm/solqrypt_wasm_bg.wasm', import.meta.url),
);
const backend = await loadWasmBackend({ glue, wasm });
const scheme = await backend.signatureScheme('ML-DSA-65');
const binding = {
  genesis: new Uint8Array(32).fill(1),
  program: new Uint8Array(32).fill(2),
  keyAccount: new Uint8Array(32).fill(3),
  counterAccount: new Uint8Array(32).fill(4),
};
const pair = await scheme.generateKeyPair();
try {
  let slot = 100n;
  const counter = localCounter(scheme, pair.publicKey, binding, 0n, () => slot);
  const message = intent(binding, 0n, slot);
  const signature = await scheme.sign(pair.privateKey, message);
  log('Local WASM experiment | ML-DSA-65 | synthetic accounts');
  log('Raw bytes (not a transaction)', {
    intent: message.length,
    signature: signature.length,
    publicKey: pair.publicKey.bytes.length,
  });
  await assert.rejects(counter.submit(0n, 101n, signature), { code: 'VERIFICATION_FAILED' });
  assert.equal(counter.value(), 0n);
  log('Altered expiry rejected | counter 0');
  const session = transport(binding, 0n, slot);
  const packets = session.pack(signature);
  log(
    'Signed legacy packet sizes (offline)',
    packets.map((p) => p.length),
  );
  const recovered = session.unpack(packets);
  assert.ok(recovered.equals(signature));
  let candidate = recovered;
  if (argv.includes('--rust')) {
    // unpack authenticated the fixed packet layout above. The first key starts
    // after the signature vector, message header and account count.
    const payer = (p) => p.subarray(69, 101);
    const input = Buffer.concat([
      payer(packets[0]),
      ...packets.flatMap((p) => [payer(p), p.subarray(270)]),
    ]);
    candidate = receive(input);
    assert.ok(candidate.equals(recovered));
  }
  const submit = () => counter.submit(0n, 100n, candidate);
  const results = await Promise.allSettled([submit(), submit()]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(counter.value(), 1n);
  await assert.rejects(submit(), /Unexpected nonce/);
  log('Two concurrent requests, one accepted. Replay rejected | counter 1');
  const second = await scheme.sign(pair.privateKey, intent(binding, 1n, 100n));
  slot = 101n;
  await assert.rejects(counter.submit(1n, 100n, second), /Expired/);
  assert.equal(counter.value(), 1n);
  log('Expired request rejected | counter 1');
} finally {
  pair.privateKey.destroy();
}
