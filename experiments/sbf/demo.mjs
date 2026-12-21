import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { Buffer } from 'node:buffer';
import { log } from 'node:console';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { loadWasmBackend } from '../../sdk/typescript/dist/wasm.js';
import * as glue from '../../sdk/typescript/wasm/solqrypt_wasm.js';
import { intent } from '../../sdk/typescript/test/experiments/counter.ts';
const wasm = await readFile(
  join(import.meta.dirname, '../../sdk/typescript/wasm/solqrypt_wasm_bg.wasm'),
);
const backend = await loadWasmBackend({ glue, wasm });
const scheme = await backend.signatureScheme('ML-DSA-65');
const binding = {
  genesis: Buffer.alloc(32, 1),
  program: Buffer.alloc(32, 2),
  keyAccount: Buffer.alloc(32, 3),
  counterAccount: Buffer.alloc(32, 4),
};
const message = intent(binding, 0n, 100n);
const pair = await scheme.generateKeyPair();
try {
  const signature = await scheme.sign(pair.privateKey, message);
  function upload(bytes) {
    const input = JSON.stringify({
      key: Buffer.from(pair.publicKey.bytes).toString('hex'),
      signature: Buffer.from(bytes).toString('hex'),
    });
    return JSON.parse(
      execFileSync('python', [join(import.meta.dirname, 'run.py')], { input, encoding: 'utf8' }),
    );
  }
  const result = upload(signature);
  assert.deepEqual(
    result.accepted.map((row) => row[0]),
    [1232, 1232, 1232, 769],
  );
  assert.equal(result.rejected.length, 8);
  log('LiteSVM [wire bytes, CU]', result.accepted);
  log('Rejected without state changes', result.rejected);
  await scheme.verify(pair.publicKey, message, Buffer.from(result.signature, 'hex'));
  log('ML-DSA-65 verified outside the VM. Counter unchanged.');
  const altered = Buffer.from(signature);
  altered[0] ^= 1;
  const second = upload(altered);
  await assert.rejects(
    scheme.verify(pair.publicKey, message, Buffer.from(second.signature, 'hex')),
    { code: 'VERIFICATION_FAILED' },
  );
  log('Altered signature staged, then rejected by WASM.');
} finally {
  pair.privateKey.destroy();
}
