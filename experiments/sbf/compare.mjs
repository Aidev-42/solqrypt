// Compare both programs on identical public inputs. No secrets leave the WASM backend.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { execFileSync } from 'node:child_process';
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
const measurements = [[], []];
const samples = 5;

function run(candidate, mode, key, signature, expected) {
  const input = JSON.stringify({
    candidate,
    mode,
    key: Buffer.from(key.bytes).toString('hex'),
    signature: Buffer.from(signature).toString('hex'),
  });
  const { verification, accepted, rejected } = JSON.parse(
    execFileSync('python', [join(import.meta.dirname, 'run.py')], { input, encoding: 'utf8' }),
  );
  assert.deepEqual(
    accepted.map((row) => row[0]),
    [1232, 1232, 1232, 769],
  );
  assert.equal(rejected.length, 8);
  assert.equal(verification.outcome, expected);
  assert.equal(verification.counter, expected === 'verified' ? 1 : 0);
  assert.ok(Number.isSafeInteger(verification.cu) && verification.cu > 0);
  return verification.cu;
}
for (let i = 0; i < samples; i++) {
  const pair = await scheme.generateKeyPair();
  try {
    const signature = await scheme.sign(pair.privateKey, message);
    await scheme.verify(pair.publicKey, message, signature);
    const changed = Buffer.from(signature);
    changed[0] ^= 1;
    const other = await scheme.generateKeyPair();
    other.privateKey.destroy();
    const wrongIntent = await scheme.sign(pair.privateKey, intent(binding, 0n, 101n));
    const negatives = [
      [pair.publicKey, changed],
      [other.publicKey, signature],
      [pair.publicKey, wrongIntent],
    ];
    for (const [key, bytes] of negatives) {
      await assert.rejects(scheme.verify(key, message, bytes), { code: 'VERIFICATION_FAILED' });
    }
    for (const candidate of [false, true]) {
      const cost = run(candidate, 'diagnostic', pair.publicKey, signature, 'verified');
      for (const [key, bytes] of negatives)
        run(candidate, 'diagnostic', key, bytes, 'invalid signature');
      run(
        candidate,
        'standard',
        pair.publicKey,
        signature,
        cost > 1400000 ? 'budget exhausted' : 'verified',
      );
      measurements[Number(candidate)].push(cost);
    }
  } finally {
    pair.privateKey.destroy();
  }
}
const median = (values) => [...values].sort((a, b) => a - b)[Math.floor(samples / 2)];
const [reference, candidate] = measurements;
const savings = 100 * (1 - median(candidate) / median(reference));
log(
  JSON.stringify({
    reference,
    candidate,
    medianCU: measurements.map(median),
    savingsPercent: Number(savings.toFixed(2)),
    withinBudget: candidate.every((v) => v <= 1400000),
  }),
);
assert.ok(median(candidate) < median(reference), 'Candidate is not cheaper');
