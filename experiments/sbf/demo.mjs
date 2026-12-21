import { argv, platform } from 'node:process';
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
  function upload(bytes, mode = 'stage') {
    const input = JSON.stringify({
      mode,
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
  if (argv.includes('--vm-verify')) {
    const limited = upload(signature, 'standard').verification;
    assert.equal(limited.outcome, 'budget exhausted');
    log('Standard budget', limited);
    const good = upload(signature, 'diagnostic').verification;
    assert.equal(good.outcome, 'verified');
    log('Raised VM budget only, replay rejected', good);
    const bad = upload(altered, 'diagnostic').verification;
    assert.equal(bad.outcome, 'invalid signature');
    log('Raised VM budget only', bad);
  }
  if (argv.includes('--host-verify')) {
    const exe = join(
      import.meta.dirname,
      'verifier',
      'target',
      'release',
      platform === 'win32' ? 'verify-fixture.exe' : 'verify-fixture',
    );
    const check = (input) => execFileSync(exe, [], { input, encoding: 'utf8' }).trim();
    const snapshot = Buffer.from(result.snapshot, 'hex');
    assert.equal(snapshot.length, 1952 + 3427 + 16);
    assert.equal(check(snapshot), 'verified 1');
    assert.equal(check(Buffer.from(second.snapshot, 'hex')), 'invalid-signature');
    const replay = Buffer.from(snapshot);
    replay.writeBigUInt64LE(1n, replay.length - 16);
    assert.equal(check(replay), 'invalid-state');
    const expired = Buffer.from(snapshot);
    expired.writeBigUInt64LE(101n, expired.length - 8);
    assert.equal(check(expired), 'invalid-state');
    const incomplete = Buffer.from(snapshot);
    incomplete.writeUInt16LE(2829, 1952 + 116);
    assert.equal(check(incomplete), 'invalid-state');
    const wrongAccount = Buffer.from(snapshot);
    wrongAccount[1952 + 36] ^= 1;
    assert.equal(check(wrongAccount), 'invalid-state');
    log(
      'Rust host: proposed counter 1. Altered signature, replay, expiry, partial upload and wrong account rejected.',
    );
  }
} finally {
  pair.privateKey.destroy();
}
