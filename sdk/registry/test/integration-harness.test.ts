/**
 * Unit tests of the P4 integration harness (no validator needed): local-only arguments, the
 * evidence guard against secret material, and the client-side fault wrapper.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Base64EncodedWireTransaction, Signature } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import {
  assertNoSecrets,
  environment,
  FaultRpc,
  loadBackend,
  mlDsaKey,
  mlDsaScheme,
  parseArgs,
  receiptAccounting,
  rejectedWithoutEffects,
  sameTransactionResult,
  summarize,
  toJson,
  writeEvidence,
} from '../integration/harness.ts';
import { encodeRegistryMessage } from '../src/message.js';
import { keyDigest } from '../src/pda.js';
import { MessageKind } from '../src/constants.js';
import type { RegistryRpc } from '../src/rpc.js';
import { transferKey } from '../integration/harness.ts';

const PROGRAM = 'BEuAFNpcsixyN5uhaB4TF5W1H6bRpSYrvtE76XdMEysk';
const SHA = 'ab'.repeat(32);

describe('parseArgs', () => {
  const base = ['node', 'x', '--program', PROGRAM, '--program-sha256', SHA, '--out', '/tmp/x'];
  it('accepts a loopback validator URL', () => {
    expect(parseArgs([...base, '--url', 'http://127.0.0.1:8899']).url).toBe(
      'http://127.0.0.1:8899',
    );
  });
  it.each([
    'https://api.devnet.solana.com',
    'https://api.mainnet-beta.solana.com',
    'http://10.0.0.5:8899',
  ])('refuses %s (local validator only)', (url) => {
    expect(() => parseArgs([...base, '--url', url])).toThrow(/local validator only/);
  });
  it('selects the ML-DSA backend (default native)', () => {
    const local = [...base, '--url', 'http://127.0.0.1:8899'];
    expect(parseArgs(local).backend).toBe('native');
    expect(parseArgs([...local, '--backend', 'wasm']).backend).toBe('wasm');
    expect(() => parseArgs([...local, '--backend', 'gpu'])).toThrow(/native or wasm/);
  });
  it('requires a 64-digit program hash', () => {
    const args = ['node', 'x', '--url', 'http://127.0.0.1:8899', '--program', PROGRAM];
    expect(() => parseArgs([...args, '--program-sha256', 'abc', '--out', '/tmp/x'])).toThrow();
  });
});

describe('evidence guard', () => {
  const keypairArray = `[${Array.from({ length: 64 }, (_, i) => String(i)).join(', ')}]`;
  // Built at run time so that no secret-shaped literal appears in the repository.
  const phraseLabel = ['recovery', 'phrase'].join(' ');
  const pem = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
  it.each([
    ['a Solana keypair array', keypairArray],
    ['a recovery-phrase marker', `${phraseLabel}: alpha bravo`],
    ['a PEM private-key header', pem],
  ])('refuses %s', (_name, text) => {
    expect(() => {
      assertNoSecrets(text);
    }).toThrow(/evidence refused/);
    const dir = mkdtempSync(join(tmpdir(), 'p4-guard-'));
    try {
      expect(() => {
        writeEvidence(join(dir, 'e.json'), { text });
      }).toThrow(/evidence refused/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('writes ordinary evidence; bigints as strings, bytes as lengths', () => {
    const dir = mkdtempSync(join(tmpdir(), 'p4-guard-'));
    try {
      writeEvidence(join(dir, 'e.json'), { slot: 12n, data: new Uint8Array(3309) });
      expect(JSON.parse(readFileSync(join(dir, 'e.json'), 'utf8'))).toEqual({
        slot: '12',
        data: '<3309 bytes>',
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    expect(toJson([1n])).toContain('"1"');
  });
});

describe('FaultRpc', () => {
  const sent: string[] = [];
  const inner = {
    sendTransaction: (wire: Base64EncodedWireTransaction) => {
      sent.push(wire);
      return Promise.resolve('sig' as Signature);
    },
  } as unknown as RegistryRpc;
  it('forwards, withholds and loses responses as configured, and records each fault', async () => {
    const faults = ['forward', 'withhold', 'forward-lose-response'] as const;
    const rpc = new FaultRpc(
      inner,
      (_w, i) => faults[i] ?? 'forward',
      () => 'withheld' as Signature,
    );
    expect(await rpc.sendTransaction('a' as Base64EncodedWireTransaction)).toBe('sig');
    expect(await rpc.sendTransaction('b' as Base64EncodedWireTransaction)).toBe('withheld');
    await expect(rpc.sendTransaction('c' as Base64EncodedWireTransaction)).rejects.toThrow(
      /injected fault/,
    );
    expect(sent).toEqual(['a', 'c']);
    expect(rpc.withheld).toEqual(['b']);
    expect(rpc.injected).toEqual([
      { fault: 'withhold', at: 1 },
      { fault: 'forward-lose-response', at: 2 },
    ]);
    expect(rpc.calls.map((c) => c.method)).toEqual(['sendTransaction', 'sendTransaction']);
  });
});

describe('summarize', () => {
  it('reports n, min, median and max', () => {
    expect(summarize([3, 1, 2])).toEqual({ n: 3, min: 1, median: 2, max: 3 });
    expect(summarize([])).toEqual({ n: 0, min: 0, median: 0, max: 0 });
  });
});

describe('backends and key transfer (native and WASM)', () => {
  const args = parseArgs([
    'node',
    'x',
    '--url',
    'http://127.0.0.1:8899',
    '--program',
    PROGRAM,
    '--program-sha256',
    SHA,
    '--out',
    '/tmp/x',
  ]);
  const env = environment(args);
  const owner = 'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JC' as Parameters<typeof mlDsaKey>[1];

  it('loads both backends', async () => {
    expect((await loadBackend('native')).runtime).toBeTypeOf('string');
    expect((await loadBackend('wasm')).runtime).toBeTypeOf('string');
    expect((await loadBackend('native')).runtime).not.toBe((await loadBackend('wasm')).runtime);
  });

  it.each([
    ['native', 'wasm'],
    ['wasm', 'native'],
  ] as const)(
    'a %s key opened in %s signs registry messages the origin verifies',
    async (from, to) => {
      const key = await mlDsaKey(env, owner, from);
      const moved = await transferKey(env, key, to, owner);
      try {
        expect(moved.backend).toBe(to);
        expect(Buffer.from(moved.raw.publicKey).equals(Buffer.from(key.raw.publicKey))).toBe(true);
        const message = encodeRegistryMessage({
          kind: MessageKind.CounterIncrement,
          networkId: new Uint8Array(32).fill(1),
          programId: args.program,
          owner,
          keyDigest: await keyDigest(key.raw.publicKey),
          generation: 0n,
          nonce: 1n,
          expirySlot: 100n,
        });
        const signature = await moved.raw.sign(message);
        const verifier = await mlDsaScheme(from);
        await expect(
          verifier.verify(key.keyPair.publicKey, message, signature),
        ).resolves.toBeUndefined();
        const corrupted = Uint8Array.from(signature);
        corrupted[10] = (corrupted[10] ?? 0) ^ 1;
        await expect(verifier.verify(key.keyPair.publicKey, message, corrupted)).rejects.toThrow();
      } finally {
        key.destroy();
        moved.destroy();
      }
    },
  );
});

describe('F8: exact transaction result comparison', () => {
  const invalidSignature = {
    code: 'INVALID_SIGNATURE',
    programErrorCode: 65,
    instructionIndex: 1,
    description: 'instruction 1: custom error 65',
  } as const;
  it('accepts the recorded custom error (number and bigint forms)', () => {
    expect(sameTransactionResult(invalidSignature, { InstructionError: [1, { Custom: 65 }] })).toBe(
      true,
    );
    expect(
      sameTransactionResult(invalidSignature, { InstructionError: [1n, { Custom: 65n }] }),
    ).toBe(true);
  });
  it('rejects another custom error: expected 65, landed 103 (reproduced false positive)', () => {
    expect(
      sameTransactionResult(invalidSignature, { InstructionError: [1, { Custom: 103 }] }),
    ).toBe(false);
  });
  it('rejects the same error at another instruction index', () => {
    expect(sameTransactionResult(invalidSignature, { InstructionError: [0, { Custom: 65 }] })).toBe(
      false,
    );
  });
  it('success and failure never match each other', () => {
    expect(sameTransactionResult(null, null)).toBe(true);
    expect(sameTransactionResult(null, { InstructionError: [1, { Custom: 65 }] })).toBe(false);
    expect(sameTransactionResult(invalidSignature, null)).toBe(false);
  });
});

describe('F9: post-revocation probes evaluated per backend', () => {
  const refused = { code: 'REVOKED', signedDelta: 0, sendsDelta: 0 };
  it('passes only a probe that was itself refused with REVOKED and had no effect', () => {
    expect(rejectedWithoutEffects({ backend: 'native', ...refused }, 'REVOKED')).toBe(true);
    expect(
      rejectedWithoutEffects({ backend: 'wasm', ...refused, code: 'no error' }, 'REVOKED'),
    ).toBe(false);
    expect(rejectedWithoutEffects({ backend: 'wasm', ...refused, signedDelta: 1 }, 'REVOKED')).toBe(
      false,
    );
    expect(rejectedWithoutEffects({ backend: 'wasm', ...refused, sendsDelta: 1 }, 'REVOKED')).toBe(
      false,
    );
  });
  it.each([
    ['only the second backend refuses', ['no error', 'REVOKED']],
    ['only the first backend refuses', ['REVOKED', 'no error']],
  ])('%s → not every backend passes (reproduced false positives)', (_name, codes) => {
    const probes = (['native', 'wasm'] as const).map((backend, i) => ({
      backend,
      code: codes[i] ?? '',
      signedDelta: 0,
      sendsDelta: 0,
    }));
    expect(probes.every((p) => rejectedWithoutEffects(p, 'REVOKED'))).toBe(false);
    // The previous shared variable kept only the last code, so one of these cases passed.
    let after = 'no error';
    for (const p of probes) {
      if (p.code !== 'no error') {
        after = p.code;
      }
    }
    expect(after).toBe('REVOKED');
  });
});

describe('F10: receipt accounting by distinct signature', () => {
  it('reports a confirmed outcome without a receipt (the S10 late-landed case)', () => {
    const accounting = receiptAccounting(['a', 'b'], ['b', 'late']);
    expect(accounting.confirmedWithoutReceipt).toEqual(['late']);
    expect(accounting.distinctReceipts).toBe(2);
  });
  it('counts duplicates and confirmed outcomes once', () => {
    const accounting = receiptAccounting(['a', 'a', 'b'], ['a', 'a', 'b']);
    expect(accounting).toEqual({
      receipts: 3,
      distinctReceipts: 2,
      duplicateReceipts: 1,
      confirmedOutcomes: 2,
      confirmedWithoutReceipt: [],
    });
  });
});
