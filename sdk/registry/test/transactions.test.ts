/**
 * S8: every transaction the client builds fits the 1,232-byte legacy limit at maximum sizes, and
 * verification and precomputation steps carry a 1,400,000 compute-unit limit as their first
 * instruction. Also: the `@solana/kit` RPC adapter on a fake HTTP transport.
 */
import {
  address,
  createSolanaRpcFromTransport,
  type Instruction,
  type KeyPairSigner,
} from '@solana/kit';
import { beforeAll, describe, expect, it } from 'vitest';

import { COMPUTE_BUDGET_PROGRAM_ADDRESS } from '../src/constants.js';
import {
  activateInstruction,
  beginInstruction,
  cancelInstruction,
  closeRevokedInstruction,
  closeStageInstruction,
  createCounterInstruction,
  createStageInstruction,
  incrementInstruction,
  precomputeDeriveInstruction,
  precomputeFinalizeInstruction,
  precomputeGrowInstruction,
  precomputeInitInstruction,
  revokeInstruction,
  signatureFragmentInstruction,
  uploadKeyInstruction,
} from '../src/instructions.js';
import { decodeTransactionError } from '../src/errors.js';
import { fromKitRpc } from '../src/rpc.js';
import {
  DEFAULT_RETRY_POLICY,
  realScheduler,
  TransactionEngine,
  type SendOptions,
} from '../src/transactions.js';
import { newLedger, PROGRAM_ID, testSigner } from './helpers/common.js';
import type { FakeLedger } from './helpers/fake-ledger.js';

let ledger: FakeLedger;
let owner: KeyPairSigner;
let payer: KeyPairSigner;
const P = PROGRAM_ID;
const A = (n: number) =>
  address(
    [
      '8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR',
      'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JC',
      'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      '9rmWw3S6kyq2b9tK8zmQ1jFXgYJUH6Z6b7m5DqvZrPj4',
      '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY',
      '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
    ][n] ?? '',
  );

beforeAll(async () => {
  ({ ledger } = await newLedger());
  owner = await testSigner('owner/size');
  payer = await testSigner('payer');
});

interface Case {
  label: string;
  instructions: Instruction[];
  feePayer: () => KeyPairSigner;
  signers: () => KeyPairSigner[];
  limit?: number;
}

const signature = new Uint8Array(3309).fill(0xab);
const chunk = new Uint8Array(976).fill(0xcd);

function cases(): Case[] {
  const ids = { programId: P, identity: A(1), key: A(2), precompute: A(3) };
  const managed = { ...ids, owner: owner.address };
  const op = { ...ids, stage: A(4) };
  return [
    {
      label: 'begin + create stage',
      instructions: [
        beginInstruction({
          programId: P,
          payer: payer.address,
          owner: owner.address,
          identity: A(1),
          key: A(2),
        }),
        createStageInstruction({ programId: P, payer: payer.address, identity: A(1), stage: A(4) }),
      ],
      feePayer: () => payer,
      signers: () => [owner],
    },
    {
      label: 'upload key 1/2',
      instructions: [uploadKeyInstruction({ ...managed, offset: 0, chunk })],
      feePayer: () => owner,
      signers: () => [],
    },
    {
      label: 'upload key 2/2',
      instructions: [uploadKeyInstruction({ ...managed, offset: 976, chunk })],
      feePayer: () => owner,
      signers: () => [],
    },
    {
      label: 'precompute T1',
      instructions: [
        precomputeInitInstruction({ ...managed, payer: payer.address }),
        precomputeGrowInstruction(managed),
        precomputeGrowInstruction(managed),
        precomputeGrowInstruction(managed),
        precomputeDeriveInstruction({ ...managed, start: 0, count: 7 }),
      ],
      feePayer: () => payer,
      signers: () => [owner],
      limit: 1_400_000,
    },
    {
      label: 'precompute T2',
      instructions: [precomputeDeriveInstruction({ ...managed, start: 7, count: 15 })],
      feePayer: () => owner,
      signers: () => [],
      limit: 1_400_000,
    },
    {
      label: 'precompute T3',
      instructions: [
        precomputeDeriveInstruction({ ...managed, start: 22, count: 15 }),
        precomputeFinalizeInstruction(managed),
      ],
      feePayer: () => owner,
      signers: () => [],
      limit: 1_400_000,
    },
    ...[0, 943, 1886, 2829].map((offset) => ({
      label: `fragment at ${String(offset)}`,
      instructions: [
        signatureFragmentInstruction({
          programId: P,
          payer: payer.address,
          identity: A(1),
          stage: A(4),
          nonce: (1n << 64n) - 1n,
          expirySlot: (1n << 64n) - 1n,
          signature,
          offset,
        }),
      ],
      feePayer: () => payer,
      signers: () => [],
    })),
    {
      label: 'activate',
      instructions: [activateInstruction({ ...op, owner: owner.address })],
      feePayer: () => owner,
      signers: () => [],
      limit: 1_400_000,
    },
    {
      label: 'increment',
      instructions: [incrementInstruction({ ...op, submitter: payer.address, counter: A(5) })],
      feePayer: () => payer,
      signers: () => [],
      limit: 1_400_000,
    },
    {
      label: 'revoke',
      instructions: [revokeInstruction({ ...op, submitter: payer.address })],
      feePayer: () => payer,
      signers: () => [],
      limit: 1_400_000,
    },
    {
      label: 'create counter',
      instructions: [
        createCounterInstruction({
          programId: P,
          payer: payer.address,
          identity: A(1),
          counter: A(5),
        }),
      ],
      feePayer: () => payer,
      signers: () => [],
    },
    {
      label: 'cancel',
      instructions: [cancelInstruction({ ...managed })],
      feePayer: () => owner,
      signers: () => [],
    },
    {
      label: 'close revoked',
      instructions: [closeRevokedInstruction(managed)],
      feePayer: () => owner,
      signers: () => [],
    },
    {
      label: 'close stage',
      instructions: [closeStageInstruction({ programId: P, payer: payer.address, stage: A(4) })],
      feePayer: () => payer,
      signers: () => [],
    },
  ];
}

describe('transaction sizes and compute limits (S8)', () => {
  for (const price of [undefined, 1_000_000n]) {
    it(`every workflow transaction fits 1,232 bytes${price ? ' with a priority fee configured' : ''}`, async () => {
      const engine = new TransactionEngine(
        ledger,
        'confirmed',
        DEFAULT_RETRY_POLICY,
        realScheduler,
        () => undefined,
      );
      const sizes: Record<string, number> = {};
      for (const c of cases()) {
        const options: SendOptions = {
          label: c.label,
          ...(c.limit === undefined ? {} : { computeUnitLimit: c.limit }),
          ...(price === undefined ? {} : { computeUnitPriceMicroLamports: price }),
        };
        const built = await engine.build(c.instructions, c.feePayer(), c.signers(), options);
        expect(built.bytes, c.label).toBeLessThanOrEqual(1232);
        sizes[c.label] = built.bytes;
        const decoded = await ledger.decode(built.wire);
        const budget = decoded.instructions.filter(
          (ix) => ix.programAddress === COMPUTE_BUDGET_PROGRAM_ADDRESS,
        );
        if (c.limit !== undefined) {
          expect(decoded.instructions[0]?.programAddress, c.label).toBe(
            COMPUTE_BUDGET_PROGRAM_ADDRESS,
          );
          expect(Buffer.from(decoded.instructions[0]?.data ?? []).toString('hex')).toBe(
            '02c05c1500',
          );
        }
        const priced = budget.some((ix) => ix.data[0] === 3);
        if (price === undefined) {
          expect(priced).toBe(false);
        } else if (!c.label.startsWith('fragment') && !c.label.startsWith('upload key')) {
          expect(priced, c.label).toBe(true);
        }
        expect(decoded.signatures).toBe(1 + c.signers().length);
      }
      expect(Math.max(...Object.values(sizes))).toBeLessThanOrEqual(1232);
      if (price === undefined) {
        // Recorded for the report: the largest builders.
        expect(sizes['fragment at 0']).toBeGreaterThan(1150);
      }
    });
  }

  it('refuses an oversize transaction before signing', async () => {
    const engine = new TransactionEngine(
      ledger,
      'confirmed',
      DEFAULT_RETRY_POLICY,
      realScheduler,
      () => undefined,
    );
    const two = [0, 943].map((offset) =>
      signatureFragmentInstruction({
        programId: P,
        payer: payer.address,
        identity: A(1),
        stage: A(4),
        nonce: 0n,
        expirySlot: 0n,
        signature,
        offset,
      }),
    );
    await expect(engine.build(two, payer, [], { label: 'two fragments' })).rejects.toMatchObject({
      code: 'TRANSACTION_TOO_LARGE',
    });
    await expect(
      engine.build(two.slice(0, 1), payer, [], { label: 'limit', computeUnitLimit: 1_400_001 }),
    ).rejects.toMatchObject({ code: 'COMPUTE_LIMIT' });
  });
});

describe('@solana/kit RPC adapter', () => {
  it('parses kit responses into the client types (bigints, base64 data, statuses)', async () => {
    const seen: string[] = [];
    const responses: Record<string, unknown> = {
      getGenesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      getAccountInfo: {
        context: { slot: 5 },
        value: {
          data: ['AQID', 'base64'],
          executable: false,
          lamports: 1_461_600,
          owner: '11111111111111111111111111111111',
          rentEpoch: 0,
          space: 3,
        },
      },
      getSlot: 123,
      getBlockHeight: 120,
      getLatestBlockhash: {
        context: { slot: 5 },
        value: {
          blockhash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
          lastValidBlockHeight: 270,
        },
      },
      getMinimumBalanceForRentExemption: 2_672_640,
      simulateTransaction: {
        context: { slot: 5 },
        value: {
          err: { InstructionError: [1, { Custom: 103 }] },
          logs: ['Program log: x'],
          unitsConsumed: 1234,
          accounts: null,
          returnData: null,
        },
      },
      sendTransaction:
        '5mMyyUYubRrTXn7JXaPXqqXK4YXBzAGorFRS7H96saYNZtyMWTszp49GpvyrAH9jJc5YgafwyBAVabjY1vhJ69kE',
      getSignatureStatuses: {
        context: { slot: 5 },
        value: [
          {
            slot: 99,
            confirmations: null,
            err: null,
            confirmationStatus: 'finalized',
            status: { Ok: null },
          },
          null,
        ],
      },
      getTransaction: {
        slot: 99,
        blockTime: null,
        meta: {
          err: null,
          fee: 5000,
          computeUnitsConsumed: 910430,
          logMessages: ['a'],
          preBalances: [],
          postBalances: [],
          status: { Ok: null },
        },
        transaction: {
          message: {
            accountKeys: [],
            header: {
              numReadonlySignedAccounts: 0,
              numReadonlyUnsignedAccounts: 0,
              numRequiredSignatures: 1,
            },
            instructions: [],
            recentBlockhash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
          },
          signatures: [],
        },
      },
    };
    const transport = <T>({ payload }: { payload: unknown }): Promise<T> => {
      const { method, id, params } = payload as { method: string; id: number; params: unknown[] };
      seen.push(
        `${method} ${JSON.stringify(params, (_k, v: unknown) => (typeof v === 'bigint' ? `${v.toString()}n` : v))}`,
      );
      return Promise.resolve({ jsonrpc: '2.0', id, result: responses[method] } as T);
    };
    const rpc = fromKitRpc(createSolanaRpcFromTransport(transport));
    expect(await rpc.getGenesisHash()).toBe('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG');
    const account = await rpc.getAccountInfo(PROGRAM_ID, 'confirmed');
    expect(Array.from(account?.data ?? [])).toEqual([1, 2, 3]);
    expect(account?.lamports).toBe(1_461_600n);
    expect(await rpc.getSlot('confirmed')).toBe(123n);
    expect(await rpc.getBlockHeight('confirmed')).toBe(120n);
    expect((await rpc.getLatestBlockhash('confirmed')).lastValidBlockHeight).toBe(270n);
    expect(await rpc.getMinimumBalanceForRentExemption(256)).toBe(2_672_640n);
    const simulation = await rpc.simulateTransaction(
      'AQ==' as Parameters<typeof rpc.simulateTransaction>[0],
      'confirmed',
    );
    expect(simulation.unitsConsumed).toBe(1234n);
    // Kit returns every integer of the error as a bigint; the decoder accepts both forms.
    expect(simulation.err).toEqual({ InstructionError: [1n, { Custom: 103n }] });
    expect(decodeTransactionError(simulation.err)).toMatchObject({
      code: 'NONCE_MISMATCH',
      programErrorCode: 103,
      instructionIndex: 1,
    });
    const sig = await rpc.sendTransaction('AQ==' as Parameters<typeof rpc.sendTransaction>[0]);
    const statuses = await rpc.getSignatureStatuses([sig, sig]);
    expect(statuses[0]?.confirmationStatus).toBe('finalized');
    expect(statuses[1]).toBeNull();
    const meta = await rpc.getTransaction(sig, 'confirmed');
    expect(meta?.computeUnitsConsumed).toBe(910_430n);
    expect(meta?.fee).toBe(5000n);
    expect(seen.find((line) => line.startsWith('sendTransaction'))).toContain(
      '"skipPreflight":true',
    );
    expect(seen.find((line) => line.startsWith('sendTransaction'))).toContain('"maxRetries":"0n"');
    expect(seen.find((line) => line.startsWith('getTransaction'))).toContain(
      '"maxSupportedTransactionVersion":1',
    );
    expect(seen.find((line) => line.startsWith('getSignatureStatuses'))).toContain(
      '"searchTransactionHistory":true',
    );
  });

  it('classifies HTTP 429/5xx as transient and JSON-RPC errors as final', async () => {
    const make = (error: unknown) =>
      fromKitRpc(
        createSolanaRpcFromTransport(() =>
          Promise.reject(error instanceof Error ? error : new Error(String(error))),
        ),
      );
    const http = Object.assign(new Error('HTTP error (503)'), { context: { statusCode: 503 } });
    await expect(make(http).getSlot('confirmed')).rejects.toMatchObject({
      name: 'RpcFailure',
      transient: true,
      status: 503,
    });
    const forbidden = Object.assign(new Error('HTTP error (403)'), {
      context: { statusCode: 403 },
    });
    await expect(make(forbidden).getSlot('confirmed')).rejects.toMatchObject({ transient: false });
    const json = Object.assign(new Error('JSON-RPC error'), { context: { __code: -32602 } });
    await expect(make(json).getSlot('confirmed')).rejects.toMatchObject({ transient: false });
  });
});
