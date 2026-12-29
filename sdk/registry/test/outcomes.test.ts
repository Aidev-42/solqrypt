/**
 * S9 (amendment 2): explicit outcome reconciliation, never re-signing ambiguous operations,
 * dropped responses and confirmations, stale RPC data, blockhash expiry, concurrent clients,
 * transient RPC failures, and redaction of external text in errors and events.
 */
import type { KeyPairSigner } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { InstructionTag, MessageKind } from '../src/constants.js';
import type { OperationOutcome, RegistryClient } from '../src/client.js';
import { RpcFailure } from '../src/rpc.js';
import type { RegistryEvent } from '../src/transactions.js';
import type { DecodedTransaction, FakeLedger } from './helpers/fake-ledger.js';
import { transient } from './helpers/fake-ledger.js';
import {
  ledgerScheduler,
  newClient,
  newLedger,
  syntheticAuthorizer,
  syntheticPublicKey,
  syntheticVerifier,
  testSigner,
  type CountingAuthorizer,
} from './helpers/common.js';

interface Setup {
  ledger: FakeLedger;
  client: RegistryClient;
  owner: KeyPairSigner;
  relayer: KeyPairSigner;
  authorizer: CountingAuthorizer;
  events: RegistryEvent[];
}

async function setup(label: string, slotsPerSleep = 1n): Promise<Setup> {
  const { ledger } = await newLedger();
  const owner = await testSigner(`owner/${label}`);
  const payer = await testSigner('payer');
  const relayer = await testSigner(`relayer/${label}`);
  for (const s of [owner, payer, relayer]) {
    ledger.fund(s.address);
  }
  const events: RegistryEvent[] = [];
  const client = await newClient(ledger, {
    scheduler: ledgerScheduler(ledger, slotsPerSleep),
    onEvent: (e) => events.push(e),
  });
  const authorizer = syntheticAuthorizer(await syntheticPublicKey(label));
  await client.enroll({ owner, payer, authorizer });
  await client.createCounter({ owner: owner.address, payer });
  authorizer.calls.length = 0;
  return { ledger, client, owner, relayer, authorizer, events };
}

function isOperation(tx: DecodedTransaction, ledger: FakeLedger): boolean {
  return tx.instructions.some(
    (ix) =>
      ix.programAddress === ledger.programId &&
      (ix.data[0] === InstructionTag.Increment || ix.data[0] === InstructionTag.Revoke),
  );
}

async function counter(s: Setup): Promise<bigint | undefined> {
  return (await s.client.getCounter(await s.client.findIdentity(s.owner.address)))?.value;
}

function landedOperations(s: Setup): number {
  return [...s.ledger.landed.entries()].filter(([signature, landed]) => {
    const tx = s.ledger.received.find((t) => t.signature === signature);
    return tx !== undefined && isOperation(tx, s.ledger) && landed.err === null;
  }).length;
}

describe('operation outcomes (amendment 2)', () => {
  it('confirmed: reported only from a confirmed status of our own signature', async () => {
    const s = await setup('confirmed');
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('confirmed');
    if (outcome.kind !== 'confirmed') {
      return;
    }
    expect(outcome.nonce).toBe(1n);
    expect(outcome.receipt.signature).toBe(outcome.signature);
    expect(outcome.observation).toMatchObject({ status: 'observed', sequence: 2n, counter: 1n });
    expect(s.ledger.landed.get(outcome.signature)?.err).toBeNull();
    expect(outcome.transactions.map((t) => t.label)).toEqual([
      'create stage',
      'stage fragment 1/4',
      'stage fragment 2/4',
      'stage fragment 3/4',
      'stage fragment 4/4',
      'increment',
    ]);
    expect(s.authorizer.calls.length).toBe(1);
  });

  it('two concurrent clients on one identity: one confirmed, the other consumed externally', async () => {
    const s = await setup('concurrent');
    const second = await newClient(s.ledger, { scheduler: ledgerScheduler(s.ledger) });
    const relayerB = await testSigner('relayer/concurrent-b');
    s.ledger.fund(relayerB.address);
    const p1 = await s.client.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const p2 = await second.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 400n,
    });
    expect(p1.nonce).toBe(p2.nonce);
    const s1 = await s.authorizer.sign(p1.message);
    const s2 = await s.authorizer.sign(p2.message);
    // A's operation is delayed (dropped from the network's point of view, captured).
    let captured: DecodedTransaction | undefined;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isOperation(tx, ledger) && tx.feePayer === s.relayer.address) {
        captured ??= tx; // every rebroadcast of A's operation is held back too
        return 'drop';
      }
      return 'land';
    };
    const a = await s.client.submitPrepared({ prepared: p1, signature: s1, submitter: s.relayer });
    expect(a.kind).toBe('ambiguous');
    // B's operation is about to land; A's lands first.
    s.ledger.faults.beforeLand = async (tx, ledger) => {
      if (isOperation(tx, ledger) && tx.feePayer === relayerB.address && captured !== undefined) {
        const late = captured;
        captured = undefined;
        await ledger.land(late);
      }
    };
    const b = await second.submitPrepared({ prepared: p2, signature: s2, submitter: relayerB });
    expect(b.kind).toBe('consumed-externally');
    if (b.kind === 'consumed-externally') {
      expect(b.observedSequence).toBe(p1.nonce + 1n);
      expect(b.ourSignatures.length).toBe(1);
      expect(s.ledger.landed.get(b.ourSignatures[0] ?? '')?.err).toEqual({
        InstructionError: [1, { Custom: 0x67 }],
      });
    }
    const resolved = await s.client.resolve(a);
    expect(resolved.kind).toBe('confirmed');
    expect(await counter(s)).toBe(1n);
    expect(s.authorizer.calls.length).toBe(2); // one signature per client, none automatic
  });

  it('a lost send response does not lose the operation (the known signature is polled)', async () => {
    const s = await setup('lost-send');
    s.ledger.faults.loseSendResponse = () => true;
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('confirmed');
    expect(await counter(s)).toBe(1n);
    expect(s.authorizer.calls.length).toBe(1);
  });

  it('a delayed confirmation is waited for, with rebroadcasts of the same signature only', async () => {
    const s = await setup('late-status');
    s.ledger.faults.hideStatus = (_signature, query) => query <= 5;
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('confirmed');
    expect(s.events.some((e) => e.type === 'transaction-rebroadcast')).toBe(true);
    expect(landedOperations(s)).toBe(1);
    expect(await counter(s)).toBe(1n);
  });

  it('never infers success from the sequence: a landed operation whose status stays hidden is consumed-externally', async () => {
    const s = await setup('hidden', 10n);
    const hidden = new Set<string>();
    s.ledger.faults.hideStatus = (signature) => hidden.has(signature);
    s.ledger.faults.landing = (tx, ledger) => {
      if (isOperation(tx, ledger)) {
        hidden.add(tx.signature);
      }
      return 'land';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('consumed-externally');
    expect(landedOperations(s)).toBe(1);
    expect(await counter(s)).toBe(1n);
    expect(s.authorizer.calls.length).toBe(1);
  });

  it('a stale sequence from the RPC is rejected by the program, not reported as success', async () => {
    const s = await setup('stale-rpc');
    const identity = await s.client.findIdentity(s.owner.address);
    const old = s.ledger.accounts.get(identity);
    const staleCopy = old ? { ...old, data: old.data.slice() } : undefined;
    expect(
      (
        await s.client.increment({
          owner: s.owner.address,
          submitter: s.relayer,
          authorizer: s.authorizer,
        })
      ).kind,
    ).toBe('confirmed');
    s.ledger.faults.readAccount = (address, current) =>
      address === identity ? staleCopy : current;
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('rejected');
    if (outcome.kind === 'rejected') {
      expect(outcome.error.code).toBe('NONCE_MISMATCH');
      expect(outcome.error.simulated).toBe(true);
    }
    s.ledger.faults.readAccount = undefined;
    expect(await counter(s)).toBe(1n);
    expect(s.authorizer.calls.length).toBe(2);
  });

  it('ambiguous until the blockhash expires; then the staged authorization is resubmitted without re-signing', async () => {
    const s = await setup('expiry');
    const prepared = await s.client.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 2000n,
    });
    const signature = await s.authorizer.sign(prepared.message);
    s.ledger.faults.landing = (tx, ledger) => (isOperation(tx, ledger) ? 'drop' : 'land');
    const first = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expect(first.kind).toBe('ambiguous');
    if (first.kind !== 'ambiguous') {
      return;
    }
    expect((await s.client.resolve(first, 1)).kind).toBe('ambiguous'); // still within the blockhash lifetime
    s.ledger.advance(first.lastValidBlockHeight - s.ledger.blockHeight + 1n);
    const resolved = await s.client.resolve(first);
    expect(resolved.kind).toBe('rejected');
    if (resolved.kind === 'rejected') {
      expect(resolved.error.code).toBe('BLOCKHASH_EXPIRED');
    }
    s.ledger.faults.landing = undefined;
    const fragmentsBefore = s.ledger.received.filter((tx) =>
      tx.instructions.some((ix) => ix.data[0] === 0 || ix.data[0] === 1),
    ).length;
    const again = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expect(again.kind).toBe('confirmed');
    const fragmentsAfter = s.ledger.received.filter((tx) =>
      tx.instructions.some((ix) => ix.data[0] === 0 || ix.data[0] === 1),
    ).length;
    expect(fragmentsAfter).toBe(fragmentsBefore); // the complete matching stage was reused
    expect(s.authorizer.calls.length).toBe(1);
    expect(await counter(s)).toBe(1n);
  });

  it('a definite blockhash expiry rebuilds the operation with the same staged signature', async () => {
    const s = await setup('rebuild', 10n);
    let first: string | undefined;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isOperation(tx, ledger)) {
        first ??= tx.signature;
        return tx.signature === first ? 'drop' : 'land'; // the first attempt never lands
      }
      return 'land';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('confirmed');
    expect(
      s.ledger.received
        .filter((tx) => isOperation(tx, s.ledger))
        .map((tx) => tx.signature)
        .filter((v, i, a) => a.indexOf(v) === i).length,
    ).toBe(2);
    expect(s.authorizer.calls.length).toBe(1);
    expect(await counter(s)).toBe(1n);
  });

  it('an ambiguous operation that lands late resolves to confirmed, with a single effect', async () => {
    const s = await setup('late-landing');
    let captured: DecodedTransaction | undefined;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isOperation(tx, ledger)) {
        captured ??= tx;
        return 'drop';
      }
      return 'land';
    };
    const outcome: OperationOutcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('ambiguous');
    expect(s.authorizer.calls.length).toBe(1);
    if (captured === undefined) {
      throw new Error('not captured');
    }
    s.ledger.faults.landing = undefined;
    await s.ledger.land(captured);
    const resolved = await s.client.resolve(outcome);
    expect(resolved.kind).toBe('confirmed');
    expect(await counter(s)).toBe(1n);
    // The next operation uses the next nonce and works normally.
    expect(
      (
        await s.client.increment({
          owner: s.owner.address,
          submitter: s.relayer,
          authorizer: s.authorizer,
        })
      ).kind,
    ).toBe('confirmed');
    expect(await counter(s)).toBe(2n);
    expect(s.authorizer.calls.length).toBe(2);
  });

  it('replaying an accepted authorization is rejected without any effect', async () => {
    const s = await setup('replay');
    const prepared = await s.client.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await s.authorizer.sign(prepared.message);
    expect(
      (await s.client.submitPrepared({ prepared, signature, submitter: s.relayer })).kind,
    ).toBe('confirmed');
    const replay = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expect(replay.kind).toBe('consumed-externally');
    expect(await counter(s)).toBe(1n);
  });
});

describe('RPC failures', () => {
  it('retries transient read failures (429/5xx) with bounded attempts', async () => {
    const s = await setup('retry');
    let failures = 0;
    s.ledger.faults.beforeRpc = (method) => {
      if (method === 'getAccountInfo' && failures < 2) {
        failures += 1;
        throw transient(failures === 1 ? 429 : 503);
      }
    };
    expect((await s.client.getIdentity(s.owner.address))?.sequence).toBe(1n);
    expect(s.events.filter((e) => e.type === 'rpc-retry').length).toBe(2);
    s.ledger.faults.beforeRpc = (method) => {
      if (method === 'getAccountInfo') {
        throw transient(503);
      }
    };
    await expect(s.client.getIdentity(s.owner.address)).rejects.toMatchObject({
      code: 'RPC_UNAVAILABLE',
    });
  });

  it('does not retry non-transient failures', async () => {
    const s = await setup('fatal');
    let calls = 0;
    s.ledger.faults.beforeRpc = (method) => {
      if (method === 'getAccountInfo') {
        calls += 1;
        throw new RpcFailure('JSON-RPC error -32602: invalid params', false, 400);
      }
    };
    await expect(s.client.getIdentity(s.owner.address)).rejects.toMatchObject({
      code: 'RPC_UNAVAILABLE',
    });
    expect(calls).toBe(1);
  });

  it('an RPC outage while confirming yields ambiguous, never a guessed outcome', async () => {
    const s = await setup('outage');
    let sent = false;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isOperation(tx, ledger)) {
        sent = true;
      }
      return 'land';
    };
    s.ledger.faults.beforeRpc = (method) => {
      if (sent && (method === 'getSignatureStatuses' || method === 'getBlockHeight')) {
        throw transient(503);
      }
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('ambiguous');
    s.ledger.faults.beforeRpc = undefined;
    expect((await s.client.resolve(outcome)).kind).toBe('confirmed');
    expect(s.authorizer.calls.length).toBe(1);
  });
});

const PHRASE = 'bravo charlie delta foxtrot hotel juliet kilo lima oscar papa quebec romeo';
const ARRAY = `[${Array.from({ length: 64 }, (_, i) => String(i + 100)).join(', ')}]`;

describe('sensitive log handling in workflows', () => {
  it('program logs, simulation errors, RPC errors and events never carry injected secrets', async () => {
    const s = await setup('logs');
    s.ledger.faults.extraLogs = () => [
      "Recover the intermediate account's ephemeral keypair file with the following 12-word seed phrase:",
      PHRASE,
      `keypair ${ARRAY}`,
    ];
    const ok = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(ok.kind).toBe('confirmed');
    // A failing operation: the verifier now rejects every signature (custom error 65).
    s.ledger.verifier = syntheticVerifier([Uint8Array.of(1)]);
    const failed = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(failed.kind).toBe('rejected');
    if (failed.kind === 'rejected') {
      expect(failed.error.code).toBe('INVALID_SIGNATURE');
      expect(failed.error.logs?.length).toBeGreaterThan(0);
    }
    s.ledger.faults.beforeRpc = (method) => {
      if (method === 'getAccountInfo') {
        throw new RpcFailure(`server said: ${PHRASE} ${ARRAY}`, false, 500);
      }
    };
    let rpcError: unknown;
    try {
      await s.client.getIdentity(s.owner.address);
    } catch (error) {
      rpcError = error;
    }
    const everything = JSON.stringify([ok, failed, rpcError, s.events], (_k, v: unknown) =>
      typeof v === 'bigint' ? v.toString() : v,
    );
    expect(everything).toContain('REDACTED');
    for (const secret of ['bravo charlie', 'oscar papa quebec', ARRAY, '100, 101, 102']) {
      expect(everything).not.toContain(secret);
    }
  });
});
