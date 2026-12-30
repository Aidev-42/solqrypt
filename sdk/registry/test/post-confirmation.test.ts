/**
 * P3 revision 1: confirmed outcomes are independent of account reads made after confirmation.
 *
 * Regression tests for the failures found in the P3 review:
 * - F1/F2: a confirmed increment or revocation was reported as rejected when getAccountInfo
 *   failed right after confirmation;
 * - F3: stale account reads after confirmation were reported as post-transaction values;
 * - F4: resolve() threw RPC_UNAVAILABLE after a successful status when account reads failed.
 * Also: activation, concurrent updates, an unavailable RPC after a send, and in every case no
 * automatic re-signing and no duplicate submission of a confirmed operation.
 */
import type { Address, KeyPairSigner } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { RegistryClient, type OperationOutcome } from '../src/client.js';
import {
  COUNTER,
  IDENTITY,
  IdentityStatus,
  InstructionTag,
  MessageKind,
} from '../src/constants.js';
import { readU64, writeU64 } from '../src/bytes.js';
import type { ModelAccount } from './helpers/registry-model.js';
import type { DecodedTransaction, FakeLedger } from './helpers/fake-ledger.js';
import { transient } from './helpers/fake-ledger.js';
import {
  ledgerScheduler,
  newClient,
  newLedger,
  syntheticAuthorizer,
  syntheticPublicKey,
  testSigner,
  type CountingAuthorizer,
} from './helpers/common.js';

interface Setup {
  ledger: FakeLedger;
  client: RegistryClient;
  owner: KeyPairSigner;
  payer: KeyPairSigner;
  relayer: KeyPairSigner;
  authorizer: CountingAuthorizer;
  identity: Address;
  counter: Address;
  /** Transactions received during setup (enrollment, counter), excluded from the counts. */
  baseline: number;
}

async function setup(
  label: string,
  options: { counter?: boolean; slotsPerSleep?: bigint } = {},
): Promise<Setup> {
  const { ledger } = await newLedger();
  const owner = await testSigner(`owner/post/${label}`);
  const payer = await testSigner('payer');
  const relayer = await testSigner(`relayer/post/${label}`);
  for (const signer of [owner, payer, relayer]) {
    ledger.fund(signer.address);
  }
  const client = await newClient(ledger, {
    scheduler: ledgerScheduler(ledger, options.slotsPerSleep ?? 1n),
  });
  const authorizer = syntheticAuthorizer(await syntheticPublicKey(`post/${label}`));
  await client.enroll({ owner, payer, authorizer });
  const identity = await client.findIdentity(owner.address);
  if (options.counter !== false) {
    await client.createCounter({ owner: owner.address, payer });
  }
  authorizer.calls.length = 0;
  const [counter] = await import('../src/pda.js').then((m) =>
    m.findCounterAddress(client.programId, identity),
  );
  return {
    ledger,
    client,
    owner,
    payer,
    relayer,
    authorizer,
    identity,
    counter,
    baseline: ledger.received.length,
  };
}

function isTag(tx: DecodedTransaction, ledger: FakeLedger, ...tags: number[]): boolean {
  return tx.instructions.some(
    (ix) => ix.programAddress === ledger.programId && tags.includes(ix.data[0] ?? -1),
  );
}

const OPERATION = [InstructionTag.Increment, InstructionTag.Revoke, InstructionTag.Activate];

/**
 * Operation transactions after setup: distinct signatures sent, how many of them landed
 * successfully, and the number of submissions (sendTransaction calls, rebroadcasts included).
 */
function operations(s: Setup): { sent: number; landedOk: number; submissions: number } {
  const received = s.ledger.received
    .slice(s.baseline)
    .filter((tx) => isTag(tx, s.ledger, ...OPERATION));
  const signatures = new Set(received.map((tx) => tx.signature));
  const landedOk = [...signatures].filter((sig) => s.ledger.landed.get(sig)?.err === null).length;
  return { sent: signatures.size, landedOk, submissions: received.length };
}

/** Account reads: single reads and the post-confirmation snapshot (getMultipleAccounts). */
const READS = new Set(['getAccountInfo', 'getMultipleAccounts']);

/** From the moment an operation lands, every account read fails (HTTP 503). */
function failReadsAfterOperation(s: Setup, ...tags: number[]): { landed: () => boolean } {
  let landed = false;
  s.ledger.faults.beforeLand = (tx, ledger) => {
    if (isTag(tx, ledger, ...tags)) {
      landed = true;
    }
    return Promise.resolve();
  };
  s.ledger.faults.beforeRpc = (method) => {
    if (landed && READS.has(method)) {
      throw transient(503);
    }
  };
  return { landed: () => landed };
}

function restore(s: Setup): void {
  s.ledger.faults.beforeRpc = undefined;
  s.ledger.faults.beforeLand = undefined;
  s.ledger.faults.readAccount = undefined;
  s.ledger.faults.landing = undefined;
}

function copy(account: ModelAccount | undefined): ModelAccount | undefined {
  return account === undefined ? undefined : { ...account, data: account.data.slice() };
}

function expectConfirmedReceipt(
  outcome: OperationOutcome,
  s: Setup,
  label: string,
): asserts outcome is Extract<OperationOutcome, { kind: 'confirmed' }> {
  expect(outcome.kind).toBe('confirmed');
  if (outcome.kind !== 'confirmed') {
    return;
  }
  const landed = s.ledger.landed.get(outcome.signature);
  expect(landed?.err).toBeNull();
  expect(outcome.slot).toBe(landed?.slot);
  expect(outcome.receipt.signature).toBe(outcome.signature);
  expect(outcome.receipt.slot).toBe(outcome.slot);
  expect(outcome.receipt.label).toBe(label);
  expect(outcome.receipt.bytes).toBeGreaterThan(0);
  expect(outcome.transactions.some((t) => t.signature === outcome.signature)).toBe(true);
}

describe('F1/F2: confirmed operations stay confirmed when account reads fail afterwards', () => {
  it('F1 increment: confirmed with receipt; observation unavailable; one signature, one submission', async () => {
    const s = await setup('f1');
    const fault = failReadsAfterOperation(s, InstructionTag.Increment);
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(fault.landed()).toBe(true);
    expectConfirmedReceipt(outcome, s, 'increment');
    expect(outcome.nonce).toBe(1n);
    expect(outcome.observation.status).toBe('unavailable');
    if (outcome.observation.status === 'unavailable') {
      expect(outcome.observation.error.code).toBe('RPC_UNAVAILABLE');
    }
    expect('sequence' in outcome.observation).toBe(false);
    expect(s.authorizer.calls.length).toBe(1);
    expect(operations(s)).toEqual({ sent: 1, landedOk: 1, submissions: 1 });
    restore(s);
    expect((await s.client.getCounter(s.identity))?.value).toBe(1n);
    expect((await s.client.getIdentity(s.owner.address))?.sequence).toBe(2n);
  });

  it('F2 revocation: confirmed with receipt; observation unavailable; one signature, one submission', async () => {
    const s = await setup('f2', { counter: false });
    failReadsAfterOperation(s, InstructionTag.Revoke);
    const outcome = await s.client.revoke({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmedReceipt(outcome, s, 'revoke');
    expect(outcome.observation.status).toBe('unavailable');
    expect(s.authorizer.calls.length).toBe(1);
    expect(operations(s)).toEqual({ sent: 1, landedOk: 1, submissions: 1 });
    restore(s);
    expect((await s.client.getIdentity(s.owner.address))?.status).toBe(IdentityStatus.Revoked);
  });

  it('submitPrepared: the same guarantee for an authorization signed earlier', async () => {
    const s = await setup('prepared');
    const prepared = await s.client.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await s.authorizer.sign(prepared.message);
    failReadsAfterOperation(s, InstructionTag.Increment);
    const outcome = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expectConfirmedReceipt(outcome, s, 'increment');
    expect(outcome.observation.status).toBe('unavailable');
    expect(operations(s)).toEqual({ sent: 1, landedOk: 1, submissions: 1 });
  });
});

describe('F3: stale reads after confirmation are never reported as post-transaction values', () => {
  it('stale identity and counter: observation stale, no values; receipt kept', async () => {
    const s = await setup('f3');
    const identityBefore = copy(s.ledger.accounts.get(s.identity));
    const counterBefore = copy(s.ledger.accounts.get(s.counter));
    let landed = false;
    s.ledger.faults.beforeLand = (tx, ledger) => {
      landed ||= isTag(tx, ledger, InstructionTag.Increment);
      return Promise.resolve();
    };
    s.ledger.faults.readAccount = (address, current) => {
      if (landed && address === s.identity) {
        return identityBefore;
      }
      if (landed && address === s.counter) {
        return counterBefore;
      }
      return current;
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmedReceipt(outcome, s, 'increment');
    expect(outcome.observation.status).toBe('stale');
    expect(outcome.observation).not.toHaveProperty('sequence');
    expect(outcome.observation).not.toHaveProperty('counter');
    // The stale values are exactly the ones the review observed: sequence 1, counter 0.
    expect(readU64(identityBefore?.data ?? new Uint8Array(256), IDENTITY.sequence)).toBe(1n);
    expect(readU64(counterBefore?.data ?? new Uint8Array(64), COUNTER.value)).toBe(0n);
    expect(operations(s)).toEqual({ sent: 1, landedOk: 1, submissions: 1 });
  });

  it('fresh identity but stale counter: stale', async () => {
    const s = await setup('f3-counter');
    const counterBefore = copy(s.ledger.accounts.get(s.counter));
    let landed = false;
    s.ledger.faults.beforeLand = (tx, ledger) => {
      landed ||= isTag(tx, ledger, InstructionTag.Increment);
      return Promise.resolve();
    };
    s.ledger.faults.readAccount = (address, current) =>
      landed && address === s.counter ? counterBefore : current;
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmedReceipt(outcome, s, 'increment');
    expect(outcome.observation).toEqual({
      status: 'stale',
      reason: 'the counter predates the confirmed transaction',
    });
  });

  it('revocation with a stale ACTIVE identity: stale', async () => {
    const s = await setup('f3-revoke', { counter: false });
    const before = copy(s.ledger.accounts.get(s.identity));
    let landed = false;
    s.ledger.faults.beforeLand = (tx, ledger) => {
      landed ||= isTag(tx, ledger, InstructionTag.Revoke);
      return Promise.resolve();
    };
    s.ledger.faults.readAccount = (address, current) =>
      landed && address === s.identity ? before : current;
    const outcome = await s.client.revoke({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmedReceipt(outcome, s, 'revoke');
    expect(outcome.observation.status).toBe('stale');
  });

  it('concurrent update after ours: observed as read, flagged as including later operations', async () => {
    const s = await setup('concurrent');
    let landed = false;
    let applied = false;
    s.ledger.faults.beforeLand = (tx, ledger) => {
      landed ||= isTag(tx, ledger, InstructionTag.Increment);
      return Promise.resolve();
    };
    // Between our confirmation and the state read, another operation lands (nonce 2): the
    // model applies its effect directly, as a competing client's increment would.
    s.ledger.faults.beforeRpc = (method, ledger) => {
      if (landed && !applied && method === 'getMultipleAccounts') {
        applied = true;
        const id = ledger.accounts.get(s.identity)?.data;
        const ct = ledger.accounts.get(s.counter)?.data;
        if (id && ct) {
          writeU64(id, IDENTITY.sequence, readU64(id, IDENTITY.sequence) + 1n);
          writeU64(ct, COUNTER.value, readU64(ct, COUNTER.value) + 1n);
          writeU64(ct, COUNTER.lastNonce, 2n);
        }
      }
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmedReceipt(outcome, s, 'increment');
    expect(outcome.nonce).toBe(1n);
    expect(outcome.observation).toEqual({
      status: 'observed',
      contextSlot: s.ledger.slot,
      identityStatus: IdentityStatus.Active,
      sequence: 3n,
      counter: 2n,
      includesLaterOperations: true,
    });
  });
});

describe('F4: resolve() returns confirmed after a successful status even when reads fail', () => {
  it('an ambiguous increment that landed resolves to confirmed, without re-signing or re-sending', async () => {
    const s = await setup('f4');
    let captured: DecodedTransaction | undefined;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isTag(tx, ledger, InstructionTag.Increment)) {
        captured ??= tx;
        return 'drop';
      }
      return 'land';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(outcome.kind).toBe('ambiguous');
    if (captured === undefined) {
      throw new Error('not captured');
    }
    s.ledger.faults.landing = undefined;
    await s.ledger.land(captured);
    s.ledger.faults.beforeRpc = (method) => {
      if (READS.has(method)) {
        throw transient(503);
      }
    };
    const sentBefore = s.ledger.received.length;
    const resolved = await s.client.resolve(outcome);
    expectConfirmedReceipt(resolved, s, 'increment');
    expect(resolved.signature).toBe(captured.signature);
    expect(resolved.observation.status).toBe('unavailable');
    expect(s.ledger.received.length).toBe(sentBefore); // resolve never sends
    expect(s.authorizer.calls.length).toBe(1);
    expect(operations(s)).toMatchObject({ sent: 1, landedOk: 1 });
    // Resolving a confirmed outcome again changes nothing.
    expect(await s.client.resolve(resolved)).toBe(resolved);
  });

  it('while nothing can be decided (no status, unreadable identity), resolve() stays ambiguous instead of throwing', async () => {
    const s = await setup('f4-undecided', { slotsPerSleep: 10n });
    const prepared = await s.client.prepareAuthorization({
      owner: s.owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 3000n,
    });
    const signature = await s.authorizer.sign(prepared.message);
    let sent = false;
    s.ledger.faults.landing = (tx, ledger) => {
      if (isTag(tx, ledger, InstructionTag.Increment)) {
        sent = true;
        return 'drop';
      }
      return 'land';
    };
    // After the first operation attempt has been sent, account reads fail: the rebuild after its
    // definite expiry cannot check freshness. Previously this became 'rejected'.
    s.ledger.faults.beforeRpc = (method) => {
      if (sent && READS.has(method)) {
        throw transient(503);
      }
    };
    const outcome = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expect(outcome.kind).toBe('ambiguous');
    expect((await s.client.resolve(outcome, 2)).kind).toBe('ambiguous');
    // Once the RPC answers, the expired attempt is settled; the staged authorization is then
    // resubmitted with the same signature.
    restore(s);
    const resolved = await s.client.resolve(outcome);
    expect(resolved.kind).toBe('rejected');
    if (resolved.kind === 'rejected') {
      expect(resolved.error.code).toBe('BLOCKHASH_EXPIRED');
    }
    const again = await s.client.submitPrepared({ prepared, signature, submitter: s.relayer });
    expect(again.kind).toBe('confirmed');
    expect(s.authorizer.calls.length).toBe(1);
    expect(operations(s).landedOk).toBe(1);
    expect((await s.client.getCounter(s.identity))?.value).toBe(1n);
  });
});

describe('activation: the same guarantees inside enroll()', () => {
  async function pendingProof(label: string) {
    const { ledger } = await newLedger();
    const owner = await testSigner(`owner/activation/${label}`);
    const payer = await testSigner('payer');
    ledger.fund(owner.address);
    ledger.fund(payer.address);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey(`activation/${label}`));
    const identity = await client.findIdentity(owner.address);
    return { ledger, owner, payer, client, authorizer, identity };
  }

  it('a confirmed activation is returned when reads fail afterwards; a later enroll() does nothing', async () => {
    const t = await pendingProof('unavailable');
    let landed = false;
    t.ledger.faults.beforeLand = (tx, ledger) => {
      landed ||= isTag(tx, ledger, InstructionTag.Activate);
      return Promise.resolve();
    };
    t.ledger.faults.beforeRpc = (method) => {
      if (landed && READS.has(method)) {
        throw transient(503);
      }
    };
    const result = await t.client.enroll({
      owner: t.owner,
      payer: t.payer,
      authorizer: t.authorizer,
    });
    expect(result.activation?.kind).toBe('confirmed');
    if (result.activation?.kind === 'confirmed') {
      expect(result.activation.receipt.label).toBe('activate (proof of possession)');
      expect(result.activation.nonce).toBe(0n);
      expect(result.activation.observation.status).toBe('unavailable');
    }
    expect(result.identity).toBeNull();
    expect(result.transactions.at(-1)?.label).toBe('activate (proof of possession)');
    t.ledger.faults.beforeRpc = undefined;
    const again = await t.client.enroll({
      owner: t.owner,
      payer: t.payer,
      authorizer: t.authorizer,
    });
    expect(again.resumedFrom).toBe('done');
    expect(again.transactions.length).toBe(0);
    expect(again.identity?.status).toBe(IdentityStatus.Active);
    expect(t.authorizer.calls.length).toBe(1);
    expect(
      t.ledger.received.filter((tx) => isTag(tx, t.ledger, InstructionTag.Activate)).length,
    ).toBe(1);
  });

  it('a stale identity after a confirmed activation is not presented', async () => {
    const t = await pendingProof('stale');
    let landed = false;
    let pending: ModelAccount | undefined;
    t.ledger.faults.beforeLand = (tx, ledger) => {
      if (isTag(tx, ledger, InstructionTag.Activate)) {
        pending = copy(ledger.accounts.get(t.identity));
        landed = true;
      }
      return Promise.resolve();
    };
    t.ledger.faults.readAccount = (address, current) =>
      landed && address === t.identity ? pending : current;
    const result = await t.client.enroll({
      owner: t.owner,
      payer: t.payer,
      authorizer: t.authorizer,
    });
    expect(result.activation?.kind).toBe('confirmed');
    if (result.activation?.kind === 'confirmed') {
      expect(result.activation.observation.status).toBe('stale');
    }
    expect(result.identity).toBeNull();
    expect(t.authorizer.calls.length).toBe(1);
  });
});
