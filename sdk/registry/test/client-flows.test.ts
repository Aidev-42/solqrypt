/**
 * S9: client workflows on the mock ledger.
 *
 * - Model parity: the TypeScript client, run against the test model of the program, produces
 *   the same account bytes that the sBPF v3 program produced in LiteSVM for the same scenario.
 * - Enrollment from scratch and resumption from every intermediate on-chain state (LiteSVM
 *   snapshots), including amendment 3 (prefixes are resumed only when they match).
 * - Rent recovery, cancellation, key mismatch, abort and per-identity serialization.
 */
import { address, type KeyPairSigner } from '@solana/kit';
import { beforeAll, describe, expect, it } from 'vitest';

import { equalBytes, fromHex, sha256 } from '../src/bytes.js';
import {
  IdentityStatus,
  MessageKind,
  PRECOMPUTE,
  PRECOMPUTE_INTEGRITY_DOMAIN,
  PrecomputeState,
} from '../src/constants.js';
import type { RegistryEvent } from '../src/transactions.js';
import { FakeLedger } from './helpers/fake-ledger.js';
import {
  ledgerScheduler,
  newClient,
  newLedger,
  PROGRAM_DATA,
  PROGRAM_ID,
  syntheticAuthorizer,
  syntheticPublicKey,
  testSigner,
} from './helpers/common.js';
import { accountFixtures, fixtureData, snapshot, type Snapshot } from './helpers/fixtures.js';
import { LOCALNET_NETWORK_ID } from '../src/network.js';

const KINDS = ['identity', 'key', 'precompute', 'stage', 'counter'] as const;

let payer: KeyPairSigner;
let relayer: KeyPairSigner;
const owners = new Map<string, KeyPairSigner>();

beforeAll(async () => {
  payer = await testSigner('payer');
  relayer = await testSigner('relayer');
  for (const party of ['client-a/0', 'client-b/0']) {
    owners.set(party, await testSigner(`owner/${party}`));
  }
});

function ownerOf(party: string): KeyPairSigner {
  const owner = owners.get(party);
  if (!owner) {
    throw new Error('unknown party');
  }
  return owner;
}

function fixturePublicKey(party: string): Uint8Array {
  const sealed = accountFixtures.snapshots.find(
    (s) =>
      s.party === party &&
      s.accounts.key?.exists === true &&
      s.accounts.key.data?.slice(24, 26) === '02',
  );
  const data = sealed?.accounts.key?.data;
  if (data === undefined) {
    throw new Error('no sealed key fixture');
  }
  return fromHex(data).slice(128);
}

function fund(ledger: FakeLedger, ...signers: KeyPairSigner[]): void {
  for (const signer of signers) {
    ledger.fund(signer.address);
  }
}

/**
 * Loads a snapshot. Precomputation fixtures hold the header and key copy only (the derived
 * region is zero here), so a finalized commitment is recomputed the way the model computes it.
 */
async function load(ledger: FakeLedger, snap: Snapshot): Promise<void> {
  for (const kind of KINDS) {
    const account = snap.accounts[kind];
    if (account?.exists === true) {
      const data = fixtureData(account);
      if (kind === 'precompute' && data[PRECOMPUTE.state] === PrecomputeState.Finalized) {
        data.set(
          await sha256(
            PRECOMPUTE_INTEGRITY_DOMAIN,
            data.subarray(0, PRECOMPUTE.commitment),
            data.subarray(PRECOMPUTE.headerLength),
          ),
          PRECOMPUTE.commitment,
        );
      }
      ledger.setAccount(address(account.address), {
        owner: PROGRAM_ID,
        lamports: BigInt(account.lamports ?? '1'),
        executable: false,
        data,
      });
    }
  }
  ledger.slot = BigInt(snap.slot);
}

describe('model parity with the sBPF v3 program in LiteSVM', () => {
  it('the client reproduces every LiteSVM account byte of the client-a scenario', async () => {
    const party = 'client-a/0';
    const owner = ownerOf(party);
    expect(owner.address).toBe(snapshot(party, 'absent').owner);
    const publicKey = fixturePublicKey(party);
    const proof = fromHex(snapshot(party, 'proof-fragment-4').accounts.stage?.data ?? '').slice(
      118,
    );
    // The proof signature recorded by LiteSVM verifies its message; increments and the revocation
    // were signed by m55-signer with hedged randomness, so the model accepts them by message kind.
    const verifier = (_pk: Uint8Array, message: Uint8Array, signature: Uint8Array) =>
      Promise.resolve(message[8] !== MessageKind.EnrollmentProof || equalBytes(signature, proof));
    const ledger = new FakeLedger(PROGRAM_ID, LOCALNET_NETWORK_ID, verifier);
    await ledger.installProgram(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), PROGRAM_DATA, null);
    ledger.slot = 100n;
    ledger.advanceSlotPerTransaction = false;
    fund(ledger, owner, payer, relayer);
    const captured = new Map<string, Map<string, Uint8Array>>();
    const onEvent = (event: RegistryEvent) => {
      if (event.type === 'transaction-confirmed' && !captured.has(event.label)) {
        captured.set(
          event.label,
          new Map([...ledger.accounts].map(([k, v]) => [k, v.data.slice()])),
        );
      }
    };
    const client = await newClient(ledger, { onEvent, scheduler: ledgerScheduler(ledger, 0n) });
    const authorizer = {
      publicKey,
      sign: (message: Uint8Array) =>
        Promise.resolve(
          message[8] === MessageKind.EnrollmentProof ? proof : new Uint8Array(3309).fill(5),
        ),
    };
    const enrolled = await client.enroll({ owner, payer, authorizer, expirySlots: 1000n });
    expect(enrolled.identity?.status).toBe(IdentityStatus.Active);
    await client.createCounter({ owner: owner.address, payer });
    expect(
      (
        await client.increment({
          owner: owner.address,
          submitter: relayer,
          authorizer,
          expirySlots: 1000n,
        })
      ).kind,
    ).toBe('confirmed');
    expect(
      (
        await client.revoke({
          owner: owner.address,
          submitter: relayer,
          authorizer,
          expirySlots: 1000n,
        })
      ).kind,
    ).toBe('confirmed');
    await client.closeRevoked({ owner });
    await client.closeStage({ identity: await client.findIdentity(owner.address), payer: relayer });

    const steps: [string, string][] = [
      ['begin', 'begin + create stage'],
      ['upload-key-1', 'upload key 1/2'],
      ['upload-key-2', 'upload key 2/2 (seal)'],
      ['precompute-t1', 'precompute init grow x3 derive 0-6'],
      ['precompute-t2', 'precompute derive 7-21'],
      ['precompute-t3', 'precompute derive 22-36 finalize'],
      ['proof-fragment-4', 'stage fragment 4/4'],
      ['active', 'activate (proof of possession)'],
      ['counter-created', 'create counter'],
      ['increment-1', 'increment'],
      ['revoked', 'revoke'],
      ['closed-revoked', 'close revoked key material'],
      ['stage-closed', 'close stage'],
    ];
    let compared = 0;
    for (const [step, label] of steps) {
      const state = captured.get(label);
      expect(state, label).toBeDefined();
      const snap = snapshot(party, step);
      for (const kind of KINDS) {
        const expected = snap.accounts[kind];
        if (expected === undefined) {
          continue;
        }
        const actual = state?.get(expected.address);
        if (!expected.exists) {
          expect(actual, `${step} ${kind}`).toBeUndefined();
          continue;
        }
        const want = fixtureData(expected);
        expect(actual?.length, `${step} ${kind} length`).toBe(want.length);
        if (kind === 'precompute') {
          // Header and key copy; the commitment covers the derived region, which the model does not compute.
          const head = want.slice(0, 256 + 1952);
          head.fill(0, 184, 216);
          const got = (actual ?? new Uint8Array()).slice(0, 256 + 1952);
          got.fill(0, 184, 216);
          expect(Buffer.from(got).equals(Buffer.from(head)), `${step} precompute head`).toBe(true);
        } else {
          expect(Buffer.from(actual ?? []).toString('hex'), `${step} ${kind}`).toBe(
            Buffer.from(want).toString('hex'),
          );
        }
        compared += 1;
      }
    }
    expect(compared).toBeGreaterThanOrEqual(40);
  });
});

describe('enrollment from scratch', () => {
  it('enrolls in 11 transactions and 13 signatures, signing the proof once', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/fresh/0');
    fund(ledger, owner, payer, relayer);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('fresh'));
    const cost = await client.estimateEnrollmentCost();
    expect(cost.transactions).toBe(11);
    const plan = await client.planEnrollment(owner.address, authorizer.publicKey);
    expect(plan.nextStep).toBe('begin');
    const result = await client.enroll({ owner, payer, authorizer });
    expect(result.resumedFrom).toBe('begin');
    expect(result.identity?.status).toBe(IdentityStatus.Active);
    expect(result.identity?.sequence).toBe(1n);
    expect(result.transactions.length).toBe(11);
    expect(result.transactions.map((t) => t.label)).toEqual([
      'begin + create stage',
      'upload key 1/2',
      'upload key 2/2 (seal)',
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      'stage fragment 1/4',
      'stage fragment 2/4',
      'stage fragment 3/4',
      'stage fragment 4/4',
      'activate (proof of possession)',
    ]);
    expect(ledger.received.reduce((n, tx) => n + tx.signatures, 0)).toBe(cost.signatures);
    expect(authorizer.calls.length).toBe(1);
    expect(result.activation?.kind).toBe('confirmed');
    expect(result.transactions.every((t) => t.bytes <= 1232)).toBe(true);
    // Idempotent: a second call does nothing and signs nothing.
    const again = await client.enroll({ owner, payer, authorizer });
    expect(again.resumedFrom).toBe('done');
    expect(again.transactions.length).toBe(0);
    expect(authorizer.calls.length).toBe(1);
  });

  it('rejects another key for an active identity, and a revoked identity', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/fresh/1');
    fund(ledger, owner, payer, relayer);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('one'));
    await client.enroll({ owner, payer, authorizer });
    const other = syntheticAuthorizer(await syntheticPublicKey('two'));
    await expect(client.enroll({ owner, payer, authorizer: other })).rejects.toMatchObject({
      code: 'ENROLLMENT_KEY_MISMATCH',
    });
    expect(other.calls.length).toBe(0);
    await client.revoke({ owner: owner.address, submitter: relayer, authorizer });
    await expect(client.enroll({ owner, payer, authorizer })).rejects.toMatchObject({
      code: 'REVOKED',
    });
  });
});

interface ResumeCase {
  party: string;
  step: string;
  resumedFrom: string;
  /** Labels this call must send, in order. */
  labels: string[];
  advance?: bigint;
}

const PROOF = [
  'stage fragment 1/4',
  'stage fragment 2/4',
  'stage fragment 3/4',
  'stage fragment 4/4',
  'activate (proof of possession)',
];

const RESUME: ResumeCase[] = [
  {
    party: 'client-a/0',
    step: 'absent',
    resumedFrom: 'begin',
    labels: [
      'begin + create stage',
      'upload key 1/2',
      'upload key 2/2 (seal)',
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-a/0',
    step: 'begin',
    resumedFrom: 'upload-key',
    labels: [
      'upload key 1/2',
      'upload key 2/2 (seal)',
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-a/0',
    step: 'upload-key-1',
    resumedFrom: 'upload-key',
    labels: [
      'upload key 2/2 (seal)',
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-a/0',
    step: 'upload-key-2',
    resumedFrom: 'precompute',
    labels: [
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-b/0',
    step: 'precompute-allocated-10240',
    resumedFrom: 'precompute',
    labels: [
      'precompute grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-b/0',
    step: 'precompute-allocated-20480',
    resumedFrom: 'precompute',
    labels: [
      'precompute grow x2 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-b/0',
    step: 'precompute-allocated-30720',
    resumedFrom: 'precompute',
    labels: [
      'precompute grow x1 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-b/0',
    step: 'precompute-deriving-0',
    resumedFrom: 'precompute',
    labels: [
      'precompute derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-b/0',
    step: 'precompute-deriving-3',
    resumedFrom: 'precompute',
    labels: [
      'precompute derive 3-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
  {
    party: 'client-a/0',
    step: 'precompute-t1',
    resumedFrom: 'precompute',
    labels: ['precompute derive 7-21', 'precompute derive 22-36 finalize', ...PROOF],
  },
  {
    party: 'client-a/0',
    step: 'precompute-t2',
    resumedFrom: 'precompute',
    labels: ['precompute derive 22-36 finalize', ...PROOF],
  },
  {
    party: 'client-b/0',
    step: 'precompute-deriving-37',
    resumedFrom: 'precompute',
    labels: ['precompute finalize', ...PROOF],
  },
  { party: 'client-a/0', step: 'precompute-t3', resumedFrom: 'stage-proof', labels: PROOF },
  // Stages holding fragments of another signature (LiteSVM's): restarted at offset 0.
  { party: 'client-a/0', step: 'proof-fragment-1', resumedFrom: 'stage-proof', labels: PROOF },
  { party: 'client-a/0', step: 'proof-fragment-2', resumedFrom: 'stage-proof', labels: PROOF },
  { party: 'client-a/0', step: 'proof-fragment-3', resumedFrom: 'stage-proof', labels: PROOF },
  { party: 'client-a/0', step: 'proof-fragment-4', resumedFrom: 'stage-proof', labels: PROOF },
  { party: 'client-b/0', step: 'proof-partial-1', resumedFrom: 'stage-proof', labels: PROOF },
  // A stale (expired) stage.
  {
    party: 'client-a/0',
    step: 'proof-fragment-2',
    resumedFrom: 'stage-proof',
    labels: PROOF,
    advance: 5000n,
  },
  // After a cancellation: generation 1 starts over (the stage already exists).
  {
    party: 'client-b/0',
    step: 'cancelled-generation-1',
    resumedFrom: 'begin',
    labels: [
      'begin',
      'upload key 1/2',
      'upload key 2/2 (seal)',
      'precompute init grow x3 derive 0-6',
      'precompute derive 7-21',
      'precompute derive 22-36 finalize',
      ...PROOF,
    ],
  },
];

describe('enrollment resumes from every intermediate on-chain state (LiteSVM snapshots)', () => {
  for (const c of RESUME) {
    it(`${c.party} ${c.step}${c.advance ? ' (expired stage)' : ''} → resumes at ${c.resumedFrom}`, async () => {
      const { ledger } = await newLedger();
      const owner = ownerOf(c.party);
      fund(ledger, owner, payer);
      await load(ledger, snapshot(c.party, c.step));
      ledger.advance(c.advance ?? 0n);
      const client = await newClient(ledger);
      const authorizer = syntheticAuthorizer(fixturePublicKey(c.party));
      const plan = await client.planEnrollment(owner.address, authorizer.publicKey);
      expect(plan.nextStep).toBe(c.resumedFrom);
      const result = await client.enroll({ owner, payer, authorizer });
      expect(result.resumedFrom).toBe(c.resumedFrom);
      expect(result.transactions.map((t) => t.label)).toEqual(c.labels);
      expect(result.identity?.status).toBe(IdentityStatus.Active);
      expect(authorizer.calls.length).toBe(1);
      // Signature fragments of a new signature never extend an old prefix: the first fragment
      // written is at offset 0.
      const fragments = ledger.received.filter((tx) =>
        tx.instructions.some((ix) => ix.data[0] === 0 || ix.data[0] === 1),
      );
      const offsets = fragments.map((tx) => {
        const ix = tx.instructions.find((i) => i.data[0] === 0 || i.data[0] === 1);
        return ix ? (ix.data[1] ?? 0) | ((ix.data[2] ?? 0) << 8) : -1;
      });
      expect(offsets).toEqual([0, 943, 1886, 2829]);
    });
  }

  it('refuses to continue an upload of a different key (ENROLLMENT_KEY_MISMATCH), then cancel works', async () => {
    for (const step of ['upload-key-1', 'upload-key-2', 'precompute-t2']) {
      const { ledger } = await newLedger();
      const owner = ownerOf('client-a/0');
      fund(ledger, owner, payer);
      await load(ledger, snapshot('client-a/0', step));
      const client = await newClient(ledger);
      const other = syntheticAuthorizer(await syntheticPublicKey('another key'));
      await expect(client.enroll({ owner, payer, authorizer: other })).rejects.toMatchObject({
        code: 'ENROLLMENT_KEY_MISMATCH',
      });
      expect(ledger.received.length).toBe(0);
      expect(other.calls.length).toBe(0);
      const before = ledger.accounts.get(owner.address)?.lamports ?? 0n;
      await client.cancelEnrollment({ owner });
      const identity = await client.getIdentity(owner.address);
      expect(identity?.status).toBe(IdentityStatus.Empty);
      expect(identity?.generation).toBe(1n);
      expect((ledger.accounts.get(owner.address)?.lamports ?? 0n) > before).toBe(true);
      // The new key can now be enrolled from generation 1.
      const result = await client.enroll({ owner, payer, authorizer: other });
      expect(result.identity?.status).toBe(IdentityStatus.Active);
      expect(result.identity?.generation).toBe(1n);
    }
  });

  it('resumes a matching prefix within one call after a fragment is lost (no restart at 0)', async () => {
    const { ledger } = await newLedger();
    const owner = ownerOf('client-a/0');
    fund(ledger, owner, payer);
    await load(ledger, snapshot('client-a/0', 'precompute-t3'));
    let dropped = 0;
    ledger.faults.landing = (tx) => {
      const ix = tx.instructions.find((i) => i.data[0] === 0 || i.data[0] === 1);
      const offset = ix ? (ix.data[1] ?? 0) | ((ix.data[2] ?? 0) << 8) : -1;
      if (offset === 1886 && dropped === 0) {
        dropped += 1;
        return 'drop';
      }
      return 'land';
    };
    const client = await newClient(ledger, { scheduler: ledgerScheduler(ledger, 20n) });
    const authorizer = syntheticAuthorizer(fixturePublicKey('client-a/0'));
    const result = await client.enroll({ owner, payer, authorizer, expirySlots: 2000n });
    expect(result.identity?.status).toBe(IdentityStatus.Active);
    const offsets = ledger.received
      .map((tx) => tx.instructions.find((i) => i.data[0] === 0 || i.data[0] === 1))
      .filter((ix) => ix !== undefined)
      .map((ix) => (ix.data[1] ?? 0) | ((ix.data[2] ?? 0) << 8));
    // 0, 943 land; 1886 is lost and resent (same signature, matching prefix); then 2829.
    expect(offsets.filter((o) => o === 0).length).toBe(1);
    expect(offsets.slice(0, 2)).toEqual([0, 943]);
    expect(offsets.at(-1)).toBe(2829);
    expect(offsets.filter((o) => o === 1886).length).toBeGreaterThanOrEqual(2);
    expect(authorizer.calls.length).toBe(1);
  });
});

describe('rent recovery, abort and serialization', () => {
  async function active(label: string) {
    const { ledger } = await newLedger();
    const owner = await testSigner(`owner/${label}`);
    fund(ledger, owner, payer, relayer);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey(label));
    await client.enroll({ owner, payer, authorizer });
    return { ledger, owner, client, authorizer };
  }

  it('closes key material after revocation and stages of each payer; the identity stays', async () => {
    const { ledger, owner, client, authorizer } = await active('rent');
    const identity = await client.getIdentity(owner.address);
    if (identity === null) {
      throw new Error('missing');
    }
    await expect(client.closeRevoked({ owner })).rejects.toMatchObject({ code: 'INVALID_STATE' });
    await client.createCounter({ owner: owner.address, payer });
    expect(
      (await client.increment({ owner: owner.address, submitter: relayer, authorizer })).kind,
    ).toBe('confirmed');
    expect(
      (await client.revoke({ owner: owner.address, submitter: relayer, authorizer })).kind,
    ).toBe('confirmed');
    await expect(
      client.increment({ owner: owner.address, submitter: relayer, authorizer }),
    ).rejects.toMatchObject({ code: 'REVOKED' });
    const before = ledger.accounts.get(owner.address)?.lamports ?? 0n;
    const keyRent = ledger.accounts.get(identity.keyAccount ?? '')?.lamports ?? 0n;
    const preRent = ledger.accounts.get(identity.precompute ?? '')?.lamports ?? 0n;
    await client.closeRevoked({ owner });
    expect((ledger.accounts.get(owner.address)?.lamports ?? 0n) - before).toBe(
      keyRent + preRent - 5000n,
    );
    await client.closeStage({ identity: identity.address, payer: relayer });
    await client.closeStage({ identity: identity.address, payer });
    expect(await client.getStage(identity.address, relayer.address)).toBeNull();
    expect((await client.getIdentity(owner.address))?.status).toBe(IdentityStatus.Revoked);
    await expect(client.closeStage({ identity: identity.address, payer })).rejects.toMatchObject({
      code: 'INVALID_STAGE',
    });
  });

  it('honours an aborted signal before anything is sent', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/abort');
    fund(ledger, owner, payer);
    const client = await newClient(ledger);
    const controller = new AbortController();
    controller.abort();
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('abort'));
    await expect(
      client.enroll({ owner, payer, authorizer, signal: controller.signal }),
    ).rejects.toMatchObject({ code: 'ABORTED' });
    expect(ledger.received.length).toBe(0);
  });

  it('serializes operations per identity (OPERATION_IN_PROGRESS)', async () => {
    const { owner, client, authorizer } = await active('serial');
    await client.createCounter({ owner: owner.address, payer });
    const first = client.increment({ owner: owner.address, submitter: relayer, authorizer });
    await expect(
      client.increment({ owner: owner.address, submitter: relayer, authorizer }),
    ).rejects.toMatchObject({ code: 'OPERATION_IN_PROGRESS' });
    expect((await first).kind).toBe('confirmed');
    const counter = await client.getCounter(await client.findIdentity(owner.address));
    expect(counter?.value).toBe(1n);
  });

  it('a stale authorization is refused before any upload', async () => {
    const { ledger, owner, client } = await active('stale');
    const prepared = await client.prepareAuthorization({
      owner: owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 100n,
    });
    ledger.advance(90n);
    const sent = ledger.received.length;
    await expect(
      client.stageAuthorization({ prepared, signature: new Uint8Array(3309), payer: relayer }),
    ).rejects.toMatchObject({ code: 'STALE_AUTHORIZATION' });
    expect(ledger.received.length).toBe(sent);
  });

  it('only the enrolled key may authorize', async () => {
    const { owner, client } = await active('wrong-key');
    const other = syntheticAuthorizer(await syntheticPublicKey('other'));
    await expect(
      client.increment({ owner: owner.address, submitter: relayer, authorizer: other }),
    ).rejects.toMatchObject({ code: 'ENROLLMENT_KEY_MISMATCH' });
    expect(other.calls.length).toBe(0);
  });
});
