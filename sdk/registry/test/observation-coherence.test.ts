/**
 * P3 revision 2: post-confirmation observations are coherent snapshots.
 *
 * Regression tests for F5 of the P3 revision 1 review: `observe()` read the identity and the
 * counter separately, so a competing operation landing between the two reads produced mixed
 * values (sequence 2 / counter 2, or sequence 3 / counter 1). The observation is now one
 * `getMultipleAccounts` request whose context slot must not precede the confirmed slot, and the
 * two accounts must be consistent under the registry state machine (`assessObservation`).
 * Every case keeps the confirmed receipt and the F1–F4 guarantees (one signature by our
 * authorizer, our operation submitted once, nothing sent after confirmation).
 */
import type { Address, KeyPairSigner } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { assessObservation, RegistryClient, type OperationOutcome } from '../src/client.js';
import {
  COUNTER,
  IDENTITY,
  IdentityStatus,
  InstructionTag,
  MessageKind,
} from '../src/constants.js';
import { readU64, writeU64 } from '../src/bytes.js';
import { findCounterAddress } from '../src/pda.js';
import type { ModelAccount } from './helpers/registry-model.js';
import type { DecodedTransaction, FakeLedger } from './helpers/fake-ledger.js';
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
  relayer: KeyPairSigner;
  authorizer: CountingAuthorizer;
  /** A second client with its own authorizer object for the same ML-DSA key. */
  competitor: { client: RegistryClient; authorizer: CountingAuthorizer; relayer: KeyPairSigner };
  identity: Address;
  counter: Address;
}

async function setup(label: string, options: { counter?: boolean } = {}): Promise<Setup> {
  const { ledger } = await newLedger();
  const owner = await testSigner(`owner/coherence/${label}`);
  const payer = await testSigner('payer');
  const relayer = await testSigner(`relayer/coherence/${label}`);
  const otherRelayer = await testSigner(`relayer/coherence/other/${label}`);
  for (const signer of [owner, payer, relayer, otherRelayer]) {
    ledger.fund(signer.address);
  }
  const client = await newClient(ledger, { scheduler: ledgerScheduler(ledger) });
  const publicKey = await syntheticPublicKey(`coherence/${label}`);
  const authorizer = syntheticAuthorizer(publicKey);
  await client.enroll({ owner, payer, authorizer });
  if (options.counter !== false) {
    await client.createCounter({ owner: owner.address, payer });
  }
  authorizer.calls.length = 0;
  const identity = await client.findIdentity(owner.address);
  const [counter] = await findCounterAddress(client.programId, identity);
  const competitor = {
    client: await newClient(ledger, { scheduler: ledgerScheduler(ledger) }),
    authorizer: syntheticAuthorizer(publicKey),
    relayer: otherRelayer,
  };
  return { ledger, client, owner, relayer, authorizer, competitor, identity, counter };
}

function isTag(tx: DecodedTransaction, ledger: FakeLedger, ...tags: number[]): boolean {
  return tx.instructions.some(
    (ix) => ix.programAddress === ledger.programId && tags.includes(ix.data[0] ?? -1),
  );
}

function copy(account: ModelAccount | undefined): ModelAccount | undefined {
  return account === undefined ? undefined : { ...account, data: account.data.slice() };
}

/** Tracks our operation's landing and the RPC calls made after it. */
function trackLanding(
  s: Setup,
  tag: number,
): { landed: () => boolean; callsAfter: () => string[] } {
  let mark: number | undefined;
  s.ledger.faults.beforeLand = (tx, ledger) => {
    if (mark === undefined && isTag(tx, ledger, tag)) {
      mark = ledger.calls.length;
    }
    return Promise.resolve();
  };
  return {
    landed: () => mark !== undefined,
    callsAfter: () => (mark === undefined ? [] : s.ledger.calls.slice(mark)),
  };
}

/**
 * Runs `action` once, right before the first post-confirmation snapshot after our operation
 * landed (that is, between our confirmation and our observation).
 */
function beforeFirstSnapshot(
  s: Setup,
  track: { landed: () => boolean },
  action: (ledger: FakeLedger) => Promise<void>,
): void {
  let fired = false;
  s.ledger.faults.beforeMultipleAccounts = async (ledger) => {
    if (!fired && track.landed()) {
      fired = true;
      await action(ledger);
    }
  };
}

function expectConfirmed(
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
  expect(outcome.receipt.label).toBe(label);
}

/** Our authorizer signed once and our operation signature was submitted once and landed. */
function expectSingleSubmission(outcome: OperationOutcome, s: Setup): void {
  expect(s.authorizer.calls.length).toBe(1);
  if (outcome.kind === 'confirmed') {
    expect(s.ledger.received.filter((tx) => tx.signature === outcome.signature).length).toBe(1);
  }
}

function noValues(outcome: OperationOutcome): void {
  if (outcome.kind === 'confirmed') {
    expect(outcome.observation).not.toHaveProperty('sequence');
    expect(outcome.observation).not.toHaveProperty('counter');
    expect(outcome.observation).not.toHaveProperty('identityStatus');
  }
}

const INCONSISTENT = {
  status: 'stale',
  reason: 'the identity and counter are not mutually consistent',
} as const;

// --------------------------------------------------------------------------------------------

describe('assessObservation: the registry state machine', () => {
  /*
   * An independent model of the v3 program's identity and counter transitions, written from
   * `registry_policy::step` and `program.rs` (not from `assessObservation`):
   *
   *   BEGIN           ABSENT | EMPTY -> ENROLLING            sequence kept
   *   SEAL            ENROLLING -> PENDING_PROOF             sequence kept
   *   CANCEL          ENROLLING | PENDING_PROOF -> EMPTY     sequence kept
   *   ACTIVATE        PENDING_PROOF -> ACTIVE                consumes nonce = sequence
   *   CREATE_COUNTER  ACTIVE, no counter -> counter (value 0, no last nonce)
   *   INCREMENT       ACTIVE with counter                    consumes nonce; value + 1, last = nonce
   *   REVOKE          ACTIVE -> REVOKED                      consumes nonce
   *   CLOSE_REVOKED   REVOKED -> REVOKED                     nothing observable changes
   *
   * A new identity is created zeroed (sequence 0); no instruction closes a counter.
   */
  interface ModelState {
    status: IdentityStatus | 'absent';
    sequence: bigint;
    counter: { value: bigint; last: bigint | null } | null;
  }
  interface Edge {
    op?: Op | undefined;
    nonce?: bigint | undefined;
    to: string;
  }
  type Op = 'activate' | 'increment' | 'revoke';
  const MAX = 7n;
  const key = (m: ModelState): string =>
    [m.status, m.sequence, m.counter?.value ?? '-', m.counter?.last ?? '-'].join('/');

  function next(m: ModelState): { op?: Op; nonce?: bigint; state: ModelState }[] {
    const out: { op?: Op; nonce?: bigint; state: ModelState }[] = [];
    const s = m.status;
    if (s === 'absent' || s === IdentityStatus.Empty) {
      out.push({ state: { ...m, status: IdentityStatus.Enrolling } });
    }
    if (s === IdentityStatus.Enrolling) {
      out.push({ state: { ...m, status: IdentityStatus.PendingProof } });
    }
    if (s === IdentityStatus.Enrolling || s === IdentityStatus.PendingProof) {
      out.push({ state: { ...m, status: IdentityStatus.Empty } });
    }
    if (m.sequence < MAX) {
      const nonce = m.sequence;
      const sequence = m.sequence + 1n;
      if (s === IdentityStatus.PendingProof) {
        out.push({
          op: 'activate',
          nonce,
          state: { ...m, status: IdentityStatus.Active, sequence },
        });
      }
      if (s === IdentityStatus.Active && m.counter !== null) {
        const counter = { value: m.counter.value + 1n, last: nonce };
        out.push({ op: 'increment', nonce, state: { ...m, sequence, counter } });
      }
      if (s === IdentityStatus.Active) {
        out.push({
          op: 'revoke',
          nonce,
          state: { ...m, status: IdentityStatus.Revoked, sequence },
        });
      }
    }
    if (s === IdentityStatus.Active && m.counter === null) {
      out.push({ state: { ...m, counter: { value: 0n, last: null } } });
    }
    return out;
  }

  /** For each confirmed (operation, nonce): every state observable at or after it. */
  function reachableAfterOperations(): Map<string, Set<string>> {
    const start: ModelState = { status: 'absent', sequence: 0n, counter: null };
    const states = new Map<string, ModelState>([[key(start), start]]);
    const queue = [start];
    const edges = new Map<string, Edge[]>();
    for (let m = queue.shift(); m !== undefined; m = queue.shift()) {
      const list = next(m).map((e) => ({ op: e.op, nonce: e.nonce, to: key(e.state) }));
      edges.set(key(m), list);
      for (const e of next(m)) {
        if (!states.has(key(e.state))) {
          states.set(key(e.state), e.state);
          queue.push(e.state);
        }
      }
    }
    const descendants = (from: string): Set<string> => {
      const seen = new Set([from]);
      const todo = [from];
      for (let current = todo.pop(); current !== undefined; current = todo.pop()) {
        for (const e of edges.get(current) ?? []) {
          if (!seen.has(e.to)) {
            seen.add(e.to);
            todo.push(e.to);
          }
        }
      }
      return seen;
    };
    const after = new Map<string, Set<string>>();
    for (const list of edges.values()) {
      for (const e of list) {
        if (e.op !== undefined && e.nonce !== undefined) {
          const id = [e.op, e.nonce].join('/');
          const set = after.get(id) ?? new Set<string>();
          for (const d of descendants(e.to)) {
            set.add(d);
          }
          after.set(id, set);
        }
      }
    }
    return after;
  }

  const KIND: Record<Op, MessageKind> = {
    activate: MessageKind.EnrollmentProof,
    increment: MessageKind.CounterIncrement,
    revoke: MessageKind.Revocation,
  };
  const STATUSES = [
    IdentityStatus.Empty,
    IdentityStatus.Enrolling,
    IdentityStatus.PendingProof,
    IdentityStatus.Active,
    IdentityStatus.Revoked,
  ];

  it('the model reproduces the protocol facts behind F6 and F7', () => {
    const after = reachableAfterOperations();
    // Activation only ever consumes nonce 0; revocation never consumes nonce 0.
    expect([...after.keys()].filter((k) => k.startsWith('activate/'))).toEqual(['activate/0']);
    expect(after.has('revoke/0')).toBe(false);
    for (const [id, set] of after) {
      for (const k of set) {
        const [status, sequence, value, last] = k.split('/');
        if (id.startsWith('increment/')) {
          // F6: every non-empty counter has value === last nonce.
          expect(value).toBe(last);
        }
        if (id === 'activate/0' && status === String(IdentityStatus.Revoked)) {
          // F7: a revocation after activation needs a second advance.
          expect(BigInt(sequence ?? '0') >= 2n).toBe(true);
        }
      }
    }
  });

  for (const op of ['activate', 'increment', 'revoke'] as const) {
    it(`${op}: an observation is reported exactly for the model's reachable states (exhaustive grid)`, () => {
      const after = reachableAfterOperations();
      let checked = 0;
      let observedCount = 0;
      // The nonce comes from our own confirmed transaction, not from the snapshot; the grid
      // covers the nonces the protocol can confirm for this operation (activation: 0 only;
      // increment and revocation: 1 and later).
      const nonces = [...after.keys()]
        .filter((k) => k.startsWith(`${op}/`))
        .map((k) => BigInt(k.split('/')[1] ?? '0'))
        .filter((n) => n <= 4n);
      expect(nonces.length).toBe(op === 'activate' ? 1 : 4);
      for (const nonce of nonces) {
        const reachable = after.get([op, nonce].join('/')) ?? new Set<string>();
        for (const status of STATUSES) {
          for (let sequence = 0n; sequence <= MAX; sequence += 1n) {
            const counters: ({ value: bigint; lastNonce: bigint | null } | null)[] = [null];
            if (op === 'increment') {
              for (let last = -1n; last <= MAX; last += 1n) {
                for (let value = 0n; value <= MAX + 1n; value += 1n) {
                  if ((value === 0n) === (last === -1n)) {
                    counters.push({ value, lastNonce: last === -1n ? null : last });
                  }
                }
              }
            }
            for (const counter of counters) {
              checked += 1;
              const result = assessObservation(KIND[op], nonce, { status, sequence }, counter);
              // The model state this snapshot would be, if any.
              const candidates = [...reachable].filter((k) => {
                const [s, q, v, l] = k.split('/');
                if (s !== String(status) || q !== String(sequence)) {
                  return false;
                }
                if (op !== 'increment') {
                  return true;
                }
                return (
                  counter !== null &&
                  v === String(counter.value) &&
                  l === (counter.lastNonce === null ? '-' : String(counter.lastNonce))
                );
              });
              if (candidates.length > 0) {
                observedCount += 1;
                expect(result).toEqual({
                  status: 'observed',
                  identityStatus: status,
                  sequence,
                  ...(op === 'increment' ? { counter: counter?.value } : {}),
                  includesLaterOperations: sequence > nonce + 1n,
                });
              } else {
                expect(result.status).toBe('stale');
                expect(result).not.toHaveProperty('sequence');
                expect(result).not.toHaveProperty('counter');
              }
            }
          }
        }
      }
      expect(checked).toBe(
        op === 'increment' ? 4 * 5 * 8 * (1 + 1 + 8 * 8) : op === 'revoke' ? 4 * 5 * 8 : 5 * 8,
      );
      expect(observedCount).toBeGreaterThan(0);
    });
  }

  it('F6: after two confirmed increments, ACTIVE / sequence 3 / last nonce 2 / value 1 is stale', () => {
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        2n,
        { status: IdentityStatus.Active, sequence: 3n },
        { value: 1n, lastNonce: 2n },
      ),
    ).toEqual(INCONSISTENT);
    // The same identity with the counter value the protocol allows.
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        2n,
        { status: IdentityStatus.Active, sequence: 3n },
        { value: 2n, lastNonce: 2n },
      ),
    ).toMatchObject({ status: 'observed', sequence: 3n, counter: 2n });
    // REVOKED after the increment: value must still equal the last counted nonce.
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        2n,
        { status: IdentityStatus.Revoked, sequence: 4n },
        { value: 1n, lastNonce: 2n },
      ),
    ).toEqual(INCONSISTENT);
  });

  it('F7: activation followed by REVOKED at sequence 1 is stale; at sequence 2 it is observed', () => {
    expect(
      assessObservation(MessageKind.EnrollmentProof, 0n, {
        status: IdentityStatus.Revoked,
        sequence: 1n,
      }),
    ).toEqual({ status: 'stale', reason: 'a revocation needs its own sequence advance' });
    expect(
      assessObservation(MessageKind.EnrollmentProof, 0n, {
        status: IdentityStatus.Revoked,
        sequence: 2n,
      }),
    ).toEqual({
      status: 'observed',
      identityStatus: IdentityStatus.Revoked,
      sequence: 2n,
      includesLaterOperations: true,
    });
  });

  it('F5 case values: mixed snapshots are rejected', () => {
    // Competing increment visible in the counter only.
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        1n,
        { status: IdentityStatus.Active, sequence: 2n },
        { value: 2n, lastNonce: 2n },
      ),
    ).toEqual(INCONSISTENT);
    // Fresh identity, counter from before the competing increment.
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        1n,
        { status: IdentityStatus.Active, sequence: 3n },
        { value: 1n, lastNonce: 1n },
      ),
    ).toEqual(INCONSISTENT);
    // The coherent state of both cases.
    expect(
      assessObservation(
        MessageKind.CounterIncrement,
        1n,
        { status: IdentityStatus.Active, sequence: 3n },
        { value: 2n, lastNonce: 2n },
      ),
    ).toEqual({
      status: 'observed',
      identityStatus: IdentityStatus.Active,
      sequence: 3n,
      counter: 2n,
      includesLaterOperations: true,
    });
  });

  it('increment without a counter account in the snapshot: stale', () => {
    expect(
      assessObservation(MessageKind.CounterIncrement, 1n, {
        status: IdentityStatus.Active,
        sequence: 2n,
      }),
    ).toMatchObject({ status: 'stale' });
  });
});

// --------------------------------------------------------------------------------------------

describe('F5: one snapshot, coherent or not reported', () => {
  it('the observation is a single getMultipleAccounts request (identity and counter)', async () => {
    const s = await setup('single');
    const track = trackLanding(s, InstructionTag.Increment);
    const requested: (readonly Address[])[] = [];
    const original = s.ledger.getMultipleAccounts.bind(s.ledger);
    s.ledger.getMultipleAccounts = (addresses) => {
      requested.push([...addresses]);
      return original(addresses);
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual({
      status: 'observed',
      contextSlot: s.ledger.slot,
      identityStatus: IdentityStatus.Active,
      sequence: 2n,
      counter: 1n,
      includesLaterOperations: false,
    });
    if (outcome.observation.status === 'observed') {
      expect(outcome.observation.contextSlot >= outcome.slot).toBe(true);
    }
    const after = track.callsAfter();
    expect(after.filter((m) => m === 'getMultipleAccounts').length).toBe(1);
    expect(after).not.toContain('getAccountInfo');
    expect(requested).toEqual([[s.identity, s.counter]]);
    expectSingleSubmission(outcome, s);
  });

  it('F5 case 1: competing increment visible in the counter but not the identity → stale', async () => {
    const s = await setup('case1');
    const track = trackLanding(s, InstructionTag.Increment);
    // An RPC that mixes snapshots: identity before the competing increment (sequence 2), counter
    // after it (value 2, last nonce 2).
    s.ledger.faults.readAccount = (address, current) => {
      if (track.landed() && address === s.counter && current !== undefined) {
        const later = copy(current);
        if (later) {
          writeU64(later.data, COUNTER.value, 2n);
          writeU64(later.data, COUNTER.lastNonce, 2n);
        }
        return later;
      }
      return 'current';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.nonce).toBe(1n);
    expect(outcome.observation).toEqual(INCONSISTENT);
    noValues(outcome);
    expectSingleSubmission(outcome, s);
  });

  it('F5 case 2: fresh identity with the counter from before a competing increment → stale', async () => {
    const s = await setup('case2');
    const track = trackLanding(s, InstructionTag.Increment);
    let olderCounter: ModelAccount | undefined;
    beforeFirstSnapshot(s, track, async (ledger) => {
      olderCounter = copy(ledger.accounts.get(s.counter)); // value 1, last nonce 1
      const theirs = await s.competitor.client.increment({
        owner: s.owner.address,
        submitter: s.competitor.relayer,
        authorizer: s.competitor.authorizer,
      });
      expect(theirs.kind).toBe('confirmed');
    });
    s.ledger.faults.readAccount = (address) =>
      olderCounter !== undefined && address === s.counter ? olderCounter : 'current';
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual(INCONSISTENT);
    noValues(outcome);
    expectSingleSubmission(outcome, s);
    // The coherent state, read once the RPC is consistent again.
    s.ledger.faults.readAccount = undefined;
    expect((await s.client.getIdentity(s.owner.address))?.sequence).toBe(3n);
    expect((await s.client.getCounter(s.identity))?.value).toBe(2n);
  });

  it('F5 case 2 as reproduced: identity shows the competing increment (3), counter does not (1) → stale', async () => {
    const s = await setup('case2-view');
    const track = trackLanding(s, InstructionTag.Increment);
    s.ledger.faults.readAccount = (address, current) => {
      if (track.landed() && address === s.identity && current !== undefined) {
        const later = copy(current);
        if (later) {
          writeU64(later.data, IDENTITY.sequence, readU64(later.data, IDENTITY.sequence) + 1n);
        }
        return later;
      }
      return 'current';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual(INCONSISTENT);
    noValues(outcome);
    expectSingleSubmission(outcome, s);
  });

  it('competing increment lands before the snapshot (consistent RPC) → observed 3 / 2', async () => {
    const s = await setup('competing');
    const track = trackLanding(s, InstructionTag.Increment);
    beforeFirstSnapshot(s, track, async () => {
      const theirs = await s.competitor.client.increment({
        owner: s.owner.address,
        submitter: s.competitor.relayer,
        authorizer: s.competitor.authorizer,
      });
      expect(theirs.kind).toBe('confirmed');
    });
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.nonce).toBe(1n);
    expect(outcome.observation).toEqual({
      status: 'observed',
      contextSlot: s.ledger.slot,
      identityStatus: IdentityStatus.Active,
      sequence: 3n,
      counter: 2n,
      includesLaterOperations: true,
    });
    expectSingleSubmission(outcome, s);
    expect(s.competitor.authorizer.calls.length).toBe(1);
  });
});

describe('F5: concurrent revocation', () => {
  it('a competing revocation after our increment → observed REVOKED 3 / counter 1', async () => {
    const s = await setup('revoke-after');
    const track = trackLanding(s, InstructionTag.Increment);
    beforeFirstSnapshot(s, track, async () => {
      const theirs = await s.competitor.client.revoke({
        owner: s.owner.address,
        submitter: s.competitor.relayer,
        authorizer: s.competitor.authorizer,
      });
      expect(theirs.kind).toBe('confirmed');
    });
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual({
      status: 'observed',
      contextSlot: s.ledger.slot,
      identityStatus: IdentityStatus.Revoked,
      sequence: 3n,
      counter: 1n,
      includesLaterOperations: true,
    });
    expectSingleSubmission(outcome, s);
  });

  it('revoked identity with a counter showing an increment at the revocation nonce → stale', async () => {
    const s = await setup('revoke-mixed');
    const track = trackLanding(s, InstructionTag.Increment);
    beforeFirstSnapshot(s, track, async () => {
      await s.competitor.client.revoke({
        owner: s.owner.address,
        submitter: s.competitor.relayer,
        authorizer: s.competitor.authorizer,
      });
    });
    // The counter claims nonce 2 was counted, but nonce 2 was the revocation.
    s.ledger.faults.readAccount = (address, current) => {
      if (track.landed() && address === s.counter && current !== undefined) {
        const forged = copy(current);
        if (forged) {
          writeU64(forged.data, COUNTER.value, 2n);
          writeU64(forged.data, COUNTER.lastNonce, 2n);
        }
        return forged;
      }
      return 'current';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual(INCONSISTENT);
    noValues(outcome);
  });

  it('our revocation with a competing revocation attempt: ours confirmed and observed, theirs refused', async () => {
    const s = await setup('revoke-race', { counter: false });
    const track = trackLanding(s, InstructionTag.Revoke);
    let theirs: unknown;
    beforeFirstSnapshot(s, track, async () => {
      theirs = await s.competitor.client
        .revoke({
          owner: s.owner.address,
          submitter: s.competitor.relayer,
          authorizer: s.competitor.authorizer,
        })
        .catch((error: unknown) => error);
    });
    const outcome = await s.client.revoke({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'revoke');
    expect(outcome.observation).toEqual({
      status: 'observed',
      contextSlot: s.ledger.slot,
      identityStatus: IdentityStatus.Revoked,
      sequence: 2n,
      includesLaterOperations: false,
    });
    // The competitor found the identity already revoked: refused before signing or sending.
    expect(theirs).toMatchObject({ code: 'REVOKED' });
    expect(s.competitor.authorizer.calls.length).toBe(0);
    expect(
      s.ledger.received.filter((tx) => isTag(tx, s.ledger, InstructionTag.Revoke)).length,
    ).toBe(1);
    expectSingleSubmission(outcome, s);
  });
});

describe('F5: stale RPC context', () => {
  it('increment: context slot before the confirmed slot → stale, even with current accounts', async () => {
    const s = await setup('context-increment');
    const track = trackLanding(s, InstructionTag.Increment);
    let confirmedSlot: bigint | undefined;
    s.ledger.faults.contextSlot = () => {
      confirmedSlot ??= [...s.ledger.landed.values()].at(-1)?.slot;
      return track.landed() && confirmedSlot !== undefined ? confirmedSlot - 1n : s.ledger.slot;
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toEqual({
      status: 'stale',
      reason: 'the RPC context slot precedes the confirmed transaction',
    });
    noValues(outcome);
    expectSingleSubmission(outcome, s);
  });

  it('increment: context slot equal to the confirmed slot → observed', async () => {
    const s = await setup('context-equal');
    const track = trackLanding(s, InstructionTag.Increment);
    s.ledger.faults.contextSlot = (slot) =>
      track.landed() ? ([...s.ledger.landed.values()].at(-1)?.slot ?? slot) : slot;
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.observation).toMatchObject({
      status: 'observed',
      contextSlot: outcome.slot,
      sequence: 2n,
      counter: 1n,
    });
  });

  it('revocation: lagging context → stale', async () => {
    const s = await setup('context-revoke', { counter: false });
    const track = trackLanding(s, InstructionTag.Revoke);
    s.ledger.faults.contextSlot = (slot) => (track.landed() ? 0n : slot);
    const outcome = await s.client.revoke({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'revoke');
    expect(outcome.observation.status).toBe('stale');
    noValues(outcome);
  });

  it('activation: lagging context → activation confirmed, identity null, no second activation', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/coherence/activation');
    const payer = await testSigner('payer');
    ledger.fund(owner.address);
    ledger.fund(payer.address);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('coherence/activation'));
    let landed = false;
    ledger.faults.beforeLand = (tx, l) => {
      landed ||= isTag(tx, l, InstructionTag.Activate);
      return Promise.resolve();
    };
    ledger.faults.contextSlot = (slot) => (landed ? 0n : slot);
    const result = await client.enroll({ owner, payer, authorizer });
    expect(result.activation?.kind).toBe('confirmed');
    if (result.activation?.kind === 'confirmed') {
      expect(result.activation.observation).toEqual({
        status: 'stale',
        reason: 'the RPC context slot precedes the confirmed transaction',
      });
    }
    expect(result.identity).toBeNull();
    ledger.faults.contextSlot = undefined;
    const again = await client.enroll({ owner, payer, authorizer });
    expect(again.resumedFrom).toBe('done');
    expect(again.transactions.length).toBe(0);
    expect(authorizer.calls.length).toBe(1);
    expect(ledger.received.filter((tx) => isTag(tx, ledger, InstructionTag.Activate)).length).toBe(
      1,
    );
  });

  it('activation: coherent snapshot → the returned identity is that snapshot', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/coherence/activation-ok');
    const payer = await testSigner('payer');
    ledger.fund(owner.address);
    ledger.fund(payer.address);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('coherence/activation-ok'));
    const result = await client.enroll({ owner, payer, authorizer });
    expect(result.activation?.kind).toBe('confirmed');
    if (result.activation?.kind === 'confirmed') {
      expect(result.activation.observation).toMatchObject({
        status: 'observed',
        identityStatus: IdentityStatus.Active,
        sequence: 1n,
      });
    }
    expect(result.identity?.status).toBe(IdentityStatus.Active);
    expect(result.identity?.sequence).toBe(1n);
  });
});

describe('F6/F7 through the client (P3 revision 3)', () => {
  it('F6: second confirmed increment, snapshot ACTIVE 3 / last nonce 2 / value 1 → stale, receipt kept', async () => {
    const s = await setup('f6');
    const first = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expect(first.kind).toBe('confirmed');
    s.authorizer.calls.length = 0;
    const track = trackLanding(s, InstructionTag.Increment);
    s.ledger.faults.readAccount = (address, current) => {
      if (track.landed() && address === s.counter && current !== undefined) {
        const forged = copy(current);
        if (forged) {
          writeU64(forged.data, COUNTER.value, 1n); // last nonce stays 2
        }
        return forged;
      }
      return 'current';
    };
    const outcome = await s.client.increment({
      owner: s.owner.address,
      submitter: s.relayer,
      authorizer: s.authorizer,
    });
    expectConfirmed(outcome, s, 'increment');
    expect(outcome.nonce).toBe(2n);
    expect(outcome.observation).toEqual(INCONSISTENT);
    noValues(outcome);
    expectSingleSubmission(outcome, s);
    s.ledger.faults.readAccount = undefined;
    expect((await s.client.getCounter(s.identity))?.value).toBe(2n);
  });

  it('F7: confirmed activation, snapshot REVOKED at sequence 1 → stale, identity null, no resubmission', async () => {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/coherence/f7');
    const payer = await testSigner('payer');
    ledger.fund(owner.address);
    ledger.fund(payer.address);
    const client = await newClient(ledger);
    const authorizer = syntheticAuthorizer(await syntheticPublicKey('coherence/f7'));
    const identity = await client.findIdentity(owner.address);
    let landed = false;
    ledger.faults.beforeLand = (tx, l) => {
      landed ||= isTag(tx, l, InstructionTag.Activate);
      return Promise.resolve();
    };
    ledger.faults.readAccount = (address, current) => {
      if (landed && address === identity && current !== undefined) {
        const forged = copy(current);
        if (forged) {
          forged.data[IDENTITY.state] = IdentityStatus.Revoked;
          writeU64(forged.data, IDENTITY.revokedSlot, readU64(forged.data, IDENTITY.activatedSlot));
        }
        return forged;
      }
      return 'current';
    };
    const result = await client.enroll({ owner, payer, authorizer });
    expect(result.activation?.kind).toBe('confirmed');
    if (result.activation?.kind === 'confirmed') {
      expect(result.activation.nonce).toBe(0n);
      expect(result.activation.receipt.label).toBe('activate (proof of possession)');
      expect(result.activation.observation).toEqual({
        status: 'stale',
        reason: 'a revocation needs its own sequence advance',
      });
    }
    expect(result.identity).toBeNull();
    ledger.faults.readAccount = undefined;
    const again = await client.enroll({ owner, payer, authorizer });
    expect(again.resumedFrom).toBe('done');
    expect(again.transactions.length).toBe(0);
    expect(authorizer.calls.length).toBe(1);
    expect(ledger.received.filter((tx) => isTag(tx, ledger, InstructionTag.Activate)).length).toBe(
      1,
    );
  });
});
