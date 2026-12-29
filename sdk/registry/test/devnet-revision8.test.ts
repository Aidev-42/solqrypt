// M5.6 P5 Rev8 regression tests: F-R7-01, acceptance step D5 (replay refusal) timing.
// Deterministic: the real registry client on the in-memory ledger with the registry program
// model (fragment expiry check, increment check order StageIncomplete -> NonceMismatch ->
// Expired), a synthetic test-only authorizer, and a simulated clock in which every landed
// transaction costs a fixed number of slots (slow finalization) and the client reads its slot
// at `finalized`, 32 slots behind the tip. The `reproduces …` test is the revision 7 D5
// sequence (default 300-slot validity, all four replay fragments sent unchecked).
import {
  appendTransactionMessageInstructions,
  type Blockhash,
  createTransactionMessage,
  getBase64EncodedWireTransaction,
  type Instruction,
  type KeyPairSigner,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
} from '@solana/kit';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  d5Verdict,
  PROGRAM_ERRORS,
  REPLAY_EXPIRY_SLOTS,
  replayBudget,
  type ReplayStaging,
  type ReplayTransport,
  slotsPerTransaction,
  stageReplay,
  type TxError,
} from '../devnet/replay-scenario.ts';
import type { RegistryClient } from '../src/client.js';
import { DEFAULT_EXPIRY_SLOTS, MessageKind } from '../src/constants.js';
import {
  FRAGMENT_OFFSETS,
  incrementInstruction,
  signatureFragmentInstruction,
  signatureFragmentInstructions,
} from '../src/instructions.js';
import { findCounterAddress, findStageAddress } from '../src/pda.js';
import type { FakeLedger } from './helpers/fake-ledger.js';
import {
  newClient,
  newLedger,
  PROGRAM_ID,
  syntheticAuthorizer,
  syntheticPublicKey,
  testSigner,
  type CountingAuthorizer,
} from './helpers/common.js';

const REG = resolve(import.meta.dirname, '..');
const FINALIZED_LAG = 32n;
let payer: KeyPairSigner;
let relayer: KeyPairSigner;

beforeAll(async () => {
  payer = await testSigner('payer');
  relayer = await testSigner('relayer');
});

const NAMES = new Map<number, string>(
  Object.entries(PROGRAM_ERRORS).map(([name, code]) => [code, name]),
);
/** The program error of a ledger result ({ InstructionError: [i, { Custom: n }] }). */
function programError(err: unknown): TxError | null {
  if (err === null || err === undefined) {
    return null;
  }
  const custom = (err as { InstructionError?: [number, { Custom?: number }] }).InstructionError?.[1]
    ?.Custom;
  return typeof custom === 'number'
    ? { code: NAMES.get(custom) ?? `CUSTOM_${String(custom)}`, programErrorCode: custom }
    : { code: JSON.stringify(err) };
}

interface World {
  ledger: FakeLedger;
  client: RegistryClient;
  owner: KeyPairSigner;
  authorizer: CountingAuthorizer;
  identity: Awaited<ReturnType<RegistryClient['getIdentity']>>;
  /** Slots every landed transaction costs from now on (submission and finalization). */
  setSlotsPerTransaction(n: bigint): void;
}

/** An enrolled, active owner A with a counter; the client reads slots at `finalized`. */
async function world(label: string): Promise<World> {
  const { ledger } = await newLedger();
  const owner = await testSigner(`owner/rev8/${label}`);
  for (const s of [owner, payer, relayer]) {
    ledger.fund(s.address);
  }
  // The acceptance client reads its slot at `finalized`, behind the tip the program's clock
  // follows: every slot read lags by FINALIZED_LAG (the ledger itself confirms immediately).
  ledger.getSlot = () => Promise.resolve(ledger.slot - FINALIZED_LAG);
  let perTx = 0n;
  ledger.faults.beforeLand = () => {
    ledger.advance(perTx);
    return Promise.resolve();
  };
  const client = await newClient(ledger);
  const authorizer = syntheticAuthorizer(await syntheticPublicKey(`rev8/${label}`));
  await client.enroll({ owner, payer, authorizer });
  await client.createCounter({ owner: owner.address, payer });
  return {
    ledger,
    client,
    owner,
    authorizer,
    identity: await client.getIdentity(owner.address),
    setSlotsPerTransaction: (n) => {
      perTx = n;
    },
  };
}

/** Sends one raw transaction to the ledger, as the acceptance tool's sendRaw does. */
async function sendRaw(w: World, ix: Instruction, simulate = false) {
  const { blockhash, lastValidBlockHeight } = await w.ledger.getLatestBlockhash();
  const message = pipe(
    createTransactionMessage({ version: 'legacy' }),
    (m) => setTransactionMessageFeePayerSigner(relayer, m),
    (m) =>
      setTransactionMessageLifetimeUsingBlockhash(
        { blockhash: blockhash as Blockhash, lastValidBlockHeight },
        m,
      ),
    (m) => appendTransactionMessageInstructions([ix], m),
  );
  const wire = getBase64EncodedWireTransaction(await signTransactionMessageWithSigners(message));
  if (simulate) {
    return {
      signature: '',
      slot: null,
      error: programError((await w.ledger.simulateTransaction(wire)).err),
    };
  }
  const signature = await w.ledger.sendTransaction(wire);
  const landed = w.ledger.landed.get(signature);
  return { signature, slot: landed?.slot ?? null, error: programError(landed?.err) };
}

/** D4: two increments, then the third authorization prepared, signed and consumed. */
async function d4(w: World, expirySlots?: bigint, beforeThird?: () => void) {
  for (let i = 0; i < 2; i += 1) {
    expect(
      (
        await w.client.increment({
          owner: w.owner.address,
          submitter: relayer,
          authorizer: w.authorizer,
        })
      ).kind,
    ).toBe('confirmed');
  }
  beforeThird?.();
  const prepared = await w.client.prepareAuthorization({
    owner: w.owner.address,
    kind: MessageKind.CounterIncrement,
    ...(expirySlots === undefined ? {} : { expirySlots }),
  });
  const signature = await w.authorizer.sign(prepared.message);
  const third = await w.client.submitPrepared({ prepared, signature, submitter: relayer });
  expect(third.kind).toBe('confirmed');
  const identity = await w.client.getIdentity(w.owner.address);
  if (identity === null) throw new Error('no identity');
  const counter = await w.client.getCounter(identity.address);
  expect(counter?.value).toBe(3n);
  expect(identity.sequence).toBe(4n); // consumed: the replay nonce is now stale
  const [stage] = await findStageAddress(PROGRAM_ID, identity.address, relayer.address);
  const [counterAddress] = await findCounterAddress(PROGRAM_ID, identity.address);
  const fragments = signatureFragmentInstructions({
    programId: PROGRAM_ID,
    payer: relayer.address,
    identity: identity.address,
    stage,
    nonce: prepared.nonce,
    expirySlot: prepared.expirySlot,
    signature,
  });
  const replayIx = incrementInstruction({
    programId: PROGRAM_ID,
    identity: identity.address,
    key: identity.keyAccount ?? identity.address,
    precompute: identity.precompute ?? identity.address,
    submitter: relayer.address,
    stage,
    counter: counterAddress,
  });
  const d4Slots = [...w.ledger.landed.values()].slice(-5).map((l) => l.slot);
  return {
    prepared,
    signature,
    identity,
    fragments,
    replayIx,
    d4Slots,
    before: { counter: 3n, sequence: 4n },
  };
}

function fragmentOf(fragments: readonly Instruction[], i: number): Instruction {
  const ix = fragments[i];
  if (ix === undefined) throw new Error('no fragment');
  return ix;
}

function transport(w: World, fragments: readonly Instruction[], identity: string): ReplayTransport {
  return {
    tipSlot: () => Promise.resolve(w.ledger.slot),
    sendFragment: async (i) => {
      const ix = fragments[i];
      if (ix === undefined) throw new Error('no fragment');
      return sendRaw(w, ix);
    },
    readStage: () => w.client.getStage(identity as never, relayer.address),
  };
}

async function after(w: World, identity: string) {
  const id = await w.client.getIdentity(w.owner.address);
  return {
    counter: (await w.client.getCounter(identity as never))?.value ?? null,
    sequence: id?.sequence ?? null,
  };
}

// ======================================================= F-R7-01

describe('F-R7-01 D5 replay staging within the signed validity', () => {
  it('reproduces F-R7-01: with the default 300-slot validity and ~33 slots per finalized transaction, a replay fragment expires and the replay is refused with STAGE_INCOMPLETE, not NONCE_MISMATCH', async () => {
    const w = await world('rev7');
    w.setSlotsPerTransaction(32n); // +1 per landed transaction = 33 slots, as observed
    const s = await d4(w); // revision 7: default validity
    expect(s.prepared.expirySlot - s.prepared.preparedAtSlot).toBe(DEFAULT_EXPIRY_SLOTS);
    expect(
      await w.client.submitPrepared({
        prepared: s.prepared,
        signature: s.signature,
        submitter: relayer,
      }),
    ).toMatchObject({ kind: 'consumed-externally' });
    // Revision 7: the four fragments are sent without any budget check.
    const results = [];
    for (const ix of s.fragments) results.push(await sendRaw(w, ix));
    const expired = results.findIndex((r) => r.error?.code === 'EXPIRED');
    expect(expired).toBeGreaterThan(0); // the first fragments land, a later one expires
    expect(results[expired]?.error).toEqual({ code: 'EXPIRED', programErrorCode: 104 });
    expect(results[expired]?.slot).toBeGreaterThan(s.prepared.expirySlot);
    const replay = await sendRaw(w, s.replayIx, true);
    expect(replay.error).toEqual({ code: 'STAGE_INCOMPLETE', programErrorCode: 105 });
    const landed = await sendRaw(w, s.replayIx);
    expect(landed.error).toEqual({ code: 'STAGE_INCOMPLETE', programErrorCode: 105 });
    expect(await after(w, s.identity.address)).toEqual(s.before); // counter unchanged
    // The revision 8 verdict never accepts this as a replay refusal.
    const verdict = d5Verdict({
      clientReplay: 'consumed-externally',
      staging: {
        complete: true,
        failure: null,
        expirySlot: s.prepared.expirySlot,
        nonce: s.prepared.nonce,
        perTransaction: 33n,
        steps: [],
        stage: null,
      },
      replaySimulation: replay.error,
      revokeSimulation: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      allowLandedFailures: true,
      landedReplay: landed.error,
      landedRevoke: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      before: s.before,
      after: await after(w, s.identity.address),
    });
    expect(verdict.pass).toBe(false);
    expect(verdict.reasons.join('\n')).toMatch(
      /replay simulation: .*STAGE_INCOMPLETE.*expected NONCE_MISMATCH/,
    );
  });

  it('revision 8 with the same timing and the default validity stops before the doomed fragment, with diagnostics, and the gate fails', async () => {
    const w = await world('budget-default');
    w.setSlotsPerTransaction(32n);
    const s = await d4(w);
    const sent = w.ledger.received.length;
    const staging = await stageReplay({
      nonce: s.prepared.nonce,
      expirySlot: s.prepared.expirySlot,
      signature: s.signature,
      fragments: 4,
      perTransaction: slotsPerTransaction(s.d4Slots),
      transport: transport(w, s.fragments, s.identity.address),
    });
    expect(staging.complete).toBe(false);
    expect(staging.failure).toMatch(
      /^insufficient slot budget before replay fragment [1-4]\/4: -?\d+ slots left before the expiry slot \d+ \(tip \d+\), \d+ required \([1-4] fragments x 33 slots \+ 20\); nothing sent$/,
    );
    expect(staging.steps.every((st) => st.error === null)).toBe(true); // nothing expired
    expect(w.ledger.received.length - sent).toBe(
      staging.steps.filter((st) => st.signature !== null).length,
    );
    const last = staging.steps.at(-1);
    expect(last?.budget.sufficient).toBe(false);
    expect(last?.signature).toBeNull();
  });

  it('revision 8: the replay authorization (1,200 slots) is consumed, replayed unchanged and refused with exactly NONCE_MISMATCH; counter and sequence unchanged', async () => {
    const w = await world('fixed');
    w.setSlotsPerTransaction(32n);
    const s = await d4(w, REPLAY_EXPIRY_SLOTS);
    expect(s.prepared.expirySlot - s.prepared.preparedAtSlot).toBe(1_200n);
    const client = await w.client.submitPrepared({
      prepared: s.prepared,
      signature: s.signature,
      submitter: relayer,
    });
    const staging = await stageReplay({
      nonce: s.prepared.nonce,
      expirySlot: s.prepared.expirySlot,
      signature: s.signature,
      fragments: 4,
      perTransaction: slotsPerTransaction(s.d4Slots),
      transport: transport(w, s.fragments, s.identity.address),
    });
    expect(staging.failure).toBeNull();
    expect(staging.stage).toEqual({
      nonce: 3n,
      expirySlot: s.prepared.expirySlot,
      used: 3309,
      signatureMatches: true,
    });
    expect(
      staging.steps.map((st) => st.marginAtLanding !== null && st.marginAtLanding > 0n),
    ).toEqual([true, true, true, true]);
    const sim = await sendRaw(w, s.replayIx, true);
    expect(sim.error).toEqual({ code: 'NONCE_MISMATCH', programErrorCode: 103 });
    const landed = await sendRaw(w, s.replayIx);
    expect(landed.error).toEqual({ code: 'NONCE_MISMATCH', programErrorCode: 103 });
    const verdict = d5Verdict({
      clientReplay: client.kind,
      staging,
      replaySimulation: sim.error,
      revokeSimulation: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      allowLandedFailures: true,
      landedReplay: landed.error,
      landedRevoke: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      before: s.before,
      after: await after(w, s.identity.address),
    });
    expect(verdict).toEqual({ pass: true, reasons: [] });
  });

  it('slow finalization: with 0 to 120 slots per transaction from the replay authorization on (third D4 increment and D5) the replay is refused with exactly NONCE_MISMATCH', async () => {
    // The two client increments before it use the client's default 300-slot validity, which
    // itself fits only up to about 48 slots per transaction (client unchanged; see the report).
    for (const perTx of [0n, 33n, 60n, 100n, 120n]) {
      const w = await world(`slow-${String(perTx)}`);
      w.setSlotsPerTransaction(perTx < 33n ? perTx : 32n);
      const s = await d4(w, REPLAY_EXPIRY_SLOTS, () => {
        w.setSlotsPerTransaction(perTx);
      });
      const staging = await stageReplay({
        nonce: s.prepared.nonce,
        expirySlot: s.prepared.expirySlot,
        signature: s.signature,
        fragments: 4,
        perTransaction: slotsPerTransaction(s.d4Slots),
        transport: transport(w, s.fragments, s.identity.address),
      });
      const label = `${String(perTx)} slots per transaction`;
      expect(staging.failure, label).toBeNull();
      expect((await sendRaw(w, s.replayIx, true)).error, label).toEqual({
        code: 'NONCE_MISMATCH',
        programErrorCode: 103,
      });
      expect(await after(w, s.identity.address), label).toEqual(s.before);
    }
  }, 120_000);

  it('a slow-down after D4 (33 -> 400 slots per transaction) stops the staging on the re-measured budget before a fragment can expire; the gate fails explicitly', async () => {
    const w = await world('slowdown');
    w.setSlotsPerTransaction(32n);
    const s = await d4(w, REPLAY_EXPIRY_SLOTS);
    w.setSlotsPerTransaction(400n);
    const staging = await stageReplay({
      nonce: s.prepared.nonce,
      expirySlot: s.prepared.expirySlot,
      signature: s.signature,
      fragments: 4,
      perTransaction: slotsPerTransaction(s.d4Slots),
      transport: transport(w, s.fragments, s.identity.address),
    });
    expect(staging.complete).toBe(false);
    expect(staging.steps.some((st) => st.error !== null)).toBe(false); // nothing expired
    expect(staging.perTransaction).toBeGreaterThanOrEqual(400n);
    expect(staging.failure).toMatch(
      /^insufficient slot budget before replay fragment [2-4]\/4: .* x \d{3} slots \+ 20\); nothing sent$/,
    );
    const sim = await sendRaw(w, s.replayIx, true);
    expect(sim.error).toEqual({ code: 'STAGE_INCOMPLETE', programErrorCode: 105 });
    const verdict = d5Verdict({
      clientReplay: 'consumed-externally',
      staging,
      replaySimulation: sim.error,
      revokeSimulation: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      allowLandedFailures: false,
      landedReplay: undefined,
      landedRevoke: undefined,
      before: s.before,
      after: await after(w, s.identity.address),
    });
    expect(verdict.pass).toBe(false);
    expect(verdict.reasons[0]).toMatch(/^replay staging: insufficient slot budget/);
    expect(verdict.reasons[1]).toMatch(
      /^replay simulation: .*STAGE_INCOMPLETE.*expected NONCE_MISMATCH \(103\)$/,
    );
  });

  it('expiry enforcement is unchanged: a fragment after the signed expiry is refused (EXPIRED), and an unconsumed authorization past its expiry is refused at the increment (EXPIRED)', async () => {
    const w = await world('expiry');
    const s = await d4(w, 100n);
    w.ledger.advance(200n);
    const late = await sendRaw(w, fragmentOf(s.fragments, 0));
    expect(late.error).toEqual({ code: 'EXPIRED', programErrorCode: 104 });
    // A fresh authorization (nonce 4), fully staged in time, then used after its expiry.
    const fresh = await w.client.prepareAuthorization({
      owner: w.owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 100n,
    });
    const sig = await w.authorizer.sign(fresh.message);
    const [stage] = await findStageAddress(PROGRAM_ID, s.identity.address, relayer.address);
    for (const ix of signatureFragmentInstructions({
      programId: PROGRAM_ID,
      payer: relayer.address,
      identity: s.identity.address,
      stage,
      nonce: fresh.nonce,
      expirySlot: fresh.expirySlot,
      signature: sig,
    })) {
      expect((await sendRaw(w, ix)).error).toBeNull();
    }
    w.ledger.advance(200n);
    expect((await sendRaw(w, s.replayIx)).error).toEqual({
      code: 'EXPIRED',
      programErrorCode: 104,
    });
    expect(await after(w, s.identity.address)).toEqual(s.before);
  });

  it('extending the expiry in the unsigned staging header is detected: the stage no longer holds the consumed authorization', async () => {
    const w = await world('extended');
    const s = await d4(w);
    const [stage] = await findStageAddress(PROGRAM_ID, s.identity.address, relayer.address);
    // What the replay scenario must never do: restage the old signature with a later expiry.
    const extended = [0, 1, 2, 3].map((i) =>
      signatureFragmentInstruction({
        programId: PROGRAM_ID,
        payer: relayer.address,
        identity: s.identity.address,
        stage,
        nonce: s.prepared.nonce,
        expirySlot: s.prepared.expirySlot + 5_000n,
        signature: s.signature,
        offset: FRAGMENT_OFFSETS[i] ?? 0,
      }),
    );
    const staging = await stageReplay({
      nonce: s.prepared.nonce,
      expirySlot: s.prepared.expirySlot,
      signature: s.signature,
      fragments: 4,
      perTransaction: 1n,
      transport: transport(w, extended, s.identity.address),
    });
    expect(staging.complete).toBe(false);
    expect(staging.failure).toMatch(
      /does not hold the consumed authorization unchanged .*expiry \d+ vs \d+/,
    );
  });
});

describe('replay budget and D5 verdict units', () => {
  it('measures slots per transaction as the largest gap', () => {
    expect(slotsPerTransaction([1006n, 1039n, 1072n, 1105n, 1139n])).toBe(34n);
    expect(slotsPerTransaction([null, 5n])).toBe(1n);
    expect(slotsPerTransaction([])).toBe(1n);
  });
  it('computes the remaining and required budget', () => {
    expect(
      replayBudget({ expirySlot: 1295n, tipSlot: 1163n, fragmentsLeft: 4, perTransaction: 33n }),
    ).toEqual({
      tipSlot: 1163n,
      expirySlot: 1295n,
      remaining: 132n,
      required: 152n,
      sufficient: false,
    });
    expect(
      replayBudget({ expirySlot: 2195n, tipSlot: 1163n, fragmentsLeft: 4, perTransaction: 33n })
        .sufficient,
    ).toBe(true);
  });
  const okStaging: ReplayStaging = {
    complete: true,
    failure: null,
    expirySlot: 9n,
    nonce: 3n,
    perTransaction: 1n,
    steps: [],
    stage: null,
  };
  const base = {
    clientReplay: 'consumed-externally',
    staging: okStaging,
    replaySimulation: { code: 'NONCE_MISMATCH', programErrorCode: 103 },
    revokeSimulation: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
    allowLandedFailures: true,
    landedReplay: { code: 'NONCE_MISMATCH', programErrorCode: 103 },
    landedRevoke: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
    before: { counter: 3n, sequence: 4n },
    after: { counter: 3n, sequence: 4n },
  };
  it('passes only on the exact refusals with nothing changed', () => {
    expect(d5Verdict(base)).toEqual({ pass: true, reasons: [] });
    expect(
      d5Verdict({
        ...base,
        allowLandedFailures: false,
        landedReplay: undefined,
        landedRevoke: undefined,
      }).pass,
    ).toBe(true);
  });
  it('never accepts EXPIRED or STAGE_INCOMPLETE as a replay refusal, nor a mismatched code', () => {
    for (const e of [
      { code: 'EXPIRED', programErrorCode: 104 },
      { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      { code: 'NONCE_MISMATCH', programErrorCode: 104 },
      { code: 'NONCE_MISMATCH' },
      null,
    ]) {
      expect(d5Verdict({ ...base, replaySimulation: e }).pass).toBe(false);
      expect(d5Verdict({ ...base, landedReplay: e }).pass).toBe(false);
    }
  });
  it('fails on incomplete staging, a changed counter or sequence, or a non-consumed client result', () => {
    expect(
      d5Verdict({ ...base, staging: { ...okStaging, complete: false, failure: 'x' } }).reasons,
    ).toEqual(['replay staging: x']);
    expect(d5Verdict({ ...base, after: { counter: 4n, sequence: 4n } }).pass).toBe(false);
    expect(d5Verdict({ ...base, after: { counter: 3n, sequence: 5n } }).pass).toBe(false);
    expect(
      d5Verdict({
        ...base,
        before: { counter: null, sequence: 4n },
        after: { counter: null, sequence: 4n },
      }).pass,
    ).toBe(false);
    expect(d5Verdict({ ...base, clientReplay: 'confirmed' }).pass).toBe(false);
  });
});

describe('acceptance D5 wiring (static)', () => {
  const src = readFileSync(join(REG, 'devnet/acceptance-devnet.ts'), 'utf8');
  it('prepares the replay authorization with the replay validity before it is signed, and replays it unchanged', () => {
    const prep = src.indexOf('expirySlots: REPLAY_EXPIRY_SLOTS');
    expect(prep).toBeGreaterThan(0);
    expect(src.indexOf('await authA.sign(prepared.message)')).toBeGreaterThan(prep);
    expect(src).toMatch(
      /signatureFragmentInstructions\(\{\s*programId,\s*payer: relayer\.address,\s*identity,\s*stage: relayerStage,\s*nonce: prepared\.nonce,\s*expirySlot: prepared\.expirySlot,\s*signature,\s*\}\)/,
    );
    expect(src.match(/expirySlot: prepared\.expirySlot/g)?.length).toBeGreaterThanOrEqual(1);
    expect(src).not.toMatch(/expirySlot: prepared\.expirySlot \+/);
  });
  it('gates D5 with d5Verdict, stages through stageReplay, and does not send the replay after an incomplete staging', () => {
    expect(src).toMatch(/const staging = await stageReplay\(/);
    expect(src).toMatch(/gate\('D5 refusals', d5\.pass,/);
    expect(src).toMatch(/if \(staging\.complete\) \{\s*landedReplay = await sendRaw\(/);
  });
  it('the replay scenario never retries', () => {
    const scenario = readFileSync(join(REG, 'devnet/replay-scenario.ts'), 'utf8');
    expect(scenario.match(/sendFragment\(/g)?.length).toBe(2); // the interface and the single call
    expect(scenario).not.toMatch(/retry\(|attempt/);
  });
});
