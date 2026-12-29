// Realistic decoded instructions for the acceptance scenario (tests only), built with the real
// registry instruction builders from the step and label of each transaction of a committed
// rehearsal evidence file: owner A and owner B identities, the owner and relayer stages, the
// nonces 0..4 and the signature bytes of each authorization, exactly as the acceptance tool
// sends them. The ScenarioTx list uses the evidence slots (distinct) and block index 0.
import { readFileSync } from 'node:fs';

import { type Address, getAddressDecoder, type Instruction } from '@solana/kit';
import {
  activateInstruction,
  beginInstruction,
  cancelInstruction,
  closeRevokedInstruction,
  closeStageInstruction,
  createCounterInstruction,
  createStageInstruction,
  incrementInstruction,
  ML_DSA_65_SIGNATURE_BYTES,
  precomputeDeriveInstruction,
  precomputeFinalizeInstruction,
  precomputeGrowInstruction,
  precomputeInitInstruction,
  revokeInstruction,
  signatureFragmentInstruction,
  FRAGMENT_OFFSETS,
  uploadKeyInstruction,
} from '@solqrypt/registry';

import type { DecodedInstruction } from '../../devnet/deploy-instructions.ts';
import type { ScenarioTx } from '../../devnet/scenario-instructions.ts';

const addr = (n: number): Address => getAddressDecoder().decode(new Uint8Array(32).fill(n));

export const A = {
  program: addr(1),
  ownerA: addr(2),
  ownerB: addr(3),
  relayer: addr(4),
  identityA: addr(5),
  identityB: addr(6),
  keyA: addr(7),
  keyB: addr(8),
  precomputeA: addr(9),
  ownerStage: addr(10),
  relayerStage: addr(11),
  ownerBStage: addr(12),
  counter: addr(13),
} as const;

/** Deterministic, distinct signature bytes per authorization (not real signatures). */
export function signatureBytes(seed: number): Uint8Array {
  return Uint8Array.from(
    { length: ML_DSA_65_SIGNATURE_BYTES },
    (_, i) => (i * 31 + seed * 97) & 255,
  );
}

const AUTH = {
  activation: { nonce: 0n, expiry: 1_000n, sig: signatureBytes(1) },
  inc: [
    { nonce: 1n, expiry: 1_001n, sig: signatureBytes(2) },
    { nonce: 2n, expiry: 1_002n, sig: signatureBytes(3) },
    { nonce: 3n, expiry: 1_003n, sig: signatureBytes(4) },
  ],
  revocation: { nonce: 4n, expiry: 1_004n, sig: signatureBytes(5) },
} as const;

function decode(ix: Instruction): DecodedInstruction {
  return {
    programId: ix.programAddress,
    accounts: (ix.accounts ?? []).map((a) => a.address),
    data: Uint8Array.from(ix.data ?? []),
  };
}

function fragment(
  k: number,
  payer: Address,
  stage: Address,
  identity: Address,
  auth: { nonce: bigint; expiry: bigint; sig: Uint8Array },
): Instruction {
  return signatureFragmentInstruction({
    programId: A.program,
    payer,
    identity,
    stage,
    nonce: auth.nonce,
    expirySlot: auth.expiry,
    signature: auth.sig,
    offset: FRAGMENT_OFFSETS[k - 1] ?? -1,
  });
}

/** Instructions of one scenario transaction, from its step and label (stateful per run). */
function builder(): (step: string, label: string) => Instruction[] {
  const P = A.program;
  const mA = {
    programId: P,
    owner: A.ownerA,
    identity: A.identityA,
    key: A.keyA,
    precompute: A.precomputeA,
  };
  const opA = { programId: P, identity: A.identityA, key: A.keyA, precompute: A.precomputeA };
  let increments = 0;
  let closes = 0;
  const k = (label: string) => Number(/(\d)\/4/.exec(label)?.[1] ?? '0');
  return (step, label) => {
    const owner = step.startsWith('owner B') ? 'B' : 'A';
    const ownerAddr = owner === 'A' ? A.ownerA : A.ownerB;
    const identity = owner === 'A' ? A.identityA : A.identityB;
    const key = owner === 'A' ? A.keyA : A.keyB;
    const stage = owner === 'A' ? A.ownerStage : A.ownerBStage;
    if (label.startsWith('begin')) {
      return [
        beginInstruction({ programId: P, payer: ownerAddr, owner: ownerAddr, identity, key }),
        createStageInstruction({ programId: P, payer: ownerAddr, identity, stage }),
      ];
    }
    if (label.startsWith('upload key')) {
      const offset = label.includes('1/2') ? 0 : 976;
      return [
        uploadKeyInstruction({
          programId: P,
          owner: ownerAddr,
          identity,
          key,
          offset,
          chunk: new Uint8Array(976),
        }),
      ];
    }
    if (label.startsWith('precompute init')) {
      return [
        precomputeInitInstruction({ ...mA, payer: A.ownerA }),
        precomputeGrowInstruction(mA),
        precomputeGrowInstruction(mA),
        precomputeGrowInstruction(mA),
        precomputeDeriveInstruction({ ...mA, start: 0, count: 7 }),
      ];
    }
    if (label.startsWith('precompute derive')) {
      const out = [precomputeDeriveInstruction({ ...mA, start: 7, count: 15 })];
      return label.includes('finalize') ? [...out, precomputeFinalizeInstruction(mA)] : out;
    }
    if (step === 'D3 enrollment' && label.startsWith('stage fragment')) {
      return [fragment(k(label), A.ownerA, A.ownerStage, A.identityA, AUTH.activation)];
    }
    if (label.startsWith('activate')) {
      return [activateInstruction({ ...opA, owner: A.ownerA, stage: A.ownerStage })];
    }
    if (label === 'create counter') {
      return [
        createCounterInstruction({
          programId: P,
          payer: A.ownerA,
          identity: A.identityA,
          counter: A.counter,
        }),
      ];
    }
    if (label === 'create stage') {
      return [
        createStageInstruction({
          programId: P,
          payer: A.relayer,
          identity: A.identityA,
          stage: A.relayerStage,
        }),
      ];
    }
    if (step === 'D4 increments' && label.startsWith('stage fragment')) {
      const auth = AUTH.inc[increments] ?? AUTH.revocation;
      return [fragment(k(label), A.relayer, A.relayerStage, A.identityA, auth)];
    }
    if (label === 'increment' || label.startsWith('replayed increment')) {
      if (label === 'increment') {
        increments += 1;
      }
      return [
        incrementInstruction({
          ...opA,
          submitter: A.relayer,
          stage: A.relayerStage,
          counter: A.counter,
        }),
      ];
    }
    if (label.startsWith('replay fragment')) {
      return [fragment(k(label), A.relayer, A.relayerStage, A.identityA, AUTH.inc[2])];
    }
    if (label.startsWith('classical-only revocation')) {
      return [revokeInstruction({ ...opA, submitter: A.ownerA, stage: A.ownerStage })];
    }
    if (label === 'revoke') {
      // D6: the relayer submits the revocation (client.revoke with submitter: relayer).
      return [revokeInstruction({ ...opA, submitter: A.relayer, stage: A.relayerStage })];
    }
    if (step === 'D6 revocation' && label.startsWith('stage fragment')) {
      return [fragment(k(label), A.relayer, A.relayerStage, A.identityA, AUTH.revocation)];
    }
    if (label.startsWith('close revoked')) {
      return [closeRevokedInstruction(mA)];
    }
    if (label === 'close stage') {
      if (step === 'owner B cancellation') {
        return [closeStageInstruction({ programId: P, payer: A.ownerB, stage: A.ownerBStage })];
      }
      closes += 1;
      // D6 rent recovery closes the relayer's stage, then the owner's.
      return closes === 1
        ? [closeStageInstruction({ programId: P, payer: A.relayer, stage: A.relayerStage })]
        : [closeStageInstruction({ programId: P, payer: A.ownerA, stage: A.ownerStage })];
    }
    if (label.startsWith('cancel')) {
      return [
        cancelInstruction({ programId: P, owner: A.ownerB, identity: A.identityB, key: A.keyB }),
      ];
    }
    throw new Error(`no instructions for "${label}" in step "${step}"`);
  };
}

export interface FixtureTx {
  signature: string;
  step: string;
  label: string;
  slot: string;
}

/** Loads the transactions of an evidence file. */
export function fixtureTransactions(path: string): FixtureTx[] {
  const e = JSON.parse(readFileSync(path, 'utf8')) as { transactions: FixtureTx[] };
  return e.transactions;
}

/**
 * ScenarioTx list for `txs`: instructions built in execution order (the evidence slots), so the
 * per-run state (which increment, which close) follows the chain; step labels are kept as given.
 * `instructionStep` lets a test build instructions for a transaction's original step while the
 * evidence labels it differently.
 */
export function scenarioFrom(
  txs: readonly FixtureTx[],
  instructionStep: (t: FixtureTx) => string = (t) => t.step,
): ScenarioTx[] {
  const build = builder();
  const order = [...txs].sort((a, b) => (BigInt(a.slot) < BigInt(b.slot) ? -1 : 1));
  const built = new Map<string, DecodedInstruction[]>();
  for (const t of order) {
    built.set(t.signature, [
      {
        programId: 'ComputeBudget111111111111111111111111111111',
        accounts: [],
        data: Uint8Array.of(2, 0, 0, 0, 0),
      },
      ...build(instructionStep(t), t.label).map(decode),
    ]);
  }
  return txs.map((t) => ({
    signature: t.signature,
    step: t.step,
    slot: BigInt(t.slot),
    blockIndex: 0,
    instructions: built.get(t.signature),
  }));
}
