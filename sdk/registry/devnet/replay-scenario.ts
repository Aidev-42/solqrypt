/**
 * Acceptance step D5, replay refusal (F-R7-01). The third D4 authorization is prepared, signed,
 * consumed by D4 and then replayed UNCHANGED in D5: its four signature fragments are staged
 * again with the same nonce, expiry slot and signature bytes, and the replayed increment must be
 * refused with exactly NONCE_MISMATCH (program error 103), with the counter and the identity
 * sequence unchanged.
 *
 * Revision 7 prepared that authorization with the client's default validity (300 slots from a
 * `finalized` slot read, about 32 slots behind the cluster tip). D4 then spends five finalized
 * transactions and D5 four more, about 33 slots each, so the last replay fragment could land
 * after the signed expiry: it is refused with EXPIRED (104), the stage stays incomplete and the
 * replay is refused with STAGE_INCOMPLETE (105) instead of NONCE_MISMATCH. The acceptance gate
 * failed closed, but the scenario itself was timing dependent.
 *
 * Revision 8: the authorization is prepared with an explicit validity of REPLAY_EXPIRY_SLOTS
 * (signed into its message before it is signed; no expiry of any signed authorization is ever
 * changed), the remaining slot budget is checked before each replay fragment, the staging stops
 * at the first failure (no retry), and the stage must hold exactly the consumed authorization
 * before the replay is tested. EXPIRED and STAGE_INCOMPLETE never count as a replay refusal.
 */
import { EXPIRY_SAFETY_MARGIN_SLOTS, ML_DSA_65_SIGNATURE_BYTES } from '@solqrypt/registry';

/**
 * Validity of the D5 replay authorization, in slots after its `finalized` preparation slot. It
 * covers the finalized-read lag (about 32 slots), D4 (five finalized transactions) and the D5
 * replay staging (four), about 330 slots on a local validator, with a factor of more than three
 * for slower finalization. Well inside the client's maximum (9,000 slots).
 */
export const REPLAY_EXPIRY_SLOTS = 1_200n;

/** Slots kept in reserve beyond the measured cost of the remaining fragments. */
export const REPLAY_MARGIN_SLOTS = EXPIRY_SAFETY_MARGIN_SLOTS;

/** Program error codes (registry program). */
export const PROGRAM_ERRORS = {
  NONCE_MISMATCH: 103,
  EXPIRED: 104,
  STAGE_INCOMPLETE: 105,
} as const;

export interface TxError {
  readonly code?: string;
  readonly programErrorCode?: number;
}

export interface LandedTx {
  readonly signature: string;
  readonly slot: bigint | null;
  readonly error: TxError | null;
}

export interface StageView {
  readonly nonce: bigint;
  readonly expirySlot: bigint;
  readonly used: number;
  readonly stagedPrefix: Uint8Array;
}

/** What the replay staging needs from its environment (the acceptance tool or a test). */
export interface ReplayTransport {
  /** The cluster tip slot (`processed`), the slot the program's clock is close to. */
  tipSlot(): Promise<bigint>;
  /** Sends one fragment and waits for its outcome at the run's commitment. Never retried here. */
  sendFragment(index: number, label: string): Promise<LandedTx>;
  /** Reads the replay stage after the staging. */
  readStage(): Promise<StageView | null>;
}

/** Largest slot distance between consecutive landed transactions (at least 1). */
export function slotsPerTransaction(landedSlots: readonly (bigint | null)[]): bigint {
  const slots = landedSlots.filter((s): s is bigint => s !== null);
  let max = 1n;
  for (let i = 1; i < slots.length; i += 1) {
    const gap = (slots[i] ?? 0n) - (slots[i - 1] ?? 0n);
    if (gap > max) {
      max = gap;
    }
  }
  return max;
}

export interface Budget {
  readonly tipSlot: bigint;
  readonly expirySlot: bigint;
  /** Slots left before the expiry (negative once expired). */
  readonly remaining: bigint;
  /** Slots the remaining fragments are expected to take, plus the margin. */
  readonly required: bigint;
  readonly sufficient: boolean;
}

export function replayBudget(a: {
  expirySlot: bigint;
  tipSlot: bigint;
  fragmentsLeft: number;
  perTransaction: bigint;
  margin?: bigint;
}): Budget {
  const remaining = a.expirySlot - a.tipSlot;
  const required = BigInt(a.fragmentsLeft) * a.perTransaction + (a.margin ?? REPLAY_MARGIN_SLOTS);
  return {
    tipSlot: a.tipSlot,
    expirySlot: a.expirySlot,
    remaining,
    required,
    sufficient: remaining >= required,
  };
}

export interface ReplayStep {
  readonly fragment: string;
  readonly budget: Budget;
  readonly signature: string | null;
  readonly landedSlot: bigint | null;
  /** expiry - landed slot. */
  readonly marginAtLanding: bigint | null;
  readonly error: TxError | null;
}

export interface ReplayStaging {
  readonly complete: boolean;
  /** Why the staging is not usable for the replay test (null when it is). */
  readonly failure: string | null;
  readonly expirySlot: bigint;
  readonly nonce: bigint;
  readonly perTransaction: bigint;
  readonly steps: readonly ReplayStep[];
  readonly stage: {
    nonce: bigint;
    expirySlot: bigint;
    used: number;
    signatureMatches: boolean;
  } | null;
}

/**
 * Stages the four fragments of the consumed authorization again, unchanged. Before each fragment
 * the remaining slot budget is checked against the larger of the D4 cost per transaction and the
 * cost measured during this staging; the staging stops at the first insufficient budget or
 * failed fragment, without retrying. Then the stage must hold exactly the consumed authorization
 * (nonce, expiry slot, all 3,309 signature bytes).
 */
export async function stageReplay(a: {
  nonce: bigint;
  expirySlot: bigint;
  signature: Uint8Array;
  fragments: number;
  perTransaction: bigint;
  transport: ReplayTransport;
}): Promise<ReplayStaging> {
  const steps: ReplayStep[] = [];
  // The cost of a fragment is re-measured as the staging goes (tip-to-tip), so a slow-down
  // after D4 is seen before the next fragment is sent.
  let perTransaction = a.perTransaction;
  let previousTip: bigint | null = null;
  const result = (failure: string | null, stage: ReplayStaging['stage']): ReplayStaging => ({
    complete: failure === null,
    failure,
    expirySlot: a.expirySlot,
    nonce: a.nonce,
    perTransaction,
    steps,
    stage,
  });
  for (let i = 0; i < a.fragments; i += 1) {
    const fragment = `${String(i + 1)}/${String(a.fragments)}`;
    const tipSlot = await a.transport.tipSlot();
    if (previousTip !== null && tipSlot - previousTip > perTransaction) {
      perTransaction = tipSlot - previousTip;
    }
    previousTip = tipSlot;
    const budget = replayBudget({
      expirySlot: a.expirySlot,
      tipSlot,
      fragmentsLeft: a.fragments - i,
      perTransaction,
    });
    if (!budget.sufficient) {
      steps.push({
        fragment,
        budget,
        signature: null,
        landedSlot: null,
        marginAtLanding: null,
        error: null,
      });
      return result(
        `insufficient slot budget before replay fragment ${fragment}: ${String(budget.remaining)} slots left before the expiry slot ${String(a.expirySlot)} (tip ${String(budget.tipSlot)}), ${String(budget.required)} required (${String(a.fragments - i)} fragments x ${String(perTransaction)} slots + ${String(REPLAY_MARGIN_SLOTS)}); nothing sent`,
        null,
      );
    }
    const landed = await a.transport.sendFragment(i, `replay fragment ${fragment} (old nonce)`);
    steps.push({
      fragment,
      budget,
      signature: landed.signature,
      landedSlot: landed.slot,
      marginAtLanding: landed.slot === null ? null : a.expirySlot - landed.slot,
      error: landed.error,
    });
    if (landed.error !== null) {
      return result(
        `replay fragment ${fragment} failed: ${String(landed.error.code)} (program error ${String(landed.error.programErrorCode)}) at slot ${String(landed.slot)}, expiry slot ${String(a.expirySlot)}; staging stopped, not retried`,
        null,
      );
    }
  }
  const stage = await a.transport.readStage();
  if (stage === null) {
    return result('the replay stage cannot be read after the staging', null);
  }
  const signatureMatches =
    stage.stagedPrefix.length === a.signature.length &&
    stage.stagedPrefix.every((b, i) => b === a.signature[i]);
  const view = {
    nonce: stage.nonce,
    expirySlot: stage.expirySlot,
    used: stage.used,
    signatureMatches,
  };
  if (
    stage.used !== ML_DSA_65_SIGNATURE_BYTES ||
    stage.nonce !== a.nonce ||
    stage.expirySlot !== a.expirySlot ||
    !signatureMatches
  ) {
    return result(
      `the replay stage does not hold the consumed authorization unchanged (used ${String(stage.used)} of ${String(ML_DSA_65_SIGNATURE_BYTES)}, nonce ${String(stage.nonce)} vs ${String(a.nonce)}, expiry ${String(stage.expirySlot)} vs ${String(a.expirySlot)}, signature bytes ${signatureMatches ? 'equal' : 'different'})`,
      view,
    );
  }
  return result(null, view);
}

const isExactly = (e: TxError | null | undefined, code: keyof typeof PROGRAM_ERRORS): boolean =>
  e?.code === code && e.programErrorCode === PROGRAM_ERRORS[code];

/** The D5 gate: every condition must hold; the reasons list what did not. */
export function d5Verdict(a: {
  clientReplay: string;
  staging: ReplayStaging;
  replaySimulation: TxError | null | undefined;
  revokeSimulation: TxError | null | undefined;
  allowLandedFailures: boolean;
  landedReplay: TxError | null | undefined;
  landedRevoke: TxError | null | undefined;
  before: { counter: bigint | null; sequence: bigint | null };
  after: { counter: bigint | null; sequence: bigint | null };
}): { pass: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (a.clientReplay !== 'consumed-externally') {
    reasons.push(`client replay: ${a.clientReplay}, expected consumed-externally`);
  }
  if (!a.staging.complete) {
    reasons.push(`replay staging: ${a.staging.failure ?? 'incomplete'}`);
  }
  if (!isExactly(a.replaySimulation, 'NONCE_MISMATCH')) {
    reasons.push(
      `replay simulation: ${JSON.stringify(a.replaySimulation ?? null)}, expected NONCE_MISMATCH (103)`,
    );
  }
  if (!isExactly(a.revokeSimulation, 'STAGE_INCOMPLETE')) {
    reasons.push(
      `classical-only revocation simulation: ${JSON.stringify(a.revokeSimulation ?? null)}, expected STAGE_INCOMPLETE (105)`,
    );
  }
  if (a.allowLandedFailures) {
    if (!isExactly(a.landedReplay, 'NONCE_MISMATCH')) {
      reasons.push(
        `landed replay: ${JSON.stringify(a.landedReplay ?? null)}, expected NONCE_MISMATCH (103)`,
      );
    }
    if (!isExactly(a.landedRevoke, 'STAGE_INCOMPLETE')) {
      reasons.push(
        `landed classical-only revocation: ${JSON.stringify(a.landedRevoke ?? null)}, expected STAGE_INCOMPLETE (105)`,
      );
    }
  }
  if (a.before.counter === null || a.after.counter !== a.before.counter) {
    reasons.push(
      `counter ${String(a.before.counter)} -> ${String(a.after.counter)}, expected unchanged`,
    );
  }
  if (a.before.sequence === null || a.after.sequence !== a.before.sequence) {
    reasons.push(
      `identity sequence ${String(a.before.sequence)} -> ${String(a.after.sequence)}, expected unchanged`,
    );
  }
  return { pass: reasons.length === 0, reasons };
}
