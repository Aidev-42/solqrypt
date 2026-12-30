/**
 * Resumable signature staging (amendment 3).
 *
 * A staged prefix is resumed only if the stage belongs to the same identity and payer (its
 * address guarantees that), its nonce and expiry equal the intended authorization, it has not
 * expired, and its staged bytes equal the same prefix of the intended signature. In every other
 * case staging restarts at offset 0, which the program treats as a fresh upload (it clears the
 * signature area). Fragments of a new signature are never appended to an existing prefix.
 *
 * @packageDocumentation
 */

import { equalBytes } from './bytes.js';
import { ML_DSA_65_SIGNATURE_BYTES } from './constants.js';
import { FRAGMENT_OFFSETS } from './instructions.js';
import type { StageAccount } from './layouts.js';

export type StagingDecision =
  | 'create-stage'
  | 'fresh'
  | 'resume'
  | 'complete'
  | 'restart-nonce-or-expiry'
  | 'restart-expired'
  | 'restart-prefix-mismatch';

export interface StagingPlan {
  readonly decision: StagingDecision;
  /** First byte offset to upload; equal to 3,309 when nothing remains. */
  readonly resumeOffset: number;
  /** Fragment offsets still to upload, in order. */
  readonly fragments: readonly number[];
}

export interface StagingIntent {
  readonly nonce: bigint;
  readonly expirySlot: bigint;
  readonly signature: Uint8Array;
}

function plan(decision: StagingDecision, resumeOffset: number): StagingPlan {
  return {
    decision,
    resumeOffset,
    fragments: FRAGMENT_OFFSETS.filter((offset) => offset >= resumeOffset),
  };
}

export function planStaging(
  stage: StageAccount | null,
  intent: StagingIntent,
  currentSlot: bigint,
): StagingPlan {
  if (intent.signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new RangeError('an ML-DSA-65 signature is 3,309 bytes');
  }
  if (stage === null) {
    return plan('create-stage', 0);
  }
  if (stage.used === 0) {
    return plan('fresh', 0);
  }
  if (stage.nonce !== intent.nonce || stage.expirySlot !== intent.expirySlot) {
    return plan('restart-nonce-or-expiry', 0);
  }
  if (currentSlot > stage.expirySlot) {
    return plan('restart-expired', 0);
  }
  if (!equalBytes(stage.stagedPrefix, intent.signature.subarray(0, stage.used))) {
    return plan('restart-prefix-mismatch', 0);
  }
  if (stage.complete) {
    return plan('complete', ML_DSA_65_SIGNATURE_BYTES);
  }
  return plan('resume', stage.used);
}
