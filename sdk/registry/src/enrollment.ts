/**
 * Enrollment planning: the next step is derived from validated chain state only, so an
 * interrupted enrollment resumes wherever it stopped.
 *
 * Schedule (11 transactions when nothing exists yet, as in M5.5):
 * begin (+ create stage) · key chunk 1 · key chunk 2 · precompute T1 (init, 3 grows, tasks 0-6) ·
 * T2 (tasks 7-21) · T3 (tasks 22-36, finalize) · 4 proof fragments · activate.
 *
 * @packageDocumentation
 */

import { IdentityStatus, PRECOMPUTE, PRECOMPUTE_TASKS } from './constants.js';
import type { IdentityAccount, KeyAccountRecord, PrecomputeHeader } from './layouts.js';

export type EnrollmentStep =
  'begin' | 'upload-key' | 'precompute' | 'stage-proof' | 'activate' | 'done';

/** Task boundaries of the M5.5 schedule; every derive transaction stays within one segment. */
export const DERIVE_BOUNDARIES: readonly number[] = Object.freeze([7, 22, PRECOMPUTE_TASKS]);

export interface PrecomputeStepPlan {
  readonly init: boolean;
  readonly grows: number;
  readonly derive: { readonly start: number; readonly count: number } | null;
  readonly finalize: boolean;
  /** Whether the payer signs (only Init creates the account). */
  readonly needsPayer: boolean;
}

/** The next precomputation transaction, or `null` when the account is finalized. */
export function planPrecomputeStep(header: PrecomputeHeader | null): PrecomputeStepPlan | null {
  if (header?.state === 'finalized') {
    return null;
  }
  const init = header === null;
  const grows =
    header === null
      ? 3
      : header.state === 'initializing'
        ? 3 - (header.length / PRECOMPUTE.allocStep - 1)
        : 0;
  const cursor = header === null || header.state === 'initializing' ? 0 : header.cursor;
  let derive: PrecomputeStepPlan['derive'] = null;
  if (cursor < PRECOMPUTE_TASKS) {
    const boundary = DERIVE_BOUNDARIES.find((b) => b > cursor) ?? PRECOMPUTE_TASKS;
    derive = { start: cursor, count: boundary - cursor };
  }
  const end = derive === null ? cursor : derive.start + derive.count;
  return { init, grows, derive, finalize: end === PRECOMPUTE_TASKS, needsPayer: init };
}

export interface EnrollmentSnapshot {
  readonly identity: IdentityAccount | null;
  readonly key: KeyAccountRecord | null;
  readonly precompute: PrecomputeHeader | null;
}

/** The next enrollment step for a snapshot already validated against the intended key. */
export function nextEnrollmentStep(snapshot: EnrollmentSnapshot): EnrollmentStep {
  const { identity, key, precompute } = snapshot;
  if (identity === null || identity.status === IdentityStatus.Empty) {
    return 'begin';
  }
  switch (identity.status) {
    case IdentityStatus.Enrolling:
      return 'upload-key';
    case IdentityStatus.PendingProof:
      if (!key?.sealed) {
        return 'upload-key';
      }
      return precompute?.state === 'finalized' ? 'stage-proof' : 'precompute';
    default:
      return 'done';
  }
}
