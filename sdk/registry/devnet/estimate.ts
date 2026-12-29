/**
 * Exact Devnet SOL requirements of the M5.6 P5 plan, as a pure function of the rent schedule and
 * the program size. The preflight evaluates it with the live rent the RPC reports
 * (`getMinimumBalanceForRentExemption`); `estimateAtRate` gives the same numbers for a fixed
 * lamports-per-byte rate (offline tables).
 *
 * Counted per role (each role is a separate disposable keypair; see devnet/README.md):
 *   deployer   buffer (refunded at deploy), ProgramData, program account, deploy fees
 *   owner-a    full enrollment (identity, key, precomputation, owner stage), counter, fees
 *   relayer    relayer stage, increments, revocation, optional landed failures, close fees
 *   owner-b    partial enrollment (identity, key, owner stage), cancellation, fees
 * Signature counts are those measured on a local validator with the same program (P4 scenario,
 * P5 rehearsal deployment).
 */
import { COUNTER, IDENTITY, KEY_ACCOUNT, PRECOMPUTE, STAGE } from '@solqrypt/registry';

import { LAMPORTS_PER_SIGNATURE } from './common.ts';

export type Rent = (bytes: number) => bigint;

/** Program account (36 bytes) and loader-v3 headers. */
export const PROGRAM_ACCOUNT_BYTES = 36;
export const PROGRAMDATA_HEADER_BYTES = 45;
export const BUFFER_HEADER_BYTES = 37;
/**
 * Bytes of program per loader-v3 Write transaction with `deploy-devnet.sh`'s signers. The CLI
 * (v4.4.2) signs each Write with the fee payer (deployer) and the buffer authority, which is the
 * upgrade authority: two signatures, so 1,232 − 316 bytes of overhead = 916 bytes per chunk
 * (measured: 105 Write transactions for 95,280 bytes, 10,000 lamports each).
 */
export const WRITE_CHUNK_BYTES = 916;
/** Signatures per deployment transaction: create buffer, Write, deploy (measured). */
export const DEPLOY_SIGNATURES = { createBuffer: 2, write: 2, deploy: 3 } as const;

export interface RoleEstimate {
  /** Highest balance needed at any moment (rent held simultaneously + all fees). */
  readonly peak: bigint;
  /** What the role has spent after the scenario and its cleanup steps. */
  readonly spent: bigint;
  /** Rent returned by the plan's own steps (buffer at deploy, CloseRevoked, CloseStage, Cancel). */
  readonly recovered: bigint;
  /** Rent that stays locked (accounts no instruction closes, or the deployed program). */
  readonly locked: bigint;
  readonly signatures: number;
  readonly lines: readonly { item: string; lamports: bigint }[];
}

export interface Estimate {
  readonly programBytes: number;
  readonly writeTransactions: number;
  readonly roles: Record<'deployer' | 'owner-a' | 'relayer' | 'owner-b', RoleEstimate>;
  readonly totalPeak: bigint;
  readonly totalSpent: bigint;
  /** Recommended funding per role: peak plus 25 % margin, rounded up to 0.01 SOL. */
  readonly recommended: Record<'deployer' | 'owner-a' | 'relayer' | 'owner-b', bigint>;
  readonly totalRecommended: bigint;
}

function fees(signatures: number): bigint {
  return BigInt(signatures) * LAMPORTS_PER_SIGNATURE;
}

function role(
  held: readonly [string, bigint][],
  recoveredItems: readonly string[],
  signatures: number,
): RoleEstimate {
  const fee = fees(signatures);
  const rent = held.reduce((a, [, v]) => a + v, 0n);
  const recovered = held
    .filter(([k]) => recoveredItems.includes(k))
    .reduce((a, [, v]) => a + v, 0n);
  return {
    peak: rent + fee,
    spent: rent - recovered + fee,
    recovered,
    locked: rent - recovered,
    signatures,
    lines: [
      ...held.map(([item, lamports]) => ({ item, lamports })),
      { item: `fees (${String(signatures)} signatures)`, lamports: fee },
    ],
  };
}

function roundUp(v: bigint, step: bigint): bigint {
  return ((v + step - 1n) / step) * step;
}

export function estimate(rent: Rent, programBytes: number, landedFailures = true): Estimate {
  const writes = Math.ceil(programBytes / WRITE_CHUNK_BYTES);
  // Deploy: create buffer (payer + buffer keypair), writes (payer + buffer authority = upgrade
  // authority), deploy (payer, program keypair, upgrade authority).
  const deployer = role(
    [
      ['buffer (refunded when the program is deployed)', rent(BUFFER_HEADER_BYTES + programBytes)],
      ['ProgramData', rent(PROGRAMDATA_HEADER_BYTES + programBytes)],
      ['program account', rent(PROGRAM_ACCOUNT_BYTES)],
    ],
    ['buffer (refunded when the program is deployed)'],
    DEPLOY_SIGNATURES.createBuffer + DEPLOY_SIGNATURES.write * writes + DEPLOY_SIGNATURES.deploy,
  );
  // Owner A (its own fee payer): enrollment 11 transactions / 11 signatures (13 when a separate
  // payer co-signs, as in the P3 tests), counter 1, CloseRevoked 1, CloseStage (owner stage) 1,
  // and (if approved) the landed classical-only revocation of D5.
  const ownerA = role(
    [
      ['identity (stays as REVOKED tombstone)', rent(IDENTITY.length)],
      ['key account', rent(KEY_ACCOUNT.length)],
      ['precomputation', rent(PRECOMPUTE.length)],
      ['owner stage', rent(STAGE.length)],
      ['counter (no closing instruction)', rent(COUNTER.length)],
    ],
    ['key account', 'precomputation', 'owner stage'],
    11 + 1 + 1 + 1 + (landedFailures ? 1 : 0),
  );
  // Relayer: create stage 1, 3 increments × (4 fragments + operation), the D5 replay staging
  // (4 fragments, successful writes), revocation 5, CloseStage 1, and (if approved) the landed
  // replayed operation of D5.
  const relayer = role(
    [['relayer stage', rent(STAGE.length)]],
    ['relayer stage'],
    1 + 15 + 4 + 5 + 1 + (landedFailures ? 1 : 0),
  );
  // Owner B (its own fee payer): begin + stage, key 1/2 and 2/2, cancel, CloseStage.
  const ownerB = role(
    [
      ['identity (EMPTY after cancellation; stays)', rent(IDENTITY.length)],
      ['key account (returned by Cancel)', rent(KEY_ACCOUNT.length)],
      ['owner stage', rent(STAGE.length)],
    ],
    ['key account (returned by Cancel)', 'owner stage'],
    1 + 1 + 1 + 1 + 1,
  );
  const roles = { deployer, 'owner-a': ownerA, relayer, 'owner-b': ownerB };
  const step = 10_000_000n; // 0.01 SOL
  const recommended = Object.fromEntries(
    Object.entries(roles).map(([k, r]) => [k, roundUp((r.peak * 125n) / 100n, step)]),
  ) as Estimate['recommended'];
  return {
    programBytes,
    writeTransactions: writes,
    roles,
    totalPeak: Object.values(roles).reduce((a, r) => a + r.peak, 0n),
    totalSpent: Object.values(roles).reduce((a, r) => a + r.spent, 0n),
    recommended,
    totalRecommended: Object.values(recommended).reduce((a, v) => a + v, 0n),
  };
}

/** Rent at a fixed rate: (128 + bytes) × lamports per byte (SIMD-0437 formula). */
export function rentAtRate(lamportsPerByte: bigint): Rent {
  return (bytes) => (128n + BigInt(bytes)) * lamportsPerByte;
}

export function estimateAtRate(
  lamportsPerByte: bigint,
  programBytes: number,
  landedFailures = true,
): Estimate {
  return estimate(rentAtRate(lamportsPerByte), programBytes, landedFailures);
}
