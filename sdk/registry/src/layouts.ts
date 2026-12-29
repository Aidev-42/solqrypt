/**
 * Strict decoders of the registry accounts.
 *
 * Each decoder checks the owner program, the exact size, the discriminator, the format version,
 * the algorithm and parameter set, reserved bytes and every rule of the corresponding Rust parser
 * (`registry_lifecycle.rs`, `precompute/lifecycle.rs`), plus the invariants the program
 * maintains between fields (for example: a key account still uploading has no digest and no
 * bytes past `received`). Address derivation is checked separately (`validation.ts`), because it
 * is asynchronous.
 *
 * Every failure throws `RegistryError` with code `ACCOUNT_VALIDATION_FAILED` and a message that
 * names the rule; account bytes are never copied into the message.
 *
 * @packageDocumentation
 */

import type { Address } from '@solana/kit';

import { bytesToAddress, equalBytes, isZero, readU16, readU64, slice, U64_MAX } from './bytes.js';
import {
  ALGORITHM_ML_DSA,
  COUNTER,
  FORMAT_VERSION,
  IDENTITY,
  IdentityStatus,
  KEY_ACCOUNT,
  KEY_CHUNK_BYTES,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  PARAMETER_SET_65,
  PRECOMPUTE,
  PRECOMPUTE_TASKS,
  PrecomputeState,
  SIGNATURE_FRAGMENT_BYTES,
  STAGE,
} from './constants.js';
import { RegistryError } from './errors.js';

/** Raw account as read from the RPC. */
export interface RawAccount {
  readonly address: Address;
  readonly owner: Address;
  readonly lamports: bigint;
  readonly executable: boolean;
  readonly data: Uint8Array;
}

export interface IdentityAccount {
  readonly address: Address;
  readonly status: IdentityStatus;
  readonly bump: number;
  readonly programId: Address;
  readonly owner: Address;
  readonly generation: bigint;
  /** Next nonce an ML-DSA authorization must use. */
  readonly sequence: bigint;
  readonly keyAccount: Address | null;
  readonly keyDigest: Uint8Array | null;
  readonly precompute: Address | null;
  readonly activatedSlot: bigint;
  readonly revokedSlot: bigint;
  readonly lamports: bigint;
}

export interface KeyAccountRecord {
  readonly address: Address;
  readonly sealed: boolean;
  readonly bump: number;
  /** Bytes of the public key uploaded so far (0, 976 or 1,952). */
  readonly received: number;
  readonly identity: Address;
  readonly generation: bigint;
  readonly digest: Uint8Array | null;
  /** The uploaded prefix of the public key (`received` bytes). */
  readonly publicKeyPrefix: Uint8Array;
  readonly lamports: bigint;
}

export interface StageAccount {
  readonly address: Address;
  readonly payer: Address;
  readonly identity: Address;
  readonly nonce: bigint;
  readonly expirySlot: bigint;
  /** Signature bytes staged so far (0, 943, 1,886, 2,829 or 3,309). */
  readonly used: number;
  readonly complete: boolean;
  readonly bump: number;
  /** The staged prefix of the signature (`used` bytes). */
  readonly stagedPrefix: Uint8Array;
  readonly lamports: bigint;
}

export interface CounterAccount {
  readonly address: Address;
  readonly identity: Address;
  readonly value: bigint;
  /** Nonce of the last counted authorization, or `null` before the first one. */
  readonly lastNonce: bigint | null;
  readonly bump: number;
  readonly lamports: bigint;
}

export type PrecomputeStateName = 'initializing' | 'deriving' | 'finalized';

export interface PrecomputeHeader {
  readonly address: Address;
  readonly state: PrecomputeStateName;
  readonly bump: number;
  /** Tasks derived so far (0..37). */
  readonly cursor: number;
  /** Current account size (10,240, 20,480, 30,720 or 39,136 bytes). */
  readonly length: number;
  readonly programId: Address;
  readonly authority: Address;
  readonly keyAccount: Address;
  readonly keyDigest: Uint8Array;
  readonly recipient: Address;
  readonly initSlot: bigint;
  readonly committed: boolean;
  /** The public-key copy held by the account. */
  readonly keyCopy: Uint8Array;
  readonly lamports: bigint;
}

function invalid(kind: string, rule: string): RegistryError {
  return new RegistryError('ACCOUNT_VALIDATION_FAILED', `${kind} account rejected: ${rule}`);
}

function checkOwner(kind: string, account: RawAccount, programId: Address): void {
  if (account.owner !== programId) {
    throw invalid(kind, 'not owned by the registry program');
  }
  if (account.executable) {
    throw invalid(kind, 'executable');
  }
}

function headerOk(data: Uint8Array, discriminator: Uint8Array): boolean {
  return (
    equalBytes(data.subarray(0, 8), discriminator) &&
    readU16(data, 8) === FORMAT_VERSION &&
    data[10] === ALGORITHM_ML_DSA &&
    data[11] === PARAMETER_SET_65
  );
}

function optionalAddress(data: Uint8Array, offset: number): Address | null {
  const bytes = slice(data, offset, 32);
  return isZero(bytes) ? null : bytesToAddress(bytes);
}

const STATUSES: readonly number[] = Object.values(IdentityStatus);

export function decodeIdentity(account: RawAccount, programId: Address): IdentityAccount {
  const kind = 'identity';
  checkOwner(kind, account, programId);
  const data = account.data;
  if (data.length !== IDENTITY.length || !headerOk(data, IDENTITY.discriminator)) {
    throw invalid(kind, 'size, discriminator, version, algorithm or parameter set');
  }
  const status = data[IDENTITY.state] ?? 0;
  if (!STATUSES.includes(status)) {
    throw invalid(kind, 'unknown state');
  }
  if (data[14] !== 0 || data[15] !== 0 || !isZero(data.subarray(IDENTITY.reserved))) {
    throw invalid(kind, 'non-zero reserved bytes');
  }
  const program = bytesToAddress(slice(data, IDENTITY.program, 32));
  if (program !== programId) {
    throw invalid(kind, 'records another program');
  }
  const keyAccount = optionalAddress(data, IDENTITY.keyAccount);
  const digestBytes = slice(data, IDENTITY.keyDigest, 32);
  const keyDigest = isZero(digestBytes) ? null : digestBytes;
  const precompute = optionalAddress(data, IDENTITY.precompute);
  const typed = status as IdentityStatus;
  const consistent =
    typed === IdentityStatus.Empty
      ? keyAccount === null && keyDigest === null && precompute === null
      : typed === IdentityStatus.Enrolling
        ? keyAccount !== null && keyDigest === null && precompute === null
        : typed === IdentityStatus.PendingProof
          ? keyAccount !== null && keyDigest !== null
          : keyAccount !== null && keyDigest !== null && precompute !== null;
  if (!consistent) {
    throw invalid(kind, 'key fields inconsistent with the state');
  }
  return {
    address: account.address,
    status: typed,
    bump: data[IDENTITY.bump] ?? 0,
    programId: program,
    owner: bytesToAddress(slice(data, IDENTITY.owner, 32)),
    generation: readU64(data, IDENTITY.generation),
    sequence: readU64(data, IDENTITY.sequence),
    keyAccount,
    keyDigest,
    precompute,
    activatedSlot: readU64(data, IDENTITY.activatedSlot),
    revokedSlot: readU64(data, IDENTITY.revokedSlot),
    lamports: account.lamports,
  };
}

export function decodeKeyAccount(account: RawAccount, programId: Address): KeyAccountRecord {
  const kind = 'key';
  checkOwner(kind, account, programId);
  const data = account.data;
  if (data.length !== KEY_ACCOUNT.length || !headerOk(data, KEY_ACCOUNT.discriminator)) {
    throw invalid(kind, 'size, discriminator, version, algorithm or parameter set');
  }
  if (!isZero(data.subarray(KEY_ACCOUNT.reserved, KEY_ACCOUNT.headerLength))) {
    throw invalid(kind, 'non-zero reserved bytes');
  }
  const state = data[KEY_ACCOUNT.state];
  const received = readU16(data, KEY_ACCOUNT.received);
  const digest = slice(data, KEY_ACCOUNT.digest, 32);
  const key = data.subarray(KEY_ACCOUNT.headerLength);
  let sealed: boolean;
  if (state === KEY_ACCOUNT.stateUploading) {
    if ((received !== 0 && received !== KEY_CHUNK_BYTES) || !isZero(digest)) {
      throw invalid(kind, 'uploading key with an invalid length or a digest');
    }
    sealed = false;
  } else if (state === KEY_ACCOUNT.stateSealed) {
    if (received !== ML_DSA_65_PUBLIC_KEY_BYTES || isZero(digest)) {
      throw invalid(kind, 'sealed key without the full key or its digest');
    }
    sealed = true;
  } else {
    throw invalid(kind, 'unknown state');
  }
  if (!isZero(key.subarray(received))) {
    throw invalid(kind, 'bytes past the uploaded prefix');
  }
  return {
    address: account.address,
    sealed,
    bump: data[KEY_ACCOUNT.bump] ?? 0,
    received,
    identity: bytesToAddress(slice(data, KEY_ACCOUNT.identity, 32)),
    generation: readU64(data, KEY_ACCOUNT.generation),
    digest: sealed ? digest : null,
    publicKeyPrefix: key.slice(0, received),
    lamports: account.lamports,
  };
}

const STAGE_STEPS: readonly number[] = [
  0,
  SIGNATURE_FRAGMENT_BYTES,
  2 * SIGNATURE_FRAGMENT_BYTES,
  3 * SIGNATURE_FRAGMENT_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
];

export function decodeStage(account: RawAccount, programId: Address): StageAccount {
  const kind = 'stage';
  checkOwner(kind, account, programId);
  const data = account.data;
  if (data.length !== STAGE.length || !equalBytes(data.subarray(0, 4), STAGE.magic)) {
    throw invalid(kind, 'size or magic');
  }
  if (!isZero(data.subarray(STAGE.reserved, STAGE.headerLength))) {
    throw invalid(kind, 'non-zero reserved bytes');
  }
  const used = readU16(data, STAGE.used);
  if (!STAGE_STEPS.includes(used)) {
    throw invalid(kind, 'staged length is not a fragment boundary');
  }
  const signature = data.subarray(STAGE.headerLength);
  if (!isZero(signature.subarray(used))) {
    throw invalid(kind, 'bytes past the staged prefix');
  }
  return {
    address: account.address,
    payer: bytesToAddress(slice(data, STAGE.payer, 32)),
    identity: bytesToAddress(slice(data, STAGE.identity, 32)),
    nonce: readU64(data, STAGE.nonce),
    expirySlot: readU64(data, STAGE.expiry),
    used,
    complete: used === ML_DSA_65_SIGNATURE_BYTES,
    bump: data[STAGE.bump] ?? 0,
    stagedPrefix: signature.slice(0, used),
    lamports: account.lamports,
  };
}

export function decodeCounter(account: RawAccount, programId: Address): CounterAccount {
  const kind = 'counter';
  checkOwner(kind, account, programId);
  const data = account.data;
  if (data.length !== COUNTER.length || !equalBytes(data.subarray(0, 8), COUNTER.discriminator)) {
    throw invalid(kind, 'size or discriminator');
  }
  if (!isZero(data.subarray(COUNTER.reserved))) {
    throw invalid(kind, 'non-zero reserved bytes');
  }
  const value = readU64(data, COUNTER.value);
  const lastNonce = readU64(data, COUNTER.lastNonce);
  if ((value === 0n) !== (lastNonce === U64_MAX)) {
    throw invalid(kind, 'value and last nonce inconsistent');
  }
  return {
    address: account.address,
    identity: bytesToAddress(slice(data, COUNTER.identity, 32)),
    value,
    lastNonce: lastNonce === U64_MAX ? null : lastNonce,
    bump: data[COUNTER.bump] ?? 0,
    lamports: account.lamports,
  };
}

function precomputeLengthAllowed(state: number, length: number): boolean {
  if (state === PrecomputeState.Initializing) {
    return (
      length === PRECOMPUTE.allocStep ||
      length === 2 * PRECOMPUTE.allocStep ||
      length === 3 * PRECOMPUTE.allocStep
    );
  }
  return (
    (state === PrecomputeState.Deriving || state === PrecomputeState.Finalized) &&
    length === PRECOMPUTE.length
  );
}

export function decodePrecomputeHeader(account: RawAccount, programId: Address): PrecomputeHeader {
  const kind = 'precomputation';
  checkOwner(kind, account, programId);
  const data = account.data;
  if (data.length < PRECOMPUTE.headerLength + ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw invalid(kind, 'too short');
  }
  const state = data[PRECOMPUTE.state] ?? 0;
  const cursor = readU16(data, PRECOMPUTE.cursor);
  const cursorOk =
    state === PrecomputeState.Initializing
      ? cursor === 0
      : state === PrecomputeState.Deriving
        ? cursor <= PRECOMPUTE_TASKS
        : state === PrecomputeState.Finalized && cursor === PRECOMPUTE_TASKS;
  if (
    !headerOk(data, PRECOMPUTE.discriminator) ||
    !precomputeLengthAllowed(state, data.length) ||
    !cursorOk ||
    !isZero(data.subarray(PRECOMPUTE.reserved, PRECOMPUTE.headerLength))
  ) {
    throw invalid(kind, 'header, length, state, cursor or reserved bytes');
  }
  const committed = !isZero(data.subarray(PRECOMPUTE.commitment, PRECOMPUTE.commitment + 32));
  if ((state === PrecomputeState.Finalized) !== committed) {
    throw invalid(kind, 'commitment inconsistent with the state');
  }
  const program = bytesToAddress(slice(data, PRECOMPUTE.program, 32));
  if (program !== programId) {
    throw invalid(kind, 'records another program');
  }
  const stateName: PrecomputeStateName =
    state === PrecomputeState.Initializing
      ? 'initializing'
      : state === PrecomputeState.Deriving
        ? 'deriving'
        : 'finalized';
  return {
    address: account.address,
    state: stateName,
    bump: data[PRECOMPUTE.bump] ?? 0,
    cursor,
    length: data.length,
    programId: program,
    authority: bytesToAddress(slice(data, PRECOMPUTE.authority, 32)),
    keyAccount: bytesToAddress(slice(data, PRECOMPUTE.keyAccount, 32)),
    keyDigest: slice(data, PRECOMPUTE.keyDigest, 32),
    recipient: bytesToAddress(slice(data, PRECOMPUTE.recipient, 32)),
    initSlot: readU64(data, PRECOMPUTE.initSlot),
    committed,
    keyCopy: slice(data, PRECOMPUTE.headerLength, ML_DSA_65_PUBLIC_KEY_BYTES),
    lamports: account.lamports,
  };
}
