/**
 * Instruction builders. Account lists, roles and data are byte-identical to the Python
 * reference builders of M5.5 (`experiments/sbf/registry/registry_client.py`); the parity test
 * compares them on vectors generated from that implementation.
 *
 * Builders take addresses only: no signer object is attached here, and no account is read.
 *
 * @packageDocumentation
 */

import { AccountRole, type Address, type Instruction } from '@solana/kit';

import { writeU16, writeU32, writeU64 } from './bytes.js';
import {
  COMPUTE_BUDGET_PROGRAM_ADDRESS,
  FRAGMENT_HEADER_BYTES,
  InstructionTag,
  KEY_CHUNK_BYTES,
  MAX_TASKS_PER_INSTRUCTION,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  PRECOMPUTE_TASKS,
  SIGNATURE_FRAGMENT_BYTES,
  SYSTEM_PROGRAM_ADDRESS,
} from './constants.js';

const { READONLY, READONLY_SIGNER, WRITABLE, WRITABLE_SIGNER } = AccountRole;

interface Meta {
  readonly address: Address;
  readonly role: AccountRole;
}

function build(programId: Address, data: Uint8Array, accounts: readonly Meta[]): Instruction {
  return Object.freeze({
    programAddress: programId,
    accounts: Object.freeze(accounts.map((meta) => Object.freeze({ ...meta }))),
    data,
  });
}

function tagOnly(tag: InstructionTag): Uint8Array {
  return Uint8Array.of(tag);
}

/** Begin: [payer ws, owner s, identity w, key w, system program]. */
export function beginInstruction(a: {
  programId: Address;
  payer: Address;
  owner: Address;
  identity: Address;
  key: Address;
}): Instruction {
  return build(a.programId, tagOnly(InstructionTag.Begin), [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.owner, role: READONLY_SIGNER },
    { address: a.identity, role: WRITABLE },
    { address: a.key, role: WRITABLE },
    { address: SYSTEM_PROGRAM_ADDRESS, role: READONLY },
  ]);
}

/** UploadKey: [owner ws, identity w, key w]; data = tag, offset (u16), 976-byte chunk. */
export function uploadKeyInstruction(a: {
  programId: Address;
  owner: Address;
  identity: Address;
  key: Address;
  offset: 0 | 976;
  chunk: Uint8Array;
}): Instruction {
  const offset = a.offset as number; // run-time check for JavaScript callers
  if ((offset !== 0 && offset !== KEY_CHUNK_BYTES) || a.chunk.length !== KEY_CHUNK_BYTES) {
    throw new RangeError('a key upload is one 976-byte chunk at offset 0 or 976');
  }
  const data = new Uint8Array(3 + KEY_CHUNK_BYTES);
  data[0] = InstructionTag.UploadKey;
  writeU16(data, 1, a.offset);
  data.set(a.chunk, 3);
  return build(a.programId, data, [
    { address: a.owner, role: WRITABLE_SIGNER },
    { address: a.identity, role: WRITABLE },
    { address: a.key, role: WRITABLE },
  ]);
}

/** Both key chunks of a public key. */
export function keyChunks(publicKey: Uint8Array): readonly [Uint8Array, Uint8Array] {
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new RangeError('an ML-DSA-65 public key is 1,952 bytes');
  }
  return [publicKey.slice(0, KEY_CHUNK_BYTES), publicKey.slice(KEY_CHUNK_BYTES)];
}

/** PrecomputeInit: [payer ws, owner s, identity w, key, precompute w, system program]. */
export function precomputeInitInstruction(a: {
  programId: Address;
  payer: Address;
  owner: Address;
  identity: Address;
  key: Address;
  precompute: Address;
}): Instruction {
  return build(a.programId, tagOnly(InstructionTag.PrecomputeInit), [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.owner, role: READONLY_SIGNER },
    { address: a.identity, role: WRITABLE },
    { address: a.key, role: READONLY },
    { address: a.precompute, role: WRITABLE },
    { address: SYSTEM_PROGRAM_ADDRESS, role: READONLY },
  ]);
}

interface ManagedAccounts {
  programId: Address;
  owner: Address;
  identity: Address;
  key: Address;
  precompute: Address;
}

function managed(a: ManagedAccounts, data: Uint8Array): Instruction {
  return build(a.programId, data, [
    { address: a.owner, role: READONLY_SIGNER },
    { address: a.identity, role: READONLY },
    { address: a.key, role: READONLY },
    { address: a.precompute, role: WRITABLE },
  ]);
}

/** PrecomputeGrow: [owner s, identity, key, precompute w]. */
export function precomputeGrowInstruction(a: ManagedAccounts): Instruction {
  return managed(a, tagOnly(InstructionTag.PrecomputeGrow));
}

/** PrecomputeDerive: [owner s, identity, key, precompute w]; data = tag, start, count (u16). */
export function precomputeDeriveInstruction(
  a: ManagedAccounts & { start: number; count: number },
): Instruction {
  if (
    !Number.isInteger(a.start) ||
    !Number.isInteger(a.count) ||
    a.start < 0 ||
    a.count < 1 ||
    a.count > MAX_TASKS_PER_INSTRUCTION ||
    a.start + a.count > PRECOMPUTE_TASKS
  ) {
    throw new RangeError('derive range outside the 37 precomputation tasks');
  }
  const data = new Uint8Array(5);
  data[0] = InstructionTag.PrecomputeDerive;
  writeU16(data, 1, a.start);
  writeU16(data, 3, a.count);
  return managed(a, data);
}

/** PrecomputeFinalize: [owner s, identity, key, precompute w]. */
export function precomputeFinalizeInstruction(a: ManagedAccounts): Instruction {
  return managed(a, tagOnly(InstructionTag.PrecomputeFinalize));
}

/** CreateStage: [payer ws, identity, stage w, system program]. */
export function createStageInstruction(a: {
  programId: Address;
  payer: Address;
  identity: Address;
  stage: Address;
}): Instruction {
  return build(a.programId, tagOnly(InstructionTag.CreateStage), [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.identity, role: READONLY },
    { address: a.stage, role: WRITABLE },
    { address: SYSTEM_PROGRAM_ADDRESS, role: READONLY },
  ]);
}

/** Byte offsets of the four signature fragments. */
export const FRAGMENT_OFFSETS: readonly number[] = Object.freeze([0, 943, 1886, 2829]);

/**
 * One signature fragment: [payer ws, stage w, identity]; data = last flag (u8), offset (u16),
 * nonce (u64), expiry (u64), then the fragment bytes.
 */
export function signatureFragmentInstruction(a: {
  programId: Address;
  payer: Address;
  identity: Address;
  stage: Address;
  nonce: bigint;
  expirySlot: bigint;
  signature: Uint8Array;
  offset: number;
}): Instruction {
  if (a.signature.length !== ML_DSA_65_SIGNATURE_BYTES || !FRAGMENT_OFFSETS.includes(a.offset)) {
    throw new RangeError('a fragment is taken from a 3,309-byte signature at a fragment offset');
  }
  const size = Math.min(SIGNATURE_FRAGMENT_BYTES, ML_DSA_65_SIGNATURE_BYTES - a.offset);
  const data = new Uint8Array(FRAGMENT_HEADER_BYTES + size);
  data[0] = a.offset + size === ML_DSA_65_SIGNATURE_BYTES ? 1 : 0;
  writeU16(data, 1, a.offset);
  writeU64(data, 3, a.nonce);
  writeU64(data, 11, a.expirySlot);
  data.set(a.signature.subarray(a.offset, a.offset + size), FRAGMENT_HEADER_BYTES);
  return build(a.programId, data, [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.stage, role: WRITABLE },
    { address: a.identity, role: READONLY },
  ]);
}

/** All four fragments of a signature, in order. */
export function signatureFragmentInstructions(a: {
  programId: Address;
  payer: Address;
  identity: Address;
  stage: Address;
  nonce: bigint;
  expirySlot: bigint;
  signature: Uint8Array;
}): Instruction[] {
  return FRAGMENT_OFFSETS.map((offset) => signatureFragmentInstruction({ ...a, offset }));
}

/** CloseStage: [payer ws, stage w]. */
export function closeStageInstruction(a: {
  programId: Address;
  payer: Address;
  stage: Address;
}): Instruction {
  return build(a.programId, tagOnly(InstructionTag.CloseStage), [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.stage, role: WRITABLE },
  ]);
}

interface OperationAccounts {
  programId: Address;
  identity: Address;
  key: Address;
  precompute: Address;
  stage: Address;
}

function operation(tag: InstructionTag, signer: Address, a: OperationAccounts, counter?: Address) {
  const metas: Meta[] = [
    { address: signer, role: WRITABLE_SIGNER },
    { address: a.identity, role: WRITABLE },
    { address: a.key, role: READONLY },
    { address: a.precompute, role: READONLY },
    { address: a.stage, role: WRITABLE },
  ];
  if (counter !== undefined) {
    metas.push({ address: counter, role: WRITABLE });
  }
  return build(a.programId, tagOnly(tag), metas);
}

/** Activate (proof of possession): [owner ws, identity w, key, precompute, stage w]. */
export function activateInstruction(a: OperationAccounts & { owner: Address }): Instruction {
  return operation(InstructionTag.Activate, a.owner, a);
}

/** Increment: [submitter ws, identity w, key, precompute, stage w, counter w]. */
export function incrementInstruction(
  a: OperationAccounts & { submitter: Address; counter: Address },
): Instruction {
  return operation(InstructionTag.Increment, a.submitter, a, a.counter);
}

/** Revoke: [submitter ws, identity w, key, precompute, stage w]. */
export function revokeInstruction(a: OperationAccounts & { submitter: Address }): Instruction {
  return operation(InstructionTag.Revoke, a.submitter, a);
}

/** CreateCounter: [payer ws, identity, counter w, system program]. */
export function createCounterInstruction(a: {
  programId: Address;
  payer: Address;
  identity: Address;
  counter: Address;
}): Instruction {
  return build(a.programId, tagOnly(InstructionTag.CreateCounter), [
    { address: a.payer, role: WRITABLE_SIGNER },
    { address: a.identity, role: READONLY },
    { address: a.counter, role: WRITABLE },
    { address: SYSTEM_PROGRAM_ADDRESS, role: READONLY },
  ]);
}

function ownerClose(
  tag: InstructionTag,
  a: { programId: Address; owner: Address; identity: Address; key: Address; precompute?: Address },
): Instruction {
  const metas: Meta[] = [
    { address: a.owner, role: WRITABLE_SIGNER },
    { address: a.identity, role: WRITABLE },
    { address: a.key, role: WRITABLE },
  ];
  if (a.precompute !== undefined) {
    metas.push({ address: a.precompute, role: WRITABLE });
  }
  return build(a.programId, tagOnly(tag), metas);
}

/** Cancel: [owner ws, identity w, key w, (precompute w)] — before activation only. */
export function cancelInstruction(a: {
  programId: Address;
  owner: Address;
  identity: Address;
  key: Address;
  precompute?: Address;
}): Instruction {
  return ownerClose(InstructionTag.Cancel, a);
}

/** CloseRevoked: [owner ws, identity w, key w, precompute w] — after revocation only. */
export function closeRevokedInstruction(a: {
  programId: Address;
  owner: Address;
  identity: Address;
  key: Address;
  precompute: Address;
}): Instruction {
  return ownerClose(InstructionTag.CloseRevoked, a);
}

/** Compute budget: SetComputeUnitLimit (instruction 2, u32). */
export function setComputeUnitLimitInstruction(units: number): Instruction {
  if (!Number.isInteger(units) || units < 1 || units > 1_400_000) {
    throw new RangeError('compute-unit limit outside 1..1,400,000');
  }
  const data = new Uint8Array(5);
  data[0] = 2;
  writeU32(data, 1, units);
  return build(COMPUTE_BUDGET_PROGRAM_ADDRESS, data, []);
}

/** Compute budget: SetComputeUnitPrice (instruction 3, u64 micro-lamports). */
export function setComputeUnitPriceInstruction(microLamports: bigint): Instruction {
  if (microLamports < 0n || microLamports > 1_000_000_000n) {
    throw new RangeError('compute-unit price outside 0..1,000,000,000 micro-lamports');
  }
  const data = new Uint8Array(9);
  data[0] = 3;
  writeU64(data, 1, microLamports);
  return build(COMPUTE_BUDGET_PROGRAM_ADDRESS, data, []);
}
