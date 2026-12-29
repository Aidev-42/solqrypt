/**
 * Constants of the M5.5/M5.6 key registry program. Every value mirrors
 * `experiments/sbf/registry/registry_lifecycle.rs`, `experiments/sbf/precompute/lifecycle.rs`
 * or `experiments/sbf/registry-v3/program.rs`; the vector and parity tests compare them.
 *
 * @packageDocumentation
 */

import { address, type Address } from '@solana/kit';

/** Canonical signed message length (bytes). */
export const MESSAGE_BYTES = 162;
/** ASCII `SolQrypt`, the first 8 bytes of every signed message. */
export const MESSAGE_DOMAIN = new Uint8Array([0x53, 0x6f, 0x6c, 0x51, 0x72, 0x79, 0x70, 0x74]);
export const MESSAGE_VERSION = 1;

export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/** Legacy transaction limit used by M5.6 (decision E10). */
export const MAX_LEGACY_TRANSACTION_BYTES = 1232;
/** Compute-unit limit requested by every verification or precomputation transaction. */
export const MAX_COMPUTE_UNITS = 1_400_000;

/** Key uploads: exactly two chunks of 976 bytes, in order. */
export const KEY_CHUNK_BYTES = 976;
/** Signature fragments: 943, 943, 943 and 480 bytes. */
export const SIGNATURE_FRAGMENT_BYTES = 943;
/** Fragment header: last flag (1), offset (u16), nonce (u64), expiry (u64). */
export const FRAGMENT_HEADER_BYTES = 19;

/** Precomputation tasks (1 + 6 rows + 30 matrix entries) and the per-instruction maximum. */
export const PRECOMPUTE_TASKS = 37;
export const MAX_TASKS_PER_INSTRUCTION = 16;

/** Kinds of signed messages. */
export const MessageKind = {
  EnrollmentProof: 1,
  CounterIncrement: 2,
  Revocation: 3,
} as const;
export type MessageKind = (typeof MessageKind)[keyof typeof MessageKind];

/** Identity states stored on chain (`registry_policy.rs`). */
export const IdentityStatus = {
  Empty: 1,
  Enrolling: 2,
  PendingProof: 3,
  Active: 4,
  Revoked: 5,
} as const;
export type IdentityStatus = (typeof IdentityStatus)[keyof typeof IdentityStatus];

/** Precomputation account states (`precompute/lifecycle.rs`). */
export const PrecomputeState = {
  Initializing: 1,
  Deriving: 2,
  Finalized: 3,
} as const;
export type PrecomputeState = (typeof PrecomputeState)[keyof typeof PrecomputeState];

/** Instruction tags (first data byte). Signature fragments start with 0 or 1 instead. */
export const InstructionTag = {
  Begin: 0x20,
  UploadKey: 0x21,
  PrecomputeInit: 0x22,
  PrecomputeGrow: 0x23,
  PrecomputeDerive: 0x24,
  PrecomputeFinalize: 0x25,
  CreateStage: 0x26,
  CloseStage: 0x27,
  Activate: 0x28,
  Cancel: 0x29,
  CreateCounter: 0x2a,
  Increment: 0x2b,
  Revoke: 0x2c,
  CloseRevoked: 0x2d,
  Rotate: 0x2e,
  Recover: 0x2f,
} as const;
export type InstructionTag = (typeof InstructionTag)[keyof typeof InstructionTag];

const ascii = (text: string): Uint8Array => new TextEncoder().encode(text);

/** PDA seeds (each at most 32 bytes). */
export const IDENTITY_SEED = ascii('SolQrypt/ML-DSA-65/identity/v1');
export const KEY_SEED = ascii('SolQrypt/ML-DSA-65/key/v1');
export const STAGE_SEED = ascii('SolQrypt/ML-DSA-65/stage/v2');
export const COUNTER_SEED = ascii('SolQrypt/ML-DSA-65/counter/v1');
export const PRECOMPUTE_SEED = ascii('SolQrypt/ML-DSA-65/precompute/v1');
/** Domain prefix of the SHA-256 key digest. */
export const KEY_DIGEST_DOMAIN = ascii('SolQrypt/ML-DSA-65/public-key/v1');
/** Domain prefix of the precomputation integrity commitment. */
export const PRECOMPUTE_INTEGRITY_DOMAIN = ascii('SolQrypt/ML-DSA-65/precompute/integrity/v1');

/** Common account header fields. */
export const FORMAT_VERSION = 1;
export const ALGORITHM_ML_DSA = 1;
export const PARAMETER_SET_65 = 65;

/** Identity account (256 bytes). */
export const IDENTITY = {
  length: 256,
  discriminator: ascii('SQIDNT01'),
  state: 12,
  bump: 13,
  program: 16,
  owner: 48,
  generation: 80,
  sequence: 88,
  keyAccount: 96,
  keyDigest: 128,
  precompute: 160,
  activatedSlot: 192,
  revokedSlot: 200,
  reserved: 208,
} as const;

/** Key account (128-byte header + 1,952-byte public key). */
export const KEY_ACCOUNT = {
  headerLength: 128,
  length: 128 + ML_DSA_65_PUBLIC_KEY_BYTES,
  discriminator: ascii('SQKEYA01'),
  state: 12,
  bump: 13,
  received: 14,
  identity: 16,
  generation: 48,
  digest: 56,
  reserved: 88,
  stateUploading: 1,
  stateSealed: 2,
} as const;

/** Stage account (118-byte header + 3,309-byte signature). */
export const STAGE = {
  headerLength: 118,
  length: 118 + ML_DSA_65_SIGNATURE_BYTES,
  magic: ascii('SQ02'),
  payer: 4,
  identity: 36,
  nonce: 68,
  expiry: 76,
  used: 84,
  bump: 86,
  reserved: 87,
} as const;

/** Counter account (64 bytes). */
export const COUNTER = {
  length: 64,
  discriminator: ascii('SQCNTR01'),
  identity: 8,
  value: 40,
  lastNonce: 48,
  bump: 56,
  reserved: 57,
} as const;

/** Precomputation account (M5.4.1 layout). */
export const PRECOMPUTE = {
  length: 39_136,
  allocStep: 10_240,
  headerLength: 256,
  discriminator: ascii('SQKPRE01'),
  version: 8,
  algorithm: 10,
  parameterSet: 11,
  state: 12,
  bump: 13,
  cursor: 14,
  program: 16,
  authority: 48,
  keyAccount: 80,
  keyDigest: 112,
  recipient: 144,
  initSlot: 176,
  commitment: 184,
  reserved: 216,
} as const;

/** System program. */
export const SYSTEM_PROGRAM_ADDRESS: Address = address('11111111111111111111111111111111');
/** Compute budget program. */
export const COMPUTE_BUDGET_PROGRAM_ADDRESS: Address = address(
  'ComputeBudget111111111111111111111111111111',
);
/** Upgradeable BPF loader (loader-v3), the owner of deployed registry programs. */
export const LOADER_V3_ADDRESS: Address = address('BPFLoaderUpgradeab1e11111111111111111111111');
/** Size of the ProgramData metadata that precedes the ELF (tag, slot, optional authority). */
export const PROGRAM_DATA_METADATA_BYTES = 45;

/** Base fee per signature on the supported clusters (lamports). Fees actually paid are read back. */
export const LAMPORTS_PER_SIGNATURE = 5000n;

/** Default authorization lifetime in slots (about two minutes at 400 ms per slot). */
export const DEFAULT_EXPIRY_SLOTS = 300n;
/** Largest lifetime the client will sign for. */
export const MAX_EXPIRY_SLOTS = 9000n;
/** Slots that must remain before expiry for the client to start or continue a submission. */
export const EXPIRY_SAFETY_MARGIN_SLOTS = 20n;
