/**
 * Test-only TypeScript model of the sBPF v3 registry program (`experiments/sbf/registry-v3/program.rs`)
 * used by the mock ledger. It follows the program's account lists, checks, state transitions,
 * layouts and error codes closely enough that `model-parity.test.ts` reproduces the account bytes
 * that LiteSVM produced for the same scenario. It is not the program:
 *
 * - precomputation tasks only advance the cursor (the derived region stays zero);
 * - ML-DSA verification is delegated to an injected verifier (the SDK backend, or a synthetic
 *   verifier in tests that do not exercise cryptography);
 * - compute units are fixed estimates.
 */
import type { Address } from '@solana/kit';

import {
  addressBytes,
  bytesToAddress,
  equalBytes,
  isZero,
  readU16,
  readU64,
  sha256,
  writeU16,
  writeU64,
} from '../../src/bytes.js';
import {
  ALGORITHM_ML_DSA,
  COUNTER,
  FORMAT_VERSION,
  IDENTITY,
  InstructionTag,
  KEY_ACCOUNT,
  KEY_CHUNK_BYTES,
  KEY_DIGEST_DOMAIN,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  MessageKind,
  PARAMETER_SET_65,
  PRECOMPUTE,
  PRECOMPUTE_INTEGRITY_DOMAIN,
  PRECOMPUTE_TASKS,
  SIGNATURE_FRAGMENT_BYTES,
  STAGE,
  SYSTEM_PROGRAM_ADDRESS,
} from '../../src/constants.js';
import { encodeRegistryMessage } from '../../src/message.js';
import {
  findCounterAddress,
  findIdentityAddress,
  findKeyAddress,
  findPrecomputeAddress,
  findStageAddress,
} from '../../src/pda.js';

export interface ModelAccount {
  owner: Address;
  lamports: bigint;
  executable: boolean;
  data: Uint8Array;
}

export interface ModelMeta {
  readonly address: Address;
  readonly signer: boolean;
  readonly writable: boolean;
}

export type Verifier = (
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
) => Promise<boolean>;

export class ModelError extends Error {
  constructor(readonly custom: number | string) {
    super(typeof custom === 'number' ? `custom ${String(custom)}` : custom);
  }
}

const E = {
  InvalidIdentity: 0x60,
  InvalidKeyAccount: 0x61,
  InvalidStage: 0x62,
  InvalidCounter: 0x63,
  Unauthorized: 0x64,
  InvalidState: 0x65,
  InvalidUpload: 0x66,
  NonceMismatch: 0x67,
  Expired: 0x68,
  StageIncomplete: 0x69,
  AddressMismatch: 0x6a,
  AccountAliasing: 0x6b,
  Unsupported: 0x6c,
  InvalidInstruction: 0x6d,
  PrecomputeMismatch: 0x6e,
  PreInvalidAccount: 0x50,
  PreKeyMismatch: 0x51,
  PreAddressMismatch: 0x52,
  PreIntegrity: 0x53,
  PreTransition: 0x56,
  PreTaskRange: 0x57,
  InvalidSignature: 65,
} as const;

const S = { ABSENT: 0, EMPTY: 1, ENROLLING: 2, PENDING: 3, ACTIVE: 4, REVOKED: 5 } as const;

export interface ModelContext {
  readonly programId: Address;
  readonly networkId: Uint8Array;
  readonly slot: bigint;
  readonly rentPerByte: bigint;
  readonly verify: Verifier;
  get(address: Address): ModelAccount | undefined;
  set(address: Address, account: ModelAccount | undefined): void;
}

function fail(code: number): never {
  throw new ModelError(code);
}

function rent(ctx: ModelContext, size: number): bigint {
  return (128n + BigInt(size)) * ctx.rentPerByte;
}

function header(data: Uint8Array, discriminator: Uint8Array): void {
  data.set(discriminator, 0);
  writeU16(data, 8, FORMAT_VERSION);
  data[10] = ALGORITHM_ML_DSA;
  data[11] = PARAMETER_SET_65;
}

function distinct(metas: readonly ModelMeta[]): boolean {
  return new Set(metas.map((m) => m.address)).size === metas.length;
}

function create(
  ctx: ModelContext,
  payer: ModelMeta,
  address: Address,
  size: number,
  capacity: number,
): Uint8Array {
  const existing = ctx.get(address);
  if (existing !== undefined && (existing.lamports > 0n || existing.data.length > 0)) {
    fail(0); // system program: account already in use
  }
  const payerAccount = ctx.get(payer.address);
  const lamports = rent(ctx, capacity);
  if (payerAccount === undefined || payerAccount.lamports < lamports) {
    throw new ModelError('InsufficientFundsForRent');
  }
  payerAccount.lamports -= lamports;
  const data = new Uint8Array(size);
  ctx.set(address, { owner: ctx.programId, lamports, executable: false, data });
  return data;
}

function close(ctx: ModelContext, address: Address, recipient: Address): void {
  const account = ctx.get(address);
  const to = ctx.get(recipient);
  if (account === undefined || to === undefined) {
    fail(E.InvalidStage);
  }
  to.lamports += account.lamports;
  ctx.set(address, undefined);
}

interface IdentityRecord {
  state: number;
  bump: number;
  owner: Address;
  generation: bigint;
  sequence: bigint;
  key: Uint8Array;
  digest: Uint8Array;
  precompute: Uint8Array;
}

async function loadIdentity(ctx: ModelContext, meta: ModelMeta): Promise<IdentityRecord> {
  const account = ctx.get(meta.address);
  if (account?.owner !== ctx.programId) {
    fail(E.InvalidIdentity);
  }
  const d = account.data;
  const ok =
    d.length === IDENTITY.length &&
    equalBytes(d.subarray(0, 8), IDENTITY.discriminator) &&
    readU16(d, 8) === FORMAT_VERSION &&
    d[10] === ALGORITHM_ML_DSA &&
    d[11] === PARAMETER_SET_65 &&
    (d[IDENTITY.state] ?? 0) >= 1 &&
    (d[IDENTITY.state] ?? 0) <= 5 &&
    d[14] === 0 &&
    d[15] === 0 &&
    isZero(d.subarray(IDENTITY.reserved)) &&
    equalBytes(d.subarray(IDENTITY.program, IDENTITY.program + 32), addressBytes(ctx.programId));
  if (!ok) {
    fail(E.InvalidIdentity);
  }
  const owner = bytesToAddress(d.slice(IDENTITY.owner, IDENTITY.owner + 32));
  const [expected, bump] = await findIdentityAddress(ctx.programId, owner);
  if (expected !== meta.address || bump !== d[IDENTITY.bump]) {
    fail(E.AddressMismatch);
  }
  return {
    state: d[IDENTITY.state] ?? 0,
    bump,
    owner,
    generation: readU64(d, IDENTITY.generation),
    sequence: readU64(d, IDENTITY.sequence),
    key: d.slice(IDENTITY.keyAccount, IDENTITY.keyAccount + 32),
    digest: d.slice(IDENTITY.keyDigest, IDENTITY.keyDigest + 32),
    precompute: d.slice(IDENTITY.precompute, IDENTITY.precompute + 32),
  };
}

function requireOwner(meta: ModelMeta, record: IdentityRecord): void {
  if (!meta.signer || meta.address !== record.owner) {
    fail(E.Unauthorized);
  }
}

function progress(
  ctx: ModelContext,
  identity: Address,
  state: number,
  generation: bigint,
  sequence: bigint,
): Uint8Array {
  const d = ctx.get(identity)?.data ?? fail(E.InvalidIdentity);
  d[IDENTITY.state] = state;
  writeU64(d, IDENTITY.generation, generation);
  writeU64(d, IDENTITY.sequence, sequence);
  return d;
}

async function loadKey(
  ctx: ModelContext,
  identity: ModelMeta,
  record: IdentityRecord,
  key: ModelMeta,
  sealed: boolean,
): Promise<Uint8Array> {
  const account = ctx.get(key.address);
  if (!equalBytes(addressBytes(key.address), record.key) || account?.owner !== ctx.programId) {
    fail(E.InvalidKeyAccount);
  }
  const d = account.data;
  if (
    d.length !== KEY_ACCOUNT.length ||
    !equalBytes(d.subarray(0, 8), KEY_ACCOUNT.discriminator) ||
    !isZero(d.subarray(KEY_ACCOUNT.reserved, KEY_ACCOUNT.headerLength)) ||
    !equalBytes(
      d.subarray(KEY_ACCOUNT.identity, KEY_ACCOUNT.identity + 32),
      addressBytes(identity.address),
    ) ||
    readU64(d, KEY_ACCOUNT.generation) !== record.generation
  ) {
    fail(E.InvalidKeyAccount);
  }
  const [expected, bump] = await findKeyAddress(ctx.programId, identity.address, record.generation);
  if (expected !== key.address || bump !== d[KEY_ACCOUNT.bump]) {
    fail(E.AddressMismatch);
  }
  if (
    sealed &&
    (d[KEY_ACCOUNT.state] !== KEY_ACCOUNT.stateSealed ||
      !equalBytes(d.subarray(KEY_ACCOUNT.digest, KEY_ACCOUNT.digest + 32), record.digest))
  ) {
    fail(E.InvalidKeyAccount);
  }
  return d;
}

async function loadPrecompute(
  ctx: ModelContext,
  identity: ModelMeta,
  record: IdentityRecord,
  key: ModelMeta,
  pre: ModelMeta,
): Promise<Uint8Array> {
  const account = ctx.get(pre.address);
  if (account?.owner !== ctx.programId) {
    fail(E.PreInvalidAccount);
  }
  if (!equalBytes(addressBytes(pre.address), record.precompute)) {
    fail(E.PrecomputeMismatch);
  }
  const d = account.data;
  if (!equalBytes(d.subarray(0, 8), PRECOMPUTE.discriminator)) {
    fail(E.PreInvalidAccount);
  }
  const kd = ctx.get(key.address)?.data ?? fail(E.InvalidKeyAccount);
  if (
    !equalBytes(
      d.subarray(PRECOMPUTE.keyAccount, PRECOMPUTE.keyAccount + 32),
      addressBytes(key.address),
    ) ||
    !equalBytes(
      d.subarray(PRECOMPUTE.headerLength, PRECOMPUTE.headerLength + ML_DSA_65_PUBLIC_KEY_BYTES),
      kd.subarray(KEY_ACCOUNT.headerLength),
    )
  ) {
    fail(E.PreKeyMismatch);
  }
  const [expected] = await findPrecomputeAddress(
    ctx.programId,
    identity.address,
    key.address,
    record.digest,
  );
  if (expected !== pre.address) {
    fail(E.PreAddressMismatch);
  }
  return d;
}

async function commitment(d: Uint8Array): Promise<Uint8Array> {
  return sha256(
    PRECOMPUTE_INTEGRITY_DOMAIN,
    d.subarray(0, PRECOMPUTE.commitment),
    d.subarray(PRECOMPUTE.headerLength),
  );
}

async function loadStage(
  ctx: ModelContext,
  identity: ModelMeta,
  stage: ModelMeta,
): Promise<Uint8Array> {
  const account = ctx.get(stage.address);
  if (account?.owner !== ctx.programId) {
    fail(E.InvalidStage);
  }
  const d = account.data;
  if (
    d.length !== STAGE.length ||
    !equalBytes(d.subarray(0, 4), STAGE.magic) ||
    !isZero(d.subarray(STAGE.reserved, STAGE.headerLength)) ||
    readU16(d, STAGE.used) > ML_DSA_65_SIGNATURE_BYTES
  ) {
    fail(E.InvalidStage);
  }
  if (
    !equalBytes(d.subarray(STAGE.identity, STAGE.identity + 32), addressBytes(identity.address))
  ) {
    fail(E.InvalidStage);
  }
  const payer = bytesToAddress(d.slice(STAGE.payer, STAGE.payer + 32));
  const [expected, bump] = await findStageAddress(ctx.programId, identity.address, payer);
  if (expected !== stage.address || bump !== d[STAGE.bump]) {
    fail(E.AddressMismatch);
  }
  return d;
}

/** Executes one registry instruction against the context. Throws `ModelError`. */
export async function executeRegistryInstruction(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  data: Uint8Array,
): Promise<void> {
  const tag = data[0];
  if (tag === undefined) {
    fail(E.InvalidInstruction);
  }
  if (tag === 0 || tag === 1) {
    return stageUpload(ctx, metas, data);
  }
  const rest = data.length - 1;
  const zero = (n: number): void => {
    if (rest !== n) {
      fail(E.InvalidInstruction);
    }
  };
  switch (tag) {
    case InstructionTag.Begin:
      zero(0);
      return begin(ctx, metas);
    case InstructionTag.UploadKey:
      if (rest < 2) {
        fail(E.InvalidInstruction);
      }
      return uploadKey(ctx, metas, readU16(data, 1), data.subarray(3));
    case InstructionTag.PrecomputeInit:
      zero(0);
      return precomputeInit(ctx, metas);
    case InstructionTag.PrecomputeGrow:
      zero(0);
      return precomputeManaged(ctx, metas, 'grow', 0, 0);
    case InstructionTag.PrecomputeDerive:
      if (rest !== 4) {
        fail(E.InvalidInstruction);
      }
      return precomputeManaged(ctx, metas, 'derive', readU16(data, 1), readU16(data, 3));
    case InstructionTag.PrecomputeFinalize:
      zero(0);
      return precomputeManaged(ctx, metas, 'finalize', 0, 0);
    case InstructionTag.CreateStage:
      zero(0);
      return createStage(ctx, metas);
    case InstructionTag.CloseStage:
      zero(0);
      closeStage(ctx, metas);
      return;
    case InstructionTag.Activate:
      zero(0);
      return operation(ctx, metas, MessageKind.EnrollmentProof);
    case InstructionTag.Increment:
      zero(0);
      return operation(ctx, metas, MessageKind.CounterIncrement);
    case InstructionTag.Revoke:
      zero(0);
      return operation(ctx, metas, MessageKind.Revocation);
    case InstructionTag.CreateCounter:
      zero(0);
      return createCounter(ctx, metas);
    case InstructionTag.Cancel:
      zero(0);
      return ownerClose(ctx, metas, 'cancel');
    case InstructionTag.CloseRevoked:
      zero(0);
      return ownerClose(ctx, metas, 'close-revoked');
    case InstructionTag.Rotate:
    case InstructionTag.Recover:
      fail(E.Unsupported);
      break;
    default:
      fail(E.InvalidInstruction);
  }
}

function accounts(metas: readonly ModelMeta[], count: number): ModelMeta[] {
  if (metas.length !== count) {
    throw new ModelError('NotEnoughAccountKeys');
  }
  return [...metas];
}

async function begin(ctx: ModelContext, metas: readonly ModelMeta[]): Promise<void> {
  const [payer, owner, identity, key, system] = accounts(metas, 5) as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
  ];
  if (!payer.signer || !payer.writable || !owner.signer) {
    fail(E.Unauthorized);
  }
  if (
    system.address !== SYSTEM_PROGRAM_ADDRESS ||
    !distinct([owner, identity, key, system]) ||
    !distinct([payer, identity, key, system])
  ) {
    fail(E.AccountAliasing);
  }
  if (!identity.writable || !key.writable) {
    throw new ModelError('InvalidAccountData');
  }
  if (ctx.get(identity.address) === undefined) {
    const [expected, bump] = await findIdentityAddress(ctx.programId, owner.address);
    if (expected !== identity.address) {
      fail(E.AddressMismatch);
    }
    const d = create(ctx, payer, identity.address, IDENTITY.length, IDENTITY.length);
    header(d, IDENTITY.discriminator);
    d[IDENTITY.state] = S.EMPTY;
    d[IDENTITY.bump] = bump;
    d.set(addressBytes(ctx.programId), IDENTITY.program);
    d.set(addressBytes(owner.address), IDENTITY.owner);
  }
  const record = await loadIdentity(ctx, identity);
  requireOwner(owner, record);
  if (record.state !== S.EMPTY) {
    fail(E.InvalidState);
  }
  const [expectedKey, keyBump] = await findKeyAddress(
    ctx.programId,
    identity.address,
    record.generation,
  );
  if (expectedKey !== key.address) {
    fail(E.AddressMismatch);
  }
  const kd = create(ctx, payer, key.address, KEY_ACCOUNT.length, KEY_ACCOUNT.length);
  header(kd, KEY_ACCOUNT.discriminator);
  kd[KEY_ACCOUNT.state] = KEY_ACCOUNT.stateUploading;
  kd[KEY_ACCOUNT.bump] = keyBump;
  kd.set(addressBytes(identity.address), KEY_ACCOUNT.identity);
  writeU64(kd, KEY_ACCOUNT.generation, record.generation);
  const d = progress(ctx, identity.address, S.ENROLLING, record.generation, record.sequence);
  d.set(addressBytes(key.address), IDENTITY.keyAccount);
  d.fill(0, IDENTITY.keyDigest, IDENTITY.keyDigest + 64);
}

async function uploadKey(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  offset: number,
  chunk: Uint8Array,
): Promise<void> {
  const [owner, identity, key] = accounts(metas, 3) as [ModelMeta, ModelMeta, ModelMeta];
  if (!distinct([owner, identity, key])) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  requireOwner(owner, record);
  if (record.state !== S.ENROLLING) {
    fail(E.InvalidState);
  }
  const kd = await loadKey(ctx, identity, record, key, false);
  const received = readU16(kd, KEY_ACCOUNT.received);
  if (
    kd[KEY_ACCOUNT.state] !== KEY_ACCOUNT.stateUploading ||
    offset !== received ||
    chunk.length !== KEY_CHUNK_BYTES
  ) {
    fail(E.InvalidUpload);
  }
  kd.set(chunk, KEY_ACCOUNT.headerLength + offset);
  writeU16(kd, KEY_ACCOUNT.received, received + chunk.length);
  if (received + chunk.length === ML_DSA_65_PUBLIC_KEY_BYTES) {
    const digest = await sha256(KEY_DIGEST_DOMAIN, kd.subarray(KEY_ACCOUNT.headerLength));
    kd[KEY_ACCOUNT.state] = KEY_ACCOUNT.stateSealed;
    kd.set(digest, KEY_ACCOUNT.digest);
    const d = progress(ctx, identity.address, S.PENDING, record.generation, record.sequence);
    d.set(digest, IDENTITY.keyDigest);
  }
}

async function pending(
  ctx: ModelContext,
  owner: ModelMeta,
  identity: ModelMeta,
  key: ModelMeta,
): Promise<IdentityRecord> {
  const record = await loadIdentity(ctx, identity);
  requireOwner(owner, record);
  if (record.state !== S.PENDING) {
    fail(E.InvalidState);
  }
  await loadKey(ctx, identity, record, key, true);
  return record;
}

async function precomputeInit(ctx: ModelContext, metas: readonly ModelMeta[]): Promise<void> {
  const [payer, owner, identity, key, pre, system] = accounts(metas, 6) as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
  ];
  if (!payer.signer || !payer.writable) {
    fail(E.Unauthorized);
  }
  if (
    system.address !== SYSTEM_PROGRAM_ADDRESS ||
    !distinct([owner, identity, key, pre, system]) ||
    !distinct([payer, identity, key, pre, system])
  ) {
    fail(E.AccountAliasing);
  }
  const record = await pending(ctx, owner, identity, key);
  if (!isZero(record.precompute)) {
    fail(E.InvalidState);
  }
  const [expected, bump] = await findPrecomputeAddress(
    ctx.programId,
    identity.address,
    key.address,
    record.digest,
  );
  if (expected !== pre.address) {
    fail(E.AddressMismatch);
  }
  const d = create(ctx, payer, pre.address, PRECOMPUTE.allocStep, PRECOMPUTE.length);
  header(d, PRECOMPUTE.discriminator);
  d[PRECOMPUTE.state] = 1;
  d[PRECOMPUTE.bump] = bump;
  d.set(addressBytes(ctx.programId), PRECOMPUTE.program);
  d.set(addressBytes(identity.address), PRECOMPUTE.authority);
  d.set(addressBytes(key.address), PRECOMPUTE.keyAccount);
  d.set(record.digest, PRECOMPUTE.keyDigest);
  d.set(addressBytes(owner.address), PRECOMPUTE.recipient);
  writeU64(d, PRECOMPUTE.initSlot, ctx.slot);
  const kd = ctx.get(key.address)?.data ?? fail(E.InvalidKeyAccount);
  d.set(kd.subarray(KEY_ACCOUNT.headerLength), PRECOMPUTE.headerLength);
  (ctx.get(identity.address)?.data ?? fail(E.InvalidIdentity)).set(
    addressBytes(pre.address),
    IDENTITY.precompute,
  );
}

async function precomputeManaged(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  op: 'grow' | 'derive' | 'finalize',
  start: number,
  count: number,
): Promise<void> {
  const [owner, identity, key, pre] = accounts(metas, 4) as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
  ];
  if (!distinct([owner, identity, key, pre])) {
    fail(E.AccountAliasing);
  }
  if (!pre.writable) {
    throw new ModelError('InvalidAccountData');
  }
  const record = await pending(ctx, owner, identity, key);
  const d = await loadPrecompute(ctx, identity, record, key, pre);
  const state = d[PRECOMPUTE.state];
  const cursor = readU16(d, PRECOMPUTE.cursor);
  const account = ctx.get(pre.address) ?? fail(E.PreInvalidAccount);
  if (op === 'grow') {
    if (state !== 1) {
      fail(E.PreTransition);
    }
    const target = Math.min(d.length + PRECOMPUTE.allocStep, PRECOMPUTE.length);
    const grown = new Uint8Array(target);
    grown.set(d);
    if (target === PRECOMPUTE.length) {
      grown[PRECOMPUTE.state] = 2;
    }
    account.data = grown;
    return;
  }
  if (op === 'derive') {
    if (state !== 2) {
      fail(E.PreTransition);
    }
    if (start !== cursor || count === 0 || count > 16 || start + count > PRECOMPUTE_TASKS) {
      fail(E.PreTaskRange);
    }
    writeU16(d, PRECOMPUTE.cursor, start + count);
    return;
  }
  if (state !== 2 || cursor !== PRECOMPUTE_TASKS) {
    fail(E.PreTransition);
  }
  d[PRECOMPUTE.state] = 3;
  d.set(await commitment(d), PRECOMPUTE.commitment);
}

async function createStage(ctx: ModelContext, metas: readonly ModelMeta[]): Promise<void> {
  const [payer, identity, stage, system] = accounts(metas, 4) as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
  ];
  if (!payer.signer || !payer.writable) {
    fail(E.Unauthorized);
  }
  if (system.address !== SYSTEM_PROGRAM_ADDRESS || !distinct([payer, identity, stage, system])) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  if (record.state === S.REVOKED) {
    fail(E.InvalidState);
  }
  const [expected, bump] = await findStageAddress(ctx.programId, identity.address, payer.address);
  if (expected !== stage.address) {
    fail(E.AddressMismatch);
  }
  const d = create(ctx, payer, stage.address, STAGE.length, STAGE.length);
  d.set(STAGE.magic, 0);
  d.set(addressBytes(payer.address), STAGE.payer);
  d.set(addressBytes(identity.address), STAGE.identity);
  d[STAGE.bump] = bump;
}

async function stageUpload(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  data: Uint8Array,
): Promise<void> {
  const [payer, stage, identity] = accounts(metas, 3) as [ModelMeta, ModelMeta, ModelMeta];
  if (!payer.signer) {
    fail(E.Unauthorized);
  }
  if (!distinct([payer, stage, identity]) || !stage.writable) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  if (record.state === S.REVOKED) {
    fail(E.InvalidState);
  }
  const d = await loadStage(ctx, identity, stage);
  if (!equalBytes(d.subarray(STAGE.payer, STAGE.payer + 32), addressBytes(payer.address))) {
    fail(E.Unauthorized);
  }
  if (data.length < 19) {
    fail(E.InvalidUpload);
  }
  const offset = readU16(data, 1);
  const nonce = readU64(data, 3);
  const expiry = readU64(data, 11);
  if (ctx.slot > expiry) {
    fail(E.Expired);
  }
  const used = offset === 0 ? 0 : readU16(d, STAGE.used);
  const headerNonce = offset === 0 ? nonce : readU64(d, STAGE.nonce);
  const headerExpiry = offset === 0 ? expiry : readU64(d, STAGE.expiry);
  // receiver.rs fragment_size
  if (used >= ML_DSA_65_SIGNATURE_BYTES) {
    fail(E.InvalidUpload);
  }
  const remaining = ML_DSA_65_SIGNATURE_BYTES - used;
  const size = Math.min(remaining, SIGNATURE_FRAGMENT_BYTES);
  const last = size === remaining ? 1 : 0;
  if (
    data.length !== 19 + size ||
    data[0] !== last ||
    offset !== used ||
    readU64(data, 3) !== headerNonce ||
    readU64(data, 11) !== headerExpiry
  ) {
    fail(E.InvalidUpload);
  }
  if (offset === 0) {
    d.fill(0, STAGE.headerLength);
    writeU64(d, STAGE.nonce, nonce);
    writeU64(d, STAGE.expiry, expiry);
  }
  d.set(data.subarray(19), STAGE.headerLength + used);
  writeU16(d, STAGE.used, used + size);
}

function closeStage(ctx: ModelContext, metas: readonly ModelMeta[]): void {
  const [payer, stage] = accounts(metas, 2) as [ModelMeta, ModelMeta];
  if (!payer.signer || payer.address === stage.address) {
    fail(E.Unauthorized);
  }
  const account = ctx.get(stage.address);
  if (account?.owner !== ctx.programId) {
    fail(E.InvalidStage);
  }
  if (
    !equalBytes(account.data.subarray(STAGE.payer, STAGE.payer + 32), addressBytes(payer.address))
  ) {
    fail(E.Unauthorized);
  }
  close(ctx, stage.address, payer.address);
}

async function operation(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  kind: MessageKind,
): Promise<void> {
  const expectedCount = kind === MessageKind.CounterIncrement ? 6 : 5;
  if (metas.length !== expectedCount) {
    throw new ModelError('NotEnoughAccountKeys');
  }
  const [signer, identity, key, pre, stage, counter] = metas as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta | undefined,
  ];
  if (!signer.signer) {
    fail(E.Unauthorized);
  }
  if (!distinct(metas) || !identity.writable || !stage.writable) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  if (kind === MessageKind.EnrollmentProof) {
    requireOwner(signer, record);
  }
  const expectedState = kind === MessageKind.EnrollmentProof ? S.PENDING : S.ACTIVE;
  if (record.state !== expectedState) {
    fail(E.InvalidState);
  }
  const kd = await loadKey(ctx, identity, record, key, true);
  if (counter !== undefined) {
    const c = ctx.get(counter.address);
    if (c?.owner !== ctx.programId || !counter.writable) {
      fail(E.InvalidCounter);
    }
    const [expected] = await findCounterAddress(ctx.programId, identity.address);
    if (
      expected !== counter.address ||
      !equalBytes(
        c.data.subarray(COUNTER.identity, COUNTER.identity + 32),
        addressBytes(identity.address),
      )
    ) {
      fail(E.InvalidCounter);
    }
  }
  const sd = await loadStage(ctx, identity, stage);
  if (readU16(sd, STAGE.used) !== ML_DSA_65_SIGNATURE_BYTES) {
    fail(E.StageIncomplete);
  }
  const nonce = readU64(sd, STAGE.nonce);
  const expiry = readU64(sd, STAGE.expiry);
  if (nonce !== record.sequence) {
    fail(E.NonceMismatch);
  }
  if (ctx.slot > expiry) {
    fail(E.Expired);
  }
  const pd = await loadPrecompute(ctx, identity, record, key, pre);
  if (
    pd[PRECOMPUTE.state] !== 3 ||
    !equalBytes(
      await commitment(pd),
      pd.subarray(PRECOMPUTE.commitment, PRECOMPUTE.commitment + 32),
    )
  ) {
    fail(E.PreIntegrity);
  }
  const message = encodeRegistryMessage({
    kind,
    networkId: ctx.networkId,
    programId: ctx.programId,
    owner: record.owner,
    keyDigest: record.digest,
    generation: record.generation,
    nonce,
    expirySlot: expiry,
  });
  const verified = await ctx.verify(
    kd.slice(KEY_ACCOUNT.headerLength),
    message,
    sd.slice(STAGE.headerLength),
  );
  if (!verified) {
    fail(E.InvalidSignature);
  }
  const state = kind === MessageKind.Revocation ? S.REVOKED : S.ACTIVE;
  const d = progress(ctx, identity.address, state, record.generation, record.sequence + 1n);
  if (kind === MessageKind.Revocation) {
    writeU64(d, IDENTITY.revokedSlot, ctx.slot);
  } else if (kind === MessageKind.EnrollmentProof) {
    writeU64(d, IDENTITY.activatedSlot, ctx.slot);
  }
  if (counter !== undefined) {
    const c = ctx.get(counter.address)?.data ?? fail(E.InvalidCounter);
    writeU64(c, COUNTER.value, readU64(c, COUNTER.value) + 1n);
    writeU64(c, COUNTER.lastNonce, nonce);
  }
  writeU16(sd, STAGE.used, 0);
  sd.fill(0, STAGE.headerLength);
}

async function createCounter(ctx: ModelContext, metas: readonly ModelMeta[]): Promise<void> {
  const [payer, identity, counter, system] = accounts(metas, 4) as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta,
  ];
  if (!payer.signer || !payer.writable) {
    fail(E.Unauthorized);
  }
  if (system.address !== SYSTEM_PROGRAM_ADDRESS || !distinct([payer, identity, counter, system])) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  if (record.state !== S.ACTIVE) {
    fail(E.InvalidState);
  }
  const [expected, bump] = await findCounterAddress(ctx.programId, identity.address);
  if (expected !== counter.address) {
    fail(E.AddressMismatch);
  }
  const d = create(ctx, payer, counter.address, COUNTER.length, COUNTER.length);
  d.set(COUNTER.discriminator, 0);
  d.set(addressBytes(identity.address), COUNTER.identity);
  writeU64(d, COUNTER.lastNonce, (1n << 64n) - 1n);
  d[COUNTER.bump] = bump;
}

async function ownerClose(
  ctx: ModelContext,
  metas: readonly ModelMeta[],
  op: 'cancel' | 'close-revoked',
): Promise<void> {
  if (metas.length !== 3 && metas.length !== 4) {
    throw new ModelError('NotEnoughAccountKeys');
  }
  const [owner, identity, key, pre] = metas as [
    ModelMeta,
    ModelMeta,
    ModelMeta,
    ModelMeta | undefined,
  ];
  if (!distinct(metas) || !owner.writable || !identity.writable) {
    fail(E.AccountAliasing);
  }
  const record = await loadIdentity(ctx, identity);
  requireOwner(owner, record);
  if (
    op === 'cancel'
      ? record.state !== S.ENROLLING && record.state !== S.PENDING
      : record.state !== S.REVOKED
  ) {
    fail(E.InvalidState);
  }
  await loadKey(ctx, identity, record, key, false);
  const hasPre = !isZero(record.precompute);
  if (pre !== undefined && hasPre) {
    await loadPrecompute(ctx, identity, record, key, pre);
    close(ctx, pre.address, owner.address);
  } else if (pre !== undefined || hasPre) {
    fail(E.PrecomputeMismatch);
  }
  close(ctx, key.address, owner.address);
  if (op === 'cancel') {
    const d = progress(ctx, identity.address, S.EMPTY, record.generation + 1n, record.sequence);
    d.fill(0, IDENTITY.keyAccount, IDENTITY.keyAccount + 96);
  }
}
