/**
 * `RegistryClient`: validated queries, resumable enrollment, ML-DSA-authorized operations with
 * explicit outcome reconciliation, and rent recovery.
 *
 * Safety rules implemented here:
 *
 * - Cluster and program identity are checked when the client is created, and again before each
 *   signing session and before each submission batch (amendment 4). Devnet requires
 *   `expectedProgramDataSha256`; Mainnet is rejected.
 * - Every account is decoded strictly and re-derived before use; RPC addresses are not trusted.
 * - An authorizer signs at most once per operation call. An operation whose outcome is uncertain
 *   is reported as `ambiguous` and is never re-signed automatically; `resolve()` re-queries
 *   statuses. A transaction whose blockhash expired without landing is rebuilt with the same
 *   staged signature (that is a resubmission, not a new signature).
 * - Success is reported only from a confirmed, successful status of one of our own signatures;
 *   a higher identity sequence alone is reported as `consumed-externally`.
 * - Staged prefixes are resumed only when they match the intended signature byte for byte.
 * - Operations on one identity are serialized: a second concurrent call fails fast with
 *   `OPERATION_IN_PROGRESS`.
 *
 * @packageDocumentation
 */

import {
  createSolanaRpc,
  type Address,
  type Instruction,
  type Signature,
  type TransactionSigner,
} from '@solana/kit';

import type { RegistryAuthorizer } from './authorizer.js';
import { equalBytes } from './bytes.js';
import {
  COUNTER,
  DEFAULT_EXPIRY_SLOTS,
  EXPIRY_SAFETY_MARGIN_SLOTS,
  IDENTITY,
  IdentityStatus,
  KEY_ACCOUNT,
  LAMPORTS_PER_SIGNATURE,
  MAX_COMPUTE_UNITS,
  MAX_EXPIRY_SLOTS,
  MessageKind,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  PRECOMPUTE,
  STAGE,
} from './constants.js';
import { nextEnrollmentStep, planPrecomputeStep, type EnrollmentStep } from './enrollment.js';
import { RegistryError } from './errors.js';
import {
  activateInstruction,
  beginInstruction,
  cancelInstruction,
  closeRevokedInstruction,
  closeStageInstruction,
  createCounterInstruction,
  createStageInstruction,
  incrementInstruction,
  keyChunks,
  precomputeDeriveInstruction,
  precomputeFinalizeInstruction,
  precomputeGrowInstruction,
  precomputeInitInstruction,
  revokeInstruction,
  signatureFragmentInstruction,
  uploadKeyInstruction,
} from './instructions.js';
import {
  decodeCounter,
  decodeIdentity,
  decodeKeyAccount,
  decodePrecomputeHeader,
  decodeStage,
  type CounterAccount,
  type IdentityAccount,
  type KeyAccountRecord,
  type PrecomputeHeader,
  type RawAccount,
  type StageAccount,
} from './layouts.js';
import { encodeRegistryMessage } from './message.js';
import {
  assertEndpointAllowed,
  assertGenesis,
  networkIdFor,
  normalizeSha256,
  verifyProgram,
  type ProgramIdentity,
  type RegistryCluster,
} from './network.js';
import {
  findCounterAddress,
  findIdentityAddress,
  findKeyAddress,
  findPrecomputeAddress,
  findStageAddress,
  keyDigest,
} from './pda.js';
import { fromKitRpc, type Commitment, type RegistryRpc } from './rpc.js';
import { planStaging, type StagingPlan } from './staging.js';
import {
  DEFAULT_RETRY_POLICY,
  realScheduler,
  TransactionEngine,
  type BuiltTransaction,
  type RegistryEvent,
  type RetryPolicy,
  type Scheduler,
  type SendOptions,
  type SentTransaction,
  type SubmitOutcome,
} from './transactions.js';
import {
  validateCounter,
  validateIdentity,
  validateKey,
  validatePresence,
  validatePrecompute,
  validateStage,
} from './validation.js';

interface RegistryClientConfigBase {
  /** RPC endpoint URL; checked before any request (Mainnet names rejected). */
  readonly endpoint: string;
  /** Transport; defaults to `@solana/kit` `createSolanaRpc(endpoint)`. */
  readonly rpc?: RegistryRpc;
  /** Optional second RPC: genesis hash and program hash must agree with the first. */
  readonly crossCheckRpc?: RegistryRpc;
  readonly programId: Address;
  readonly commitment?: Commitment;
  readonly retry?: Partial<RetryPolicy>;
  readonly computeUnitPriceMicroLamports?: bigint;
  /** Progress events; they never contain secrets. Exceptions thrown by the handler are ignored. */
  readonly onEvent?: (event: RegistryEvent) => void;
  /** Time source (tests). */
  readonly scheduler?: Scheduler;
}

/** Devnet requires the expected ProgramData SHA-256 (type-level and at run time). */
export type RegistryClientConfig =
  | (RegistryClientConfigBase & {
      readonly cluster: 'localnet';
      readonly expectedProgramDataSha256?: string;
    })
  | (RegistryClientConfigBase & {
      readonly cluster: 'devnet';
      readonly expectedProgramDataSha256: string;
    });

export interface PreparedAuthorization {
  readonly message: Uint8Array;
  readonly owner: Address;
  readonly identity: Address;
  readonly kind: MessageKind;
  readonly generation: bigint;
  readonly nonce: bigint;
  readonly expirySlot: bigint;
  readonly preparedAtSlot: bigint;
}

/**
 * Account state read after an operation was confirmed. The read is optional: a confirmed
 * operation stays confirmed whatever happens to it.
 *
 * The identity (and, for an increment, the counter) is read in one `getMultipleAccounts`
 * request, so both accounts come from one slot (`contextSlot`). Values are reported only when
 * that slot is not before the confirmed transaction's slot and the accounts are consistent with
 * each other and with the confirmed transaction under the registry state machine
 * (`assessObservation`).
 *
 * - `observed`: a coherent snapshot at `contextSlot`, at or after the confirmed transaction.
 *   `includesLaterOperations` is true when other operations landed after ours.
 * - `stale`: the RPC context precedes the confirmed slot, the snapshot predates the confirmed
 *   transaction, or the accounts are not mutually consistent; no value is reported.
 * - `unavailable`: the read failed (`error`); no value is reported.
 */
export type PostStateObservation =
  | {
      readonly status: 'observed';
      /** Slot at which both accounts were read (not before the confirmed slot). */
      readonly contextSlot: bigint;
      readonly identityStatus: IdentityStatus;
      readonly sequence: bigint;
      /** Counter value at `contextSlot` (increments only). */
      readonly counter?: bigint;
      readonly includesLaterOperations: boolean;
    }
  | { readonly status: 'stale'; readonly reason: string }
  | { readonly status: 'unavailable'; readonly error: RegistryError };

/**
 * Checks one snapshot (identity and, for increments, counter read at the same slot) against a
 * confirmed operation consuming `nonce`, under the registry state machine of the v3 program
 * (`registry_policy::step`, the only writer of state and sequence, and `program.rs`):
 *
 * - an identity is created zeroed (sequence 0); the sequence advances only by ACTIVATE
 *   (PENDING_PROOF → ACTIVE), INCREMENT (ACTIVE → ACTIVE, counter account required) and REVOKE
 *   (ACTIVE → REVOKED, terminal), one per consumed nonce; CANCEL and the other instructions keep
 *   it. Activation therefore consumes nonce 0 and leaves sequence 1;
 * - every confirmed operation leaves the identity ACTIVE (activation, increment) or REVOKED
 *   (revocation) with `sequence = nonce + 1`; after that only increments (ACTIVE) and one final
 *   revocation (REVOKED) can follow. A REVOKED identity after a confirmed activation or increment
 *   needs at least one more advance: `sequence >= nonce + 2`;
 * - the counter can be created only while ACTIVE and is never closed; nothing advances an ACTIVE
 *   identity without it except the terminal revocation, so it is created at sequence 1 and counts
 *   every nonce from 1 on: a non-empty counter has `value === lastNonce`, and its last counted
 *   nonce is `sequence - 1` (ACTIVE) or `sequence - 2` (REVOKED).
 *
 * Returns the observation without the context slot; the caller has already checked it.
 */
export function assessObservation(
  kind: MessageKind,
  nonce: bigint,
  identity: Pick<IdentityAccount, 'status' | 'sequence'>,
  counter?: Pick<CounterAccount, 'value' | 'lastNonce'> | null,
):
  | Omit<Extract<PostStateObservation, { status: 'observed' }>, 'contextSlot'>
  | Extract<PostStateObservation, { status: 'stale' }> {
  const sequence = identity.sequence;
  if (sequence <= nonce) {
    return { status: 'stale', reason: 'the identity sequence predates the confirmed transaction' };
  }
  const active = identity.status === IdentityStatus.Active;
  if (!active && identity.status !== IdentityStatus.Revoked) {
    return { status: 'stale', reason: 'the identity is not shown as active or revoked' };
  }
  const includesLaterOperations = sequence > nonce + 1n;
  if (!active && kind !== MessageKind.Revocation && !includesLaterOperations) {
    return { status: 'stale', reason: 'a revocation needs its own sequence advance' };
  }
  if (kind === MessageKind.Revocation) {
    if (active) {
      return { status: 'stale', reason: 'the identity is not yet shown as revoked' };
    }
    if (includesLaterOperations) {
      return { status: 'stale', reason: 'no operation can follow a revocation' };
    }
  }
  let value: bigint | undefined;
  if (kind === MessageKind.CounterIncrement) {
    if (counter?.lastNonce == null || counter.lastNonce < nonce) {
      return { status: 'stale', reason: 'the counter predates the confirmed transaction' };
    }
    const expectedLastNonce = active ? sequence - 1n : sequence - 2n;
    if (counter.lastNonce !== expectedLastNonce || counter.value !== counter.lastNonce) {
      return { status: 'stale', reason: 'the identity and counter are not mutually consistent' };
    }
    value = counter.value;
  }
  return {
    status: 'observed',
    identityStatus: identity.status,
    sequence,
    ...(value === undefined ? {} : { counter: value }),
    includesLaterOperations,
  };
}

/** Outcome of an ML-DSA-authorized operation (amendment 2). */
export type OperationOutcome =
  | {
      readonly kind: 'confirmed';
      /** Our transaction, confirmed with status success. */
      readonly signature: Signature;
      readonly slot: bigint;
      /** Receipt of that transaction (size, compute units and fee when the RPC returned them). */
      readonly receipt: SentTransaction;
      /** The nonce the operation consumed; on success the program sets the sequence to nonce + 1. */
      readonly nonce: bigint;
      /** Optional state read after confirmation; never a substitute for the receipt. */
      readonly observation: PostStateObservation;
      readonly transactions: readonly SentTransaction[];
    }
  | {
      readonly kind: 'consumed-externally';
      readonly observedSequence: bigint;
      readonly ourSignatures: readonly Signature[];
      readonly transactions: readonly SentTransaction[];
    }
  | {
      readonly kind: 'ambiguous';
      readonly ourSignatures: readonly Signature[];
      readonly lastValidBlockHeight: bigint;
      readonly pending: PendingOperation;
      readonly transactions: readonly SentTransaction[];
    }
  | {
      readonly kind: 'rejected';
      readonly error: RegistryError;
      readonly transactions: readonly SentTransaction[];
    };

/** What `resolve()` needs to re-check an ambiguous operation. Contains no secret. */
export interface PendingOperation {
  readonly label: string;
  readonly owner: Address;
  readonly identity: Address;
  readonly kind: MessageKind;
  readonly nonce: bigint;
  readonly attempts: readonly {
    readonly signature: Signature;
    readonly bytes: number;
    readonly lastValidBlockHeight: bigint;
  }[];
}

export interface EnrollmentResult {
  /**
   * The identity at the end of the call. After a confirmed activation it is the identity from the
   * coherent post-confirmation snapshot, or `null` when that observation is stale or unavailable
   * (see `activation.observation`). Otherwise it is read at the end of the call, or `null` when
   * that read failed.
   */
  readonly identity: IdentityAccount | null;
  readonly transactions: readonly SentTransaction[];
  readonly resumedFrom: EnrollmentStep;
  /** Outcome of the activation, when this call submitted one. */
  readonly activation: OperationOutcome | null;
}

export interface EnrollmentPlan {
  readonly identity: Address;
  readonly keyDigest: Uint8Array;
  readonly nextStep: EnrollmentStep;
  readonly current: {
    readonly identity: IdentityAccount | null;
    readonly key: KeyAccountRecord | null;
    readonly precompute: PrecomputeHeader | null;
  };
}

export interface CostEstimate {
  readonly rentLamports: Readonly<
    Record<'identity' | 'key' | 'precompute' | 'stage' | 'counter', bigint>
  >;
  readonly baseFeeLamports: bigint;
  readonly signatures: number;
  readonly transactions: number;
  readonly recoverableLamports: bigint;
}

/** Reasons a staged authorization is no longer usable. */
type Staleness = 'ok' | 'consumed' | 'not-active' | 'expired';

export class RegistryClient {
  readonly programId: Address;
  readonly cluster: RegistryCluster;
  readonly networkId: Uint8Array;
  private readonly rpc: RegistryRpc;
  private readonly crossCheckRpc: RegistryRpc | undefined;
  /** Identity snapshots behind `observed` confirmed outcomes (used by `enroll`). */
  private readonly observedIdentities = new WeakMap<OperationOutcome, IdentityAccount>();
  private readonly commitment: Commitment;
  private readonly policy: RetryPolicy;
  private readonly scheduler: Scheduler;
  private readonly expectedSha256: string | undefined;
  private readonly computeUnitPrice: bigint | undefined;
  private readonly handler: ((event: RegistryEvent) => void) | undefined;
  private readonly busy = new Set<string>();
  private programIdentity: ProgramIdentity;

  private constructor(
    config: RegistryClientConfig,
    rpc: RegistryRpc,
    program: ProgramIdentity,
    expected: string | undefined,
  ) {
    this.programId = config.programId;
    this.cluster = config.cluster;
    this.networkId = networkIdFor(config.cluster);
    this.rpc = rpc;
    this.crossCheckRpc = config.crossCheckRpc;
    this.commitment = config.commitment ?? 'confirmed';
    this.policy = { ...DEFAULT_RETRY_POLICY, ...config.retry };
    this.scheduler = config.scheduler ?? realScheduler;
    this.expectedSha256 = expected;
    this.computeUnitPrice = config.computeUnitPriceMicroLamports;
    this.handler = config.onEvent;
    this.programIdentity = program;
  }

  /** Checks endpoint, cluster (genesis hash) and program identity, then returns a client. */
  static async create(config: RegistryClientConfig): Promise<RegistryClient> {
    const cluster = config.cluster as unknown;
    if (cluster !== 'localnet' && cluster !== 'devnet') {
      networkIdFor(cluster as RegistryCluster); // throws MAINNET_REJECTED or UNSUPPORTED_CLUSTER
    }
    assertEndpointAllowed(config.endpoint, config.cluster);
    if (
      config.cluster === 'devnet' &&
      (config.expectedProgramDataSha256 as string | undefined) === undefined
    ) {
      throw new RegistryError('PROGRAM_MISMATCH', 'devnet requires expectedProgramDataSha256');
    }
    const expected =
      config.expectedProgramDataSha256 === undefined
        ? undefined
        : normalizeSha256(config.expectedProgramDataSha256);
    const rpc = config.rpc ?? fromKitRpc(createSolanaRpc(config.endpoint));
    const commitment = config.commitment ?? 'confirmed';
    const policy = { ...DEFAULT_RETRY_POLICY, ...config.retry };
    const engine = new TransactionEngine(
      rpc,
      commitment,
      policy,
      config.scheduler ?? realScheduler,
      () => undefined,
    );
    assertGenesis(await engine.read(() => rpc.getGenesisHash()), config.cluster);
    const program = await engine.read(() =>
      verifyProgram(rpc, config.programId, expected, commitment),
    );
    const client = new RegistryClient(config, rpc, program, expected);
    await client.crossCheck();
    return client;
  }

  /** The program identity checked last (ProgramData address and SHA-256). */
  get program(): ProgramIdentity {
    return this.programIdentity;
  }

  // ---------------------------------------------------------------- infrastructure

  private emit(event: RegistryEvent): void {
    if (this.handler === undefined) {
      return;
    }
    try {
      this.handler(event);
    } catch {
      // A failing event handler never changes the workflow.
    }
  }

  private engine(signal?: AbortSignal): TransactionEngine {
    return new TransactionEngine(
      this.rpc,
      this.commitment,
      this.policy,
      this.scheduler,
      (event) => {
        this.emit(event);
      },
      signal,
    );
  }

  private async crossCheck(): Promise<void> {
    if (this.crossCheckRpc === undefined) {
      return;
    }
    const other = this.crossCheckRpc;
    const engine = this.engine();
    const genesis = assertGenesis(await engine.read(() => other.getGenesisHash()), this.cluster);
    const program = await engine.read(() =>
      verifyProgram(other, this.programId, this.expectedSha256, this.commitment),
    );
    if (
      !equalBytes(
        genesis,
        assertGenesis(await engine.read(() => this.rpc.getGenesisHash()), this.cluster),
      ) ||
      program.programDataSha256 !== this.programIdentity.programDataSha256
    ) {
      throw new RegistryError(
        'PROGRAM_MISMATCH',
        'the cross-check RPC disagrees on cluster or program',
      );
    }
  }

  /**
   * Re-checks cluster and program. Called before each signing session and before each
   * submission batch; a change aborts with `UNSUPPORTED_CLUSTER`, `MAINNET_REJECTED` or
   * `PROGRAM_MISMATCH`.
   */
  async recheck(signal?: AbortSignal): Promise<void> {
    const engine = this.engine(signal);
    engine.checkAborted();
    assertGenesis(await engine.read(() => this.rpc.getGenesisHash()), this.cluster);
    const program = await engine.read(() =>
      verifyProgram(this.rpc, this.programId, this.expectedSha256, this.commitment),
    );
    if (program.programDataSha256 !== this.programIdentity.programDataSha256) {
      throw new RegistryError(
        'PROGRAM_MISMATCH',
        'the program changed since the client was created',
      );
    }
    this.programIdentity = program;
    await this.crossCheck();
  }

  private async withLock<T>(key: string, run: () => Promise<T>): Promise<T> {
    if (this.busy.has(key)) {
      throw new RegistryError(
        'OPERATION_IN_PROGRESS',
        'another operation on this identity is in progress',
      );
    }
    this.busy.add(key);
    try {
      return await run();
    } finally {
      this.busy.delete(key);
    }
  }

  private async raw(address: Address, engine = this.engine()): Promise<RawAccount | null> {
    const account = await engine.read(() => this.rpc.getAccountInfo(address, this.commitment));
    return account === null ? null : { address, ...account };
  }

  // ---------------------------------------------------------------- queries

  async getCurrentSlot(): Promise<bigint> {
    return this.engine().read(() => this.rpc.getSlot(this.commitment));
  }

  async findIdentity(owner: Address): Promise<Address> {
    return (await findIdentityAddress(this.programId, owner))[0];
  }

  /** The owner's identity, validated, or `null` if it does not exist. */
  async getIdentity(owner: Address): Promise<IdentityAccount | null> {
    const address = await this.findIdentity(owner);
    const account = await this.raw(address);
    if (account === null) {
      return null;
    }
    const identity = decodeIdentity(account, this.programId);
    await validateIdentity(this.programId, identity, owner);
    return identity;
  }

  /** The identity's current key account, validated, or `null`. */
  async getKeyAccount(identity: IdentityAccount): Promise<KeyAccountRecord | null> {
    if (identity.keyAccount === null) {
      return null;
    }
    const account = await this.raw(identity.keyAccount);
    if (account === null) {
      validatePresence(identity, false, identity.precompute !== null);
      return null;
    }
    const key = decodeKeyAccount(account, this.programId);
    await validateKey(this.programId, identity, key);
    return key;
  }

  /** The identity's precomputation header, validated against the key, or `null`. */
  async getPrecompute(
    identity: IdentityAccount,
    key?: KeyAccountRecord | null,
  ): Promise<PrecomputeHeader | null> {
    if (identity.precompute === null) {
      return null;
    }
    const keyRecord = key ?? (await this.getKeyAccount(identity));
    const account = await this.raw(identity.precompute);
    if (account === null || keyRecord === null) {
      validatePresence(identity, keyRecord !== null, account !== null);
      return null;
    }
    const header = decodePrecomputeHeader(account, this.programId);
    await validatePrecompute(this.programId, identity, keyRecord, header);
    return header;
  }

  /** The stage of (identity, payer), validated, or `null`. */
  async getStage(identity: Address, payer: Address): Promise<StageAccount | null> {
    const [address] = await findStageAddress(this.programId, identity, payer);
    const account = await this.raw(address);
    if (account === null) {
      return null;
    }
    const stage = decodeStage(account, this.programId);
    await validateStage(this.programId, identity, payer, stage);
    return stage;
  }

  /** The identity's counter, validated, or `null`. */
  async getCounter(identity: Address): Promise<CounterAccount | null> {
    const [address] = await findCounterAddress(this.programId, identity);
    const account = await this.raw(address);
    if (account === null) {
      return null;
    }
    const counter = decodeCounter(account, this.programId);
    await validateCounter(this.programId, identity, counter);
    return counter;
  }

  /** Rent (queried from the RPC) and base fees of a first enrollment. */
  async estimateEnrollmentCost(): Promise<CostEstimate> {
    const engine = this.engine();
    const rent = async (size: number) =>
      engine.read(() => this.rpc.getMinimumBalanceForRentExemption(size));
    const rentLamports = {
      identity: await rent(IDENTITY.length),
      key: await rent(KEY_ACCOUNT.length),
      precompute: await rent(PRECOMPUTE.length),
      stage: await rent(STAGE.length),
      counter: await rent(COUNTER.length),
    };
    const signatures = 13;
    return {
      rentLamports,
      baseFeeLamports: BigInt(signatures) * LAMPORTS_PER_SIGNATURE,
      signatures,
      transactions: 11,
      recoverableLamports: rentLamports.key + rentLamports.precompute + rentLamports.stage,
    };
  }

  // ---------------------------------------------------------------- transactions

  private async run(
    engine: TransactionEngine,
    instructions: readonly Instruction[],
    feePayer: TransactionSigner,
    signers: readonly TransactionSigner[],
    options: SendOptions,
  ): Promise<{ built: BuiltTransaction; outcome: SubmitOutcome }> {
    const full: SendOptions = {
      ...options,
      ...(this.computeUnitPrice === undefined
        ? {}
        : { computeUnitPriceMicroLamports: this.computeUnitPrice }),
    };
    const built = await engine.build(instructions, feePayer, signers, full);
    if (options.simulate !== false) {
      await engine.simulate(built);
    }
    return { built, outcome: await engine.submit(built) };
  }

  /** Runs a state-idempotent step: re-planned by the caller when it fails, expires or is unknown. */
  private async step(
    engine: TransactionEngine,
    sent: SentTransaction[],
    instructions: readonly Instruction[],
    feePayer: TransactionSigner,
    signers: readonly TransactionSigner[],
    options: SendOptions,
  ): Promise<boolean> {
    const { outcome } = await this.run(engine, instructions, feePayer, signers, options);
    if (outcome.kind === 'confirmed') {
      sent.push(outcome.transaction);
      return true;
    }
    if (outcome.kind === 'failed') {
      throw outcome.error;
    }
    return false;
  }

  private single(
    instructions: readonly Instruction[],
    feePayer: TransactionSigner,
    signers: readonly TransactionSigner[],
    options: SendOptions,
    signal?: AbortSignal,
  ): Promise<SentTransaction> {
    const engine = this.engine(signal);
    return (async () => {
      await this.recheck(signal);
      for (let attempt = 0; attempt <= this.policy.maxRebuilds; attempt += 1) {
        const { outcome } = await this.run(engine, instructions, feePayer, signers, options);
        if (outcome.kind === 'confirmed') {
          return outcome.transaction;
        }
        if (outcome.kind === 'failed') {
          throw outcome.error;
        }
        if (outcome.kind === 'unknown') {
          throw new RegistryError('RETRY_EXHAUSTED', `${options.label}: outcome unknown`, {
            signature: outcome.signature,
          });
        }
      }
      throw new RegistryError(
        'BLOCKHASH_EXPIRED',
        `${options.label}: blockhash expired on every attempt`,
      );
    })();
  }

  // ---------------------------------------------------------------- enrollment

  private async snapshot(owner: Address, publicKey: Uint8Array, digest: Uint8Array) {
    const identity = await this.getIdentity(owner);
    if (identity === null || identity.status === IdentityStatus.Empty) {
      return { identity, key: null, precompute: null };
    }
    if (identity.status === IdentityStatus.Active) {
      if (identity.keyDigest === null || !equalBytes(identity.keyDigest, digest)) {
        throw new RegistryError(
          'ENROLLMENT_KEY_MISMATCH',
          'the identity is active with another key',
        );
      }
      return { identity, key: null, precompute: null };
    }
    if (identity.status === IdentityStatus.Revoked) {
      throw new RegistryError('REVOKED', 'the identity is revoked');
    }
    const key = await this.getKeyAccount(identity);
    if (key === null) {
      throw new RegistryError(
        'ACCOUNT_VALIDATION_FAILED',
        'the key account of the identity is missing',
      );
    }
    if (!equalBytes(key.publicKeyPrefix, publicKey.subarray(0, key.received))) {
      throw new RegistryError(
        'ENROLLMENT_KEY_MISMATCH',
        'the uploaded key differs from the authorizer key; cancel the enrollment',
      );
    }
    if (key.sealed && (key.digest === null || !equalBytes(key.digest, digest))) {
      throw new RegistryError(
        'ENROLLMENT_KEY_MISMATCH',
        'the sealed key differs from the authorizer key; cancel the enrollment',
      );
    }
    const precompute = await this.getPrecompute(identity, key);
    return { identity, key, precompute };
  }

  /** Remaining enrollment steps for `owner` with the authorizer's public key. */
  async planEnrollment(owner: Address, publicKey: Uint8Array): Promise<EnrollmentPlan> {
    const digest = await keyDigest(publicKey);
    const current = await this.snapshot(owner, publicKey, digest);
    return {
      identity: await this.findIdentity(owner),
      keyDigest: digest,
      nextStep: nextEnrollmentStep(current),
      current,
    };
  }

  /**
   * Enrolls (or resumes enrolling) the authorizer's key for `owner`. Idempotent: the next step
   * is derived from chain state. The authorizer signs the proof of possession at most once per
   * call.
   */
  async enroll(a: {
    owner: TransactionSigner;
    payer: TransactionSigner;
    authorizer: RegistryAuthorizer;
    expirySlots?: bigint;
    signal?: AbortSignal;
  }): Promise<EnrollmentResult> {
    const publicKey = a.authorizer.publicKey;
    if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
      throw new RegistryError(
        'INVALID_ARGUMENT',
        'the authorizer key is not an ML-DSA-65 public key',
      );
    }
    const owner = a.owner.address;
    const identityAddress = await this.findIdentity(owner);
    return this.withLock(identityAddress, async () => {
      const engine = this.engine(a.signal);
      const digest = await keyDigest(publicKey);
      const sent: SentTransaction[] = [];
      let resumedFrom: EnrollmentStep | undefined;
      let proof:
        | { message: Uint8Array; signature: Uint8Array; nonce: bigint; expirySlot: bigint }
        | undefined;
      let activation: OperationOutcome | null = null;
      await this.recheck(a.signal);
      for (let iteration = 0; iteration < 40; iteration += 1) {
        engine.checkAborted();
        const snap = await this.snapshot(owner, publicKey, digest);
        const step = nextEnrollmentStep(snap);
        resumedFrom ??= step;
        this.emit({ type: 'step', step });
        if (step === 'done') {
          const identity = snap.identity;
          if (identity === null) {
            throw new RegistryError('INVALID_STATE', 'identity missing after enrollment');
          }
          return { identity, transactions: sent, resumedFrom, activation };
        }
        const identity = snap.identity;
        const generation = identity?.generation ?? 0n;
        if (step === 'begin') {
          const [key] = await findKeyAddress(this.programId, identityAddress, generation);
          const [stage] = await findStageAddress(this.programId, identityAddress, a.payer.address);
          const instructions: Instruction[] = [
            beginInstruction({
              programId: this.programId,
              payer: a.payer.address,
              owner,
              identity: identityAddress,
              key,
            }),
          ];
          const stageExists = (await this.raw(stage, engine)) !== null;
          if (!stageExists) {
            instructions.push(
              createStageInstruction({
                programId: this.programId,
                payer: a.payer.address,
                identity: identityAddress,
                stage,
              }),
            );
          }
          await this.step(engine, sent, instructions, a.payer, [a.owner], {
            label: stageExists ? 'begin' : 'begin + create stage',
          });
          continue;
        }
        if (identity === null) {
          throw new RegistryError('INVALID_STATE', 'identity missing');
        }
        if (step === 'upload-key') {
          const key = snap.key;
          if (key === null) {
            throw new RegistryError('ACCOUNT_VALIDATION_FAILED', 'key account missing');
          }
          const offset = key.received as 0 | 976;
          const chunk = keyChunks(publicKey)[offset === 0 ? 0 : 1];
          await this.step(
            engine,
            sent,
            [
              uploadKeyInstruction({
                programId: this.programId,
                owner,
                identity: identityAddress,
                key: key.address,
                offset,
                chunk,
              }),
            ],
            a.owner,
            [],
            { label: offset === 0 ? 'upload key 1/2' : 'upload key 2/2 (seal)' },
          );
          continue;
        }
        const key = snap.key;
        if (key === null) {
          throw new RegistryError('ACCOUNT_VALIDATION_FAILED', 'key account missing');
        }
        if (step === 'precompute') {
          const plan = planPrecomputeStep(snap.precompute);
          if (plan === null) {
            continue;
          }
          const [precompute] = await findPrecomputeAddress(
            this.programId,
            identityAddress,
            key.address,
            digest,
          );
          const managed = {
            programId: this.programId,
            owner,
            identity: identityAddress,
            key: key.address,
            precompute,
          };
          const instructions: Instruction[] = [];
          if (plan.init) {
            instructions.push(precomputeInitInstruction({ ...managed, payer: a.payer.address }));
          }
          for (let g = 0; g < plan.grows; g += 1) {
            instructions.push(precomputeGrowInstruction(managed));
          }
          if (plan.derive !== null) {
            instructions.push(precomputeDeriveInstruction({ ...managed, ...plan.derive }));
          }
          if (plan.finalize) {
            instructions.push(precomputeFinalizeInstruction(managed));
          }
          const label = `precompute${plan.init ? ' init' : ''}${plan.grows > 0 ? ` grow x${String(plan.grows)}` : ''}${
            plan.derive
              ? ` derive ${String(plan.derive.start)}-${String(plan.derive.start + plan.derive.count - 1)}`
              : ''
          }${plan.finalize ? ' finalize' : ''}`;
          await this.step(
            engine,
            sent,
            instructions,
            plan.needsPayer ? a.payer : a.owner,
            plan.needsPayer ? [a.owner] : [],
            {
              label,
              computeUnitLimit: MAX_COMPUTE_UNITS,
            },
          );
          continue;
        }
        // step === 'stage-proof': sign once per call, stage, activate.
        const precompute = snap.precompute;
        if (precompute === null) {
          throw new RegistryError('ACCOUNT_VALIDATION_FAILED', 'precomputation missing');
        }
        if (proof?.nonce !== identity.sequence) {
          if (proof !== undefined) {
            throw new RegistryError(
              'STALE_AUTHORIZATION',
              'the identity sequence changed during enrollment',
            );
          }
          await this.recheck(a.signal);
          const slot = await engine.read(() => this.rpc.getSlot(this.commitment));
          const expirySlot = slot + this.expirySlots(a.expirySlots);
          const message = this.message(
            MessageKind.EnrollmentProof,
            owner,
            digest,
            identity.generation,
            identity.sequence,
            expirySlot,
          );
          const signature = await a.authorizer.sign(message);
          this.checkSignature(signature);
          proof = { message, signature, nonce: identity.sequence, expirySlot };
        }
        const staged = await this.stageSignature(engine, sent, {
          identity: identityAddress,
          payer: a.payer,
          nonce: proof.nonce,
          expirySlot: proof.expirySlot,
          signature: proof.signature,
          check: async () =>
            this.staleness(
              owner,
              proof?.nonce ?? 0n,
              proof?.expirySlot ?? 0n,
              IdentityStatus.PendingProof,
            ),
        });
        if (staged !== 'ok') {
          throw new RegistryError(
            'STALE_AUTHORIZATION',
            `enrollment proof no longer usable (${staged})`,
          );
        }
        const [stage] = await findStageAddress(this.programId, identityAddress, a.payer.address);
        activation = await this.submitOperation(engine, {
          label: 'activate (proof of possession)',
          owner,
          identity: identityAddress,
          kind: MessageKind.EnrollmentProof,
          nonce: proof.nonce,
          expirySlot: proof.expirySlot,
          requiredStatus: IdentityStatus.PendingProof,
          instruction: activateInstruction({
            programId: this.programId,
            owner,
            identity: identityAddress,
            key: key.address,
            precompute: precompute.address,
            stage,
          }),
          submitter: a.owner,
          sent,
        });
        // The activation outcome is final for this call: it is returned even if the identity
        // cannot be read now. A confirmed activation is never followed by another submission;
        // its identity is the one from the coherent post-confirmation snapshot, if any.
        const finalIdentity =
          activation.kind === 'confirmed'
            ? (this.observedIdentities.get(activation) ?? null)
            : await this.optionalIdentity(owner);
        return {
          identity: finalIdentity,
          transactions: sent,
          resumedFrom,
          activation,
        };
      }
      throw new RegistryError('RETRY_EXHAUSTED', 'enrollment did not converge');
    });
  }

  /** Abandons a pending enrollment (ENROLLING or PENDING_PROOF); rent goes to the owner. */
  async cancelEnrollment(a: {
    owner: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<SentTransaction> {
    const identity = await this.getIdentity(a.owner.address);
    if (
      identity === null ||
      (identity.status !== IdentityStatus.Enrolling &&
        identity.status !== IdentityStatus.PendingProof)
    ) {
      throw new RegistryError('INVALID_STATE', 'no pending enrollment to cancel');
    }
    const keyAddress = identity.keyAccount;
    if (keyAddress === null) {
      throw new RegistryError('ACCOUNT_VALIDATION_FAILED', 'key account missing');
    }
    await this.getKeyAccount(identity);
    if (identity.precompute !== null) {
      await this.getPrecompute(identity);
    }
    return this.withLock(identity.address, () =>
      this.single(
        [
          cancelInstruction({
            programId: this.programId,
            owner: a.owner.address,
            identity: identity.address,
            key: keyAddress,
            ...(identity.precompute === null ? {} : { precompute: identity.precompute }),
          }),
        ],
        a.owner,
        [],
        { label: 'cancel enrollment' },
        a.signal,
      ),
    );
  }

  // ---------------------------------------------------------------- authorizations

  private expirySlots(requested: bigint | undefined): bigint {
    const value = requested ?? DEFAULT_EXPIRY_SLOTS;
    if (value <= EXPIRY_SAFETY_MARGIN_SLOTS * 2n || value > MAX_EXPIRY_SLOTS) {
      throw new RegistryError('INVALID_ARGUMENT', 'expirySlots outside the supported range');
    }
    return value;
  }

  private message(
    kind: MessageKind,
    owner: Address,
    digest: Uint8Array,
    generation: bigint,
    nonce: bigint,
    expirySlot: bigint,
  ) {
    return encodeRegistryMessage({
      kind,
      networkId: this.networkId,
      programId: this.programId,
      owner,
      keyDigest: digest,
      generation,
      nonce,
      expirySlot,
    });
  }

  private checkSignature(signature: Uint8Array): void {
    if (!(signature instanceof Uint8Array) || signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
      throw new RegistryError(
        'AUTHORIZER_REFUSED',
        'the authorizer returned a malformed signature',
      );
    }
  }

  /**
   * Reads the identity and slot and builds the message for the next authorization. The message
   * is what the authorizer signs; nothing is sent.
   */
  async prepareAuthorization(a: {
    owner: Address;
    kind: typeof MessageKind.CounterIncrement | typeof MessageKind.Revocation;
    expirySlots?: bigint;
  }): Promise<PreparedAuthorization> {
    const kind = a.kind as number; // run-time check for JavaScript callers
    if (kind !== MessageKind.CounterIncrement && kind !== MessageKind.Revocation) {
      throw new RegistryError('INVALID_ARGUMENT', 'only increments and revocations are prepared');
    }
    const identity = await this.getIdentity(a.owner);
    if (identity === null) {
      throw new RegistryError('NOT_ACTIVE', 'the owner has no identity');
    }
    if (identity.status === IdentityStatus.Revoked) {
      throw new RegistryError('REVOKED', 'the identity is revoked');
    }
    if (identity.status !== IdentityStatus.Active || identity.keyDigest === null) {
      throw new RegistryError('NOT_ACTIVE', 'the identity is not active');
    }
    const slot = await this.getCurrentSlot();
    const expirySlot = slot + this.expirySlots(a.expirySlots);
    return {
      message: this.message(
        a.kind,
        a.owner,
        identity.keyDigest,
        identity.generation,
        identity.sequence,
        expirySlot,
      ),
      owner: a.owner,
      identity: identity.address,
      kind: a.kind,
      generation: identity.generation,
      nonce: identity.sequence,
      expirySlot,
      preparedAtSlot: slot,
    };
  }

  private async staleness(
    owner: Address,
    nonce: bigint,
    expirySlot: bigint,
    status: IdentityStatus,
  ): Promise<Staleness> {
    const identity = await this.getIdentity(owner);
    if (identity === null) {
      return 'not-active';
    }
    if (identity.sequence > nonce) {
      return 'consumed';
    }
    if (identity.status !== status || identity.sequence !== nonce) {
      return 'not-active';
    }
    const slot = await this.getCurrentSlot();
    return slot + EXPIRY_SAFETY_MARGIN_SLOTS > expirySlot ? 'expired' : 'ok';
  }

  /** Uploads the signature into the (identity, payer) stage, resuming only a matching prefix. */
  private async stageSignature(
    engine: TransactionEngine,
    sent: SentTransaction[],
    a: {
      identity: Address;
      payer: TransactionSigner;
      nonce: bigint;
      expirySlot: bigint;
      signature: Uint8Array;
      check: () => Promise<Staleness>;
    },
  ): Promise<Staleness> {
    const [stageAddress] = await findStageAddress(this.programId, a.identity, a.payer.address);
    for (let round = 0; round < 12; round += 1) {
      engine.checkAborted();
      const freshness = await a.check();
      if (freshness !== 'ok') {
        return freshness;
      }
      const stage = await this.getStage(a.identity, a.payer.address);
      const slot = await this.getCurrentSlot();
      const plan: StagingPlan = planStaging(stage, a, slot);
      if (plan.decision === 'complete') {
        return 'ok';
      }
      if (plan.decision === 'create-stage') {
        await this.step(
          engine,
          sent,
          [
            createStageInstruction({
              programId: this.programId,
              payer: a.payer.address,
              identity: a.identity,
              stage: stageAddress,
            }),
          ],
          a.payer,
          [],
          { label: 'create stage' },
        );
        continue;
      }
      engine.checkAborted();
      await this.recheck();
      let progressed = true;
      for (const offset of plan.fragments) {
        const ix = signatureFragmentInstruction({
          programId: this.programId,
          payer: a.payer.address,
          identity: a.identity,
          stage: stageAddress,
          nonce: a.nonce,
          expirySlot: a.expirySlot,
          signature: a.signature,
          offset,
        });
        const index = [0, 943, 1886, 2829].indexOf(offset) + 1;
        try {
          if (
            !(await this.step(engine, sent, [ix], a.payer, [], {
              label: `stage fragment ${String(index)}/4`,
            }))
          ) {
            progressed = false;
            break;
          }
        } catch (error) {
          if (
            error instanceof RegistryError &&
            (error.code === 'INVALID_UPLOAD' || error.code === 'EXPIRED')
          ) {
            progressed = false; // re-plan from the stage header (duplicate or stale fragment)
            break;
          }
          throw error;
        }
      }
      if (progressed) {
        continue; // verify completion on the next round
      }
    }
    throw new RegistryError('RETRY_EXHAUSTED', 'staging did not converge');
  }

  /**
   * Stages a prepared authorization signed elsewhere (resumable). Returns the transactions sent.
   * Throws `STALE_AUTHORIZATION` if the nonce was consumed, the identity is not active or the
   * authorization is about to expire.
   */
  async stageAuthorization(a: {
    prepared: PreparedAuthorization;
    signature: Uint8Array;
    payer: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<readonly SentTransaction[]> {
    this.checkSignature(a.signature);
    const engine = this.engine(a.signal);
    const sent: SentTransaction[] = [];
    await this.recheck(a.signal);
    const result = await this.stageSignature(engine, sent, {
      identity: a.prepared.identity,
      payer: a.payer,
      nonce: a.prepared.nonce,
      expirySlot: a.prepared.expirySlot,
      signature: a.signature,
      check: () =>
        this.staleness(
          a.prepared.owner,
          a.prepared.nonce,
          a.prepared.expirySlot,
          IdentityStatus.Active,
        ),
    });
    if (result !== 'ok') {
      throw new RegistryError('STALE_AUTHORIZATION', `authorization no longer usable (${result})`);
    }
    return sent;
  }

  /** Creates the identity's demonstration counter (ACTIVE identities only). */
  async createCounter(a: {
    owner: Address;
    payer: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<SentTransaction> {
    const identity = await this.getIdentity(a.owner);
    if (identity?.status !== IdentityStatus.Active) {
      throw new RegistryError('NOT_ACTIVE', 'the identity is not active');
    }
    if ((await this.getCounter(identity.address)) !== null) {
      throw new RegistryError('INVALID_STATE', 'the counter already exists');
    }
    const [counter] = await findCounterAddress(this.programId, identity.address);
    return this.single(
      [
        createCounterInstruction({
          programId: this.programId,
          payer: a.payer.address,
          identity: identity.address,
          counter,
        }),
      ],
      a.payer,
      [],
      { label: 'create counter' },
      a.signal,
    );
  }

  /** Signs (once), stages and submits a counter increment. */
  increment(a: {
    owner: Address;
    submitter: TransactionSigner;
    authorizer: RegistryAuthorizer;
    expirySlots?: bigint;
    signal?: AbortSignal;
  }): Promise<OperationOutcome> {
    return this.authorized(MessageKind.CounterIncrement, a);
  }

  /** Signs (once), stages and submits a revocation. */
  revoke(a: {
    owner: Address;
    submitter: TransactionSigner;
    authorizer: RegistryAuthorizer;
    expirySlots?: bigint;
    signal?: AbortSignal;
  }): Promise<OperationOutcome> {
    return this.authorized(MessageKind.Revocation, a);
  }

  private async authorized(
    kind: typeof MessageKind.CounterIncrement | typeof MessageKind.Revocation,
    a: {
      owner: Address;
      submitter: TransactionSigner;
      authorizer: RegistryAuthorizer;
      expirySlots?: bigint;
      signal?: AbortSignal;
    },
  ): Promise<OperationOutcome> {
    const identityAddress = await this.findIdentity(a.owner);
    return this.withLock(identityAddress, async () => {
      await this.recheck(a.signal);
      const prepared = await this.prepareAuthorization({
        owner: a.owner,
        kind,
        ...(a.expirySlots === undefined ? {} : { expirySlots: a.expirySlots }),
      });
      const enrolled = (await this.getIdentity(a.owner))?.keyDigest ?? null;
      if (enrolled === null || !equalBytes(enrolled, await keyDigest(a.authorizer.publicKey))) {
        throw new RegistryError(
          'ENROLLMENT_KEY_MISMATCH',
          'the authorizer key is not the enrolled key',
        );
      }
      if (
        kind === MessageKind.CounterIncrement &&
        (await this.getCounter(identityAddress)) === null
      ) {
        throw new RegistryError('INVALID_COUNTER', 'the counter does not exist; create it first');
      }
      const signature = await a.authorizer.sign(prepared.message);
      this.checkSignature(signature);
      return this.submitPrepared({
        prepared,
        signature,
        submitter: a.submitter,
        ...(a.signal === undefined ? {} : { signal: a.signal }),
      });
    });
  }

  /**
   * Stages and submits an authorization that was prepared and signed already. Never signs.
   * Usable to finish an operation whose signature the caller kept.
   */
  async submitPrepared(a: {
    prepared: PreparedAuthorization;
    signature: Uint8Array;
    submitter: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<OperationOutcome> {
    const sent: SentTransaction[] = [];
    const engine = this.engine(a.signal);
    const { prepared } = a;
    try {
      this.checkSignature(a.signature);
      await this.recheck(a.signal);
      const staged = await this.stageSignature(engine, sent, {
        identity: prepared.identity,
        payer: a.submitter,
        nonce: prepared.nonce,
        expirySlot: prepared.expirySlot,
        signature: a.signature,
        check: () =>
          this.staleness(
            prepared.owner,
            prepared.nonce,
            prepared.expirySlot,
            IdentityStatus.Active,
          ),
      });
      if (staged === 'consumed') {
        const identity = await this.getIdentity(prepared.owner);
        return {
          kind: 'consumed-externally',
          observedSequence: identity?.sequence ?? prepared.nonce,
          ourSignatures: [],
          transactions: sent,
        };
      }
      if (staged !== 'ok') {
        return {
          kind: 'rejected',
          error: new RegistryError(
            'STALE_AUTHORIZATION',
            `authorization no longer usable (${staged})`,
          ),
          transactions: sent,
        };
      }
      const identity = await this.getIdentity(prepared.owner);
      if (identity?.keyAccount == null || identity.precompute === null) {
        return {
          kind: 'rejected',
          error: new RegistryError('NOT_ACTIVE', 'the identity is not active'),
          transactions: sent,
        };
      }
      const [stage] = await findStageAddress(
        this.programId,
        prepared.identity,
        a.submitter.address,
      );
      const accounts = {
        programId: this.programId,
        submitter: a.submitter.address,
        identity: prepared.identity,
        key: identity.keyAccount,
        precompute: identity.precompute,
        stage,
      };
      const instruction =
        prepared.kind === MessageKind.CounterIncrement
          ? incrementInstruction({
              ...accounts,
              counter: (await findCounterAddress(this.programId, prepared.identity))[0],
            })
          : revokeInstruction(accounts);
      return await this.submitOperation(engine, {
        label: prepared.kind === MessageKind.CounterIncrement ? 'increment' : 'revoke',
        owner: prepared.owner,
        identity: prepared.identity,
        kind: prepared.kind,
        nonce: prepared.nonce,
        expirySlot: prepared.expirySlot,
        requiredStatus: IdentityStatus.Active,
        instruction,
        submitter: a.submitter,
        sent,
      });
    } catch (error) {
      if (error instanceof RegistryError) {
        return { kind: 'rejected', error, transactions: sent };
      }
      throw error;
    }
  }

  /** Submits the ML-DSA-verified operation; rebuilds only after a definite blockhash expiry. */
  private async submitOperation(
    engine: TransactionEngine,
    a: {
      label: string;
      owner: Address;
      identity: Address;
      kind: MessageKind;
      nonce: bigint;
      expirySlot: bigint;
      requiredStatus: IdentityStatus;
      instruction: Instruction;
      submitter: TransactionSigner;
      sent: SentTransaction[];
    },
  ): Promise<OperationOutcome> {
    const attempts: { signature: Signature; bytes: number; lastValidBlockHeight: bigint }[] = [];
    const pending = (): PendingOperation => ({
      label: a.label,
      owner: a.owner,
      identity: a.identity,
      kind: a.kind,
      nonce: a.nonce,
      attempts: [...attempts],
    });
    try {
      return await this.submitAttempts(engine, a, attempts, pending);
    } catch (error) {
      if (error instanceof RegistryError && attempts.length > 0) {
        // A transaction was already sent: an error afterwards (for example an unavailable RPC)
        // must not turn the operation into a rejection. resolve() settles it later.
        return this.ambiguous(pending(), a.sent);
      }
      throw error;
    }
  }

  private async submitAttempts(
    engine: TransactionEngine,
    a: {
      label: string;
      owner: Address;
      kind: MessageKind;
      nonce: bigint;
      expirySlot: bigint;
      requiredStatus: IdentityStatus;
      instruction: Instruction;
      submitter: TransactionSigner;
      sent: SentTransaction[];
    },
    attempts: { signature: Signature; bytes: number; lastValidBlockHeight: bigint }[],
    pending: () => PendingOperation,
  ): Promise<OperationOutcome> {
    let lastError: RegistryError | undefined;
    for (let rebuild = 0; rebuild <= this.policy.maxRebuilds; rebuild += 1) {
      const freshness = await this.staleness(a.owner, a.nonce, a.expirySlot, a.requiredStatus);
      if (freshness === 'consumed') {
        return this.reconcile(pending(), a.sent);
      }
      if (freshness !== 'ok') {
        if (attempts.length > 0) {
          return this.reconcile(pending(), a.sent);
        }
        return {
          kind: 'rejected',
          error: new RegistryError(
            'STALE_AUTHORIZATION',
            `authorization no longer usable (${freshness})`,
          ),
          transactions: a.sent,
        };
      }
      await this.recheck();
      const options: SendOptions = { label: a.label, computeUnitLimit: MAX_COMPUTE_UNITS };
      const built = await engine.build([a.instruction], a.submitter, [], {
        ...options,
        ...(this.computeUnitPrice === undefined
          ? {}
          : { computeUnitPriceMicroLamports: this.computeUnitPrice }),
      });
      try {
        await engine.simulate(built);
      } catch (error) {
        if (error instanceof RegistryError && error.simulated === true) {
          if (attempts.length > 0) {
            return this.reconcile(pending(), a.sent);
          }
          const identity = await this.getIdentity(a.owner);
          if (identity !== null && identity.sequence > a.nonce) {
            return {
              kind: 'consumed-externally',
              observedSequence: identity.sequence,
              ourSignatures: [],
              transactions: a.sent,
            };
          }
          return { kind: 'rejected', error, transactions: a.sent };
        }
        throw error;
      }
      attempts.push({
        signature: built.signature,
        bytes: built.bytes,
        lastValidBlockHeight: built.lastValidBlockHeight,
      });
      const outcome = await engine.submit(built);
      if (outcome.kind === 'confirmed') {
        a.sent.push(outcome.transaction);
        return this.confirmed(pending(), outcome.transaction, a.sent);
      }
      if (outcome.kind === 'failed') {
        lastError = outcome.error;
        return this.reconcile(pending(), a.sent, lastError);
      }
      if (outcome.kind === 'unknown') {
        return this.ambiguous(pending(), a.sent);
      }
      // expired: it can no longer land; loop to rebuild with the same staged signature.
    }
    return this.reconcile(
      pending(),
      a.sent,
      new RegistryError('BLOCKHASH_EXPIRED', `${a.label}: blockhash expired on every attempt`),
    );
  }

  private ambiguous(op: PendingOperation, sent: readonly SentTransaction[]): OperationOutcome {
    const heights = op.attempts.map((x) => x.lastValidBlockHeight);
    return {
      kind: 'ambiguous',
      ourSignatures: op.attempts.map((x) => x.signature),
      lastValidBlockHeight: heights.reduce((max, h) => (h > max ? h : max), 0n),
      pending: op,
      transactions: sent,
    };
  }

  /** The identity, or `null` when it is absent or cannot be read now (never throws). */
  private async optionalIdentity(owner: Address): Promise<IdentityAccount | null> {
    try {
      return await this.getIdentity(owner);
    } catch {
      return null;
    }
  }

  /**
   * Builds the confirmed outcome from our transaction's receipt. The state read that follows is
   * optional and never changes the outcome; stale or failed reads report no value.
   */
  private async confirmed(
    op: PendingOperation,
    tx: SentTransaction,
    sent: readonly SentTransaction[],
  ): Promise<OperationOutcome> {
    const { observation, identity } = await this.observeAfterConfirmation(op, tx.slot);
    const outcome: OperationOutcome = {
      kind: 'confirmed',
      signature: tx.signature,
      slot: tx.slot,
      receipt: tx,
      nonce: op.nonce,
      observation,
      transactions: sent,
    };
    if (identity !== null) {
      this.observedIdentities.set(outcome, identity);
    }
    return outcome;
  }

  /**
   * Reads the identity (and the counter for an increment) in one request at one slot and reports
   * it only when coherent with the confirmed transaction at `confirmedSlot`. Never throws. The
   * identity is returned only with an `observed` result.
   */
  private async observeAfterConfirmation(
    op: PendingOperation,
    confirmedSlot: bigint,
  ): Promise<{ observation: PostStateObservation; identity: IdentityAccount | null }> {
    const stale = (reason: string) => ({
      observation: { status: 'stale', reason } as const,
      identity: null,
    });
    try {
      const addresses: Address[] = [op.identity];
      if (op.kind === MessageKind.CounterIncrement) {
        addresses.push((await findCounterAddress(this.programId, op.identity))[0]);
      }
      const read = await this.engine().read(() =>
        this.rpc.getMultipleAccounts(addresses, this.commitment),
      );
      if (read.accounts.length !== addresses.length) {
        throw new RegistryError('RPC_UNAVAILABLE', 'getMultipleAccounts returned a wrong count');
      }
      if (read.contextSlot < confirmedSlot) {
        return stale('the RPC context slot precedes the confirmed transaction');
      }
      const [identityRaw, counterRaw] = read.accounts;
      if (identityRaw == null) {
        return stale('the identity was not found');
      }
      const identity = decodeIdentity({ address: op.identity, ...identityRaw }, this.programId);
      await validateIdentity(this.programId, identity, op.owner);
      let counter: CounterAccount | null = null;
      if (counterRaw != null && addresses[1] !== undefined) {
        counter = decodeCounter({ address: addresses[1], ...counterRaw }, this.programId);
        await validateCounter(this.programId, op.identity, counter);
      }
      const assessed = assessObservation(op.kind, op.nonce, identity, counter);
      if (assessed.status === 'stale') {
        return { observation: assessed, identity: null };
      }
      return { observation: { ...assessed, contextSlot: read.contextSlot }, identity };
    } catch (error) {
      return {
        observation: {
          status: 'unavailable',
          error:
            error instanceof RegistryError
              ? error
              : new RegistryError('RPC_UNAVAILABLE', 'state read failed', {
                  detail: String(error),
                }),
        },
        identity: null,
      };
    }
  }

  /**
   * Classifies an operation from the statuses of all our signatures and the identity sequence.
   * Never infers success from the sequence alone.
   */
  private async reconcile(
    op: PendingOperation,
    sent: SentTransaction[],
    lastError?: RegistryError,
  ): Promise<OperationOutcome> {
    const engine = this.engine();
    let undecided: bigint | undefined;
    let failure: RegistryError | undefined = lastError;
    for (const attempt of op.attempts) {
      const outcome = await engine.recheck(
        { label: op.label, signature: attempt.signature, bytes: attempt.bytes },
        attempt.lastValidBlockHeight,
      );
      if (outcome.kind === 'confirmed') {
        if (!sent.some((t) => t.signature === outcome.transaction.signature)) {
          sent.push(outcome.transaction);
        }
        return this.confirmed(op, outcome.transaction, sent);
      }
      if (outcome.kind === 'unknown') {
        undecided =
          undecided === undefined || attempt.lastValidBlockHeight > undecided
            ? attempt.lastValidBlockHeight
            : undecided;
      }
      if (outcome.kind === 'failed') {
        failure = outcome.error;
      }
    }
    const signatures = op.attempts.map((x) => x.signature);
    if (undecided !== undefined) {
      return {
        kind: 'ambiguous',
        ourSignatures: signatures,
        lastValidBlockHeight: undecided,
        pending: op,
        transactions: sent,
      };
    }
    // None of our attempts succeeded and none can still land. Whether the nonce was consumed
    // needs the identity; if it cannot be read, the RPC cannot tell yet: ambiguous.
    let identity: IdentityAccount | null;
    try {
      identity = await this.getIdentity(op.owner);
    } catch {
      return this.ambiguous(op, sent);
    }
    if (identity !== null && identity.sequence > op.nonce) {
      return {
        kind: 'consumed-externally',
        observedSequence: identity.sequence,
        ourSignatures: signatures,
        transactions: sent,
      };
    }
    return {
      kind: 'rejected',
      error:
        failure ??
        new RegistryError(
          'BLOCKHASH_EXPIRED',
          `${op.label}: no attempt landed; the staged authorization may be resubmitted with submitPrepared before it expires`,
        ),
      transactions: sent,
    };
  }

  /**
   * Re-queries an ambiguous outcome until it is no longer ambiguous or `maxRounds` is reached.
   * Never signs or sends. A successful status of one of our signatures yields `confirmed` even if
   * account reads fail afterwards; an unreadable RPC leaves the outcome `ambiguous`.
   */
  async resolve(outcome: OperationOutcome, maxRounds = 20): Promise<OperationOutcome> {
    let current = outcome;
    for (let round = 0; round < maxRounds && current.kind === 'ambiguous'; round += 1) {
      if (round > 0) {
        await this.scheduler.sleep(this.policy.pollIntervalMs);
      }
      current = await this.reconcile(current.pending, [...current.transactions]);
    }
    return current;
  }

  // ---------------------------------------------------------------- rent recovery

  /** Closes the (identity, payer) stage; rent goes to the payer. */
  async closeStage(a: {
    identity: Address;
    payer: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<SentTransaction> {
    const stage = await this.getStage(a.identity, a.payer.address);
    if (stage === null) {
      throw new RegistryError('INVALID_STAGE', 'no stage for this identity and payer');
    }
    return this.single(
      [
        closeStageInstruction({
          programId: this.programId,
          payer: a.payer.address,
          stage: stage.address,
        }),
      ],
      a.payer,
      [],
      { label: 'close stage' },
      a.signal,
    );
  }

  /** After revocation: closes the key and precomputation accounts; rent goes to the owner. */
  async closeRevoked(a: {
    owner: TransactionSigner;
    signal?: AbortSignal;
  }): Promise<SentTransaction> {
    const identity = await this.getIdentity(a.owner.address);
    if (identity?.status !== IdentityStatus.Revoked) {
      throw new RegistryError('INVALID_STATE', 'the identity is not revoked');
    }
    const key = await this.getKeyAccount(identity);
    const precompute = identity.precompute;
    if (key === null || precompute === null) {
      throw new RegistryError('INVALID_STATE', 'key material already closed');
    }
    await this.getPrecompute(identity, key);
    return this.withLock(identity.address, () =>
      this.single(
        [
          closeRevokedInstruction({
            programId: this.programId,
            owner: a.owner.address,
            identity: identity.address,
            key: key.address,
            precompute,
          }),
        ],
        a.owner,
        [],
        { label: 'close revoked key material' },
        a.signal,
      ),
    );
  }
}
