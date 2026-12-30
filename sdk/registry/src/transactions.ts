/**
 * Legacy transaction construction, size and compute checks, simulation, sending with
 * rebroadcast, and confirmation.
 *
 * A transaction is signed once (its signature is known before sending), simulated, sent with
 * `maxRetries: 0`, rebroadcast at a fixed interval and polled until it is confirmed, fails, its
 * blockhash expires, or the polling budget runs out. The outcome is explicit
 * (`confirmed`, `failed`, `expired`, `unknown`): nothing here re-signs or rebuilds a transaction;
 * the workflow code decides that from chain state.
 *
 * @packageDocumentation
 */

import {
  addSignersToTransactionMessage,
  appendTransactionMessageInstructions,
  compileTransaction,
  createTransactionMessage,
  getBase64EncodedWireTransaction,
  getSignatureFromTransaction,
  getTransactionEncoder,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  type Base64EncodedWireTransaction,
  type Blockhash,
  type Instruction,
  type Signature,
  type TransactionSigner,
} from '@solana/kit';

import { MAX_COMPUTE_UNITS, MAX_LEGACY_TRANSACTION_BYTES } from './constants.js';
import { decodeTransactionError, RegistryError } from './errors.js';
import { setComputeUnitLimitInstruction, setComputeUnitPriceInstruction } from './instructions.js';
import { redactLogs } from './redact.js';
import { RpcFailure, type Commitment, type RegistryRpc, type RpcSignatureStatus } from './rpc.js';

export interface RetryPolicy {
  /** Read attempts for transient RPC failures (HTTP 429, 5xx, transport). */
  readonly rpcAttempts: number;
  /** Initial backoff between read attempts (doubled each time). */
  readonly backoffMs: number;
  /** Interval between status polls. */
  readonly pollIntervalMs: number;
  /** Interval between rebroadcasts of an unconfirmed transaction. */
  readonly rebroadcastIntervalMs: number;
  /** Maximum rebroadcasts of one signed transaction. */
  readonly maxRebroadcasts: number;
  /** Maximum status polls of one signed transaction before the outcome is `unknown`. */
  readonly maxPolls: number;
  /** Maximum rebuilds of one workflow step after a blockhash expired. */
  readonly maxRebuilds: number;
}

export const DEFAULT_RETRY_POLICY: RetryPolicy = Object.freeze({
  rpcAttempts: 4,
  backoffMs: 250,
  pollIntervalMs: 500,
  rebroadcastIntervalMs: 2000,
  maxRebroadcasts: 30,
  maxPolls: 240,
  maxRebuilds: 3,
});

/** Time source; replaced in tests. */
export interface Scheduler {
  sleep(ms: number): Promise<void>;
}

export const realScheduler: Scheduler = {
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Progress events. They carry labels, addresses, signatures and numbers only. */
export type RegistryEvent =
  | {
      readonly type: 'transaction-sent';
      readonly label: string;
      readonly signature: Signature;
      readonly bytes: number;
    }
  | {
      readonly type: 'transaction-rebroadcast';
      readonly label: string;
      readonly signature: Signature;
    }
  | {
      readonly type: 'transaction-confirmed';
      readonly label: string;
      readonly signature: Signature;
      readonly slot: bigint;
      readonly computeUnits: bigint | null;
    }
  | {
      readonly type: 'transaction-failed';
      readonly label: string;
      readonly signature: Signature;
      readonly code: string;
    }
  | { readonly type: 'transaction-expired'; readonly label: string; readonly signature: Signature }
  | { readonly type: 'rpc-retry'; readonly attempt: number }
  | { readonly type: 'step'; readonly step: string };

export interface SendOptions {
  readonly label: string;
  /** Compute-unit limit; set for verification and precomputation steps. */
  readonly computeUnitLimit?: number;
  readonly computeUnitPriceMicroLamports?: bigint;
  /** Simulate before sending (default true). Simulation is advisory. */
  readonly simulate?: boolean;
}

export interface SentTransaction {
  readonly label: string;
  readonly signature: Signature;
  readonly slot: bigint;
  readonly bytes: number;
  readonly computeUnits: bigint | null;
  readonly feeLamports: bigint | null;
  readonly logs: readonly string[];
}

export interface BuiltTransaction {
  readonly label: string;
  readonly signature: Signature;
  readonly wire: Base64EncodedWireTransaction;
  readonly bytes: number;
  readonly lastValidBlockHeight: bigint;
  readonly computeUnitLimit: number | undefined;
}

export type SubmitOutcome =
  | { readonly kind: 'confirmed'; readonly transaction: SentTransaction }
  | {
      readonly kind: 'failed';
      readonly signature: Signature;
      readonly slot: bigint;
      readonly error: RegistryError;
    }
  /** The blockhash expired and the signature was not found: it can no longer land. */
  | { readonly kind: 'expired'; readonly signature: Signature }
  /** The RPC could not tell before the polling budget ran out; the transaction may still land. */
  | {
      readonly kind: 'unknown';
      readonly signature: Signature;
      readonly lastValidBlockHeight: bigint;
    };

export class TransactionEngine {
  constructor(
    private readonly rpc: RegistryRpc,
    private readonly commitment: Commitment,
    private readonly policy: RetryPolicy,
    private readonly scheduler: Scheduler,
    private readonly emit: (event: RegistryEvent) => void,
    private readonly signal?: AbortSignal,
  ) {}

  checkAborted(): void {
    if (this.signal?.aborted === true) {
      throw new RegistryError('ABORTED', 'the operation was aborted');
    }
  }

  /** Runs a read with bounded retries for transient failures. */
  async read<T>(request: () => Promise<T>): Promise<T> {
    let delay = this.policy.backoffMs;
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await request();
      } catch (error) {
        const failure = error instanceof RpcFailure ? error : undefined;
        if (failure === undefined) {
          throw error;
        }
        if (!failure.transient || attempt >= this.policy.rpcAttempts) {
          throw new RegistryError('RPC_UNAVAILABLE', 'RPC request failed', {
            detail: failure.message,
          });
        }
        this.emit({ type: 'rpc-retry', attempt });
        await this.scheduler.sleep(delay);
        delay *= 2;
      }
    }
  }

  async build(
    instructions: readonly Instruction[],
    feePayer: TransactionSigner,
    signers: readonly TransactionSigner[],
    options: SendOptions,
  ): Promise<BuiltTransaction> {
    this.checkAborted();
    if (options.computeUnitLimit !== undefined && options.computeUnitLimit > MAX_COMPUTE_UNITS) {
      throw new RegistryError('COMPUTE_LIMIT', `${options.label}: limit above 1,400,000 CU`);
    }
    const { blockhash, lastValidBlockHeight } = await this.read(() =>
      this.rpc.getLatestBlockhash(this.commitment),
    );
    const unique = new Map<string, TransactionSigner>();
    for (const signer of [feePayer, ...signers]) {
      unique.set(signer.address, signer);
    }
    const compose = (withPrice: boolean) => {
      // The compute-unit limit instruction comes first, then the optional price.
      const prefix: Instruction[] = [];
      if (options.computeUnitLimit !== undefined) {
        prefix.push(setComputeUnitLimitInstruction(options.computeUnitLimit));
      }
      if (withPrice && options.computeUnitPriceMicroLamports !== undefined) {
        prefix.push(setComputeUnitPriceInstruction(options.computeUnitPriceMicroLamports));
      }
      return pipe(
        createTransactionMessage({ version: 'legacy' }),
        (m) => setTransactionMessageFeePayerSigner(feePayer, m),
        (m) =>
          setTransactionMessageLifetimeUsingBlockhash(
            { blockhash: blockhash as Blockhash, lastValidBlockHeight },
            m,
          ),
        (m) => appendTransactionMessageInstructions([...prefix, ...instructions], m),
        (m) => addSignersToTransactionMessage([...unique.values()], m),
      );
    };
    const unsignedSize = (m: ReturnType<typeof compose>) =>
      getTransactionEncoder().encode(compileTransaction(m)).length;
    const wantsPrice =
      options.computeUnitPriceMicroLamports !== undefined &&
      options.computeUnitPriceMicroLamports > 0n;
    let message = compose(wantsPrice);
    if (wantsPrice && unsignedSize(message) > MAX_LEGACY_TRANSACTION_BYTES) {
      // Key chunks and signature fragments fill a legacy transaction; they go without a price.
      message = compose(false);
    }
    const unsignedBytes = unsignedSize(message);
    if (unsignedBytes > MAX_LEGACY_TRANSACTION_BYTES) {
      throw new RegistryError(
        'TRANSACTION_TOO_LARGE',
        `${options.label}: ${String(unsignedBytes)} bytes exceeds the 1,232-byte legacy limit`,
      );
    }
    const signed = await signTransactionMessageWithSigners(message);
    const bytes = getTransactionEncoder().encode(signed).length;
    if (bytes > MAX_LEGACY_TRANSACTION_BYTES) {
      throw new RegistryError(
        'TRANSACTION_TOO_LARGE',
        `${options.label}: ${String(bytes)} bytes exceeds the 1,232-byte legacy limit`,
      );
    }
    return {
      label: options.label,
      signature: getSignatureFromTransaction(signed),
      wire: getBase64EncodedWireTransaction(signed),
      bytes,
      lastValidBlockHeight,
      computeUnitLimit: options.computeUnitLimit,
    };
  }

  /** Simulates; throws the decoded program error (with `simulated: true`) on failure. */
  async simulate(tx: BuiltTransaction): Promise<bigint | null> {
    const result = await this.read(() => this.rpc.simulateTransaction(tx.wire, this.commitment));
    if (result.err !== null && result.err !== undefined) {
      const decoded = decodeTransactionError(result.err);
      throw new RegistryError(
        decoded.code,
        `${tx.label}: simulation failed: ${decoded.description}`,
        {
          ...(decoded.programErrorCode === undefined
            ? {}
            : { programErrorCode: decoded.programErrorCode }),
          ...(decoded.instructionIndex === undefined
            ? {}
            : { instructionIndex: decoded.instructionIndex }),
          logs: result.logs ?? [],
          simulated: true,
        },
      );
    }
    const limit = BigInt(tx.computeUnitLimit ?? 200_000);
    if (result.unitsConsumed !== null && result.unitsConsumed > limit) {
      throw new RegistryError('COMPUTE_LIMIT', `${tx.label}: simulation used more than the limit`, {
        simulated: true,
      });
    }
    return result.unitsConsumed;
  }

  private satisfies(status: RpcSignatureStatus): boolean {
    return this.commitment === 'finalized'
      ? status.confirmationStatus === 'finalized'
      : status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized';
  }

  private async statusOf(signature: Signature): Promise<RpcSignatureStatus | null | undefined> {
    try {
      const [status] = await this.read(() => this.rpc.getSignatureStatuses([signature]));
      return status ?? null;
    } catch (error) {
      if (error instanceof RegistryError && error.code === 'RPC_UNAVAILABLE') {
        return undefined; // unknown, not absent
      }
      throw error;
    }
  }

  /** Resolves a status that satisfies the commitment into an outcome. */
  private async settle(
    tx: { label: string; signature: Signature; bytes: number },
    status: RpcSignatureStatus,
  ): Promise<SubmitOutcome> {
    if (status.err !== null && status.err !== undefined) {
      const decoded = decodeTransactionError(status.err);
      let logs: readonly string[] = [];
      try {
        const meta = await this.read(() => this.rpc.getTransaction(tx.signature, this.commitment));
        logs = meta?.logMessages ?? [];
      } catch {
        // Logs are optional for a failure.
      }
      const error = new RegistryError(decoded.code, `${tx.label}: ${decoded.description}`, {
        ...(decoded.programErrorCode === undefined
          ? {}
          : { programErrorCode: decoded.programErrorCode }),
        ...(decoded.instructionIndex === undefined
          ? {}
          : { instructionIndex: decoded.instructionIndex }),
        signature: tx.signature,
        logs,
        simulated: false,
      });
      this.emit({
        type: 'transaction-failed',
        label: tx.label,
        signature: tx.signature,
        code: error.code,
      });
      return { kind: 'failed', signature: tx.signature, slot: status.slot, error };
    }
    let meta = null;
    try {
      meta = await this.read(() => this.rpc.getTransaction(tx.signature, this.commitment));
    } catch {
      // Measurements are best effort once the status is confirmed.
    }
    const sent: SentTransaction = {
      label: tx.label,
      signature: tx.signature,
      slot: status.slot,
      bytes: tx.bytes,
      computeUnits: meta?.computeUnitsConsumed ?? null,
      feeLamports: meta?.fee ?? null,
      logs: redactLogs(meta?.logMessages ?? []),
    };
    this.emit({
      type: 'transaction-confirmed',
      label: tx.label,
      signature: tx.signature,
      slot: status.slot,
      computeUnits: sent.computeUnits,
    });
    return { kind: 'confirmed', transaction: sent };
  }

  /**
   * Re-queries the status of an already sent transaction (no rebroadcast). Used to resolve an
   * `unknown` outcome later.
   */
  async recheck(
    tx: { label: string; signature: Signature; bytes: number },
    lastValidBlockHeight: bigint,
  ): Promise<SubmitOutcome> {
    const status = await this.statusOf(tx.signature);
    if (status && this.satisfies(status)) {
      return this.settle(tx, status);
    }
    let height: bigint | undefined;
    try {
      height = await this.read(() => this.rpc.getBlockHeight(this.commitment));
    } catch {
      height = undefined;
    }
    if (status === null && height !== undefined && height > lastValidBlockHeight) {
      return { kind: 'expired', signature: tx.signature };
    }
    return { kind: 'unknown', signature: tx.signature, lastValidBlockHeight };
  }

  /** Sends, rebroadcasts and confirms one signed transaction. Never re-signs. */
  async submit(tx: BuiltTransaction): Promise<SubmitOutcome> {
    const send = async () => {
      try {
        await this.rpc.sendTransaction(tx.wire);
      } catch {
        // A lost send response is indistinguishable from a lost send: keep polling the
        // signature, which is known locally, and rebroadcast.
      }
    };
    await send();
    this.emit({
      type: 'transaction-sent',
      label: tx.label,
      signature: tx.signature,
      bytes: tx.bytes,
    });
    let rebroadcasts = 0;
    let sinceRebroadcast = 0;
    for (let poll = 0; poll < this.policy.maxPolls; poll += 1) {
      const status = await this.statusOf(tx.signature);
      if (status && this.satisfies(status)) {
        return this.settle(tx, status);
      }
      let height: bigint | undefined;
      try {
        height = await this.read(() => this.rpc.getBlockHeight(this.commitment));
      } catch {
        height = undefined;
      }
      if (height !== undefined && height > tx.lastValidBlockHeight) {
        // Last look with full history before declaring expiry.
        const last = await this.statusOf(tx.signature);
        if (last && this.satisfies(last)) {
          return this.settle(tx, last);
        }
        if (last === null) {
          this.emit({ type: 'transaction-expired', label: tx.label, signature: tx.signature });
          return { kind: 'expired', signature: tx.signature };
        }
      }
      await this.scheduler.sleep(this.policy.pollIntervalMs);
      sinceRebroadcast += this.policy.pollIntervalMs;
      if (
        (status === null || status === undefined) &&
        sinceRebroadcast >= this.policy.rebroadcastIntervalMs &&
        rebroadcasts < this.policy.maxRebroadcasts
      ) {
        await send();
        rebroadcasts += 1;
        sinceRebroadcast = 0;
        this.emit({ type: 'transaction-rebroadcast', label: tx.label, signature: tx.signature });
      }
    }
    return {
      kind: 'unknown',
      signature: tx.signature,
      lastValidBlockHeight: tx.lastValidBlockHeight,
    };
  }
}
