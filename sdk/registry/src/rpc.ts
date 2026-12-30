/**
 * The narrow RPC surface the registry client uses, and its implementation on `@solana/kit`.
 *
 * Every method the client needs is listed here, so tests can replace the network with a mock
 * and fault injection is explicit. `fromKitRpc` adapts an `Rpc<SolanaRpcApi>` from
 * `@solana/kit` (`createSolanaRpc(url)`).
 *
 * Residual trust (amendment 4): the client trusts this RPC for every read (genesis hash, program
 * bytes, accounts, slots, simulation, statuses). A malicious RPC can lie consistently; it cannot
 * forge ML-DSA authorizations or bypass the program's checks. Use a second RPC to cross-check
 * reads if that matters (`RegistryClientConfig.crossCheckRpc`).
 *
 * @packageDocumentation
 */

import type {
  Address,
  Base64EncodedWireTransaction,
  Rpc,
  Signature,
  SolanaRpcApi,
} from '@solana/kit';

import { describeExternalError } from './redact.js';

export type Commitment = 'confirmed' | 'finalized';

export interface RpcAccount {
  readonly owner: Address;
  readonly lamports: bigint;
  readonly executable: boolean;
  readonly data: Uint8Array;
}

/**
 * Accounts returned by one `getMultipleAccounts` request. The RPC node evaluates the whole request
 * against one bank, so every account reflects the same slot (`contextSlot`).
 */
export interface RpcAccountsSnapshot {
  readonly contextSlot: bigint;
  /** One entry per requested address, in request order; `null` for a missing account. */
  readonly accounts: readonly (RpcAccount | null)[];
}

export interface RpcBlockhash {
  readonly blockhash: string;
  readonly lastValidBlockHeight: bigint;
}

export interface RpcSimulation {
  readonly err: unknown;
  readonly logs: readonly string[] | null;
  readonly unitsConsumed: bigint | null;
}

export interface RpcSignatureStatus {
  readonly slot: bigint;
  readonly confirmationStatus: 'processed' | 'confirmed' | 'finalized' | null;
  readonly err: unknown;
}

export interface RpcTransactionMeta {
  readonly slot: bigint;
  readonly err: unknown;
  readonly fee: bigint;
  readonly computeUnitsConsumed: bigint | null;
  readonly logMessages: readonly string[] | null;
}

export interface RegistryRpc {
  getGenesisHash(): Promise<string>;
  getAccountInfo(address: Address, commitment: Commitment): Promise<RpcAccount | null>;
  /** Several accounts read at one slot in a single request (post-confirmation observations). */
  getMultipleAccounts(
    addresses: readonly Address[],
    commitment: Commitment,
  ): Promise<RpcAccountsSnapshot>;
  getSlot(commitment: Commitment): Promise<bigint>;
  getBlockHeight(commitment: Commitment): Promise<bigint>;
  getLatestBlockhash(commitment: Commitment): Promise<RpcBlockhash>;
  getMinimumBalanceForRentExemption(size: number): Promise<bigint>;
  simulateTransaction(
    wire: Base64EncodedWireTransaction,
    commitment: Commitment,
  ): Promise<RpcSimulation>;
  /** Sends with `skipPreflight: true` and `maxRetries: 0`; the client rebroadcasts itself. */
  sendTransaction(wire: Base64EncodedWireTransaction): Promise<Signature>;
  getSignatureStatuses(
    signatures: readonly Signature[],
  ): Promise<readonly (RpcSignatureStatus | null)[]>;
  getTransaction(signature: Signature, commitment: Commitment): Promise<RpcTransactionMeta | null>;
}

/**
 * An RPC failure. `transient` failures (transport errors, HTTP 429 and 5xx) may be retried for
 * reads; sends are never retried blindly.
 */
export class RpcFailure extends Error {
  override readonly name = 'RpcFailure';
  constructor(
    message: string,
    readonly transient: boolean,
    readonly status?: number,
  ) {
    super(message);
  }
}

function statusOf(error: unknown): number | undefined {
  if (typeof error !== 'object' || error === null) {
    return undefined;
  }
  const context = (error as { context?: { statusCode?: unknown } }).context;
  const code = context?.statusCode;
  return typeof code === 'number' ? code : undefined;
}

/** Converts anything thrown by a transport into an `RpcFailure` with redacted text. */
export function toRpcFailure(error: unknown): RpcFailure {
  if (error instanceof RpcFailure) {
    return error;
  }
  const status = statusOf(error);
  const transient =
    status === undefined
      ? !isJsonRpcError(error)
      : status === 429 || (status >= 500 && status < 600);
  return new RpcFailure(describeExternalError(error), transient, status);
}

function isJsonRpcError(error: unknown): boolean {
  // Kit reports JSON-RPC server errors with a numeric `context.__code`; those are not transient.
  if (typeof error !== 'object' || error === null) {
    return false;
  }
  const context = (error as { context?: Record<string, unknown> }).context;
  return context !== undefined && typeof context['__code'] === 'number';
}

function decodeBase64(text: string): Uint8Array {
  const binary = globalThis.atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function call<T>(request: () => Promise<T>): Promise<T> {
  try {
    return await request();
  } catch (error) {
    throw toRpcFailure(error);
  }
}

const big = (value: bigint | number): bigint => BigInt(value);

interface KitBase64Account {
  readonly owner: Address;
  readonly lamports: bigint | number;
  readonly executable: boolean;
  readonly data: readonly [string, string];
}

function toRpcAccount(value: KitBase64Account): RpcAccount {
  return {
    owner: value.owner,
    lamports: big(value.lamports),
    executable: value.executable,
    data: decodeBase64(value.data[0]),
  };
}

/** Adapts a `@solana/kit` RPC client. */
export function fromKitRpc(rpc: Rpc<SolanaRpcApi>): RegistryRpc {
  return {
    getGenesisHash: () => call(async () => rpc.getGenesisHash().send()),
    getAccountInfo: (address, commitment) =>
      call(async () => {
        const { value } = await rpc
          .getAccountInfo(address, { encoding: 'base64', commitment })
          .send();
        return value === null ? null : toRpcAccount(value);
      }),
    getMultipleAccounts: (addresses, commitment) =>
      call(async () => {
        const { context, value } = await rpc
          .getMultipleAccounts([...addresses], { encoding: 'base64', commitment })
          .send();
        return {
          contextSlot: big(context.slot),
          accounts: value.map((account) => (account === null ? null : toRpcAccount(account))),
        };
      }),
    getSlot: (commitment) => call(async () => big(await rpc.getSlot({ commitment }).send())),
    getBlockHeight: (commitment) =>
      call(async () => big(await rpc.getBlockHeight({ commitment }).send())),
    getLatestBlockhash: (commitment) =>
      call(async () => {
        const { value } = await rpc.getLatestBlockhash({ commitment }).send();
        return {
          blockhash: value.blockhash,
          lastValidBlockHeight: big(value.lastValidBlockHeight),
        };
      }),
    getMinimumBalanceForRentExemption: (size) =>
      call(async () => big(await rpc.getMinimumBalanceForRentExemption(BigInt(size)).send())),
    simulateTransaction: (wire, commitment) =>
      call(async () => {
        const { value } = await rpc
          .simulateTransaction(wire, {
            encoding: 'base64',
            sigVerify: false,
            replaceRecentBlockhash: false,
            commitment,
          })
          .send();
        return {
          err: value.err,
          logs: value.logs,
          unitsConsumed: value.unitsConsumed === undefined ? null : big(value.unitsConsumed),
        };
      }),
    sendTransaction: (wire) =>
      call(async () =>
        rpc
          .sendTransaction(wire, { encoding: 'base64', skipPreflight: true, maxRetries: 0n })
          .send(),
      ),
    getSignatureStatuses: (signatures) =>
      call(async () => {
        const { value } = await rpc
          .getSignatureStatuses([...signatures], { searchTransactionHistory: true })
          .send();
        return value.map((status) =>
          status === null
            ? null
            : {
                slot: big(status.slot),
                confirmationStatus: status.confirmationStatus,
                err: status.err,
              },
        );
      }),
    getTransaction: (signature, commitment) =>
      call(async () => {
        const result = await rpc
          .getTransaction(signature, {
            encoding: 'json',
            commitment,
            maxSupportedTransactionVersion: 1,
          })
          .send();
        if (result === null) {
          return null;
        }
        const meta = result.meta;
        return {
          slot: big(result.slot),
          err: meta?.err ?? null,
          fee: big(meta?.fee ?? 0n),
          computeUnitsConsumed:
            meta?.computeUnitsConsumed === undefined ? null : big(meta.computeUnitsConsumed),
          logMessages: meta?.logMessages ?? null,
        };
      }),
  };
}
