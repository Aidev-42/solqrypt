/**
 * Read-only chain access shared by the Devnet tools: a finalized transaction with its exact wire
 * size and static account keys, and a raw account read that distinguishes a confirmed absence
 * (successful read, `null` value, with its context slot) from an RPC failure (thrown).
 */
import {
  address,
  getBase64Encoder,
  getCompiledTransactionMessageDecoder,
  getTransactionDecoder,
  type Address,
  type Rpc,
  type Signature,
  type SolanaRpcApi,
} from '@solana/kit';

import type { DecodedInstruction } from './deploy-instructions.ts';

export interface ChainTx {
  readonly slot: bigint;
  readonly fee: bigint;
  readonly computeUnits: bigint | null;
  /** Execution error (null = executed without error); meaningful only if `executionKnown`. */
  readonly err: unknown;
  /**
   * False if the finalized transaction came without metadata: its execution status is then
   * unknown, never assumed successful (F-R4-05).
   */
  readonly executionKnown?: boolean;
  /** Exact wire size of the transaction, bytes. */
  readonly bytes: number;
  /** Static account keys of the message (fee payer first). */
  readonly accountKeys: readonly string[];
  /** The message's instructions with program and accounts resolved (legacy messages). */
  readonly instructions?: readonly DecodedInstruction[];
}

export type FetchTx = (signature: string) => Promise<ChainTx | null>;

/** `getTransaction` at `finalized`, base64 encoding (wire bytes decoded locally). */
export function kitFetchTx(kit: Rpc<SolanaRpcApi>): FetchTx {
  return async (signature) => {
    const r = await kit
      .getTransaction(signature as Signature, {
        commitment: 'finalized',
        encoding: 'base64',
        maxSupportedTransactionVersion: 0,
      })
      .send();
    if (r === null) {
      return null;
    }
    const wire = getBase64Encoder().encode(r.transaction[0]);
    const tx = getTransactionDecoder().decode(wire);
    const compiled: object = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
    if (!('instructions' in compiled)) {
      throw new Error(`transaction ${signature} is not a legacy or v0 message`);
    }
    // Legacy/v0 compiled message: static account keys and instructions by account index.
    const message = compiled as unknown as {
      staticAccounts: readonly string[];
      instructions: readonly {
        programAddressIndex: number;
        accountIndices?: readonly number[];
        data?: Uint8Array;
      }[];
    };
    return {
      slot: r.slot,
      fee: r.meta?.fee ?? 0n,
      computeUnits: r.meta?.computeUnitsConsumed ?? null,
      err: r.meta === null ? null : r.meta.err,
      executionKnown: r.meta !== null,
      bytes: wire.length,
      accountKeys: [...message.staticAccounts],
      instructions: message.instructions.map((ix) => ({
        programId: message.staticAccounts[ix.programAddressIndex] ?? '',
        accounts: (ix.accountIndices ?? []).map((k) => message.staticAccounts[k] ?? ''),
        data: Uint8Array.from(ix.data ?? []),
      })),
    };
  };
}

export interface RawAccount {
  readonly owner: string;
  readonly lamports: bigint;
  readonly executable: boolean;
  readonly data: Uint8Array;
}

/** `null` = absent at the read's commitment (the read succeeded); RPC errors are thrown. */
export type ReadAccount = (
  a: Address,
) => Promise<{ contextSlot: bigint; account: RawAccount | null }>;

export function kitReadAccount(
  kit: Rpc<SolanaRpcApi>,
  commitment: 'finalized' | 'confirmed' = 'finalized',
): ReadAccount {
  return async (a) => {
    const r = await kit.getAccountInfo(address(a), { commitment, encoding: 'base64' }).send();
    const v = r.value;
    return {
      contextSlot: r.context.slot,
      account:
        v === null
          ? null
          : {
              owner: String(v.owner),
              lamports: v.lamports,
              executable: v.executable,
              data: Uint8Array.from(getBase64Encoder().encode(v.data[0])),
            },
    };
  };
}
