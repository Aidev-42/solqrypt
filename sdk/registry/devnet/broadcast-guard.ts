/**
 * Broadcast guard for the acceptance tool (F-R4-03): every transaction the tool broadcasts, the
 * registry client's and the tool's own raw sends, passes through the RPC transport, so the
 * transport is where "persist first, then broadcast" and "fail closed" are enforced, without
 * changing the preserved registry client.
 *
 *  - Before the first broadcast of a signed transaction, its signature and recent blockhash
 *    (decoded from the wire bytes) are handed to `beforeBroadcast`, which persists them durably
 *    (signature journal) or throws; if it throws, nothing is broadcast.
 *  - After the first persistence failure, every further request through the guarded transport
 *    is refused (`BroadcastRefused`) before it reaches the network: no broadcast, no
 *    rebroadcast, and no read either, so a client operation in progress stops at its next RPC
 *    request (the client treats a non-RPC error as final, and swallows only send errors, after
 *    which its next status read is refused). Zero transactions are broadcast after the failure.
 */
import {
  getBase64Encoder,
  getCompiledTransactionMessageDecoder,
  getSignatureFromTransaction,
  getTransactionDecoder,
} from '@solana/kit';

/** Identity of a signed wire transaction. */
export interface WireIdentity {
  /** Transaction signature (first signature, the fee payer's), base58. */
  readonly signature: string;
  /** Recent blockhash of the message (its lifetime), base58; null if it cannot be read. */
  readonly blockhash: string | null;
}

/** Decodes the signature and recent blockhash of a base64 wire transaction. */
export function wireIdentity(wire: string): WireIdentity {
  const tx = getTransactionDecoder().decode(getBase64Encoder().encode(wire));
  const signature = getSignatureFromTransaction(tx);
  let blockhash: string | null = null;
  try {
    const message: object = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
    if ('lifetimeToken' in message && typeof message.lifetimeToken === 'string') {
      blockhash = message.lifetimeToken;
    }
  } catch {
    blockhash = null;
  }
  return { signature, blockhash };
}

/** A request refused because evidence persistence failed (fail closed). */
export class BroadcastRefused extends Error {
  override readonly name = 'BroadcastRefused';
}

export interface BroadcastGuardOptions {
  /**
   * Persists the identity of a transaction durably before its first broadcast. Throwing refuses
   * the broadcast.
   */
  beforeBroadcast(id: WireIdentity): void;
  /** The first persistence failure, or null while persistence works. */
  failure(): string | null;
}

export interface BroadcastGuard {
  /** Guards a transport object (registry `RegistryRpc` or `@solana/kit` RPC). */
  guard<T extends object>(transport: T): T;
  /** Number of broadcasts let through to the inner transports. */
  readonly broadcasts: () => number;
}

export function createBroadcastGuard(options: BroadcastGuardOptions): BroadcastGuard {
  const persisted = new Set<string>();
  let broadcasts = 0;
  const refuseIfFailed = () => {
    const failure = options.failure();
    if (failure !== null) {
      throw new BroadcastRefused(
        `evidence persistence failed, request refused (fail closed): ${failure}`,
      );
    }
  };
  const beforeSend = (wire: unknown) => {
    refuseIfFailed();
    if (typeof wire !== 'string') {
      throw new BroadcastRefused('broadcast refused: the wire transaction is not base64 text');
    }
    const id = wireIdentity(wire);
    if (!persisted.has(id.signature)) {
      try {
        options.beforeBroadcast(id);
      } catch (error) {
        throw new BroadcastRefused(
          `broadcast refused, the signature could not be persisted: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      persisted.add(id.signature);
    }
    refuseIfFailed(); // a snapshot failure while persisting also refuses this broadcast
    broadcasts += 1;
  };
  return {
    broadcasts: () => broadcasts,
    guard<T extends object>(transport: T): T {
      return new Proxy(transport, {
        get(target, property, receiver) {
          const value: unknown = Reflect.get(target, property, receiver);
          if (typeof value !== 'function') {
            return value;
          }
          return (...args: unknown[]): unknown => {
            if (property === 'sendTransaction') {
              beforeSend(args[0]);
            } else {
              refuseIfFailed();
            }
            return (value as (...a: unknown[]) => unknown).apply(target, args);
          };
        },
      });
    },
  };
}
