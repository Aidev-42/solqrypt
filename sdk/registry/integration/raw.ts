/**
 * Low-level transaction path for the P4 integration: sends instructions built with the
 * package's instruction builders directly, without `RegistryClient` and its pre-submission
 * checks. It exists to show that the program itself enforces replay protection, expiry, signature
 * binding and terminal states on a real validator (the client normally refuses these cases
 * before sending anything). Test-only; not part of the package.
 */
import {
  appendTransactionMessageInstructions,
  createTransactionMessage,
  getBase58Decoder,
  getBase64EncodedWireTransaction,
  getCompiledTransactionMessageDecoder,
  getSignatureFromTransaction,
  getTransactionDecoder,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  type Address,
  type Base64EncodedWireTransaction,
  type Instruction,
  type KeyPairSigner,
  type Signature,
} from '@solana/kit';
import {
  decodeTransactionError,
  setComputeUnitLimitInstruction,
  type DecodedTransactionError,
} from '@solqrypt/registry';

import { sleep, type Environment } from './harness.ts';

export interface RawResult {
  readonly label: string;
  readonly signature: Signature;
  readonly slot: bigint | null;
  readonly bytes: number;
  /** `null` when the transaction succeeded. */
  readonly error: DecodedTransactionError | null;
  readonly computeUnits: bigint | null;
  readonly feeLamports: bigint | null;
}

export interface BuiltRaw {
  readonly wire: Base64EncodedWireTransaction;
  readonly signature: Signature;
  readonly bytes: number;
}

/** Builds and signs one legacy transaction (fee payer = `payer`); nothing is sent. */
export async function buildRaw(
  env: Pick<Environment, 'kit'>,
  payer: KeyPairSigner,
  instructions: readonly Instruction[],
  computeUnits?: number,
): Promise<BuiltRaw> {
  const { value: latest } = await env.kit.getLatestBlockhash({ commitment: 'confirmed' }).send();
  const all =
    computeUnits === undefined
      ? [...instructions]
      : [setComputeUnitLimitInstruction(computeUnits), ...instructions];
  const message = pipe(
    createTransactionMessage({ version: 'legacy' }),
    (m) => setTransactionMessageFeePayerSigner(payer, m),
    (m) => setTransactionMessageLifetimeUsingBlockhash(latest, m),
    (m) => appendTransactionMessageInstructions(all, m),
  );
  const signed = await signTransactionMessageWithSigners(message);
  const wire = getBase64EncodedWireTransaction(signed);
  return {
    wire,
    signature: getSignatureFromTransaction(signed),
    bytes: Buffer.from(wire, 'base64').length,
  };
}

export interface SimulatedRaw {
  readonly label: string;
  readonly bytes: number;
  readonly error: DecodedTransactionError | null;
  readonly computeUnits: bigint | null;
  readonly logs: readonly string[];
}

/** Simulates one legacy transaction on the RPC node; nothing lands and no fee is paid. */
export async function simulateRaw(
  env: Pick<Environment, 'kit' | 'rpc'>,
  payer: KeyPairSigner,
  instructions: readonly Instruction[],
  label: string,
  computeUnits?: number,
): Promise<SimulatedRaw> {
  const built = await buildRaw(env, payer, instructions, computeUnits);
  const result = await env.rpc.simulateTransaction(built.wire, 'confirmed');
  return {
    label,
    bytes: built.bytes,
    error:
      result.err === null || result.err === undefined ? null : decodeTransactionError(result.err),
    computeUnits: result.unitsConsumed,
    logs: result.logs ?? [],
  };
}

/**
 * Sends one legacy transaction (fee payer = `payer`) and waits until it reaches `commitment`
 * (default `confirmed`).
 */
export async function sendRaw(
  env: Pick<Environment, 'kit' | 'rpc'>,
  payer: KeyPairSigner,
  instructions: readonly Instruction[],
  label: string,
  computeUnits?: number,
  commitment: 'confirmed' | 'finalized' = 'confirmed',
  /** Called with the signature before the first send, so it stays recoverable on failure. */
  onSent?: (signature: string, label: string) => void,
): Promise<RawResult> {
  const { wire, signature, bytes } = await buildRaw(env, payer, instructions, computeUnits);
  onSent?.(signature, label);
  for (let poll = 0; poll < 480; poll += 1) {
    if (poll % 6 === 0) {
      await env.kit
        .sendTransaction(wire, { encoding: 'base64', skipPreflight: true, maxRetries: 0n })
        .send();
    }
    await sleep(250);
    const { value } = await env.kit
      .getSignatureStatuses([signature], { searchTransactionHistory: true })
      .send();
    const status = value[0];
    const reached =
      status?.confirmationStatus === 'finalized' ||
      (commitment === 'confirmed' && status?.confirmationStatus === 'confirmed');
    if (status && reached) {
      const meta = await env.rpc.getTransaction(signature, commitment);
      return {
        label,
        signature,
        slot: status.slot,
        bytes,
        error: status.err === null ? null : decodeTransactionError(status.err),
        computeUnits: meta?.computeUnitsConsumed ?? null,
        feeLamports: meta?.fee ?? null,
      };
    }
  }
  throw new Error(`${label}: not confirmed`);
}

/** Fee-payer signature and the program instruction tags of a wire transaction. */
export function inspectWire(
  wire: Base64EncodedWireTransaction,
  programId: Address,
): { signature: Signature; tags: number[] } {
  const tx = getTransactionDecoder().decode(Buffer.from(wire, 'base64'));
  const message = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
  if (message.version !== 'legacy') {
    throw new Error('only legacy transactions are inspected');
  }
  const first = Object.values(tx.signatures)[0];
  if (first == null) {
    throw new Error('unsigned transaction');
  }
  const signature = getBase58Decoder().decode(first) as Signature;
  const tags = message.instructions
    .filter((ix) => message.staticAccounts[ix.programAddressIndex] === programId)
    .map((ix) => ix.data?.[0] ?? -1);
  return { signature, tags };
}
