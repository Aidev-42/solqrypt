/**
 * Test-only in-memory ledger implementing `RegistryRpc`. It decodes every wire transaction with
 * `@solana/kit`, checks its Ed25519 signatures (WebCrypto through kit), checks the blockhash, and
 * executes registry instructions with the program model (`registry-model.ts`). Fault injection is
 * explicit: dropped send responses, transactions that never land, hidden statuses, transient read
 * failures, stale account reads, extra log lines and hooks that run before a transaction lands.
 */
import {
  getBase58Decoder,
  getBase58Encoder,
  getCompiledTransactionMessageDecoder,
  getPublicKeyFromAddress,
  getTransactionDecoder,
  verifySignature,
  type Address,
  type Base64EncodedWireTransaction,
  type Signature,
  type SignatureBytes,
} from '@solana/kit';

import { addressBytes, sha256, toHex } from '../../src/bytes.js';
import { COMPUTE_BUDGET_PROGRAM_ADDRESS, LOADER_V3_ADDRESS } from '../../src/constants.js';
import {
  RpcFailure,
  type RegistryRpc,
  type RpcAccountsSnapshot,
  type RpcAccount,
  type RpcBlockhash,
  type RpcSignatureStatus,
  type RpcSimulation,
  type RpcTransactionMeta,
} from '../../src/rpc.js';
import {
  executeRegistryInstruction,
  ModelError,
  type ModelAccount,
  type ModelMeta,
  type Verifier,
} from './registry-model.js';

export interface DecodedInstruction {
  readonly programAddress: Address;
  readonly metas: readonly ModelMeta[];
  readonly data: Uint8Array;
}

export interface DecodedTransaction {
  readonly signature: Signature;
  readonly feePayer: Address;
  readonly blockhash: string;
  readonly instructions: readonly DecodedInstruction[];
  readonly signatures: number;
  readonly bytes: number;
}

interface Landed {
  readonly slot: bigint;
  readonly err: unknown;
  readonly fee: bigint;
  readonly computeUnits: bigint;
  readonly logs: readonly string[];
}

export type LandingDecision = 'land' | 'drop';

export interface FaultHooks {
  /** Called on every RPC method before it runs; may throw (e.g. an `RpcFailure`). */
  beforeRpc?: ((method: string, ledger: FakeLedger) => void) | undefined;
  /** Decides whether a received transaction lands now, later (`drop` = never). */
  landing?: ((tx: DecodedTransaction, ledger: FakeLedger) => LandingDecision) | undefined;
  /** Throw from sendTransaction after accepting the transaction (lost response). */
  loseSendResponse?: ((tx: DecodedTransaction) => boolean) | undefined;
  /** Return null for this status query even though the transaction landed. */
  hideStatus?: ((signature: Signature, query: number) => boolean) | undefined;
  /** Runs right before a transaction lands (for example: a competing client acts first). */
  beforeLand?: ((tx: DecodedTransaction, ledger: FakeLedger) => Promise<void>) | undefined;
  /** Overrides an account read (stale RPC). */
  readAccount?:
    | ((
        address: Address,
        current: ModelAccount | undefined,
      ) => ModelAccount | undefined | 'current')
    | undefined;
  /** Runs before getMultipleAccounts reads (for example: a competing client acts first). */
  beforeMultipleAccounts?: ((ledger: FakeLedger) => Promise<void>) | undefined;
  /** Overrides the context slot reported by getMultipleAccounts (lagging RPC node). */
  contextSlot?: ((current: bigint) => bigint) | undefined;
  /** Extra program log lines (redaction tests). */
  extraLogs?: (() => readonly string[]) | undefined;
}

const BLOCKHASH_VALIDITY = 150n;
const FEE_PER_SIGNATURE = 5000n;
const base58Decoder = getBase58Decoder();
const base58Encoder = getBase58Encoder();

function clone(account: ModelAccount): ModelAccount {
  return { ...account, data: account.data.slice() };
}

export class FakeLedger implements RegistryRpc {
  readonly accounts = new Map<string, ModelAccount>();
  slot = 1000n;
  advanceSlotPerTransaction = true;
  genesisHash = 'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JD';
  readonly faults: FaultHooks = {};
  readonly received: DecodedTransaction[] = [];
  readonly landed = new Map<string, Landed>();
  readonly calls: string[] = [];
  private readonly blockhashes = new Map<string, bigint>();
  private statusQueries = new Map<string, number>();
  private readonly pending: DecodedTransaction[] = [];
  readonly rentPerByte = 6960n;

  constructor(
    readonly programId: Address,
    readonly networkId: Uint8Array,
    public verifier: Verifier,
  ) {}

  /** Installs a loader-v3 program account and ProgramData with the given ELF bytes. */
  async installProgram(
    elf: Uint8Array,
    programData: Address,
    authority: Address | null,
  ): Promise<string> {
    const program = new Uint8Array(36);
    new DataView(program.buffer).setUint32(0, 2, true);
    program.set(addressBytes(programData), 4);
    this.accounts.set(this.programId, {
      owner: LOADER_V3_ADDRESS,
      lamports: 1n,
      executable: true,
      data: program,
    });
    const data = new Uint8Array(45 + elf.length);
    new DataView(data.buffer).setUint32(0, 3, true);
    new DataView(data.buffer).setBigUint64(4, 7n, true);
    if (authority !== null) {
      data[12] = 1;
      data.set(addressBytes(authority), 13);
    }
    data.set(elf, 45);
    this.accounts.set(programData, {
      owner: LOADER_V3_ADDRESS,
      lamports: 1n,
      executable: false,
      data,
    });
    return toHex(await sha256(elf));
  }

  fund(address: Address, lamports = 1_000_000_000_000n): void {
    const account = this.accounts.get(address);
    if (account) {
      account.lamports += lamports;
    } else {
      this.accounts.set(address, {
        owner: '11111111111111111111111111111111' as Address,
        lamports,
        executable: false,
        data: new Uint8Array(0),
      });
    }
  }

  setAccount(address: Address, account: ModelAccount | undefined): void {
    if (account === undefined) {
      this.accounts.delete(address);
    } else {
      this.accounts.set(address, account);
    }
  }

  get blockHeight(): bigint {
    return this.slot;
  }

  private rpc(method: string): void {
    this.calls.push(method);
    this.faults.beforeRpc?.(method, this);
  }

  getGenesisHash(): Promise<string> {
    this.rpc('getGenesisHash');
    return Promise.resolve(this.genesisHash);
  }

  getAccountInfo(address: Address): Promise<RpcAccount | null> {
    this.rpc('getAccountInfo');
    return Promise.resolve(this.view(address));
  }

  /** All accounts are read from the current state, reported at one context slot. */
  async getMultipleAccounts(addresses: readonly Address[]): Promise<RpcAccountsSnapshot> {
    this.rpc('getMultipleAccounts');
    await this.faults.beforeMultipleAccounts?.(this);
    const contextSlot = this.faults.contextSlot?.(this.slot) ?? this.slot;
    return { contextSlot, accounts: addresses.map((a) => this.view(a)) };
  }

  private view(address: Address): RpcAccount | null {
    let account = this.accounts.get(address);
    if (this.faults.readAccount) {
      const override = this.faults.readAccount(address, account);
      if (override !== 'current') {
        account = override;
      }
    }
    if (account === undefined || (account.lamports === 0n && account.data.length === 0)) {
      return null;
    }
    return {
      owner: account.owner,
      lamports: account.lamports,
      executable: account.executable,
      data: account.data.slice(),
    };
  }

  getSlot(): Promise<bigint> {
    this.rpc('getSlot');
    return Promise.resolve(this.slot);
  }

  getBlockHeight(): Promise<bigint> {
    this.rpc('getBlockHeight');
    return Promise.resolve(this.blockHeight);
  }

  getLatestBlockhash(): Promise<RpcBlockhash> {
    this.rpc('getLatestBlockhash');
    const bytes = new Uint8Array(32);
    new DataView(bytes.buffer).setBigUint64(0, this.slot, true);
    bytes[31] = 0x42;
    const blockhash = base58Decoder.decode(bytes);
    const lastValid = this.blockHeight + BLOCKHASH_VALIDITY;
    this.blockhashes.set(blockhash, lastValid);
    return Promise.resolve({ blockhash, lastValidBlockHeight: lastValid });
  }

  getMinimumBalanceForRentExemption(size: number): Promise<bigint> {
    this.rpc('getMinimumBalanceForRentExemption');
    return Promise.resolve((128n + BigInt(size)) * this.rentPerByte);
  }

  async decode(wire: string): Promise<DecodedTransaction> {
    const bytes = Uint8Array.from(Buffer.from(wire, 'base64'));
    const tx = getTransactionDecoder().decode(bytes);
    const message = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
    if (message.version !== 'legacy') {
      throw new Error('only legacy transactions are expected');
    }
    const keys = message.staticAccounts;
    const { numSignerAccounts, numReadonlySignerAccounts, numReadonlyNonSignerAccounts } =
      message.header;
    const role = (index: number): { signer: boolean; writable: boolean } => {
      const signer = index < numSignerAccounts;
      const writable = signer
        ? index < numSignerAccounts - numReadonlySignerAccounts
        : index < keys.length - numReadonlyNonSignerAccounts;
      return { signer, writable };
    };
    const signatureEntries = Object.entries(tx.signatures) as [Address, SignatureBytes | null][];
    for (const [address, signature] of signatureEntries) {
      if (signature === null) {
        throw new Error('unsigned transaction');
      }
      const key = await getPublicKeyFromAddress(address);
      if (!(await verifySignature(key, signature, tx.messageBytes))) {
        throw new Error('invalid Ed25519 signature');
      }
    }
    const key = (index: number): Address => {
      const found = keys[index];
      if (found === undefined) {
        throw new Error('account index out of range');
      }
      return found;
    };
    const instructions = message.instructions.map((ix) => ({
      programAddress: key(ix.programAddressIndex),
      metas: (ix.accountIndices ?? []).map((i) => ({ address: key(i), ...role(i) })),
      data: Uint8Array.from(ix.data ?? []),
    }));
    const feePayer = key(0);
    const first = signatureEntries[0]?.[1];
    if (!first) {
      throw new Error('missing fee payer signature');
    }
    return {
      signature: base58Decoder.decode(first) as Signature,
      feePayer,
      blockhash: message.lifetimeToken,
      instructions,
      signatures: numSignerAccounts,
      bytes: bytes.length,
    };
  }

  /** Executes on a copy; returns the error (or null), logs and estimated compute units. */
  private async execute(
    tx: DecodedTransaction,
    commit: boolean,
  ): Promise<{ err: unknown; logs: string[]; computeUnits: bigint }> {
    const scratch = new Map<string, ModelAccount | undefined>();
    const get = (address: Address): ModelAccount | undefined => {
      if (scratch.has(address)) {
        return scratch.get(address);
      }
      const current = this.accounts.get(address);
      const copy = current === undefined ? undefined : clone(current);
      scratch.set(address, copy);
      return copy;
    };
    const logs: string[] = [];
    let computeUnits = 0n;
    const payer = get(tx.feePayer);
    const fee = FEE_PER_SIGNATURE * BigInt(tx.signatures);
    if (payer === undefined || payer.lamports < fee) {
      return { err: 'AccountNotFound', logs, computeUnits };
    }
    payer.lamports -= fee;
    const feeOnly = new Map<string, ModelAccount | undefined>([[tx.feePayer, clone(payer)]]);
    let err: unknown = null;
    for (const [index, ix] of tx.instructions.entries()) {
      if (ix.programAddress === COMPUTE_BUDGET_PROGRAM_ADDRESS) {
        computeUnits += 150n;
        continue;
      }
      if (ix.programAddress !== this.programId) {
        err = { InstructionError: [index, 'IncorrectProgramId'] };
        break;
      }
      logs.push(`Program ${this.programId} invoke [1]`);
      for (const line of this.faults.extraLogs?.() ?? []) {
        logs.push(`Program log: ${line}`);
      }
      try {
        await executeRegistryInstruction(
          {
            programId: this.programId,
            networkId: this.networkId,
            slot: this.slot,
            rentPerByte: this.rentPerByte,
            verify: this.verifier,
            get,
            set: (address, account) => scratch.set(address, account),
          },
          ix.metas,
          ix.data,
        );
        const units =
          ix.data[0] === 0x24 || ix.data[0] === 0x28 || ix.data[0] === 0x2b || ix.data[0] === 0x2c
            ? 900_000n
            : 20_000n;
        computeUnits += units;
        logs.push(
          `Program ${this.programId} consumed ${String(units)} of 1400000 compute units`,
          `Program ${this.programId} success`,
        );
      } catch (error) {
        if (!(error instanceof ModelError)) {
          throw error;
        }
        err = {
          InstructionError: [
            index,
            typeof error.custom === 'number' ? { Custom: error.custom } : error.custom,
          ],
        };
        logs.push(`Program ${this.programId} failed: ${error.message}`);
        break;
      }
    }
    if (commit) {
      const changes = err === null ? scratch : feeOnly;
      for (const [address, account] of changes) {
        if (account === undefined) {
          this.accounts.delete(address);
        } else {
          this.accounts.set(address, account);
        }
      }
    }
    return { err, logs, computeUnits };
  }

  async simulateTransaction(wire: Base64EncodedWireTransaction): Promise<RpcSimulation> {
    this.rpc('simulateTransaction');
    const tx = await this.decode(wire);
    const { err, logs, computeUnits } = await this.execute(tx, false);
    return { err, logs, unitsConsumed: computeUnits };
  }

  async sendTransaction(wire: Base64EncodedWireTransaction): Promise<Signature> {
    this.rpc('sendTransaction');
    const tx = await this.decode(wire);
    this.received.push(tx);
    const lastValid = this.blockhashes.get(tx.blockhash);
    const known =
      this.landed.has(tx.signature) || this.pending.some((p) => p.signature === tx.signature);
    if (!known && lastValid !== undefined && this.blockHeight <= lastValid) {
      const decision = this.faults.landing?.(tx, this) ?? 'land';
      if (decision === 'land') {
        await this.land(tx);
      }
    }
    if (this.faults.loseSendResponse?.(tx) === true) {
      throw new RpcFailure('connection reset while sending', true);
    }
    return tx.signature;
  }

  /** Lands a transaction (also used by tests to land a previously dropped one late). */
  async land(tx: DecodedTransaction): Promise<void> {
    if (this.landed.has(tx.signature)) {
      return;
    }
    await this.faults.beforeLand?.(tx, this);
    const lastValid = this.blockhashes.get(tx.blockhash);
    if (lastValid === undefined || this.blockHeight > lastValid) {
      return;
    }
    const { err, logs, computeUnits } = await this.execute(tx, true);
    this.landed.set(tx.signature, {
      slot: this.slot,
      err,
      fee: FEE_PER_SIGNATURE * BigInt(tx.signatures),
      computeUnits,
      logs,
    });
    if (this.advanceSlotPerTransaction) {
      this.slot += 1n;
    }
  }

  getSignatureStatuses(
    signatures: readonly Signature[],
  ): Promise<readonly (RpcSignatureStatus | null)[]> {
    this.rpc('getSignatureStatuses');
    return Promise.resolve(
      signatures.map((signature) => {
        const query = (this.statusQueries.get(signature) ?? 0) + 1;
        this.statusQueries.set(signature, query);
        const landed = this.landed.get(signature);
        if (landed === undefined || this.faults.hideStatus?.(signature, query) === true) {
          return null;
        }
        return { slot: landed.slot, confirmationStatus: 'confirmed', err: landed.err };
      }),
    );
  }

  getTransaction(signature: Signature): Promise<RpcTransactionMeta | null> {
    this.rpc('getTransaction');
    const landed = this.landed.get(signature);
    if (landed === undefined) {
      return Promise.resolve(null);
    }
    return Promise.resolve({
      slot: landed.slot,
      err: landed.err,
      fee: landed.fee,
      computeUnitsConsumed: landed.computeUnits,
      logMessages: landed.logs,
    });
  }

  /** Advances slots (and block height) without transactions. */
  advance(slots: bigint): void {
    this.slot += slots;
  }

  /** Base58 of 32 bytes. */
  static encode(bytes: Uint8Array): string {
    return base58Decoder.decode(bytes);
  }

  static decodeBase58(text: string): Uint8Array {
    return Uint8Array.from(base58Encoder.encode(text));
  }

  /** Transactions received with the given first registry instruction tag. */
  receivedWithTag(tag: number): DecodedTransaction[] {
    return this.received.filter((tx) =>
      tx.instructions.some((ix) => ix.programAddress === this.programId && ix.data[0] === tag),
    );
  }
}

/** A transient read failure for fault injection. */
export function transient(status = 503): RpcFailure {
  return new RpcFailure(`HTTP ${String(status)}`, true, status);
}
