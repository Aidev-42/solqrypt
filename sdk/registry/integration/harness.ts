/**
 * Shared harness for the P4 local-validator integration (acceptance run and demonstration).
 *
 * Everything here talks to a real `solana-test-validator` through the real `@solana/kit` RPC
 * adapter (`fromKitRpc`). Two wrappers sit between the client and that adapter:
 *
 * - `MeteredRpc` measures the latency of every RPC call (no change in behaviour);
 * - `FaultRpc` injects client-side faults (lost send responses, withheld sends) for the
 *   scenarios that need them. It is used only where a scenario says so, and every result it
 *   produces is labelled `injected fault` in the evidence: the validator itself is never
 *   modified and every transaction that lands is a real validator transaction.
 *
 * Secrets: Ed25519 signers come from `generateKeyPairSigner()` (WebCrypto, non-extractable
 * private keys); ML-DSA-65 private keys stay in @solqrypt/sdk handles and are destroyed at the
 * end. Nothing secret is written: the evidence holds addresses, signatures, slots and measured
 * values only, and `assertNoSecrets` checks the serialized evidence before it is written.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';

import {
  address,
  createSolanaRpc,
  generateKeyPairSigner,
  lamports,
  type Address,
  type Base64EncodedWireTransaction,
  type KeyPairSigner,
  type Rpc,
  type Signature,
  type SolanaRpcApi,
} from '@solana/kit';
import {
  backendAuthorizer,
  decodeTransactionError,
  fromKitRpc,
  networkIdFor,
  RegistryClient,
  RegistryError,
  type DecodedTransactionError,
  type RegistryAuthorizer,
  type RegistryCluster,
  type RegistryEvent,
  type RegistryRpc,
  type RetryPolicy,
} from '@solqrypt/registry';
import type { Backend, KeyPair, SignatureScheme } from '@solqrypt/sdk';
import { loadNodeBackend } from '@solqrypt/sdk/node';
import { loadWasmBackend, type WasmGlue } from '@solqrypt/sdk/wasm';

/** The @solqrypt/sdk backend that holds the ML-DSA-65 keys and signs. */
export type BackendName = 'native' | 'wasm';

export interface Args {
  url: string;
  program: Address;
  programSha256: string;
  out: string;
  backend: BackendName;
  /**
   * The network the deployed program build binds into every signed message, and the cluster the
   * client is created for: `localnet` for the localnet build (P4), `devnet` for the Devnet build.
   * Explicit, never inferred: an authorizer bound to the wrong network refuses every message.
   */
  network: RegistryCluster;
}

/**
 * Validates an authorization network: `localnet` or `devnet` only. A missing value is refused
 * (UNSUPPORTED_CLUSTER); Mainnet names are refused with MAINNET_REJECTED.
 */
export function parseNetwork(value: unknown): RegistryCluster {
  if (value === undefined || value === null || value === '') {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the authorization network must be explicit');
  }
  networkIdFor(value as RegistryCluster); // throws MAINNET_REJECTED or UNSUPPORTED_CLUSTER
  return value as RegistryCluster;
}

export function parseArgs(argv: readonly string[]): Args {
  const value = (name: string): string => {
    const i = argv.indexOf(`--${name}`);
    const v = i >= 0 ? argv[i + 1] : undefined;
    if (v === undefined) {
      throw new Error(`missing --${name}`);
    }
    return v;
  };
  const url = value('url');
  const parsed = new URL(url);
  if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
    throw new Error('the P4 integration runs against a local validator only');
  }
  const programSha256 = value('program-sha256');
  if (!/^[0-9a-f]{64}$/.test(programSha256)) {
    throw new Error('--program-sha256 must be 64 lowercase hexadecimal digits');
  }
  const i = argv.indexOf('--backend');
  const backend = i >= 0 ? argv[i + 1] : 'native';
  if (backend !== 'native' && backend !== 'wasm') {
    throw new Error('--backend must be native or wasm');
  }
  // The P4 command line keeps its interface: without --network it runs the localnet build
  // (localnet). The value is validated either way and carried explicitly in Args.
  const n = argv.indexOf('--network');
  const network = parseNetwork(n >= 0 ? (argv[n + 1] ?? '') : 'localnet');
  return {
    url,
    program: address(value('program')),
    programSha256,
    out: value('out'),
    backend,
    network,
  };
}

// ------------------------------------------------------------------------------- RPC wrappers

export interface RpcCall {
  readonly method: string;
  readonly ms: number;
  readonly ok: boolean;
}

/** Records the latency of every call to the real adapter. */
export class MeteredRpc implements RegistryRpc {
  readonly calls: RpcCall[] = [];
  private readonly inner: RegistryRpc;
  constructor(inner: RegistryRpc) {
    this.inner = inner;
  }

  private async time<T>(method: string, run: () => Promise<T>): Promise<T> {
    const start = performance.now();
    try {
      const result = await run();
      this.calls.push({ method, ms: performance.now() - start, ok: true });
      return result;
    } catch (error) {
      this.calls.push({ method, ms: performance.now() - start, ok: false });
      throw error;
    }
  }

  getGenesisHash: RegistryRpc['getGenesisHash'] = () =>
    this.time('getGenesisHash', () => this.inner.getGenesisHash());
  getAccountInfo: RegistryRpc['getAccountInfo'] = (a, c) =>
    this.time('getAccountInfo', () => this.inner.getAccountInfo(a, c));
  getMultipleAccounts: RegistryRpc['getMultipleAccounts'] = (a, c) =>
    this.time('getMultipleAccounts', () => this.inner.getMultipleAccounts(a, c));
  getSlot: RegistryRpc['getSlot'] = (c) => this.time('getSlot', () => this.inner.getSlot(c));
  getBlockHeight: RegistryRpc['getBlockHeight'] = (c) =>
    this.time('getBlockHeight', () => this.inner.getBlockHeight(c));
  getLatestBlockhash: RegistryRpc['getLatestBlockhash'] = (c) =>
    this.time('getLatestBlockhash', () => this.inner.getLatestBlockhash(c));
  getMinimumBalanceForRentExemption: RegistryRpc['getMinimumBalanceForRentExemption'] = (s) =>
    this.time('getMinimumBalanceForRentExemption', () =>
      this.inner.getMinimumBalanceForRentExemption(s),
    );
  simulateTransaction: RegistryRpc['simulateTransaction'] = (w, c) =>
    this.time('simulateTransaction', () => this.inner.simulateTransaction(w, c));
  protected meteredSend(wire: Base64EncodedWireTransaction): Promise<Signature> {
    return this.time('sendTransaction', () => this.inner.sendTransaction(wire));
  }
  sendTransaction: RegistryRpc['sendTransaction'] = (w) => this.meteredSend(w);
  getSignatureStatuses: RegistryRpc['getSignatureStatuses'] = (s) =>
    this.time('getSignatureStatuses', () => this.inner.getSignatureStatuses(s));
  getTransaction: RegistryRpc['getTransaction'] = (s, c) =>
    this.time('getTransaction', () => this.inner.getTransaction(s, c));
}

/**
 * Client-side fault injection on top of a real RPC. `onSend` decides, per outgoing wire
 * transaction, whether it is forwarded and whether the response is lost.
 */
export type SendFault = 'forward' | 'forward-lose-response' | 'withhold';

export class FaultRpc extends MeteredRpc {
  /** Wire transactions withheld by the fault, in order (they can be sent later by the test). */
  readonly withheld: Base64EncodedWireTransaction[] = [];
  readonly injected: { fault: SendFault; at: number }[] = [];
  private sends = 0;
  private readonly onSend: (wire: Base64EncodedWireTransaction, index: number) => SendFault;
  private readonly signatureOf: (wire: Base64EncodedWireTransaction) => Signature;
  constructor(
    inner: RegistryRpc,
    onSend: (wire: Base64EncodedWireTransaction, index: number) => SendFault,
    signatureOf: (wire: Base64EncodedWireTransaction) => Signature,
  ) {
    super(inner);
    this.onSend = onSend;
    this.signatureOf = signatureOf;
  }

  override sendTransaction: RegistryRpc['sendTransaction'] = async (wire) => {
    const index = this.sends;
    this.sends += 1;
    const fault = this.onSend(wire, index);
    if (fault !== 'forward') {
      this.injected.push({ fault, at: index });
    }
    if (fault === 'withhold') {
      this.withheld.push(wire);
      return this.signatureOf(wire);
    }
    const signature = await this.meteredSend(wire);
    if (fault === 'forward-lose-response') {
      throw new Error('injected fault: send response lost after the RPC accepted the transaction');
    }
    return signature;
  };
}

// ------------------------------------------------------------------------------- environment

export interface Environment {
  readonly args: Args;
  /** The kit RPC (test clusters: includes the local faucet's requestAirdrop). */
  readonly kit: Rpc<SolanaRpcApi>;
  readonly rpc: RegistryRpc;
  readonly events: RegistryEvent[];
}

export function environment(args: Args): Environment {
  // A plain URL types the RPC as the cluster-neutral API; the local validator also serves the
  // test-cluster methods (requestAirdrop), so the full test-cluster API type is asserted.
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-assertion
  const kit = createSolanaRpc(args.url) as Rpc<SolanaRpcApi>;
  return { args, kit, rpc: fromKitRpc(kit), events: [] };
}

/** Status polling suited to a local validator (~400 ms slots). */
export const LOCAL_RETRY: Partial<RetryPolicy> = {
  pollIntervalMs: 250,
  rebroadcastIntervalMs: 1500,
  maxPolls: 240,
};

export async function client(
  env: Environment,
  rpc: RegistryRpc,
  extra: {
    retry?: Partial<RetryPolicy>;
    events?: RegistryEvent[];
    onEvent?: (event: RegistryEvent) => void;
    expectedProgramDataSha256?: string;
  } = {},
): Promise<RegistryClient> {
  const sink = extra.events ?? env.events;
  return RegistryClient.create({
    endpoint: env.args.url,
    cluster: parseNetwork(env.args.network),
    programId: env.args.program,
    expectedProgramDataSha256: extra.expectedProgramDataSha256 ?? env.args.programSha256,
    rpc,
    commitment: 'confirmed',
    retry: { ...LOCAL_RETRY, ...extra.retry },
    onEvent: (event) => {
      sink.push(event);
      extra.onEvent?.(event);
    },
  });
}

/** Local test SOL from the validator's own faucet (never an external faucet). */
export async function airdrop(env: Environment, to: Address, sol: bigint): Promise<void> {
  const signature = await env.kit.requestAirdrop(to, lamports(sol * 1_000_000_000n)).send();
  for (let i = 0; i < 120; i += 1) {
    const { value } = await env.kit.getSignatureStatuses([signature]).send();
    const status = value[0];
    if (status?.confirmationStatus === 'confirmed' || status?.confirmationStatus === 'finalized') {
      if (status.err !== null) {
        throw new Error('airdrop failed');
      }
      return;
    }
    await sleep(250);
  }
  throw new Error('airdrop not confirmed');
}

export async function fundedSigner(env: Environment, sol = 20n): Promise<KeyPairSigner> {
  const signer = await generateKeyPairSigner();
  await airdrop(env, signer.address, sol);
  return signer;
}

export interface CountingAuthorizer extends RegistryAuthorizer {
  /** Number of messages this wrapper has signed. */
  readonly signed: number;
  /** The last signature (public data; kept in memory for the replay scenarios, never written). */
  readonly last: Uint8Array | undefined;
}

/** Counts signatures; optionally replaces the signing function (fault scenarios). */
export function counting(
  inner: RegistryAuthorizer,
  sign: (message: Uint8Array) => Promise<Uint8Array> = (m) => inner.sign(m),
): CountingAuthorizer {
  let signed = 0;
  let last: Uint8Array | undefined;
  const wrapper = {
    publicKey: inner.publicKey,
    async sign(message: Uint8Array): Promise<Uint8Array> {
      signed += 1;
      last = await sign(message);
      return last;
    },
    get signed() {
      return signed;
    },
    get last() {
      return last;
    },
    toJSON: () => ({ authorizer: 'ML-DSA-65 (counting test wrapper)' }),
  };
  return wrapper;
}

/** Directory of the WebAssembly module built by `npm run build:wasm` (or the documented
 * non-standard build); see the P4 report for which build produced the evidence. */
export const WASM_DIR = new URL('../../typescript/wasm/', import.meta.url);

const backends = new Map<BackendName, Promise<Backend>>();

/** Loads (once) the native addon or the WebAssembly module of @solqrypt/sdk. */
export function loadBackend(name: BackendName): Promise<Backend> {
  let loaded = backends.get(name);
  if (loaded === undefined) {
    loaded =
      name === 'native'
        ? loadNodeBackend()
        : (async () => {
            const glue = (await import(new URL('solqrypt_wasm.js', WASM_DIR).href)) as WasmGlue;
            const wasm = readFileSync(fileURLToPath(new URL('solqrypt_wasm_bg.wasm', WASM_DIR)));
            return loadWasmBackend({ glue, wasm });
          })();
    backends.set(name, loaded);
  }
  return loaded;
}

export async function mlDsaScheme(name: BackendName): Promise<SignatureScheme<'ML-DSA-65'>> {
  return (await loadBackend(name)).signatureScheme('ML-DSA-65');
}

export interface MlDsaKey {
  /** The backend that holds the private key. */
  readonly backend: BackendName;
  /** The SDK-backed authorizer, bound to this network, program and owner. */
  readonly raw: RegistryAuthorizer;
  /** The authorization network the key is bound to (from `env.args.network`). */
  readonly network: RegistryCluster;
  /** The 32-byte network id the authorizer accepts (a copy). */
  readonly networkId: Uint8Array;
  readonly keyPair: KeyPair<'ML-DSA-65'>;
  readonly destroy: () => void;
}

function bind(
  env: Environment,
  backend: BackendName,
  scheme: SignatureScheme<'ML-DSA-65'>,
  keyPair: KeyPair<'ML-DSA-65'>,
  owner: Address,
): MlDsaKey {
  const network = parseNetwork(env.args.network);
  const networkId = networkIdFor(network);
  const raw = backendAuthorizer(scheme, keyPair, {
    networkId,
    programId: env.args.program,
    owner,
  });
  return {
    backend,
    raw,
    network,
    networkId: networkId.slice(),
    keyPair,
    destroy: () => {
      keyPair.privateKey.destroy();
    },
  };
}

/**
 * A fresh ML-DSA-65 key pair held by @solqrypt/sdk (private key in a Rust handle), in the
 * selected backend (default: the run's `--backend`).
 */
export async function mlDsaKey(
  env: Environment,
  owner: Address,
  backend: BackendName = env.args.backend,
): Promise<MlDsaKey> {
  const scheme = await mlDsaScheme(backend);
  return bind(env, backend, scheme, await scheme.generateKeyPair(), owner);
}

/**
 * The same private key in the other backend: sealed with a random in-memory password by the
 * backend that holds it and opened by `target` (shared keystore format). The sealed bytes and
 * the password exist only in memory for the duration of the call.
 */
export async function transferKey(
  env: Environment,
  key: MlDsaKey,
  target: BackendName,
  owner: Address,
): Promise<MlDsaKey> {
  const password = crypto.getRandomValues(new Uint8Array(32));
  try {
    const sealed = await (
      await loadBackend(key.backend)
    ).keystore.seal(key.keyPair.privateKey, password);
    const handle = await (await loadBackend(target)).keystore.open(sealed, password);
    sealed.fill(0);
    if (handle.algorithm !== 'ML-DSA-65') {
      handle.destroy();
      throw new Error('keystore returned another algorithm');
    }
    const keyPair: KeyPair<'ML-DSA-65'> = {
      publicKey: key.keyPair.publicKey,
      privateKey: handle as KeyPair<'ML-DSA-65'>['privateKey'],
    };
    return bind(env, target, await mlDsaScheme(target), keyPair, owner);
  } finally {
    password.fill(0);
  }
}

export interface SyntheticIdentity {
  readonly owner: KeyPairSigner;
  readonly key: MlDsaKey;
  readonly authorizer: CountingAuthorizer;
  /** A second authorizer object for the same ML-DSA key (a second client). */
  readonly second: CountingAuthorizer;
  readonly destroy: () => void;
}

/** A fresh owner (funded by the local faucet) and a fresh ML-DSA-65 key. */
export async function syntheticIdentity(env: Environment): Promise<SyntheticIdentity> {
  const owner = await fundedSigner(env, 20n);
  const key = await mlDsaKey(env, owner.address);
  return {
    owner,
    key,
    authorizer: counting(key.raw),
    second: counting(key.raw),
    destroy: key.destroy,
  };
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function waitForSlot(env: Environment, slot: bigint): Promise<bigint> {
  for (;;) {
    const current = await env.kit.getSlot({ commitment: 'confirmed' }).send();
    if (current > slot) {
      return current;
    }
    await sleep(200);
  }
}

// ------------------------------------------------------------------------------- evidence

export function toJson(value: unknown): string {
  return JSON.stringify(
    value,
    (_key, v: unknown) => {
      if (typeof v === 'bigint') {
        return v.toString();
      }
      if (v instanceof Uint8Array) {
        return `<${String(v.length)} bytes>`;
      }
      if (v instanceof Error) {
        return { name: v.name, message: v.message, ...(v as unknown as Record<string, unknown>) };
      }
      return v;
    },
    2,
  );
}

/**
 * Refuses evidence that looks like secret material: Solana keypair arrays (64 numbers),
 * recovery-phrase markers or PEM private-key headers.
 */
export function assertNoSecrets(text: string): void {
  const patterns = [
    /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/,
    /seed phrase|recovery phrase|mnemonic/i,
    /BEGIN [A-Z ]*PRIVATE KEY/,
  ];
  for (const pattern of patterns) {
    if (pattern.test(text)) {
      throw new Error(`evidence refused: matches ${String(pattern)}`);
    }
  }
}

export function writeEvidence(path: string, value: unknown): void {
  const text = `${toJson(value)}\n`;
  assertNoSecrets(text);
  writeFileSync(path, text);
}

export function summarize(values: readonly number[]): {
  n: number;
  min: number;
  median: number;
  max: number;
} {
  const sorted = [...values].sort((a, b) => a - b);
  const pick = (q: number) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return {
    n: sorted.length,
    min: sorted[0] ?? 0,
    median: pick(0.5) ?? 0,
    max: sorted[sorted.length - 1] ?? 0,
  };
}

// ------------------------------------------------------------------------------- verification

/**
 * F8 (P4 revision 2): exact comparison of a landed transaction's status error with the result
 * recorded when it was sent. Success must stay success; a failure must decode to the same
 * registry error code, the same program error code and the same instruction index.
 */
export function sameTransactionResult(
  recorded: DecodedTransactionError | null,
  actualErr: unknown,
): boolean {
  if (recorded === null) {
    return actualErr === null;
  }
  if (actualErr === null || actualErr === undefined) {
    return false;
  }
  const actual = decodeTransactionError(actualErr);
  return (
    actual.code === recorded.code &&
    actual.programErrorCode === recorded.programErrorCode &&
    actual.instructionIndex === recorded.instructionIndex
  );
}

/** One backend's attempt to operate after revocation (F9). */
export interface RejectionProbe {
  readonly backend: BackendName;
  /** The registry error code thrown, or `no error`. */
  readonly code: string;
  /** Signatures the backend's authorizer made during the attempt. */
  readonly signedDelta: number;
  /** sendTransaction calls made during the attempt. */
  readonly sendsDelta: number;
}

/**
 * F9 (P4 revision 2): a probe passes only if this attempt itself was refused with `code` and
 * neither signed nor sent anything. Evaluate each backend's probe separately.
 */
export function rejectedWithoutEffects(probe: RejectionProbe, code: string): boolean {
  return probe.code === code && probe.signedDelta === 0 && probe.sendsDelta === 0;
}

/**
 * F10 (P4 revision 2): accounting of client receipts against confirmed outcomes, by distinct
 * signature. Every confirmed outcome must have exactly one receipt.
 */
export function receiptAccounting(
  receiptSignatures: readonly string[],
  confirmedSignatures: readonly string[],
): {
  receipts: number;
  distinctReceipts: number;
  duplicateReceipts: number;
  confirmedOutcomes: number;
  confirmedWithoutReceipt: string[];
} {
  const distinct = new Set(receiptSignatures);
  const confirmed = [...new Set(confirmedSignatures)];
  return {
    receipts: receiptSignatures.length,
    distinctReceipts: distinct.size,
    duplicateReceipts: receiptSignatures.length - distinct.size,
    confirmedOutcomes: confirmed.length,
    confirmedWithoutReceipt: confirmed.filter((signature) => !distinct.has(signature)),
  };
}
