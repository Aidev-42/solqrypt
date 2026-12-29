/**
 * M5.6 P5 Devnet acceptance scenario (D1–D8). Run by the owner, on the owner's machine, after an
 * approved deployment. State-changing: it sends Devnet transactions paid by the owner's
 * disposable keypairs. It never requests airdrops and never transfers funds between accounts.
 *
 *   node sdk/registry/devnet/acceptance-devnet.ts --url https://api.devnet.solana.com \
 *     --program <PROGRAM_ID> --owner-a ~/.config/solqrypt-devnet/<run>/owner-a.json \
 *     --relayer .../relayer.json --owner-b .../owner-b.json --out devnet-evidence.json \
 *     --approve "RUN ACCEPTANCE ON <PROGRAM_ID> IN DEVNET AT api.devnet.solana.com" \
 *     [--allow-landed-failures] [--backend native|wasm]
 *
 * `--approve` must be the exact phrase bound to the program, the cluster and the endpoint host.
 * Before any transaction is sent: the endpoint and the complete genesis hash are checked; the
 * acceptance preflight (D1) must be ready (program deployed with exactly the build, roles
 * configured and funded) — otherwise the run stops and records the refusal; the program hash is
 * verified (D2); and the network binding of both ML-DSA keys is proven (F11). Every transaction
 * must reach `finalized`. D5 refusals are simulated by default; `--allow-landed-failures` also
 * lands one replayed operation and one classical-only revocation as failed transactions.
 *
 * Rehearsal modes (loopback URL only; the Devnet genesis is refused):
 *   --rehearsal-devnet-elf  the actual Devnet build on a local validator, Devnet-domain messages
 *                           (the client sees the Devnet genesis through devnet-elf-rpc.ts);
 *   --rehearsal-localnet    the localnet build, localnet-domain messages (P4 configuration).
 * Their evidence is marked with the mode and carries no Explorer links.
 */
import { performance } from 'node:perf_hooks';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';

import {
  address,
  createSolanaRpc,
  type Address,
  type KeyPairSigner,
  type Signature,
} from '@solana/kit';
import {
  COUNTER,
  fromKitRpc,
  findCounterAddress,
  findStageAddress,
  IdentityStatus,
  IDENTITY,
  incrementInstruction,
  KEY_ACCOUNT,
  MessageKind,
  PRECOMPUTE,
  decodeTransactionError,
  RegistryClient,
  RegistryError,
  revokeInstruction,
  signatureFragmentInstructions,
  STAGE,
  verifyProgram,
  type OperationOutcome,
  type ProgramIdentity,
  type RegistryEvent,
  type SentTransaction,
} from '@solqrypt/registry';

import {
  counting,
  mlDsaKey,
  type Args,
  type BackendName,
  type Environment,
} from '../integration/harness.ts';
import { sendRaw, simulateRaw, type RawResult, type SimulatedRaw } from '../integration/raw.ts';
import {
  approvalPhrase,
  assertProfileEndpoint,
  assertProfileGenesis,
  explorerAddress,
  explorerTx,
  loadKeypairSigner,
  modeFromArgv,
  profileFor,
  sol,
} from './common.ts';
import { kitFetchTx } from './chain.ts';
import { createBroadcastGuard } from './broadcast-guard.ts';
import { type Reservation, reserveEvidence } from './evidence-io.ts';
import { devnetElfView } from './devnet-elf-rpc.ts';
import { estimate } from './estimate.ts';
import { assertNetworkBinding, type NetworkBindingRecord } from './network-binding.ts';
import { runPreflight } from './preflight.ts';
import {
  d5Verdict,
  REPLAY_EXPIRY_SLOTS,
  slotsPerTransaction,
  stageReplay,
} from './replay-scenario.ts';
import { rawTerminalJournalEntry } from './raw-outcome-journal.ts';

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}
function required(argv: readonly string[], name: string): string {
  const v = arg(argv, name);
  if (v === undefined) {
    throw new Error(`missing --${name}`);
  }
  return v;
}

// A refused gate or an unexpected failure prints one line (no stack, no transaction bytes).
// After the first network read, a failure writes the records gathered so far as incomplete
// evidence (exclusive creation; F17), so landed transactions are never lost.
let onFailure: ((message: string) => void) | null = null;
const pending: { reservation?: Reservation } = {};
process.on('uncaughtException', (error) => {
  const code = error instanceof RegistryError ? `${error.code}: ` : '';
  console.error(`REFUSED ${code}${error.message}`);
  onFailure?.(`${code}${error.message}`);
  if (onFailure === null) {
    pending.reservation?.abandon();
  }
  process.exit(2);
});
const argv = process.argv;
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const mode = modeFromArgv(argv);
const profile = profileFor(mode);
const rehearsal = profile.rehearsal;
const url = arg(argv, 'url') ?? (rehearsal ? '' : 'https://api.devnet.solana.com');
assertProfileEndpoint(url, profile);
const programId = address(required(argv, 'program'));
const phrase = approvalPhrase(`RUN ACCEPTANCE ON ${programId}`, profile, url);
if (arg(argv, 'approve') !== phrase) {
  throw new Error(`approval gate: --approve must be exactly "${phrase}"`);
}
const expectedSha = profile.binarySha256;
const allowLandedFailures = argv.includes('--allow-landed-failures');
const backendArg = arg(argv, 'backend') ?? 'native';
if (backendArg !== 'native' && backendArg !== 'wasm') {
  throw new Error('--backend must be native or wasm');
}
const backend: BackendName = backendArg;
// Rehearsal-only test hook: kill the process (SIGKILL) after N confirmed transactions, to show
// that confirmed signatures survive in the reserved evidence file.
const killAfterHook = process.env['SOLQRYPT_TEST_KILL_AFTER_CONFIRMED'];
if (killAfterHook !== undefined && !rehearsal) {
  throw new Error('SOLQRYPT_TEST_KILL_AFTER_CONFIRMED is a rehearsal-only test hook');
}
const killAfter = killAfterHook === undefined ? null : Number(killAfterHook);
const out = required(argv, 'out');
const commitment = 'finalized' as const;
// F17: the destination and its signature journal are created exclusively (and the directory
// checked) before anything is read or sent; the tool then changes only these reserved files.
const reservation = reserveEvidence(
  out,
  { tool: 'solqrypt-devnet-acceptance', version: 2, mode, programId },
  { journal: true },
);
pending.reservation = reservation;
// Signature journal (crash-safe, append-only, `<out>.journal`): every transaction's signature and
// recent blockhash are appended and flushed before its first broadcast (broadcast guard, see
// broadcast-guard.ts), and every sent, confirmed and failed event afterwards, each before the
// snapshot of the evidence file is replaced; landed transactions stay recoverable even if an
// operation fails before returning its result, the process is killed, or a snapshot cannot be
// written. See CRASH-SAFETY.md.
interface JournalEntry extends Record<string, unknown> {
  event: string;
  label: string;
  signature: string;
  slot?: bigint;
  blockhash?: string | null;
}
const journal: JournalEntry[] = [];
// First persistence failure: nothing is broadcast after it, and the guarded transports refuse
// every further request (fail closed before the next broadcast).
let persistenceFailure: string | null = null;
let header: Record<string, unknown> = {
  tool: 'solqrypt-devnet-acceptance',
  version: 2,
  mode,
  cluster: mode,
  network: profile.network,
  networkIdHex: profile.networkIdHex,
  endpointHost: new URL(url).host,
  programId,
  programExplorer: profile.explorer ? explorerAddress(programId) : null,
  programSha256: expectedSha,
  backend,
  allowLandedFailures,
  commitment,
};
function persist(): void {
  try {
    reservation.write({
      ...header,
      incomplete: true,
      journal,
      gates,
      transactions,
      simulations: simulations.map((x) => ({ ...x, logs: x.logs.slice(-12) })),
    });
  } catch (error) {
    persistenceFailure ??= `evidence snapshot: ${error instanceof Error ? error.message : String(error)}`;
  }
}
/** Journals one signature event (durable first), then replaces the snapshot. Never throws. */
function record(entry: JournalEntry): void {
  journal.push(entry);
  try {
    reservation.append(entry);
  } catch (error) {
    persistenceFailure ??= `signature journal: ${error instanceof Error ? error.message : String(error)}`;
    // Last resort for a public signature that could not be persisted.
    console.error(`UNPERSISTED ${entry.event} ${entry.signature} ${entry.label}`);
  }
  persist();
}
/** Stops the run (before any further transaction) after a persistence failure. */
function assertPersisted(): void {
  if (persistenceFailure !== null) {
    throw new Error(`evidence persistence failed, run stopped: ${persistenceFailure}`);
  }
}
function journalSent(signature: string, label: string): void {
  record({ event: 'sent', label, signature });
  assertPersisted(); // called before the first broadcast: nothing is sent unpersisted
}
// Every broadcast of the client and of the raw sends goes through the guarded transports below:
// the signature is journaled (durably) first, and after a persistence failure nothing more is
// requested from the cluster.
const broadcastGuard = createBroadcastGuard({
  failure: () => persistenceFailure,
  beforeBroadcast: (id) => {
    record({ event: 'broadcast', label: '(before broadcast)', ...id });
    assertPersisted();
  },
});

const kit = broadcastGuard.guard(createSolanaRpc(url));
// The real RPC: every read, simulation and send of the tool itself goes here (guarded).
const rpc = broadcastGuard.guard(fromKitRpc(kit));
const realGenesis = await rpc.getGenesisHash();
assertProfileGenesis(realGenesis, profile);
header = { ...header, genesisHash: realGenesis };
// Run-start context, durable before any broadcast: the finalized slot now is a lower bound for
// the slot of every transaction this run can land (their blockhashes are fetched later), which
// lets recovery check that a node's history covers the whole run (F-R5-02).
{
  const finalizedSlot = await kit.getSlot({ commitment: 'finalized' }).send();
  try {
    reservation.append({ event: 'run-start', finalizedSlot, genesisHash: realGenesis });
  } catch (error) {
    throw new Error(
      `evidence persistence failed before any transaction: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}
// The client's view: the real RPC, except in the Devnet-ELF rehearsal (see devnet-elf-rpc.ts).
const clientRpc = broadcastGuard.guard(
  mode === 'rehearsal-devnet-elf' ? (await devnetElfView(url, rpc)).rpc : rpc,
);
const args: Args = {
  url,
  program: programId,
  programSha256: expectedSha,
  out,
  backend,
  network: profile.network,
};
const env = { args, kit, rpc, events: [] } as unknown as Environment;

interface TxRecord {
  step: string;
  label: string;
  signature: Signature;
  slot: bigint | null;
  bytes: number;
  computeUnits: bigint | null;
  feeLamports: bigint | null;
  error: unknown;
  explorer: string | null;
}
const transactions: TxRecord[] = [];
const seen = new Set<string>();
const simulations: (SimulatedRaw & { step: string })[] = [];
const gates: Record<string, { pass: boolean; detail: unknown }> = {};
const started = performance.now();
// From here on, any failure leaves the gathered records (and the journal) as incomplete evidence.
onFailure = (message) => {
  try {
    reservation.append({ event: 'stopped', error: message });
  } catch {
    // the journal keeps every earlier record either way
  }
  try {
    reservation.write({
      ...header,
      incomplete: true,
      error: message,
      journal,
      gates,
      transactions,
      simulations: simulations.map((x) => ({ ...x, logs: x.logs.slice(-12) })),
    });
    reservation.close();
    console.error(
      `incomplete evidence (${String(transactions.length)} transactions, ${String(journal.length)} journal entries) written to ${out}`,
    );
  } catch (error) {
    console.error(
      `incomplete evidence snapshot not written: ${error instanceof Error ? error.message : String(error)}; the signature journal ${String(reservation.journalPath)} keeps every recorded signature`,
    );
    reservation.close();
  }
};

function link(signature: string): string | null {
  return profile.explorer ? explorerTx(signature) : null;
}
function keep(step: string, txs: readonly SentTransaction[]): void {
  for (const tx of txs) {
    if (!seen.has(tx.signature)) {
      seen.add(tx.signature);
      transactions.push({
        step,
        label: tx.label,
        signature: tx.signature,
        slot: tx.slot,
        bytes: tx.bytes,
        computeUnits: tx.computeUnits,
        feeLamports: tx.feeLamports,
        error: null,
        explorer: link(tx.signature),
      });
    }
  }
  persist();
  assertPersisted();
}
function keepRaw(step: string, r: RawResult): void {
  if (!seen.has(r.signature)) {
    seen.add(r.signature);
    transactions.push({
      step,
      label: r.label,
      signature: r.signature,
      slot: r.slot,
      bytes: r.bytes,
      computeUnits: r.computeUnits,
      feeLamports: r.feeLamports,
      error: r.error,
      explorer: link(r.signature),
    });
    const terminal = rawTerminalJournalEntry(r);
    if (terminal !== null) {
      // record() appends durably before replacing the snapshot, which now includes the receipt.
      // The seen-set keeps this event unique; any persistence failure stops the caller.
      record(terminal);
      assertPersisted();
      return;
    }
  }
  persist();
  assertPersisted();
}
function gate(id: string, pass: boolean, detail: unknown): void {
  gates[id] = { pass, detail };
  console.log(`${pass ? 'PASS' : 'FAIL'} ${id}`);
}
async function balance(a: Address): Promise<bigint> {
  return (await kit.getBalance(a, { commitment }).send()).value;
}
async function codeOf(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
    return 'no error';
  } catch (error) {
    return error instanceof RegistryError ? error.code : String(error);
  }
}

const ownerA: KeyPairSigner = await loadKeypairSigner(required(argv, 'owner-a'), root);
const relayer: KeyPairSigner = await loadKeypairSigner(required(argv, 'relayer'), root);
const ownerB: KeyPairSigner = await loadKeypairSigner(required(argv, 'owner-b'), root);
const events: RegistryEvent[] = [];
let abortOnEvent: ((e: RegistryEvent) => void) | undefined;

// D1: acceptance preflight (read-only). Not ready = stop here, before any write.
const pre = await runPreflight(
  {
    url,
    mode,
    purpose: 'accept',
    program: readFileSync(resolve(root, profile.binaryFile)),
    programId,
    roles: { 'owner-a': ownerA.address, relayer: relayer.address, 'owner-b': ownerB.address },
  },
  {
    rpc,
    getVersion: async () => (await kit.getVersion().send())['solana-core'],
    getBalance: balance,
  },
);
gate('D1 cluster', pre.ready, {
  genesis: pre.genesisHash,
  blockers: pre.blockers,
  checks: pre.checks.filter((c) =>
    ['genesis-hash', 'cluster-version', 'feature-simd-0500', 'feature-transaction-v1'].includes(
      c.id,
    ),
  ),
});
function refuse(reason: string): never {
  onFailure = null;
  reservation.write({
    ...header,
    refused: reason,
    gates,
    transactions,
    simulations: [],
  });
  reservation.close();
  console.error(`REFUSED before any transaction: ${reason}`);
  process.exit(2);
}
if (!pre.ready) {
  refuse(`D1 not ready: ${pre.blockers.join('; ')}`);
}
let client: RegistryClient;
try {
  client = await RegistryClient.create({
    endpoint: url,
    cluster: profile.network,
    programId,
    expectedProgramDataSha256: expectedSha,
    rpc: clientRpc,
    commitment,
    retry: { pollIntervalMs: 1000, rebroadcastIntervalMs: 2000, maxPolls: 300 },
    onEvent: (e) => {
      events.push(e);
      if (
        e.type === 'transaction-sent' ||
        e.type === 'transaction-confirmed' ||
        e.type === 'transaction-failed'
      ) {
        // The client ignores handler exceptions: a persistence failure here makes the guarded
        // transport refuse the client's next request, before any further broadcast.
        record({
          event: e.type.slice('transaction-'.length),
          label: e.label,
          signature: e.signature,
          ...('slot' in e ? { slot: e.slot } : {}),
        });
        if (
          killAfter !== null &&
          journal.filter((j) => j.event === 'confirmed').length >= killAfter
        ) {
          process.kill(process.pid, 'SIGKILL');
        }
      }
      abortOnEvent?.(e);
    },
  });
} catch (error) {
  refuse(
    `client: ${error instanceof RegistryError ? `${error.code}: ` : ''}${error instanceof Error ? error.message : String(error)}`,
  );
}

// D2 (before): deployed ProgramData hash = the expected build.
let before: ProgramIdentity;
try {
  before = await verifyProgram(rpc, programId, expectedSha, commitment);
} catch (error) {
  refuse(`D2: ${error instanceof Error ? error.message : String(error)}`);
}
// A program becomes invocable only in a slot after its deployment slot: wait for that slot to be
// finalized, so the first transaction is not refused as an unknown program.
for (let i = 0; ; i++) {
  const slot = await kit.getSlot({ commitment }).send();
  if (slot > before.lastDeploySlot + 1n) {
    break;
  }
  if (i >= 240) {
    throw new Error('the deployment slot did not finalize within 120 s');
  }
  await new Promise((r) => setTimeout(r, 500));
}
const roles = { 'owner-a': ownerA.address, relayer: relayer.address, 'owner-b': ownerB.address };
const balancesBefore = Object.fromEntries(
  await Promise.all(Object.entries(roles).map(async ([k, a]) => [k, await balance(a)] as const)),
);

const keyA = await mlDsaKey(env, ownerA.address, backend);
const keyB = await mlDsaKey(env, ownerB.address, backend);
// F11: both keys must be bound to the network of this build, proven before any write.
let binding: NetworkBindingRecord[];
try {
  binding = [
    await assertNetworkBinding(keyA, profile, programId, ownerA.address),
    await assertNetworkBinding(keyB, profile, programId, ownerB.address),
  ];
} catch (error) {
  keyA.destroy();
  keyB.destroy();
  refuse(`network binding: ${error instanceof Error ? error.message : String(error)}`);
}
const authA = counting(keyA.raw);
const authB = counting(keyB.raw);
try {
  // D3: enrollment.
  const enrolled = await client.enroll({ owner: ownerA, payer: ownerA, authorizer: authA });
  keep('D3 enrollment', enrolled.transactions);
  const identityA = await client.getIdentity(ownerA.address);
  gate(
    'D3 enrollment',
    enrolled.activation?.kind === 'confirmed' &&
      identityA?.status === IdentityStatus.Active &&
      enrolled.transactions.length === 11,
    {
      transactions: enrolled.transactions.length,
      // Measured: Solana signatures from the fees (5,000 lamports each), ML-DSA proof signatures
      // from the authorizer.
      solanaSignatures: transactions
        .filter((t) => t.step === 'D3 enrollment')
        .reduce((n, t) => n + (t.feeLamports ?? 0n) / 5_000n, 0n),
      mlDsaProofSignatures: authA.signed,
      identity: identityA?.address,
    },
  );

  // D4: counter and three increments by the relayer (the third prepared explicitly for D5).
  keep('D4 counter', [await client.createCounter({ owner: ownerA.address, payer: ownerA })]);
  for (let i = 0; i < 2; i += 1) {
    const o = await client.increment({
      owner: ownerA.address,
      submitter: relayer,
      authorizer: authA,
    });
    keep('D4 increments', o.transactions);
  }
  // The D5 replay authorization: its validity is signed into its message here, before it is
  // signed, and covers D4 and the D5 replay staging (F-R7-01, replay-scenario.ts).
  const prepared = await client.prepareAuthorization({
    owner: ownerA.address,
    kind: MessageKind.CounterIncrement,
    expirySlots: REPLAY_EXPIRY_SLOTS,
  });
  const signature = await authA.sign(prepared.message);
  const third: OperationOutcome = await client.submitPrepared({
    prepared,
    signature,
    submitter: relayer,
  });
  keep('D4 increments', third.transactions);
  const identity = identityA?.address ?? ownerA.address;
  const counter = await client.getCounter(identity);
  const afterInc = await client.getIdentity(ownerA.address);
  gate(
    'D4 increments',
    third.kind === 'confirmed' && counter?.value === 3n && afterInc?.sequence === 4n,
    {
      counter: counter?.value,
      sequence: afterInc?.sequence,
    },
  );

  // D5: replay and classical-only revocation are refused. The consumed third authorization is
  // replayed unchanged (same message, nonce, expiry slot and signature bytes); all four fragments
  // must be staged, within the remaining slot budget, before the nonce refusal is tested
  // (F-R7-01, replay-scenario.ts). No step is retried.
  const before = { counter: counter?.value ?? null, sequence: afterInc?.sequence ?? null };
  const replayKind = (await client.submitPrepared({ prepared, signature, submitter: relayer }))
    .kind;
  const [relayerStage] = await findStageAddress(programId, identity, relayer.address);
  const [counterAddress] = await findCounterAddress(programId, identity);
  const replayFragments = signatureFragmentInstructions({
    programId,
    payer: relayer.address,
    identity,
    stage: relayerStage,
    nonce: prepared.nonce,
    expirySlot: prepared.expirySlot,
    signature,
  });
  const perTransaction = slotsPerTransaction(
    transactions.filter((t) => t.step === 'D4 increments').map((t) => t.slot),
  );
  const staging = await stageReplay({
    nonce: prepared.nonce,
    expirySlot: prepared.expirySlot,
    signature,
    fragments: replayFragments.length,
    perTransaction,
    transport: {
      tipSlot: () => kit.getSlot({ commitment: 'processed' }).send(),
      sendFragment: async (index, label) => {
        const ix = replayFragments[index];
        if (ix === undefined) {
          throw new Error(`no replay fragment ${String(index)}`);
        }
        const landedFragment = await sendRaw(
          env,
          relayer,
          [ix],
          label,
          undefined,
          commitment,
          journalSent,
        );
        keepRaw('D5 replay staging', landedFragment);
        return landedFragment;
      },
      readStage: () => client.getStage(identity, relayer.address),
    },
  });
  if (!staging.complete) {
    console.error(`D5 replay staging: ${String(staging.failure)}`);
  }
  const accounts = {
    programId,
    identity,
    key: afterInc?.keyAccount ?? identity,
    precompute: afterInc?.precompute ?? identity,
  };
  const replayIx = incrementInstruction({
    ...accounts,
    submitter: relayer.address,
    stage: relayerStage,
    counter: counterAddress,
  });
  const replaySim = await simulateRaw(
    env,
    relayer,
    [replayIx],
    'replayed increment (simulation)',
    1_400_000,
  );
  simulations.push({ step: 'D5 replay', ...replaySim });
  const [ownerStage] = await findStageAddress(programId, identity, ownerA.address);
  const revokeIx = revokeInstruction({ ...accounts, submitter: ownerA.address, stage: ownerStage });
  const revokeSim = await simulateRaw(
    env,
    ownerA,
    [revokeIx],
    'classical-only revocation (simulation)',
    1_400_000,
  );
  simulations.push({ step: 'D5 classical-only revoke', ...revokeSim });
  let landedReplay: RawResult | null = null;
  let landedRevoke: RawResult | null = null;
  if (allowLandedFailures) {
    // A replay whose staging is incomplete would only be refused with STAGE_INCOMPLETE, which
    // is not the refusal under test: it is not sent.
    if (staging.complete) {
      landedReplay = await sendRaw(
        env,
        relayer,
        [replayIx],
        'replayed increment (landed failure)',
        1_400_000,
        commitment,
        journalSent,
      );
      keepRaw('D5 landed failures', landedReplay);
    }
    landedRevoke = await sendRaw(
      env,
      ownerA,
      [revokeIx],
      'classical-only revocation (landed failure)',
      1_400_000,
      commitment,
      journalSent,
    );
    keepRaw('D5 landed failures', landedRevoke);
  }
  const afterReplay = await client.getIdentity(ownerA.address);
  const after = {
    counter: (await client.getCounter(identity))?.value ?? null,
    sequence: afterReplay?.sequence ?? null,
  };
  const d5 = d5Verdict({
    clientReplay: replayKind,
    staging,
    replaySimulation: replaySim.error,
    revokeSimulation: revokeSim.error,
    allowLandedFailures,
    landedReplay: landedReplay?.error,
    landedRevoke: landedRevoke?.error,
    before,
    after,
  });
  gate('D5 refusals', d5.pass, {
    client: replayKind,
    replay: replaySim.error,
    classicalRevoke: revokeSim.error,
    landed: [landedReplay, landedRevoke]
      .filter((r): r is RawResult => r !== null)
      .map((r) => ({ signature: r.signature, error: r.error })),
    counterUnchanged: after.counter !== null && after.counter === before.counter,
    sequenceUnchanged: after.sequence !== null && after.sequence === before.sequence,
    authorization: {
      nonce: prepared.nonce,
      preparedAtSlot: prepared.preparedAtSlot,
      expirySlot: prepared.expirySlot,
      validitySlots: REPLAY_EXPIRY_SLOTS,
      consumedBy: 'D4 increments (third)',
    },
    replayStaging: {
      complete: staging.complete,
      failure: staging.failure,
      slotsPerTransaction: staging.perTransaction,
      steps: staging.steps,
      stage: staging.stage,
    },
    failures: d5.reasons,
  });

  // D6: revocation, refusal after revocation, rent recovery.
  const revoked = await client.revoke({
    owner: ownerA.address,
    submitter: relayer,
    authorizer: authA,
  });
  keep('D6 revocation', revoked.transactions);
  const postClient = await codeOf(() =>
    client.increment({ owner: ownerA.address, submitter: relayer, authorizer: authA }),
  );
  const postSim = await simulateRaw(
    env,
    relayer,
    [replayIx],
    'increment after revocation (simulation)',
    1_400_000,
  );
  simulations.push({ step: 'D6 post-revocation', ...postSim });
  const a0 = await balance(ownerA.address);
  const closed = await client.closeRevoked({ owner: ownerA });
  keep('D6 rent recovery', [closed]);
  const a1 = await balance(ownerA.address);
  const stageRecovery: Record<string, bigint> = {};
  for (const payer of [relayer, ownerA]) {
    const b0 = await balance(payer.address);
    keep('D6 rent recovery', [await client.closeStage({ identity, payer })]);
    stageRecovery[payer.address] = (await balance(payer.address)) - b0;
  }
  gate(
    'D6 revocation and rent recovery',
    revoked.kind === 'confirmed' &&
      postClient === 'REVOKED' &&
      postSim.error?.code === 'INVALID_STATE' &&
      a1 - a0 > 0n,
    {
      postRevocation: { client: postClient, program: postSim.error },
      closeRevokedRecovered: a1 - a0,
      closeStageRecovered: stageRecovery,
    },
  );

  // Owner B: partial enrollment stopped after the key upload; resume point checked; cancelled.
  const stop = new AbortController();
  let confirmed = 0;
  abortOnEvent = (e) => {
    if (e.type === 'transaction-confirmed' && (confirmed += 1) >= 3) {
      stop.abort();
    }
  };
  const interrupted = await codeOf(() =>
    client.enroll({ owner: ownerB, payer: ownerB, authorizer: authB, signal: stop.signal }),
  );
  abortOnEvent = undefined;
  const plan = await client.planEnrollment(ownerB.address, authB.publicKey);
  const cancel = await client.cancelEnrollment({ owner: ownerB });
  keep('owner B cancellation', [cancel]);
  const identityB = await client.getIdentity(ownerB.address);
  keep('owner B cancellation', [
    await client.closeStage({ identity: identityB?.address ?? ownerB.address, payer: ownerB }),
  ]);
  gate(
    'owner B interrupted and cancelled',
    interrupted === 'ABORTED' &&
      identityB?.status === IdentityStatus.Empty &&
      identityB.generation === 1n,
    {
      interrupted,
      resumeStep: (plan as { nextStep?: unknown }).nextStep,
      generation: identityB?.generation,
    },
  );
} finally {
  keyA.destroy();
  keyB.destroy();
}

// Owner B's partial-enrollment transactions came from events (no client result was returned):
// their size, fee, compute units and result are measured from the finalized transaction.
const fetchTx = kitFetchTx(kit);
for (const e of events) {
  if (e.type === 'transaction-confirmed' && !seen.has(e.signature)) {
    const tx = await fetchTx(e.signature);
    seen.add(e.signature);
    transactions.push({
      step: 'owner B partial enrollment',
      label: e.label,
      signature: e.signature,
      slot: tx?.slot ?? e.slot,
      bytes: tx?.bytes ?? 0,
      computeUnits: tx?.computeUnits ?? null,
      feeLamports: tx?.fee ?? null,
      error:
        tx === null
          ? 'not found at finalized'
          : tx.err === null || tx.err === undefined
            ? null
            : decodeTransactionError(tx.err),
      explorer: link(e.signature),
    });
  }
}

// D2 (after): program unchanged.
const after = await verifyProgram(rpc, programId, expectedSha, commitment);
gate(
  'D2 program hash',
  before.programDataSha256 === expectedSha &&
    after.programDataSha256 === expectedSha &&
    after.lastDeploySlot === before.lastDeploySlot,
  {
    expected: expectedSha,
    before: { sha256: before.programDataSha256, lastDeploySlot: before.lastDeploySlot },
    after: { sha256: after.programDataSha256, lastDeploySlot: after.lastDeploySlot },
    upgradeAuthority: after.upgradeAuthority,
  },
);

// D7: limits and totals against the estimate at the queried rent.
const balancesAfter = Object.fromEntries(
  await Promise.all(Object.entries(roles).map(async ([k, a]) => [k, await balance(a)] as const)),
);
const spent = Object.fromEntries(
  Object.keys(roles).map((k) => [k, (balancesBefore[k] ?? 0n) - (balancesAfter[k] ?? 0n)]),
);
const live = async (bytes: number) => rpc.getMinimumBalanceForRentExemption(bytes);
const rentCache = new Map<number, bigint>();
for (const s of [
  IDENTITY.length,
  KEY_ACCOUNT.length,
  PRECOMPUTE.length,
  STAGE.length,
  COUNTER.length,
]) {
  rentCache.set(s, await live(s));
}
const lpb = (await live(0)) / 128n;
const expected = estimate(
  (b) => rentCache.get(b) ?? (128n + BigInt(b)) * lpb,
  95_280,
  allowLandedFailures,
);
const scenarioSpent =
  (spent['owner-a'] ?? 0n) + (spent['relayer'] ?? 0n) + (spent['owner-b'] ?? 0n);
const expectedSpent =
  expected.roles['owner-a'].spent + expected.roles.relayer.spent + expected.roles['owner-b'].spent;
const withinTen =
  scenarioSpent * 10n >= expectedSpent * 9n && scenarioSpent * 10n <= expectedSpent * 11n;
// Every transaction needs measured compute units, size and fee (no zero or missing values).
const limits =
  transactions.length > 0 &&
  transactions.every(
    (t) =>
      t.computeUnits !== null &&
      t.computeUnits <= 1_400_000n &&
      t.bytes > 0 &&
      t.bytes <= 1232 &&
      t.feeLamports !== null &&
      t.slot !== null,
  );
gate('D7 limits and costs', limits && withinTen, {
  transactions: transactions.length,
  maxComputeUnits: transactions.reduce(
    (m, t) => ((t.computeUnits ?? 0n) > m ? (t.computeUnits ?? 0n) : m),
    0n,
  ),
  maxBytes: Math.max(...transactions.map((t) => t.bytes)),
  spent: Object.fromEntries(Object.entries(spent).map(([k, v]) => [k, sol(v)])),
  scenarioSpent: sol(scenarioSpent),
  expectedSpent: sol(expectedSpent),
  lamportsPerByte: lpb,
});

onFailure = null;
reservation.write({
  ...header,
  networkBinding: binding,
  durationSeconds: (performance.now() - started) / 1000,
  roles: Object.fromEntries(
    Object.entries(roles).map(([k, a]) => [
      k,
      { address: a, before: balancesBefore[k], after: balancesAfter[k] },
    ]),
  ),
  gates,
  transactions,
  simulations: simulations.map((s) => ({ ...s, logs: s.logs.slice(-12) })),
  note: 'D8: run verify-evidence.ts on this file to re-fetch every transaction at finalized.',
});
reservation.close();
const failed = Object.values(gates).filter((g) => !g.pass).length;
console.log(
  `${String(Object.keys(gates).length - failed)}/${String(Object.keys(gates).length)} gates passed; ${String(transactions.length)} finalized transactions recorded`,
);
process.exit(failed === 0 ? 0 : 1);
