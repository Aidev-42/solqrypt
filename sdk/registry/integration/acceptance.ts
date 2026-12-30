/**
 * M5.6 P4 acceptance run: @solqrypt/registry against a real local Agave validator running the
 * sBPF v3 registry program (localnet build).
 *
 *   AGAVE_BIN=... bash sdk/registry/integration/run-local.sh EVIDENCE_DIR acceptance
 *
 * Every scenario records its mode:
 *   - `real`: real validator transactions through the real @solana/kit RPC adapter, nothing
 *     injected;
 *   - `client-interruption`: real validator transactions; the client call is stopped on purpose
 *     with an AbortSignal (as a crash or a closed window would), then resumed by a new client;
 *   - `injected-fault`: real validator transactions; `FaultRpc` withholds a send, loses a send
 *     response or fails post-confirmation reads on the client side. The validator is unchanged.
 * The low-level path (`raw.ts`) bypasses the client's checks to show that the program itself
 * rejects replays, expired authorizations, foreign signatures and operations on revoked
 * identities.
 *
 * Output: a JSON file (`--out`) with every check, every receipt and the measurements; exit code
 * 1 if any check failed. No secret material is written (`writeEvidence` refuses it).
 */
import { performance } from 'node:perf_hooks';

import { type Address, type KeyPairSigner, type Signature } from '@solana/kit';
import {
  assessObservation,
  closeStageInstruction,
  COUNTER,
  createStageInstruction,
  findCounterAddress,
  findStageAddress,
  IDENTITY,
  IdentityStatus,
  activateInstruction,
  incrementInstruction,
  keyDigest,
  KEY_ACCOUNT,
  MessageKind,
  PRECOMPUTE,
  RegistryError,
  RpcFailure,
  signatureFragmentInstructions,
  STAGE,
  type OperationOutcome,
  type RegistryEvent,
  type SentTransaction,
} from '@solqrypt/registry';

import {
  client,
  counting,
  environment,
  FaultRpc,
  fundedSigner,
  MeteredRpc,
  loadBackend,
  mlDsaKey,
  parseArgs,
  receiptAccounting,
  sameTransactionResult,
  summarize,
  syntheticIdentity,
  waitForSlot,
  writeEvidence,
  type SyntheticIdentity,
} from './harness.ts';
import { inspectWire, sendRaw, type RawResult } from './raw.ts';

type Mode = 'real' | 'client-interruption' | 'injected-fault';

interface Check {
  readonly scenario: string;
  readonly mode: Mode;
  readonly check: string;
  readonly pass: boolean;
  readonly detail?: unknown;
}

const args = parseArgs(process.argv);
const env = environment(args);
const checks: Check[] = [];
const receipts: { scenario: string; mode: Mode; tx: SentTransaction }[] = [];
const rawResults: { scenario: string; result: RawResult }[] = [];
const latency: Record<string, number[]> = {};
const outcomes: { scenario: string; mode: Mode; outcome: OperationOutcome }[] = [];
const scenarioErrors: { scenario: string; error: string }[] = [];
const started = performance.now();

function check(scenario: string, mode: Mode, name: string, pass: boolean, detail?: unknown): void {
  checks.push({ scenario, mode, check: name, pass, ...(detail === undefined ? {} : { detail }) });
  console.log(`${pass ? 'PASS' : 'FAIL'} [${scenario}] (${mode}) ${name}`);
}

/** Signatures already recorded as client receipts (each receipt is kept exactly once). */
const receiptSignatures = new Set<string>();
let duplicateReceiptsIgnored = 0;

function keep(scenario: string, mode: Mode, txs: readonly SentTransaction[]): void {
  for (const tx of txs) {
    if (receiptSignatures.has(tx.signature)) {
      duplicateReceiptsIgnored += 1;
      continue;
    }
    receiptSignatures.add(tx.signature);
    receipts.push({ scenario, mode, tx });
  }
}

async function timed<T>(name: string, run: () => Promise<T>): Promise<T> {
  const start = performance.now();
  try {
    return await run();
  } finally {
    (latency[name] ??= []).push(performance.now() - start);
  }
}

async function codeOf(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
    return 'no error';
  } catch (error) {
    return error instanceof RegistryError ? error.code : `unexpected: ${String(error)}`;
  }
}

function sends(rpc: MeteredRpc): number {
  return rpc.calls.filter((c) => c.method === 'sendTransaction').length;
}

async function balance(a: Address): Promise<bigint> {
  return (await env.kit.getBalance(a, { commitment: 'confirmed' }).send()).value;
}

async function rent(size: number): Promise<bigint> {
  return env.rpc.getMinimumBalanceForRentExemption(size);
}

async function scenario(name: string, run: () => Promise<void>): Promise<void> {
  console.log(`--- ${name}`);
  try {
    await run();
  } catch (error) {
    const text = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
    scenarioErrors.push({ scenario: name, error: text });
    check(name, 'real', 'scenario completed without an unexpected error', false, text);
  }
}

function confirmed(
  outcome: OperationOutcome,
): Extract<OperationOutcome, { kind: 'confirmed' }> | undefined {
  return outcome.kind === 'confirmed' ? outcome : undefined;
}

/**
 * Queries signature statuses in chunks and checks each response: present, at confirmed or
 * finalized commitment, and (by default) without error.
 */
async function verifyStatuses(
  signatures: readonly Signature[],
  expect: (index: number, status: { err: unknown }) => boolean = (_i, status) =>
    status.err === null,
): Promise<{ responses: number; failures: { signature: Signature; reason: string }[] }> {
  let responses = 0;
  const failures: { signature: Signature; reason: string }[] = [];
  for (let start = 0; start < signatures.length; start += 100) {
    const chunk = signatures.slice(start, start + 100);
    const statuses = await env.rpc.getSignatureStatuses(chunk);
    responses += statuses.length;
    if (statuses.length !== chunk.length) {
      failures.push({
        signature: chunk[0] ?? ('' as Signature),
        reason: 'response count mismatch',
      });
      continue;
    }
    statuses.forEach((status, j) => {
      const signature = chunk[j] ?? ('' as Signature);
      if (status === null) {
        failures.push({ signature, reason: 'no status' });
      } else if (
        status.confirmationStatus !== 'confirmed' &&
        status.confirmationStatus !== 'finalized'
      ) {
        failures.push({ signature, reason: `commitment ${String(status.confirmationStatus)}` });
      } else if (!expect(start + j, status)) {
        failures.push({ signature, reason: 'unexpected transaction result' });
      }
    });
  }
  return { responses, failures };
}

// ------------------------------------------------------------------------------- setup

const metered = new MeteredRpc(env.rpc);
const main = await client(env, metered);
const identities: SyntheticIdentity[] = [];
const relayers: KeyPairSigner[] = [];
const confirmedIncrements = new Map<Address, number>();
const countIncrement = (owner: Address) => {
  confirmedIncrements.set(owner, (confirmedIncrements.get(owner) ?? 0) + 1);
};

try {
  await scenario('S0 connection and program checks', async () => {
    const genesis = await env.rpc.getGenesisHash();
    check(
      'S0 connection and program checks',
      'real',
      'client created (localnet genesis, loader-v3 program, ProgramData SHA-256)',
      true,
      {
        genesis,
        program: args.program,
      },
    );
    const wrong = await codeOf(() =>
      client(env, env.rpc, { expectedProgramDataSha256: '00'.repeat(32) }),
    );
    check(
      'S0 connection and program checks',
      'real',
      'wrong expected ProgramData SHA-256 → PROGRAM_MISMATCH',
      wrong === 'PROGRAM_MISMATCH',
      wrong,
    );
    const estimate = await main.estimateEnrollmentCost();
    check(
      'S0 connection and program checks',
      'real',
      'rent queried from the validator',
      estimate.rentLamports.identity > 0n,
      estimate,
    );
  });

  for (let i = 0; i < 4; i += 1) {
    relayers.push(await fundedSigner(env, 10n));
  }
  const [r1, r2, r3, r4] = relayers as [KeyPairSigner, KeyPairSigner, KeyPairSigner, KeyPairSigner];

  // ----------------------------------------------------------------- S1 enrollment, PoP
  await scenario('S1 enrollment and activation', async () => {
    for (let i = 0; i < 3; i += 1) {
      const id = await syntheticIdentity(env);
      identities.push(id);
      const result = await timed('enroll (complete)', () =>
        main.enroll({ owner: id.owner, payer: id.owner, authorizer: id.authorizer }),
      );
      keep('S1 enrollment and activation', 'real', result.transactions);
      const activation = result.activation;
      const identity = await main.getIdentity(id.owner.address);
      const digest = await keyDigest(id.authorizer.publicKey);
      const ok =
        activation?.kind === 'confirmed' &&
        identity?.status === IdentityStatus.Active &&
        identity.sequence === 1n &&
        identity.keyDigest !== null &&
        Buffer.from(identity.keyDigest).equals(Buffer.from(digest)) &&
        identity.activatedSlot > 0n;
      check(
        'S1 enrollment and activation',
        'real',
        `identity ${String(i + 1)}: ACTIVE, sequence 1, on-chain key digest = digest of our ML-DSA-65 key`,
        ok,
        {
          owner: id.owner.address,
          identity: identity?.address,
          transactions: result.transactions.length,
        },
      );
      check(
        'S1 enrollment and activation',
        'real',
        `identity ${String(i + 1)}: one ML-DSA signature (proof of possession)`,
        id.authorizer.signed === 1,
        id.authorizer.signed,
      );
      if (activation?.kind === 'confirmed') {
        outcomes.push({
          scenario: 'S1 enrollment and activation',
          mode: 'real',
          outcome: activation,
        });
        check(
          'S1 enrollment and activation',
          'real',
          `identity ${String(i + 1)}: activation observed in a coherent snapshot`,
          activation.observation.status === 'observed' && result.identity !== null,
          activation.observation,
        );
      }
    }
  });

  await scenario('S2 proof of possession enforced by the program', async () => {
    const owner = await fundedSigner(env, 20n);
    const claimed = await mlDsaKey(env, owner.address);
    const actual = await mlDsaKey(env, owner.address);
    // Claims key A, signs with key B: the program must refuse the activation.
    const liar = counting(claimed.raw, (m) => actual.raw.sign(m));
    try {
      let code: string;
      let simulated = false;
      let txs: readonly SentTransaction[] = [];
      try {
        const result = await main.enroll({ owner, payer: owner, authorizer: liar });
        txs = result.transactions;
        code =
          result.activation?.kind === 'rejected'
            ? result.activation.error.code
            : (result.activation?.kind ?? 'none');
        simulated =
          result.activation?.kind === 'rejected' && result.activation.error.simulated === true;
      } catch (error) {
        code = error instanceof RegistryError ? error.code : String(error);
        simulated = error instanceof RegistryError && error.simulated === true;
      }
      keep('S2 proof of possession enforced by the program', 'real', txs);
      const identity = await main.getIdentity(owner.address);
      check(
        'S2 proof of possession enforced by the program',
        'real',
        'activation with a signature from another key → INVALID_SIGNATURE',
        code === 'INVALID_SIGNATURE',
        { code, simulated },
      );
      check(
        'S2 proof of possession enforced by the program',
        'real',
        'identity stays PENDING_PROOF',
        identity?.status === IdentityStatus.PendingProof,
        identity?.status,
      );
      // The client stopped at simulation; the staged proof is now submitted as a landed
      // transaction so that the program's refusal is recorded on the ledger as well.
      if (identity?.keyAccount != null && identity.precompute !== null) {
        const [stage] = await findStageAddress(args.program, identity.address, owner.address);
        const landed = await sendRaw(
          env,
          owner,
          [
            activateInstruction({
              programId: args.program,
              owner: owner.address,
              identity: identity.address,
              key: identity.keyAccount,
              precompute: identity.precompute,
              stage,
            }),
          ],
          'raw activation with the foreign-key proof',
          1_400_000,
        );
        rawResults.push({
          scenario: 'S2 proof of possession enforced by the program',
          result: landed,
        });
        check(
          'S2 proof of possession enforced by the program',
          'real',
          'the same proof submitted as a landed transaction → INVALID_SIGNATURE on the ledger',
          landed.error?.code === 'INVALID_SIGNATURE',
          { error: landed.error, signature: landed.signature, slot: landed.slot },
        );
      }
      const before = await balance(owner.address);
      const cancel = await main.cancelEnrollment({ owner });
      keep('S2 proof of possession enforced by the program', 'real', [cancel]);
      const after = await balance(owner.address);
      const expected =
        (await rent(KEY_ACCOUNT.length)) +
        (await rent(PRECOMPUTE.length)) -
        (cancel.feeLamports ?? 0n);
      const cancelled = await main.getIdentity(owner.address);
      check(
        'S2 proof of possession enforced by the program',
        'real',
        'cancellation returns key and precomputation rent exactly (minus the fee)',
        after - before === expected,
        { recovered: after - before, expected },
      );
      check(
        'S2 proof of possession enforced by the program',
        'real',
        'identity EMPTY with generation 1 after cancellation',
        cancelled?.status === IdentityStatus.Empty && cancelled.generation === 1n,
        cancelled?.status,
      );
    } finally {
      claimed.destroy();
      actual.destroy();
    }
  });

  const [a, b] = identities as [SyntheticIdentity, SyntheticIdentity, SyntheticIdentity];

  // ----------------------------------------------------------------- S3 counter, increments
  await scenario('S3 counter and repeated increments', async () => {
    const created = await main.createCounter({ owner: a.owner.address, payer: a.owner });
    keep('S3 counter and repeated increments', 'real', [created]);
    for (let i = 1; i <= 10; i += 1) {
      const outcome = await timed('increment (stage + operation)', () =>
        main.increment({ owner: a.owner.address, submitter: r1, authorizer: a.authorizer }),
      );
      keep('S3 counter and repeated increments', 'real', outcome.transactions);
      outcomes.push({ scenario: 'S3 counter and repeated increments', mode: 'real', outcome });
      const c = confirmed(outcome);
      if (c) {
        countIncrement(a.owner.address);
      }
      check(
        'S3 counter and repeated increments',
        'real',
        `increment ${String(i)}: confirmed, nonce ${String(i)}, counter ${String(i)} observed`,
        c?.nonce === BigInt(i) &&
          c.observation.status === 'observed' &&
          c.observation.counter === BigInt(i),
        c?.observation,
      );
    }
    const counter = await main.getCounter(await main.findIdentity(a.owner.address));
    const identity = await main.getIdentity(a.owner.address);
    check(
      'S3 counter and repeated increments',
      'real',
      'on-chain counter 10, last nonce 10, sequence 11',
      counter?.value === 10n && counter.lastNonce === 10n && identity?.sequence === 11n,
      { counter: counter?.value, sequence: identity?.sequence },
    );
    check(
      'S3 counter and repeated increments',
      'real',
      'authorizer signed 11 times (1 proof + 10 increments)',
      a.authorizer.signed === 11,
      a.authorizer.signed,
    );
  });

  // ----------------------------------------------------------------- S4 concurrency
  await scenario('S4 concurrent clients and independent relayers', async () => {
    await main.createCounter({ owner: b.owner.address, payer: b.owner });
    const otherRpc = new MeteredRpc(env.rpc);
    const other = await client(env, otherRpc);
    const rounds = 4;
    const kinds: string[] = [];
    const nonces: bigint[] = [];
    for (let round = 0; round < rounds; round += 1) {
      const results = await Promise.allSettled([
        main.increment({ owner: b.owner.address, submitter: r2, authorizer: b.authorizer }),
        other.increment({ owner: b.owner.address, submitter: r3, authorizer: b.second }),
      ]);
      for (const r of results) {
        if (r.status === 'fulfilled') {
          kinds.push(r.value.kind);
          keep('S4 concurrent clients and independent relayers', 'real', r.value.transactions);
          outcomes.push({
            scenario: 'S4 concurrent clients and independent relayers',
            mode: 'real',
            outcome: r.value,
          });
          const c = confirmed(r.value);
          if (c) {
            nonces.push(c.nonce);
            countIncrement(b.owner.address);
          }
        } else {
          kinds.push(r.reason instanceof RegistryError ? `threw ${r.reason.code}` : 'threw');
        }
      }
    }
    const counter = await main.getCounter(await main.findIdentity(b.owner.address));
    const unique = new Set(nonces.map(String)).size === nonces.length;
    check(
      'S4 concurrent clients and independent relayers',
      'real',
      'every confirmed outcome consumed a distinct nonce',
      unique,
      nonces,
    );
    check(
      'S4 concurrent clients and independent relayers',
      'real',
      'on-chain counter = number of confirmed outcomes (no duplicate or lost effect)',
      counter?.value === BigInt(nonces.length),
      { counter: counter?.value, confirmed: nonces.length, kinds },
    );
    check(
      'S4 concurrent clients and independent relayers',
      'real',
      'each client signed at most once per call',
      b.authorizer.signed <= 1 + rounds && b.second.signed <= rounds,
      { first: b.authorizer.signed - 1, second: b.second.signed },
    );
    check(
      'S4 concurrent clients and independent relayers',
      'real',
      'only documented outcomes (confirmed, consumed-externally, rejected, STALE_AUTHORIZATION)',
      kinds.every((k) =>
        ['confirmed', 'consumed-externally', 'rejected', 'threw STALE_AUTHORIZATION'].includes(k),
      ),
      kinds,
    );
  });

  // ----------------------------------------------------------------- S5 observations
  await scenario('S5 real getMultipleAccounts observations', async () => {
    let observed = 0;
    let coherent = true;
    for (const { outcome } of outcomes) {
      const c = confirmed(outcome);
      if (c?.observation.status !== 'observed') {
        continue;
      }
      observed += 1;
      const o = c.observation;
      const kind =
        c.receipt.label === 'increment'
          ? MessageKind.CounterIncrement
          : c.receipt.label === 'revoke'
            ? MessageKind.Revocation
            : MessageKind.EnrollmentProof;
      const again = assessObservation(
        kind,
        c.nonce,
        { status: o.identityStatus, sequence: o.sequence },
        o.counter === undefined ? null : { value: o.counter, lastNonce: o.counter },
      );
      coherent &&= o.contextSlot >= c.slot && again.status === 'observed';
    }
    check(
      'S5 real getMultipleAccounts observations',
      'real',
      'every observed outcome: context slot ≥ confirmed slot and coherent under the state machine',
      coherent && observed > 0,
      { observed },
    );
    const identity = await main.findIdentity(a.owner.address);
    const [counter] = await findCounterAddress(args.program, identity);
    const snapshot = await env.rpc.getMultipleAccounts([identity, counter], 'confirmed');
    const single = [
      await env.rpc.getAccountInfo(identity, 'confirmed'),
      await env.rpc.getAccountInfo(counter, 'confirmed'),
    ];
    const same = snapshot.accounts.every(
      (acc, i) =>
        acc !== null &&
        single[i] !== null &&
        Buffer.from(acc.data).equals(Buffer.from(single[i]?.data ?? [])),
    );
    check(
      'S5 real getMultipleAccounts observations',
      'real',
      'getMultipleAccounts returns both accounts at one context slot, equal to single reads',
      same && snapshot.contextSlot > 0n,
      { contextSlot: snapshot.contextSlot },
    );
    const requested = metered.calls.filter((c) => c.method === 'getMultipleAccounts').length;
    check(
      'S5 real getMultipleAccounts observations',
      'real',
      'the client read its post-confirmation observations with getMultipleAccounts',
      requested > 0,
      { requested },
    );
  });

  // ----------------------------------------------------------------- S6 replay
  await scenario('S6 replay rejection', async () => {
    const prepared = await main.prepareAuthorization({
      owner: a.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await a.authorizer.sign(prepared.message);
    const first = await main.submitPrepared({ prepared, signature, submitter: r1 });
    keep('S6 replay rejection', 'real', first.transactions);
    outcomes.push({ scenario: 'S6 replay rejection', mode: 'real', outcome: first });
    if (first.kind === 'confirmed') {
      countIncrement(a.owner.address);
    }
    check(
      'S6 replay rejection',
      'real',
      'explicit prepare / sign / submit: confirmed',
      first.kind === 'confirmed',
      first.kind,
    );
    const before = sends(metered);
    const again = await main.submitPrepared({ prepared, signature, submitter: r1 });
    check(
      'S6 replay rejection',
      'real',
      'client: resubmitting the consumed authorization → consumed-externally, nothing signed or sent',
      again.kind === 'consumed-externally' && sends(metered) === before,
      { kind: again.kind, sends: sends(metered) - before },
    );

    const identity = await main.getIdentity(a.owner.address);
    const counterBefore = (await main.getCounter(identity?.address ?? a.owner.address))?.value;
    const payer = await fundedSigner(env, 5n);
    const ids = {
      programId: args.program,
      payer: payer.address,
      identity: identity?.address ?? a.owner.address,
    };
    const [stage] = await findStageAddress(args.program, ids.identity, payer.address);
    const create = await sendRaw(
      env,
      payer,
      [createStageInstruction({ ...ids, stage })],
      'raw create stage',
    );
    rawResults.push({ scenario: 'S6 replay rejection', result: create });
    const fragments = signatureFragmentInstructions({
      ...ids,
      stage,
      nonce: prepared.nonce,
      expirySlot: prepared.expirySlot,
      signature,
    });
    // The program checks the nonce when the operation runs (stage nonce = identity sequence).
    let oldUploads = true;
    for (const [i, ix] of fragments.entries()) {
      const r = await sendRaw(
        env,
        payer,
        [ix],
        `raw replay fragment ${String(i + 1)}/4 (old nonce)`,
      );
      rawResults.push({ scenario: 'S6 replay rejection', result: r });
      oldUploads &&= r.error === null;
    }
    const counterAddress = (await findCounterAddress(args.program, ids.identity))[0];
    const operation = {
      programId: args.program,
      submitter: payer.address,
      identity: ids.identity,
      key: identity?.keyAccount ?? payer.address,
      precompute: identity?.precompute ?? payer.address,
      stage,
      counter: counterAddress,
    };
    const old = await sendRaw(
      env,
      payer,
      [incrementInstruction(operation)],
      'raw increment replaying the accepted authorization',
      1_400_000,
    );
    rawResults.push({ scenario: 'S6 replay rejection', result: old });
    check(
      'S6 replay rejection',
      'real',
      'program: the accepted authorization staged again and submitted → NONCE_MISMATCH',
      oldUploads && old.error?.code === 'NONCE_MISMATCH',
      old.error,
    );

    // The same signature under the current nonce: accepted by the upload, refused by verification.
    // A fresh stage first (close and recreate), so the upload starts from an empty stage.
    for (const ix of [
      closeStageInstruction({ programId: args.program, payer: payer.address, stage }),
      createStageInstruction({ ...ids, stage }),
    ]) {
      const r = await sendRaw(env, payer, [ix], 'raw stage reset');
      rawResults.push({ scenario: 'S6 replay rejection', result: r });
    }
    const current = identity?.sequence ?? 0n;
    const rebound = signatureFragmentInstructions({
      ...ids,
      stage,
      nonce: current,
      expirySlot: prepared.expirySlot,
      signature,
    });
    let uploads = true;
    for (const [i, ix] of rebound.entries()) {
      const r = await sendRaw(env, payer, [ix], `raw rebound fragment ${String(i + 1)}/4`);
      rawResults.push({ scenario: 'S6 replay rejection', result: r });
      uploads &&= r.error === null;
    }
    const op = await sendRaw(
      env,
      payer,
      [incrementInstruction(operation)],
      'raw increment with the old signature under the current nonce',
      1_400_000,
    );
    rawResults.push({ scenario: 'S6 replay rejection', result: op });
    check(
      'S6 replay rejection',
      'real',
      'program: the old signature under the current nonce uploads, then verification fails (INVALID_SIGNATURE)',
      uploads && op.error?.code === 'INVALID_SIGNATURE',
      op.error,
    );
    const closed = await sendRaw(
      env,
      payer,
      [closeStageInstruction({ programId: args.program, payer: payer.address, stage })],
      'raw close stage',
    );
    rawResults.push({ scenario: 'S6 replay rejection', result: closed });
    const counterAfter = (await main.getCounter(ids.identity))?.value;
    check(
      'S6 replay rejection',
      'real',
      'counter unchanged by the replays',
      counterAfter === counterBefore,
      { counterBefore, counterAfter },
    );
  });

  // ----------------------------------------------------------------- S7 expiry
  await scenario('S7 expired authorization', async () => {
    const identity = await main.getIdentity(a.owner.address);
    const counterBefore = (await main.getCounter(identity?.address ?? a.owner.address))?.value;
    const prepared = await main.prepareAuthorization({
      owner: a.owner.address,
      kind: MessageKind.CounterIncrement,
      expirySlots: 60n,
    });
    const signature = await a.authorizer.sign(prepared.message);
    const staged = await main.stageAuthorization({ prepared, signature, payer: r1 });
    keep('S7 expired authorization', 'real', staged);
    const slot = await waitForSlot(env, prepared.expirySlot);
    const before = sends(metered);
    const code = await codeOf(async () => {
      const o = await main.submitPrepared({ prepared, signature, submitter: r1 });
      if (o.kind !== 'confirmed') {
        throw o.kind === 'rejected' ? o.error : new Error(o.kind);
      }
    });
    check(
      'S7 expired authorization',
      'real',
      'client: submitting after expiry → STALE_AUTHORIZATION, nothing sent',
      code === 'STALE_AUTHORIZATION' && sends(metered) === before,
      { code, expirySlot: prepared.expirySlot, slot },
    );
    const [stage] = await findStageAddress(args.program, prepared.identity, r1.address);
    const counter = (await findCounterAddress(args.program, prepared.identity))[0];
    const op = await sendRaw(
      env,
      r1,
      [
        incrementInstruction({
          programId: args.program,
          submitter: r1.address,
          identity: prepared.identity,
          key: identity?.keyAccount ?? r1.address,
          precompute: identity?.precompute ?? r1.address,
          stage,
          counter,
        }),
      ],
      'raw increment after expiry',
      1_400_000,
    );
    rawResults.push({ scenario: 'S7 expired authorization', result: op });
    check(
      'S7 expired authorization',
      'real',
      'program: the fully staged authorization after its expiry slot → EXPIRED',
      op.error?.code === 'EXPIRED',
      op.error,
    );
    const counterAfter = (await main.getCounter(prepared.identity))?.value;
    check('S7 expired authorization', 'real', 'counter unchanged', counterAfter === counterBefore, {
      counterBefore,
      counterAfter,
    });
  });

  // ----------------------------------------------------------------- S8 invalid signature
  await scenario('S8 invalid ML-DSA signature', async () => {
    const corrupt = counting(a.key.raw, async (m) => {
      const s = Uint8Array.from(await a.key.raw.sign(m));
      s[100] = (s[100] ?? 0) ^ 0x01;
      return s;
    });
    const identity = await main.findIdentity(a.owner.address);
    const before = (await main.getCounter(identity))?.value;
    const outcome = await main.increment({
      owner: a.owner.address,
      submitter: r1,
      authorizer: corrupt,
    });
    keep('S8 invalid ML-DSA signature', 'real', outcome.transactions);
    const code = outcome.kind === 'rejected' ? outcome.error.code : outcome.kind;
    check(
      'S8 invalid ML-DSA signature',
      'real',
      'a corrupted ML-DSA-65 signature → rejected INVALID_SIGNATURE',
      code === 'INVALID_SIGNATURE',
      outcome.kind === 'rejected'
        ? { code, simulated: outcome.error.simulated ?? false }
        : outcome.kind,
    );
    check(
      'S8 invalid ML-DSA signature',
      'real',
      'counter unchanged; one signature',
      (await main.getCounter(identity))?.value === before && corrupt.signed === 1,
      corrupt.signed,
    );
    // The client stopped at simulation; the staged corrupted signature is submitted as a landed
    // transaction so that the program's refusal is recorded on the ledger as well.
    const record = await main.getIdentity(a.owner.address);
    const [stage] = await findStageAddress(args.program, identity, r1.address);
    const [counter] = await findCounterAddress(args.program, identity);
    if (record?.keyAccount != null && record.precompute !== null) {
      const landed = await sendRaw(
        env,
        r1,
        [
          incrementInstruction({
            programId: args.program,
            submitter: r1.address,
            identity,
            key: record.keyAccount,
            precompute: record.precompute,
            stage,
            counter,
          }),
        ],
        'raw increment with the corrupted signature',
        1_400_000,
      );
      rawResults.push({ scenario: 'S8 invalid ML-DSA signature', result: landed });
      check(
        'S8 invalid ML-DSA signature',
        'real',
        'the staged corrupted signature submitted as a landed transaction → INVALID_SIGNATURE on the ledger',
        landed.error?.code === 'INVALID_SIGNATURE' &&
          (await main.getCounter(identity))?.value === before,
        { error: landed.error, signature: landed.signature, slot: landed.slot },
      );
    }
  });

  // ----------------------------------------------------------------- S9 interruptions
  await scenario('S9 interrupted uploads and recovery', async () => {
    // (a) Enrollment stopped after five confirmed transactions (inside the precomputation).
    const c = await syntheticIdentity(env);
    identities.push(c);
    const controller = new AbortController();
    let seen = 0;
    const interrupted = await client(env, env.rpc, {
      onEvent: (e: RegistryEvent) => {
        if (e.type === 'transaction-confirmed' && (seen += 1) >= 5) {
          controller.abort();
        }
      },
    });
    const code = await codeOf(() =>
      interrupted.enroll({
        owner: c.owner,
        payer: c.owner,
        authorizer: c.authorizer,
        signal: controller.signal,
      }),
    );
    const plan = await main.planEnrollment(c.owner.address, c.authorizer.publicKey);
    check(
      'S9 interrupted uploads and recovery',
      'client-interruption',
      'enrollment stopped after 5 confirmed transactions (ABORTED)',
      code === 'ABORTED',
      { code, nextStep: plan },
    );
    const resumed = await main.enroll({ owner: c.owner, payer: c.owner, authorizer: c.authorizer });
    keep('S9 interrupted uploads and recovery', 'client-interruption', resumed.transactions);
    check(
      'S9 interrupted uploads and recovery',
      'client-interruption',
      'a new client resumes from chain state and activates',
      resumed.resumedFrom !== 'begin' && resumed.activation?.kind === 'confirmed',
      { resumedFrom: resumed.resumedFrom, transactions: resumed.transactions.length },
    );
    check(
      'S9 interrupted uploads and recovery',
      'client-interruption',
      'one proof signature in total (interrupted before the proof)',
      c.authorizer.signed === 1,
      c.authorizer.signed,
    );

    // (b) Operation staging stopped after two fragments; resumed with the same signature.
    const prepared = await main.prepareAuthorization({
      owner: a.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await a.authorizer.sign(prepared.message);
    const stop = new AbortController();
    let fragments = 0;
    const staging = await client(env, env.rpc, {
      onEvent: (e: RegistryEvent) => {
        if (
          e.type === 'transaction-confirmed' &&
          e.label.startsWith('stage fragment') &&
          (fragments += 1) >= 2
        ) {
          stop.abort();
        }
      },
    });
    const stopped = await codeOf(() =>
      staging.stageAuthorization({ prepared, signature, payer: r4, signal: stop.signal }),
    );
    const stage = await main.getStage(prepared.identity, r4.address);
    check(
      'S9 interrupted uploads and recovery',
      'client-interruption',
      'staging stopped after 2 of 4 fragments',
      stopped === 'ABORTED' && stage?.used === 1886,
      { code: stopped, used: stage?.used },
    );
    const finished = await main.submitPrepared({ prepared, signature, submitter: r4 });
    keep('S9 interrupted uploads and recovery', 'client-interruption', finished.transactions);
    outcomes.push({
      scenario: 'S9 interrupted uploads and recovery',
      mode: 'client-interruption',
      outcome: finished,
    });
    if (finished.kind === 'confirmed') {
      countIncrement(a.owner.address);
    }
    const labels = finished.transactions.map((t) => t.label);
    check(
      'S9 interrupted uploads and recovery',
      'client-interruption',
      'resumed at the byte-identical prefix: only fragments 3/4 and 4/4 re-sent, then confirmed',
      finished.kind === 'confirmed' &&
        !labels.includes('stage fragment 1/4') &&
        !labels.includes('stage fragment 2/4') &&
        labels.includes('stage fragment 3/4'),
      labels,
    );
  });

  // ----------------------------------------------------------------- S10 ambiguity
  await scenario('S10 ambiguous transaction reconciliation', async () => {
    const isIncrement = (wire: Parameters<typeof inspectWire>[0]) =>
      inspectWire(wire, args.program).tags.includes(0x2b);
    const signatureOf = (wire: Parameters<typeof inspectWire>[0]) =>
      inspectWire(wire, args.program).signature;
    const identity = await main.findIdentity(a.owner.address);

    // (a) The operation transaction is withheld: the client cannot decide → ambiguous. The test
    // then sends the very same signed transaction itself (late landing); resolve() reports it
    // confirmed, with post-confirmation reads failing (F4) and without sending anything.
    const withhold = new FaultRpc(
      env.rpc,
      (wire) => (isIncrement(wire) ? 'withhold' : 'forward'),
      signatureOf,
    );
    const blind = await client(env, withhold, { retry: { maxPolls: 8, maxRebroadcasts: 2 } });
    const signedBefore = a.authorizer.signed;
    const ambiguous = await blind.increment({
      owner: a.owner.address,
      submitter: r1,
      authorizer: a.authorizer,
    });
    check(
      'S10 ambiguous transaction reconciliation',
      'injected-fault',
      '(a) withheld operation → ambiguous',
      ambiguous.kind === 'ambiguous',
      ambiguous.kind,
    );
    const wire = withhold.withheld[0];
    if (ambiguous.kind === 'ambiguous' && wire !== undefined) {
      await env.kit
        .sendTransaction(wire, { encoding: 'base64', skipPreflight: true, maxRetries: 0n })
        .send();
      const late = signatureOf(wire);
      for (let i = 0; i < 80; i += 1) {
        const { value } = await env.kit.getSignatureStatuses([late]).send();
        if (
          value[0]?.confirmationStatus === 'confirmed' ||
          value[0]?.confirmationStatus === 'finalized'
        ) {
          break;
        }
        await new Promise((r) => setTimeout(r, 250));
      }
      class NoReads extends MeteredRpc {
        override getMultipleAccounts: MeteredRpc['getMultipleAccounts'] = () =>
          Promise.reject(new RpcFailure('injected fault: account reads unavailable', true, 503));
      }
      const noReads = new NoReads(env.rpc);
      const resolver = await client(env, noReads);
      const resolved = await resolver.resolve(ambiguous);
      if (resolved.kind === 'confirmed') {
        // F10: the late-landed transaction's confirmed receipt (it was sent by the test, so no
        // client call returned it before).
        keep('S10 ambiguous transaction reconciliation', 'injected-fault', [resolved.receipt]);
      }
      outcomes.push({
        scenario: 'S10 ambiguous transaction reconciliation',
        mode: 'injected-fault',
        outcome: resolved,
      });
      const c = confirmed(resolved);
      if (c) {
        countIncrement(a.owner.address);
      }
      check(
        'S10 ambiguous transaction reconciliation',
        'injected-fault',
        '(a) resolve(): confirmed with the late-landed signature; observation unavailable (F4); nothing sent',
        c?.signature === late && c.observation.status === 'unavailable' && sends(noReads) === 0,
        { kind: resolved.kind, observation: c?.observation.status, sends: sends(noReads) },
      );
    }
    check(
      'S10 ambiguous transaction reconciliation',
      'injected-fault',
      '(a) one ML-DSA signature for the operation',
      a.authorizer.signed === signedBefore + 1,
      a.authorizer.signed - signedBefore,
    );

    // (b) The RPC accepts the operation but the response is lost.
    let lost = false;
    const lose = new FaultRpc(
      env.rpc,
      (w) => {
        if (!lost && isIncrement(w)) {
          lost = true;
          return 'forward-lose-response';
        }
        return 'forward';
      },
      signatureOf,
    );
    const lossy = await client(env, lose);
    const s2 = a.authorizer.signed;
    const afterLoss = await lossy.increment({
      owner: a.owner.address,
      submitter: r1,
      authorizer: a.authorizer,
    });
    keep('S10 ambiguous transaction reconciliation', 'injected-fault', afterLoss.transactions);
    outcomes.push({
      scenario: 'S10 ambiguous transaction reconciliation',
      mode: 'injected-fault',
      outcome: afterLoss,
    });
    if (afterLoss.kind === 'confirmed') {
      countIncrement(a.owner.address);
    }
    check(
      'S10 ambiguous transaction reconciliation',
      'injected-fault',
      '(b) lost send response → confirmed through status polling, one signature',
      afterLoss.kind === 'confirmed' &&
        a.authorizer.signed === s2 + 1 &&
        lose.injected.length === 1,
      { kind: afterLoss.kind, injected: lose.injected },
    );

    // (c) The first operation transaction is withheld until its blockhash expires: the client
    // rebuilds it with the same staged ML-DSA signature (new Ed25519 transaction, no re-signing).
    let firstSig: Signature | undefined;
    const expire = new FaultRpc(
      env.rpc,
      (w) => {
        if (!isIncrement(w)) {
          return 'forward';
        }
        const sig = signatureOf(w);
        firstSig ??= sig;
        return sig === firstSig ? 'withhold' : 'forward';
      },
      signatureOf,
    );
    const patient = await client(env, expire, { retry: { maxPolls: 1200, maxRebroadcasts: 1000 } });
    const s3 = a.authorizer.signed;
    const rebuilt = await timed('increment with one blockhash expiry', () =>
      patient.increment({ owner: a.owner.address, submitter: r1, authorizer: a.authorizer }),
    );
    keep('S10 ambiguous transaction reconciliation', 'injected-fault', rebuilt.transactions);
    outcomes.push({
      scenario: 'S10 ambiguous transaction reconciliation',
      mode: 'injected-fault',
      outcome: rebuilt,
    });
    const rc = confirmed(rebuilt);
    if (rc) {
      countIncrement(a.owner.address);
    }
    const { value: original } = await env.kit
      .getSignatureStatuses([firstSig ?? ('1'.repeat(64) as Signature)], {
        searchTransactionHistory: true,
      })
      .send();
    check(
      'S10 ambiguous transaction reconciliation',
      'injected-fault',
      '(c) withheld until expiry → rebuilt with the same ML-DSA signature and confirmed; the withheld transaction never landed',
      rc !== undefined &&
        rc.signature !== firstSig &&
        original[0] === null &&
        a.authorizer.signed === s3 + 1,
      { kind: rebuilt.kind, withheld: firstSig, confirmed: rc?.signature },
    );

    // (d) F1: post-confirmation reads fail → still confirmed, receipt kept, observation unavailable.
    class FailReads extends MeteredRpc {
      override getMultipleAccounts: MeteredRpc['getMultipleAccounts'] = () =>
        Promise.reject(new RpcFailure('injected fault: account reads unavailable', true, 503));
    }
    const failing = await client(env, new FailReads(env.rpc));
    const f1 = await failing.increment({
      owner: a.owner.address,
      submitter: r1,
      authorizer: a.authorizer,
    });
    keep('S10 ambiguous transaction reconciliation', 'injected-fault', f1.transactions);
    outcomes.push({
      scenario: 'S10 ambiguous transaction reconciliation',
      mode: 'injected-fault',
      outcome: f1,
    });
    const f1c = confirmed(f1);
    if (f1c) {
      countIncrement(a.owner.address);
    }
    check(
      'S10 ambiguous transaction reconciliation',
      'injected-fault',
      '(d) F1: confirmed with receipt when post-confirmation reads fail (observation unavailable)',
      f1c?.observation.status === 'unavailable' && f1c.receipt.signature === f1c.signature,
      f1c?.observation.status,
    );
    const counter = await main.getCounter(identity);
    check(
      'S10 ambiguous transaction reconciliation',
      'real',
      'on-chain counter = confirmed increments of this identity',
      counter?.value === BigInt(confirmedIncrements.get(a.owner.address) ?? 0),
      { counter: counter?.value, confirmed: confirmedIncrements.get(a.owner.address) },
    );
  });

  // ----------------------------------------------------------------- S11 revocation
  await scenario('S11 revocation and terminal state', async () => {
    const prepared = await main.prepareAuthorization({
      owner: a.owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await a.authorizer.sign(prepared.message);
    await main.stageAuthorization({ prepared, signature, payer: r1 }); // staged, never submitted
    const revoked = await main.revoke({
      owner: a.owner.address,
      submitter: r4,
      authorizer: a.authorizer,
    });
    keep('S11 revocation and terminal state', 'real', revoked.transactions);
    outcomes.push({
      scenario: 'S11 revocation and terminal state',
      mode: 'real',
      outcome: revoked,
    });
    const rc = confirmed(revoked);
    check(
      'S11 revocation and terminal state',
      'real',
      'revocation confirmed; REVOKED observed in a coherent snapshot',
      rc?.observation.status === 'observed' &&
        rc.observation.identityStatus === IdentityStatus.Revoked,
      rc?.observation,
    );
    const identity = await main.getIdentity(a.owner.address);
    const [stage] = await findStageAddress(args.program, prepared.identity, r1.address);
    const counter = (await findCounterAddress(args.program, prepared.identity))[0];
    const op = await sendRaw(
      env,
      r1,
      [
        incrementInstruction({
          programId: args.program,
          submitter: r1.address,
          identity: prepared.identity,
          key: identity?.keyAccount ?? r1.address,
          precompute: identity?.precompute ?? r1.address,
          stage,
          counter,
        }),
      ],
      'raw increment staged before the revocation',
      1_400_000,
    );
    rawResults.push({ scenario: 'S11 revocation and terminal state', result: op });
    check(
      'S11 revocation and terminal state',
      'real',
      'program: an increment staged before the revocation → INVALID_STATE',
      op.error?.code === 'INVALID_STATE',
      op.error,
    );
    const signed = a.authorizer.signed;
    const before = sends(metered);
    const code = await codeOf(() =>
      main.increment({ owner: a.owner.address, submitter: r1, authorizer: a.authorizer }),
    );
    check(
      'S11 revocation and terminal state',
      'real',
      'client: increment after revocation → REVOKED, nothing signed or sent',
      code === 'REVOKED' && a.authorizer.signed === signed && sends(metered) === before,
      code,
    );
    const enroll = await codeOf(() =>
      main.enroll({ owner: a.owner, payer: a.owner, authorizer: a.authorizer }),
    );
    check(
      'S11 revocation and terminal state',
      'real',
      'client: re-enrollment of a revoked identity refused',
      enroll !== 'no error',
      enroll,
    );
  });

  // ----------------------------------------------------------------- S12 rent
  await scenario('S12 rent recovery and account lifecycle', async () => {
    const identity = await main.getIdentity(a.owner.address);
    const before = await balance(a.owner.address);
    const closed = await main.closeRevoked({ owner: a.owner });
    keep('S12 rent recovery and account lifecycle', 'real', [closed]);
    const after = await balance(a.owner.address);
    const expected =
      (await rent(KEY_ACCOUNT.length)) +
      (await rent(PRECOMPUTE.length)) -
      (closed.feeLamports ?? 0n);
    check(
      'S12 rent recovery and account lifecycle',
      'real',
      'closeRevoked returns key + precomputation rent exactly (minus the fee)',
      after - before === expected,
      { recovered: after - before, expected },
    );
    const keyGone =
      identity?.keyAccount != null &&
      (await env.rpc.getAccountInfo(identity.keyAccount, 'confirmed')) === null;
    const preGone =
      identity?.precompute != null &&
      (await env.rpc.getAccountInfo(identity.precompute, 'confirmed')) === null;
    const tomb = await main.getIdentity(a.owner.address);
    check(
      'S12 rent recovery and account lifecycle',
      'real',
      'key and precomputation accounts closed; identity kept as a REVOKED tombstone',
      keyGone && preGone && tomb?.status === IdentityStatus.Revoked,
      { status: tomb?.status },
    );
    const stageRent = await rent(STAGE.length);
    let stagesOk = true;
    const stageDetail: unknown[] = [];
    for (const r of [r1, r4]) {
      const b0 = await balance(r.address);
      const tx = await main.closeStage({
        identity: identity?.address ?? a.owner.address,
        payer: r,
      });
      keep('S12 rent recovery and account lifecycle', 'real', [tx]);
      const delta = (await balance(r.address)) - b0;
      stagesOk &&= delta === stageRent - (tx.feeLamports ?? 0n);
      stageDetail.push({ relayer: r.address, recovered: delta });
    }
    check(
      'S12 rent recovery and account lifecycle',
      'real',
      'closeStage returns the stage rent exactly to each relayer',
      stagesOk,
      stageDetail,
    );
    const counter = await main.getCounter(identity?.address ?? a.owner.address);
    check(
      'S12 rent recovery and account lifecycle',
      'real',
      'identity and counter accounts remain (no instruction closes them; rent measured)',
      tomb !== null && counter !== null,
      { identityRent: await rent(IDENTITY.length), counterRent: await rent(COUNTER.length) },
    );
  });

  // ----------------------------------------------------------------- S13 global
  await scenario('S13 no duplicate effects or re-signing', async () => {
    for (const id of [b]) {
      const identity = await main.getIdentity(id.owner.address);
      const counter = await main.getCounter(identity?.address ?? id.owner.address);
      check(
        'S13 no duplicate effects or re-signing',
        'real',
        `identity ${id.owner.address}: counter = confirmed increments; sequence = 1 + confirmed operations`,
        counter?.value === BigInt(confirmedIncrements.get(id.owner.address) ?? 0) &&
          identity?.sequence === 1n + counter.value,
        { counter: counter?.value, sequence: identity?.sequence },
      );
    }
    const confirmedOps = outcomes.map((o) => confirmed(o.outcome)).filter((c) => c !== undefined);
    const keys = confirmedOps.map((c) => `${c.receipt.label}:${c.signature}`);
    check(
      'S13 no duplicate effects or re-signing',
      'real',
      'no confirmed operation reported twice',
      new Set(keys).size === keys.length,
      keys.length,
    );
    // Final receipt verification (P4 revisions 1 and 2): receipts are accounted by distinct
    // signature; every confirmed outcome must have exactly one receipt (F10); every receipt is
    // queried again and must be present, without error, at confirmed or finalized commitment;
    // every low-level transaction must be present with exactly its recorded result (F8).
    const confirmedSigs = outcomes
      .map((o) => confirmed(o.outcome)?.signature)
      .filter((x) => x !== undefined);
    const accounting = receiptAccounting(
      receipts.map((r) => r.tx.signature),
      confirmedSigs,
    );
    check(
      'S13 no duplicate effects or re-signing',
      'real',
      'receipt accounting: every confirmed outcome has exactly one client receipt; receipts are distinct',
      accounting.confirmedWithoutReceipt.length === 0 && accounting.duplicateReceipts === 0,
      { ...accounting, duplicateReceiptsIgnored },
    );
    const successful = [...receiptSignatures] as Signature[];
    const verified = await verifyStatuses(successful);
    check(
      'S13 no duplicate effects or re-signing',
      'real',
      'final receipt verification: one status per signature (response count = request count)',
      verified.responses === successful.length,
      { requested: successful.length, responses: verified.responses },
    );
    check(
      'S13 no duplicate effects or re-signing',
      'real',
      'final receipt verification: every successful operation landed without error at confirmed or finalized commitment',
      verified.failures.length === 0,
      { checked: successful.length, failures: verified.failures },
    );
    const rawSigs = rawResults.map((r) => r.result.signature);
    const rawVerified = await verifyStatuses(rawSigs, (i, status) =>
      sameTransactionResult(rawResults[i]?.result.error ?? null, status.err),
    );
    check(
      'S13 no duplicate effects or re-signing',
      'real',
      'final receipt verification: every low-level transaction landed at confirmed or finalized commitment with exactly its recorded result (error code, program error code, instruction index)',
      rawVerified.responses === rawSigs.length &&
        rawVerified.failures.length === 0 &&
        new Set(rawSigs).size === rawSigs.length,
      {
        requested: rawSigs.length,
        distinct: new Set(rawSigs).size,
        responses: rawVerified.responses,
        failures: rawVerified.failures,
      },
    );
  });
} finally {
  for (const id of identities) {
    id.destroy();
  }
}

// ------------------------------------------------------------------------------- report

const byLabel = new Map<string, { bytes: number[]; cu: number[]; fee: number[] }>();
for (const { tx } of receipts) {
  const entry = byLabel.get(tx.label) ?? { bytes: [], cu: [], fee: [] };
  entry.bytes.push(tx.bytes);
  if (tx.computeUnits !== null) entry.cu.push(Number(tx.computeUnits));
  if (tx.feeLamports !== null) entry.fee.push(Number(tx.feeLamports));
  byLabel.set(tx.label, entry);
}
const transactions = Object.fromEntries(
  [...byLabel.entries()].map(([label, e]) => [
    label,
    { bytes: summarize(e.bytes), computeUnits: summarize(e.cu), feeLamports: summarize(e.fee) },
  ]),
);
const rpcCalls = new Map<string, number[]>();
for (const call of metered.calls) {
  rpcCalls.set(call.method, [...(rpcCalls.get(call.method) ?? []), call.ms]);
}
const rpcLatency = Object.fromEntries(
  [...rpcCalls.entries()].map(([method, values]) => [method, summarize(values)]),
);
const rentTable = {
  identity: await rent(IDENTITY.length),
  key: await rent(KEY_ACCOUNT.length),
  precompute: await rent(PRECOMPUTE.length),
  stage: await rent(STAGE.length),
  counter: await rent(COUNTER.length),
};
const outcomeKinds: Record<string, number> = {};
for (const { outcome } of outcomes) {
  outcomeKinds[outcome.kind] = (outcomeKinds[outcome.kind] ?? 0) + 1;
}
const failed = checks.filter((c) => !c.pass);
const report = {
  backend: args.backend,
  sdkRuntime: (await loadBackend(args.backend)).runtime,
  program: args.program,
  url: args.url,
  durationSeconds: (performance.now() - started) / 1000,
  summary: {
    checks: checks.length,
    passed: checks.length - failed.length,
    failed: failed.length,
    byMode: Object.fromEntries(
      (['real', 'client-interruption', 'injected-fault'] as const).map((m) => [
        m,
        checks.filter((c) => c.mode === m).length,
      ]),
    ),
  },
  checks,
  scenarioErrors,
  measurements: {
    transactions,
    operationLatencyMs: Object.fromEntries(
      Object.entries(latency).map(([k, v]) => [k, summarize(v)]),
    ),
    rpcLatencyMs: rpcLatency,
    rentLamports: rentTable,
    outcomeKinds,
    validatorTransactions: new Set([
      ...receiptSignatures,
      ...rawResults.map((r) => r.result.signature),
    ]).size,
    receiptAccounting: {
      clientReceipts: receiptSignatures.size,
      lowLevelTransactions: new Set(rawResults.map((r) => r.result.signature)).size,
      duplicateReceiptsIgnored,
      excluded: [
        'faucet transfers (local airdrops) and the program deployment (made by run-local.sh)',
        'S10 c: the withheld first operation transaction, which expired and never landed (the rebuilt one is a receipt)',
        'S10 a: none excluded; the withheld transaction was later sent by the test and is counted once, as the receipt of the resolved outcome',
        'client refusals caught in simulation (S2, S8): nothing landed; the same authorizations were then sent through the low-level path and are counted there',
      ],
    },
  },
  receipts: receipts.map((r) => ({
    scenario: r.scenario,
    mode: r.mode,
    label: r.tx.label,
    signature: r.tx.signature,
    slot: r.tx.slot,
    bytes: r.tx.bytes,
    computeUnits: r.tx.computeUnits,
    feeLamports: r.tx.feeLamports,
  })),
  raw: rawResults,
};
writeEvidence(args.out, report);
console.log(
  `${String(checks.length - failed.length)}/${String(checks.length)} checks passed in ${report.durationSeconds.toFixed(0)} s`,
);
process.exit(failed.length === 0 ? 0 : 1);
