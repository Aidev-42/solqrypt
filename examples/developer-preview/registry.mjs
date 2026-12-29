// Local-validator-only example. The launcher creates the program and temporary ledger.
// All roles are generated in this process; never load a wallet file.
import assert from 'node:assert/strict';
import console from 'node:console';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { writeFile } from 'node:fs/promises';
import { loadPreviewBackend, assertInstalled } from './load-backend.mjs';

const LOCAL_ELF = '66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc';
const PUBLIC_ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
let phase = 'arguments and local profile';
const TRANSACTION_SIGNATURE = /^[1-9A-HJ-NP-Za-km-z]{80,90}$/;

// Only selected public fields, not logs, authorizations, keys or raw RPC responses.
function receipt(tx) {
  assert(TRANSACTION_SIGNATURE.test(tx.signature));
  assert(typeof tx.slot === 'bigint' && tx.slot >= 0n);
  assert(Number.isInteger(tx.bytes) && tx.bytes > 0 && tx.bytes <= 1232);
  return {
    signature: tx.signature,
    slot: tx.slot.toString(),
    bytes: tx.bytes,
    computeUnits: tx.computeUnits?.toString() ?? null,
    feeLamports: tx.feeLamports?.toString() ?? null,
  };
}

async function requireConfirmed(client, name, outcome, expectedNonce, expectedStatus, counter) {
  // A read-only resolution may clarify an ambiguous status, but never start
  // another write in this demo, even if the status subsequently resolves.
  if (outcome?.kind === 'ambiguous') {
    const settled = await client.resolve(outcome, 3);
    console.error(`STOP: ${name} was ambiguous; read-only resolution: ${settled.kind}`);
    throw new Error('ambiguous outcome; no further writes');
  }
  if (outcome?.kind !== 'confirmed') {
    console.error(`STOP: ${name}: ${outcome?.kind ?? 'no activation'}`);
    throw new Error('unconfirmed outcome');
  }
  const observation = outcome.observation;
  assert.equal(outcome.nonce, expectedNonce);
  assert.equal(observation.status, 'observed');
  assert.equal(observation.identityStatus, expectedStatus);
  assert.equal(observation.sequence, expectedNonce + 1n);
  assert.equal(observation.includesLaterOperations, false);
  assert(observation.contextSlot >= outcome.slot);
  if (counter !== undefined) assert.equal(observation.counter, counter);
  return {
    outcome: 'confirmed',
    nonce: outcome.nonce.toString(),
    receipt: receipt(outcome.receipt),
    observation: {
      status: observation.status,
      contextSlot: observation.contextSlot.toString(),
      sequence: observation.sequence.toString(),
      identityStatus: observation.identityStatus,
      counter: observation.counter?.toString() ?? null,
      includesLaterOperations: observation.includesLaterOperations,
    },
  };
}

async function main() {
  const [mode, endpoint, program, expectedHash, genesis, out, ...rest] = process.argv.slice(2);
  assert(!rest.length && (mode === 'native' || mode === 'wasm') && out);
  const match = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(endpoint ?? '');
  assert(match && Number(match[1]) <= 65535, 'explicit numeric loopback URL required');
  assert(PUBLIC_ADDRESS.test(program) && PUBLIC_ADDRESS.test(genesis));
  assert.equal(expectedHash, LOCAL_ELF, 'only pinned localnet ELF accepted');

  await assertInstalled('@solqrypt/registry', '@solqrypt/registry/dist/index.js');
  const { RegistryClient, backendAuthorizer, fromKitRpc, IdentityStatus, assertGenesis } =
    await import('@solqrypt/registry');
  const { address, createSolanaRpc, generateKeyPairSigner, lamports } = await import('@solana/kit');
  const kit = createSolanaRpc(endpoint);
  const checkGenesis = async () => {
    const current = await kit.getGenesisHash().send();
    assertGenesis(current, 'localnet');
    assert.equal(current, genesis, 'local validator identity changed');
  };
  await checkGenesis();
  const client = await RegistryClient.create({
    endpoint,
    cluster: 'localnet',
    programId: address(program),
    expectedProgramDataSha256: expectedHash,
    rpc: fromKitRpc(kit),
    commitment: 'confirmed',
    retry: { pollIntervalMs: 250, rebroadcastIntervalMs: 1500, maxPolls: 240 },
  });

  // One local faucet request per new synthetic signer, bounded status polling.
  async function fundedSigner(sol) {
    await checkGenesis();
    const signer = await generateKeyPairSigner();
    const signature = await kit
      .requestAirdrop(signer.address, lamports(sol * 1_000_000_000n))
      .send();
    for (let i = 0; i < 120; i += 1) {
      const status = (await kit.getSignatureStatuses([signature]).send()).value[0];
      if (
        status?.confirmationStatus === 'confirmed' ||
        status?.confirmationStatus === 'finalized'
      ) {
        assert.equal(status.err, null);
        return signer;
      }
      await sleep(250);
    }
    throw new Error('local test funding was not confirmed');
  }

  phase = 'runtime and local funding';
  const backend = await loadPreviewBackend(mode);
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const owner = await fundedSigner(20n);
  const relayer = await fundedSigner(5n);
  assert.notEqual(owner.address, relayer.address);
  assert.equal(await client.getIdentity(owner.address), null);
  const pair = await scheme.generateKeyPair();
  try {
    const authorizer = backendAuthorizer(scheme, pair, {
      networkId: client.networkId,
      programId: client.programId,
      owner: owner.address,
    });
    const steps = [];
    const cost = await client.estimateEnrollmentCost();
    const plan = await client.planEnrollment(owner.address, pair.publicKey.bytes);
    assert.equal(plan.nextStep, 'begin');
    await checkGenesis();
    phase = 'enrollment';
    const enrollment = await client.enroll({ owner, payer: owner, authorizer });
    const activation = await requireConfirmed(
      client,
      'enroll',
      enrollment.activation,
      0n,
      IdentityStatus.Active,
    );
    assert(enrollment.identity && enrollment.identity.status === IdentityStatus.Active);
    assert.equal(enrollment.identity.sequence, 1n);
    const identity = enrollment.identity.address;
    steps.push({
      step: 'enroll',
      ...activation,
      transactions: enrollment.transactions.map(receipt),
    });
    console.log('PASS enrollment and coherent activation');

    await checkGenesis();
    phase = 'counter creation';
    const created = await client.createCounter({ owner: owner.address, payer: owner });
    const zero = await client.getCounter(identity);
    assert(zero && zero.value === 0n && zero.lastNonce === null);
    steps.push({ step: 'create-counter', receipt: receipt(created), counter: '0' });
    await checkGenesis();
    phase = 'increment';
    const increment = await client.increment({
      owner: owner.address,
      submitter: relayer,
      authorizer,
    });
    steps.push({
      step: 'increment',
      ...(await requireConfirmed(client, 'increment', increment, 1n, IdentityStatus.Active, 1n)),
      transactions: increment.transactions.map(receipt),
    });
    console.log('PASS confirmed increment; observed counter = 1');

    await checkGenesis();
    phase = 'revocation';
    const revoked = await client.revoke({ owner: owner.address, submitter: relayer, authorizer });
    steps.push({
      step: 'revoke',
      ...(await requireConfirmed(client, 'revoke', revoked, 2n, IdentityStatus.Revoked)),
      transactions: revoked.transactions.map(receipt),
    });
    const revokedIdentity = await client.getIdentity(owner.address);
    assert(
      revokedIdentity &&
        revokedIdentity.status === IdentityStatus.Revoked &&
        revokedIdentity.sequence === 3n,
    );
    const key = await client.getKeyAccount(revokedIdentity);
    const precompute = await client.getPrecompute(revokedIdentity, key);
    assert(key && precompute);
    const before = (await kit.getBalance(owner.address, { commitment: 'confirmed' }).send()).value;
    await checkGenesis();
    phase = 'rent recovery';
    const closed = await client.closeRevoked({ owner });
    const after = (await kit.getBalance(owner.address, { commitment: 'confirmed' }).send()).value;
    assert(after > before);
    const retained = await client.getIdentity(owner.address);
    assert(retained && retained.status === IdentityStatus.Revoked);
    assert.equal(await client.getKeyAccount(retained), null);
    assert.equal(await client.getPrecompute(retained), null);
    steps.push({
      step: 'close-revoked',
      receipt: receipt(closed),
      netRentRecoveredLamports: (after - before).toString(),
    });
    for (const payer of [owner, relayer]) {
      if ((await client.getStage(identity, payer.address)) !== null) {
        await checkGenesis();
        const tx = await client.closeStage({ identity, payer });
        assert.equal(await client.getStage(identity, payer.address), null);
        steps.push({ step: 'close-stage', payer: payer.address, receipt: receipt(tx) });
      }
    }
    assert.equal(await client.getStage(identity, owner.address), null);
    assert.equal(await client.getStage(identity, relayer.address), null);
    const counter = await client.getCounter(identity);
    assert(counter && counter.value === 1n && counter.lastNonce === 1n);
    console.log('PASS revocation, key material and stage rent recovery');
    await writeFile(
      out,
      JSON.stringify(
        {
          schema: 'solqrypt-local-developer-example-v1',
          runtime: backend.runtime,
          cluster: 'localnet',
          genesisHash: genesis,
          programId: program,
          programSha256: expectedHash,
          commitment: 'confirmed',
          owner: owner.address,
          relayer: relayer.address,
          identity,
          enrollmentEstimate: {
            transactions: cost.transactions,
            rentLamports: Object.values(cost.rentLamports)
              .reduce((a, b) => a + b, 0n)
              .toString(),
          },
          steps,
          final: {
            identityStatus: 'revoked',
            sequence: '3',
            counter: '1',
            keyAndPrecomputeClosed: true,
            stagesClosed: true,
          },
        },
        null,
        2,
      ) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
  } finally {
    pair.privateKey.destroy();
  }
}

try {
  await main();
} catch (error) {
  const code =
    typeof error?.code === 'string' && /^[A-Z0-9_]{1,60}$/.test(error.code) ? error.code : 'FAILED';
  console.error(
    `STOP: local registry example failed during ${phase} (${code}); do not retry an uncertain operation`,
  );
  process.exitCode = 1;
}
