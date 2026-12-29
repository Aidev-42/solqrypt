/**
 * Example 3 — the complete workflow on the in-memory mock ledger used by the tests, with real
 * ML-DSA-65 signing and verification through @solqrypt/sdk. This is not a Solana cluster: it
 * shows the API (enrollment, counter, increment, an ambiguous outcome and its resolution,
 * revocation, rent recovery). Run it through the test runner, which compiles the test helpers:
 *
 *   npm run build:node && npm run example:mock --workspace @solqrypt/registry
 */
import { loadNodeBackend } from '@solqrypt/sdk/node';
import { backendAuthorizer, MessageKind, type RegistryEvent } from '@solqrypt/registry';

import { newClient, newLedger, PROGRAM_ID, testSigner } from '../test/helpers/common.js';

export async function main(log: (line: string) => void = console.log): Promise<void> {
  const scheme = await (await loadNodeBackend()).signatureScheme('ML-DSA-65');
  const verifier = async (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => {
    try {
      await scheme.verify({ algorithm: 'ML-DSA-65', bytes: publicKey }, message, signature);
      return true;
    } catch {
      return false;
    }
  };
  const { ledger } = await newLedger(verifier);
  const owner = await testSigner('owner/example');
  const payer = await testSigner('payer/example');
  const relayer = await testSigner('relayer/example');
  for (const signer of [owner, payer, relayer]) {
    ledger.fund(signer.address);
  }
  const onEvent = (event: RegistryEvent) => {
    if (event.type === 'transaction-confirmed') {
      log(`confirmed: ${event.label}`);
    }
  };
  const client = await newClient(ledger, { onEvent });
  const keyPair = await scheme.generateKeyPair();
  const authorizer = backendAuthorizer(scheme, keyPair, {
    networkId: client.networkId,
    programId: PROGRAM_ID,
    owner: owner.address,
  });
  try {
    const cost = await client.estimateEnrollmentCost();
    log(
      `enrollment: ${String(cost.transactions)} transactions, ${String(cost.signatures)} signatures`,
    );
    const enrolled = await client.enroll({ owner, payer, authorizer });
    log(
      `identity ${await client.findIdentity(owner.address)} status ${String(enrolled.identity?.status)}`,
    );
    await client.createCounter({ owner: owner.address, payer });

    const first = await client.increment({ owner: owner.address, submitter: relayer, authorizer });
    log(`increment: ${first.kind}`);

    // An operation whose transaction the network holds back is reported as ambiguous and is
    // never re-signed; resolve() re-queries until the outcome is known.
    const prepared = await client.prepareAuthorization({
      owner: owner.address,
      kind: MessageKind.CounterIncrement,
    });
    const signature = await authorizer.sign(prepared.message);
    ledger.faults.landing = (tx) =>
      tx.instructions.some((ix) => ix.data[0] === 0x2b) ? 'drop' : 'land';
    const held = await client.submitPrepared({ prepared, signature, submitter: relayer });
    log(`held back: ${held.kind}`);
    ledger.faults.landing = undefined;
    const late = ledger.received.find(
      (tx) => tx.instructions.some((ix) => ix.data[0] === 0x2b) && !ledger.landed.has(tx.signature),
    );
    if (late !== undefined) {
      await ledger.land(late);
    }
    log(`resolved: ${(await client.resolve(held)).kind}`);

    const revoked = await client.revoke({ owner: owner.address, submitter: relayer, authorizer });
    log(`revoke: ${revoked.kind}`);
    await client.closeRevoked({ owner });
    await client.closeStage({ identity: await client.findIdentity(owner.address), payer: relayer });
    await client.closeStage({ identity: await client.findIdentity(owner.address), payer });
    const counter = await client.getCounter(await client.findIdentity(owner.address));
    log(`counter ${String(counter?.value ?? 0n)}`);
  } finally {
    keyPair.privateKey.destroy();
  }
}
